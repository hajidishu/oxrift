//! SSR ticket framing. These are SSR records, not a TLS session.
use super::{
    Settings, check_time,
    crypto::{Hash, verify},
    now, random,
};
use crate::Stream;
use anyhow::{Result, ensure};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) fn record(kind: u8, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + data.len());
    out.extend([kind, 3, 3]);
    out.extend((data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}
async fn read(stream: &mut Stream) -> Result<Vec<u8>> {
    let mut header = [0; 5];
    stream.read_exact(&mut header).await?;
    let n = usize::from(u16::from_be_bytes([header[3], header[4]]));
    ensure!(
        header[1] == 3 && (1..=8192).contains(&n),
        "invalid SSR ticket length"
    );
    let mut packet = header.to_vec();
    packet.resize(5 + n, 0);
    stream.read_exact(&mut packet[5..]).await?;
    Ok(packet)
}

fn hello(key: &[u8], id: &[u8], server: bool, host: &str) -> Result<Vec<u8>> {
    let mut stamp = now()?.to_be_bytes().to_vec();
    stamp.extend(random::<18>()?);
    stamp.extend_from_slice(&Hash::Sha1.mac(key, &stamp)[..10]);
    let mut payload = vec![3, 3];
    payload.extend(stamp);
    payload.push(id.len() as u8);
    payload.extend_from_slice(id);
    if server {
        payload.extend([0xc0, 0x2f, 0, 0, 0]);
    } else {
        payload.extend([0, 4, 0xc0, 0x2f, 0xc0, 0x2b, 1, 0]);
        let mut extensions = Vec::new();
        if !host.is_empty() && host.parse::<std::net::IpAddr>().is_err() {
            ensure!(host.len() <= 253, "invalid SSR ticket host");
            let n = host.len() as u16;
            extensions.extend([0, 0]);
            extensions.extend((n + 5).to_be_bytes());
            extensions.extend((n + 3).to_be_bytes());
            extensions.push(0);
            extensions.extend(n.to_be_bytes());
            extensions.extend_from_slice(host.as_bytes());
        }
        extensions.extend([0, 35, 0, 192]);
        extensions.extend(random::<192>()?);
        payload.extend((extensions.len() as u16).to_be_bytes());
        payload.extend(extensions);
    }
    let mut msg = vec![if server { 2 } else { 1 }, 0];
    msg.extend((payload.len() as u16).to_be_bytes());
    msg.extend(payload);
    let mut bytes = record(22, &msg);
    if !server {
        bytes[2] = 1;
    }
    Ok(bytes)
}
fn finish(mut out: Vec<u8>, key: &[u8]) -> Result<Vec<u8>> {
    out.extend(record(20, &[1]));
    out.extend(record(22, &random::<32>()?));
    let n = out.len() - 10;
    let digest = Hash::Sha1.mac(key, &out[..n]);
    out[n..].copy_from_slice(&digest[..10]);
    Ok(out)
}
async fn receive_finish(stream: &mut Stream, key: &[u8], mut transcript: Vec<u8>) -> Result<()> {
    let mut ccs = read(stream).await?;
    if !transcript.is_empty() && ccs[0] == 22 && ccs[5] == 4 {
        transcript.extend(ccs);
        ccs = read(stream).await?;
    }
    ensure!(
        ccs == [20, 3, 3, 0, 1, 1],
        "invalid SSR change cipher record"
    );
    transcript.extend(ccs);
    let end = read(stream).await?;
    ensure!(end[0] == 22 && end.len() >= 15, "invalid SSR ticket finish");
    transcript.extend(end);
    let n = transcript.len() - 10;
    verify(&transcript[n..], &Hash::Sha1.mac(key, &transcript[..n]))
}

fn check(msg: &[u8], key: &[u8], kind: u8) -> Result<()> {
    ensure!(
        msg.len() >= 76 && msg[0] == 22 && msg[5] == kind && msg[9..11] == [3, 3] && msg[43] == 32,
        "invalid SSR ticket header"
    );
    verify(&msg[33..43], &Hash::Sha1.mac(key, &msg[11..33]))?;
    check_time(u32::from_be_bytes(msg[11..15].try_into().unwrap()))
}

pub(super) async fn accept(stream: &mut Stream, s: &Settings) -> Result<()> {
    let msg = read(stream).await?;
    ensure!(msg.len() >= 76, "missing SSR ticket session");
    let id = &msg[44..76];
    let key = [&s.cipher.key[..], id].concat();
    check(&msg, &key, 1)?;
    s.remember(&msg[11..43])?;
    // Legacy clients may still be appending the first request to their
    // handshake buffer when an immediate response triggers its flush.
    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    stream
        .write_all(&finish(hello(&key, id, true, "")?, &key)?)
        .await?;
    receive_finish(stream, &key, Vec::new()).await
}

pub(super) async fn start(stream: &mut Stream, s: &Settings, host: &str) -> Result<Vec<u8>> {
    let id = random::<32>()?;
    let key = [&s.cipher.key[..], &id].concat();
    stream.write_all(&hello(&key, &id, false, host)?).await?;
    let msg = read(stream).await?;
    check(&msg, &key, 2)?;
    receive_finish(stream, &key, msg).await?;
    finish(Vec::new(), &key)
}
