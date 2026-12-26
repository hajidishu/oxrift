//! simple-obfs uses the session ticket and the first server handshake record
//! for payload. There is no TLS negotiation or certificate verification.
use super::random;
use crate::Stream;
use anyhow::{Result, ensure};
use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::AsyncReadExt;

pub(super) const LIMIT: usize = 16 * 1024;
const SESSION: usize = 44;
const TICKET: usize = 138;
pub(super) const RESPONSE: usize = 107;

fn hello(kind: u8, session: &[u8; 32], size: usize) -> std::io::Result<BytesMut> {
    let mut buf = BytesMut::with_capacity(size);
    buf.extend_from_slice(&[22, 3, 1]);
    buf.put_u16((size - 5) as u16);
    buf.extend_from_slice(&[kind, 0]);
    buf.put_u16((size - 9) as u16);
    buf.put_u16(0x0303);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    buf.put_u32(now.as_secs() as u32);
    buf.extend_from_slice(&random::<28>()?);
    buf.put_u8(32);
    buf.extend_from_slice(session);
    Ok(buf)
}

fn extension(buf: &mut BytesMut, id: u16, value: &[u8]) {
    buf.put_u16(id);
    buf.put_u16(value.len() as u16);
    buf.extend_from_slice(value);
}

pub(super) fn request(host: &str, data: &[u8]) -> std::io::Result<Bytes> {
    // Original obfs-server locates the ticket at a fixed offset after 28 suites.
    // 79 bytes of extension metadata and fixed fields in the legacy layout.
    let ext_len = 79 + data.len() + host.len();
    let mut buf = hello(1, &random()?, TICKET + ext_len)?;
    let suites: [u16; 28] = [
        0xc02c, 0xc030, 0x009f, 0xcca9, 0xcca8, 0xccaa, 0xc02b, 0xc02f, 0x009e, 0xc024, 0xc028,
        0x006b, 0xc023, 0xc027, 0x0067, 0xc00a, 0xc014, 0x0039, 0xc009, 0xc013, 0x0033, 0x009d,
        0x009c, 0x003d, 0x003c, 0x0035, 0x002f, 0x00ff,
    ];
    buf.put_u16((suites.len() * 2) as u16);
    for suite in suites {
        buf.put_u16(suite);
    }
    buf.put_u16(0x0100);
    buf.put_u16(ext_len as u16);
    extension(&mut buf, 35, data);
    buf.put_u16(0); // server_name
    buf.put_u16(host.len() as u16 + 5);
    buf.put_u16(host.len() as u16 + 3);
    buf.put_u8(0);
    buf.put_u16(host.len() as u16);
    buf.extend_from_slice(host.as_bytes());
    extension(&mut buf, 11, &[3, 0, 1, 2]);
    extension(&mut buf, 10, &[0, 8, 0, 29, 0, 23, 0, 25, 0, 24]);
    buf.put_u16(13); // signature_algorithms
    buf.put_u16(32);
    buf.put_u16(30);
    for hash in (2..=6).rev() {
        for signature in 1..=3 {
            buf.extend_from_slice(&[hash, signature]);
        }
    }
    extension(&mut buf, 22, &[]);
    extension(&mut buf, 23, &[]);
    debug_assert_eq!(buf.len(), TICKET + ext_len);
    Ok(buf.freeze())
}

pub(super) async fn accept(stream: &mut Stream) -> Result<([u8; 32], Bytes)> {
    let mut prefix = [0; 5];
    stream.read_exact(&mut prefix).await?;
    let len = u16::from_be_bytes([prefix[3], prefix[4]]) as usize;
    ensure!(
        prefix[..3] == [22, 3, 1] && (TICKET - 5 + 4..=LIMIT + 1024).contains(&len),
        "invalid obfs client record"
    );
    let mut body = vec![0; len];
    stream.read_exact(&mut body).await?;
    let word = |i: usize| u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    let ext = TICKET - 5;
    ensure!(
        body[0] == 1
            && body[1] == 0
            && word(2) == len - 4
            && body[SESSION - 6] == 32
            && word(71) == 56
            && word(ext - 2) == len - ext
            && word(ext) == 35,
        "invalid obfs client hello"
    );
    let size = word(ext + 2);
    ensure!(
        size <= LIMIT && size <= len - ext - 4,
        "invalid obfs ticket length"
    );
    let mut session = [0; 32];
    session.copy_from_slice(&body[SESSION - 5..SESSION - 5 + 32]);
    Ok((session, Bytes::from(body).slice(ext + 4..ext + 4 + size)))
}

pub(super) fn response(session: &[u8; 32], len: usize) -> std::io::Result<Bytes> {
    // Peers skip 96 bytes of ServerHello, six of ChangeCipherSpec and
    // the first three bytes of the following handshake record.
    let mut buf = hello(2, session, 96)?;
    buf.put_u16(0xcca8);
    buf.put_u8(0);
    buf.put_u16(15);
    extension(&mut buf, 0xff01, &[0]);
    extension(&mut buf, 23, &[]);
    extension(&mut buf, 11, &[1, 0]);
    buf.extend_from_slice(&[20, 3, 3, 0, 1, 1, 22, 3, 3]);
    buf.put_u16(len as u16);
    debug_assert_eq!(buf.len(), RESPONSE);
    Ok(buf.freeze())
}
