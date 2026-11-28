use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, Result, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::AsyncReadExt;

use crate::protocol::{Destination, address::Host, quic::Fragment};

const TCP_REQUEST: u64 = 0x401;

pub(super) fn padding<const N: usize>() -> Result<[u8; N]> {
    let mut value = [0; N];
    SystemRandom::new()
        .fill(&mut value)
        .map_err(|_| anyhow::anyhow!("Hysteria2 padding generation failed"))?;
    Ok(value)
}

fn target(text: &str) -> Result<Destination> {
    if let Ok(address) = text.parse::<SocketAddr>() {
        ensure!(address.port() != 0, "Hysteria2 target port is zero");
        return Ok(Destination {
            host: Host::Ip(address.ip()),
            port: address.port(),
        });
    }
    let (host, port) = text.rsplit_once(':').context("invalid Hysteria2 address")?;
    let port = port.parse()?;
    ensure!(
        port != 0
            && !host.is_empty()
            && host.len() <= 255
            && !host.contains(['\0', '/', ':', '[', ']']),
        "invalid Hysteria2 target"
    );
    let host = host
        .parse::<IpAddr>()
        .map_or_else(|_| Host::Domain(host.to_owned()), Host::Ip);
    Ok(Destination { host, port })
}

fn put_varint(output: &mut BytesMut, value: usize) {
    if value < 64 {
        output.put_u8(value as u8);
    } else if value < 16384 {
        output.put_u16(0x4000 | value as u16);
    } else {
        output.put_u32(0x8000_0000 | value as u32);
    }
}

fn get_varint(input: &mut Bytes) -> Result<usize> {
    let first = input.first().copied().context("missing QUIC varint")?;
    let length = 1 << (first >> 6);
    ensure!(input.len() >= length, "truncated QUIC varint");
    let mut value = u64::from(input.get_u8() & 0x3f);
    for _ in 1..length {
        value = (value << 8) | u64::from(input.get_u8());
    }
    Ok(value.try_into()?)
}

async fn read_varint(input: &mut quinn::RecvStream) -> Result<u64> {
    let first = input.read_u8().await?;
    let length = 1 << (first >> 6);
    let mut value = u64::from(first & 0x3f);
    for _ in 1..length {
        value = (value << 8) | u64::from(input.read_u8().await?);
    }
    Ok(value)
}

async fn read_field(input: &mut quinn::RecvStream, buffer: &mut [u8]) -> Result<usize> {
    let length = usize::try_from(read_varint(input).await?)?;
    ensure!(length <= buffer.len(), "oversized Hysteria2 field");
    input.read_exact(&mut buffer[..length]).await?;
    Ok(length)
}

pub async fn read_request(input: &mut quinn::RecvStream) -> Result<Destination> {
    ensure!(
        read_varint(input).await? == TCP_REQUEST,
        "unknown Hysteria2 stream type"
    );
    let mut field = [0; 4096];
    let length = read_field(input, &mut field[..320]).await?;
    let destination = target(std::str::from_utf8(&field[..length])?)?;
    read_field(input, &mut field).await?;
    Ok(destination)
}

pub(crate) async fn write_request(
    output: &mut quinn::SendStream,
    destination: &Destination,
) -> Result<()> {
    let destination = destination.to_string();
    let random = padding::<32>()?;
    let mut header = BytesMut::with_capacity(6 + destination.len() + random.len());
    put_varint(&mut header, TCP_REQUEST as usize);
    put_varint(&mut header, destination.len());
    header.extend_from_slice(destination.as_bytes());
    put_varint(&mut header, random.len());
    header.extend_from_slice(&random);
    output.write_all(&header).await?;
    Ok(())
}

pub async fn write_response(output: &mut quinn::SendStream, success: bool) -> Result<()> {
    let random = padding::<32>()?;
    let mut header = BytesMut::with_capacity(3 + random.len());
    header.put_u8(u8::from(!success));
    put_varint(&mut header, 0);
    put_varint(&mut header, random.len());
    header.extend_from_slice(&random);
    output.write_all(&header).await?;
    Ok(())
}

pub(crate) fn decode_packet(mut data: Bytes) -> Result<Fragment> {
    ensure!(data.len() >= 9, "truncated Hysteria2 UDP header");
    let session = data.get_u32();
    let packet = data.get_u16();
    let index = data.get_u8();
    let count = data.get_u8();
    let length = get_varint(&mut data)?;
    ensure!(
        (1..=320).contains(&length) && data.len() >= length,
        "invalid Hysteria2 UDP address length"
    );
    let destination = target(std::str::from_utf8(&data[..length])?)?;
    data.advance(length);
    Ok(Fragment {
        session,
        packet,
        count,
        index,
        destination: Some(destination),
        data,
    })
}

pub(crate) fn encode_packet(fragment: &Fragment) -> Result<Bytes> {
    let address = fragment
        .destination
        .as_ref()
        .context("missing Hysteria2 packet address")?
        .to_string();
    let mut buffer = BytesMut::with_capacity(12 + address.len() + fragment.data.len());
    buffer.put_u32(fragment.session);
    buffer.put_u16(fragment.packet);
    buffer.put_u8(fragment.index);
    buffer.put_u8(fragment.count);
    put_varint(&mut buffer, address.len());
    buffer.extend_from_slice(address.as_bytes());
    buffer.extend_from_slice(&fragment.data);
    Ok(buffer.freeze())
}
