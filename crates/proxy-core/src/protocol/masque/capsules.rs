use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};

pub(super) const DATAGRAM: u64 = 0;
pub(super) const ASSIGN: u64 = 1;
pub(super) const ROUTES: u64 = 3;
const MAX_CAPSULE: usize = 64 * 1024;

pub(super) enum Capsule {
    Packet(Bytes),
    Assigned(Vec<IpAddr>),
    Control(u64, Bytes),
}

impl Capsule {
    pub fn encode(self) -> Bytes {
        let (kind, content) = match self {
            Self::Packet(packet) => {
                let mut content = BytesMut::with_capacity(packet.len() + 1);
                content.put_u8(0);
                content.extend_from_slice(&packet);
                (DATAGRAM, content.freeze())
            }
            Self::Assigned(ips) => {
                let mut content = BytesMut::new();
                for ip in ips {
                    content.put_u8(0); // Unsolicited assignment.
                    match ip {
                        IpAddr::V4(ip) => {
                            content.put_u8(4);
                            content.extend_from_slice(&ip.octets());
                            content.put_u8(32);
                        }
                        IpAddr::V6(ip) => {
                            content.put_u8(6);
                            content.extend_from_slice(&ip.octets());
                            content.put_u8(128);
                        }
                    }
                }
                (ASSIGN, content.freeze())
            }
            Self::Control(kind, content) => (kind, content),
        };
        let mut buffer = BytesMut::with_capacity(8 + content.len());
        put_varint(&mut buffer, kind);
        put_varint(&mut buffer, content.len() as u64);
        buffer.extend_from_slice(&content);
        buffer.freeze()
    }
}

#[derive(Default)]
pub(super) struct Decoder(BytesMut);

impl Decoder {
    pub fn append(&mut self, mut bytes: impl Buf) -> Result<()> {
        ensure!(
            bytes.remaining() <= MAX_CAPSULE && self.0.len() + bytes.remaining() <= 2 * MAX_CAPSULE,
            "MASQUE capsule input exceeds buffer limit"
        );
        self.0.put(&mut bytes);
        Ok(())
    }

    pub fn next(&mut self) -> Result<Option<Capsule>> {
        let mut head = &self.0[..];
        let (Some(kind), Some(length)) = (varint(&mut head), varint(&mut head)) else {
            return Ok(None);
        };
        ensure!(length <= MAX_CAPSULE as u64, "MASQUE capsule is too large");
        let length = length as usize;
        if head.len() < length {
            return Ok(None);
        }
        let skip = self.0.len() - head.len();
        self.0.advance(skip);
        let payload = self.0.split_to(length).freeze();
        let capsule = match kind {
            DATAGRAM => match packet(payload)? {
                Some(packet) => Capsule::Packet(packet),
                None => Capsule::Control(kind, Bytes::new()),
            },
            ASSIGN => Capsule::Assigned(addresses(&payload)?),
            _ => Capsule::Control(kind, payload),
        };
        Ok(Some(capsule))
    }
}

pub(super) fn packet(mut content: Bytes) -> Result<Option<Bytes>> {
    let mut head = &content[..];
    let id = varint(&mut head).context("missing MASQUE context ID")?;
    if id != 0 || head.is_empty() {
        return Ok(None);
    }
    let length = content.len() - head.len();
    content.advance(length);
    Ok(Some(content))
}

pub(super) fn varint(input: &mut &[u8]) -> Option<u64> {
    let first = *input.first()?;
    let size = 1 << (first >> 6);
    let bytes = input.get(..size)?;
    let value = bytes[1..]
        .iter()
        .fold(u64::from(first & 63), |value, byte| {
            (value << 8) | u64::from(*byte)
        });
    input.advance(size);
    Some(value)
}

pub(super) fn put_varint(output: &mut BytesMut, value: u64) {
    match value {
        0..=63 => output.put_u8(value as u8),
        64..=16_383 => output.put_u16(value as u16 | 0x4000),
        16_384..=1_073_741_823 => output.put_u32(value as u32 | 0x8000_0000),
        _ => output.put_u64(value | 0xc000_0000_0000_0000),
    }
}

fn addresses(mut input: &[u8]) -> Result<Vec<IpAddr>> {
    let mut result = Vec::new();
    while !input.is_empty() {
        varint(&mut input).context("invalid MASQUE address assignment ID")?;
        let family = *input.first().context("missing MASQUE address family")?;
        input.advance(1);
        let size = match family {
            4 => 4,
            6 => 16,
            _ => bail!("unknown MASQUE address family"),
        };
        let record = input
            .get(..size + 1)
            .context("truncated MASQUE address assignment")?;
        ensure!(
            usize::from(record[size]) <= size * 8,
            "invalid MASQUE assigned prefix"
        );
        let address = if family == 4 {
            IpAddr::from(Ipv4Addr::from(<[u8; 4]>::try_from(&record[..size])?))
        } else {
            IpAddr::from(Ipv6Addr::from(<[u8; 16]>::try_from(&record[..size])?))
        };
        if !address.is_unspecified() {
            ensure!(result.len() < 16, "too many MASQUE assigned addresses");
            result.push(address);
        }
        input.advance(size + 1);
    }
    Ok(result)
}

pub(super) fn default_routes(ips: &[IpAddr]) -> Capsule {
    let mut content = BytesMut::new();
    if ips.iter().any(IpAddr::is_ipv4) {
        content.put_u8(4);
        content.put_u32(0);
        content.put_u32(u32::MAX);
        content.put_u8(0);
    }
    if ips.iter().any(IpAddr::is_ipv6) {
        content.put_u8(6);
        content.put_u128(0);
        content.put_u128(u128::MAX);
        content.put_u8(0);
    }
    Capsule::Control(ROUTES, content.freeze())
}
