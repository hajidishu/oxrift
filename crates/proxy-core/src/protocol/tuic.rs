use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf, Bytes};
use quinn::{Connection, RecvStream};
use tokio::io::AsyncReadExt;
use uuid::Uuid;

use crate::protocol::{Destination, address::Host, quic::Fragment};

const VERSION: u8 = 5;
pub const AUTHENTICATE: u8 = 0;
const CONNECT: u8 = 1;
pub const PACKET: u8 = 2;
pub const DISSOCIATE: u8 = 3;
const HEARTBEAT: u8 = 4;
const NO_ADDRESS: u8 = 255;

fn token(connection: &Connection, uuid: Uuid, password: &str) -> Result<[u8; 32]> {
    let mut value = [0; 32];
    connection
        .export_keying_material(&mut value, uuid.as_bytes(), password.as_bytes())
        .map_err(|_| anyhow::anyhow!("TUIC TLS exporter unavailable"))?;
    Ok(value)
}

pub async fn authenticate(connection: &Connection, uuid: Uuid, password: &str) -> Result<()> {
    let mut header = [0; 50];
    header[..2].copy_from_slice(&[VERSION, AUTHENTICATE]);
    header[2..18].copy_from_slice(uuid.as_bytes());
    header[18..].copy_from_slice(&token(connection, uuid, password)?);
    let mut stream = connection.open_uni().await?;
    stream.write_all(&header).await?;
    stream.finish()?;
    Ok(())
}

pub async fn read_authenticate(input: &mut RecvStream) -> Result<(Uuid, [u8; 32])> {
    let mut uuid = [0; 16];
    let mut received = [0; 32];
    input.read_exact(&mut uuid).await?;
    input.read_exact(&mut received).await?;
    Ok((Uuid::from_bytes(uuid), received))
}

pub fn verify(
    connection: &Connection,
    uuid: Uuid,
    password: &str,
    received: [u8; 32],
) -> Result<()> {
    let expected = token(connection, uuid, password)?;
    aws_lc_rs::constant_time::verify_slices_are_equal(&expected, &received)
        .map_err(|_| anyhow::anyhow!("invalid TUIC credentials"))
}

pub fn heartbeat(connection: &Connection) {
    let _ = connection.send_datagram(Bytes::from_static(&[VERSION, HEARTBEAT]));
}

pub async fn dissociate(connection: &Connection, session: u16) -> Result<()> {
    let mut stream = connection.open_uni().await?;
    let [high, low] = session.to_be_bytes();
    stream.write_all(&[VERSION, DISSOCIATE, high, low]).await?;
    stream.finish()?;
    Ok(())
}

pub async fn read_command(input: &mut RecvStream) -> Result<u8> {
    ensure!(input.read_u8().await? == VERSION, "invalid TUIC version");
    Ok(input.read_u8().await?)
}

pub async fn read_request(input: &mut RecvStream) -> Result<Destination> {
    ensure!(
        read_command(input).await? == CONNECT,
        "invalid TUIC TCP command"
    );
    let kind = input.read_u8().await?;
    let mut field = [0; 259];
    field[0] = kind;
    let length = match kind {
        0 => {
            field[1] = input.read_u8().await?;
            let length = usize::from(field[1]);
            input.read_exact(&mut field[2..4 + length]).await?;
            4 + length
        }
        1 | 2 => {
            let length = if kind == 1 { 7 } else { 19 };
            input.read_exact(&mut field[1..length]).await?;
            length
        }
        _ => bail!("invalid TUIC target type"),
    };
    read_address(&mut Bytes::copy_from_slice(&field[..length]))?.context("missing TUIC TCP target")
}

pub async fn write_request(output: &mut quinn::SendStream, target: &Destination) -> Result<()> {
    let mut data = Vec::with_capacity(24);
    data.extend([VERSION, CONNECT]);
    write_address(&mut data, Some(target))?;
    output.write_all(&data).await?;
    Ok(())
}

fn read_address(data: &mut Bytes) -> Result<Option<Destination>> {
    ensure!(data.has_remaining(), "missing TUIC address type");
    let kind = data.get_u8();
    let host = match kind {
        NO_ADDRESS => return Ok(None),
        0 => {
            ensure!(data.has_remaining(), "missing TUIC hostname length");
            let length = usize::from(data.get_u8());
            ensure!(
                length > 0 && data.len() >= length,
                "invalid TUIC hostname length"
            );
            let name = data.split_to(length);
            let name = std::str::from_utf8(&name)?;
            ensure!(!name.contains(['\0', '/', ':']), "invalid TUIC hostname");
            Host::Domain(name.to_owned())
        }
        1 => {
            ensure!(data.len() >= 4, "truncated TUIC IPv4 address");
            Host::Ip(Ipv4Addr::from(data.get_u32()).into())
        }
        2 => {
            ensure!(data.len() >= 16, "truncated TUIC IPv6 address");
            Host::Ip(Ipv6Addr::from(data.get_u128()).into())
        }
        _ => bail!("invalid TUIC address type"),
    };
    ensure!(data.len() >= 2, "missing TUIC port");
    let port = data.get_u16();
    ensure!(port != 0, "TUIC destination port is zero");
    Ok(Some(Destination { host, port }))
}

fn write_address(output: &mut Vec<u8>, target: Option<&Destination>) -> Result<()> {
    let Some(target) = target else {
        output.push(NO_ADDRESS);
        return Ok(());
    };
    match &target.host {
        Host::Domain(name) => {
            output.extend([0, name.len().try_into()?]);
            output.extend_from_slice(name.as_bytes());
        }
        Host::Ip(std::net::IpAddr::V4(address)) => {
            output.push(1);
            output.extend(address.octets());
        }
        Host::Ip(std::net::IpAddr::V6(address)) => {
            output.push(2);
            output.extend(address.octets());
        }
    }
    output.extend(target.port.to_be_bytes());
    Ok(())
}

pub(crate) fn decode_packet(mut data: Bytes) -> Result<Fragment> {
    ensure!(
        data.len() >= 11 && data[..2] == [VERSION, PACKET],
        "invalid TUIC UDP command"
    );
    data.advance(2);
    let session = u32::from(data.get_u16());
    let packet = data.get_u16();
    let count = data.get_u8();
    let index = data.get_u8();
    let length = usize::from(data.get_u16());
    let destination = read_address(&mut data)?;
    ensure!(data.len() == length, "invalid TUIC payload length");
    Ok(Fragment {
        session,
        packet,
        count,
        index,
        destination,
        data,
    })
}

pub(crate) fn encode_packet(fragment: &Fragment) -> Result<Bytes> {
    let mut data = Vec::with_capacity(32 + fragment.data.len());
    data.extend([VERSION, PACKET]);
    data.extend(u16::try_from(fragment.session)?.to_be_bytes());
    data.extend(fragment.packet.to_be_bytes());
    data.extend([fragment.count, fragment.index]);
    data.extend(u16::try_from(fragment.data.len())?.to_be_bytes());
    write_address(&mut data, fragment.destination.as_ref())?;
    data.extend_from_slice(&fragment.data);
    Ok(data.into())
}
