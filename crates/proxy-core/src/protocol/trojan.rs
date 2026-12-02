use std::{collections::HashMap, io, io::Cursor};

use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf, BytesMut};
use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

use crate::{Stream, protocol::Destination};

const DELIMITER: &[u8] = b"\r\n";
pub type Password = [u8; 56];
pub type Passwords = HashMap<Password, Uuid>;

pub fn password_key(password: &str) -> Password {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut output = [0; 56];
    for (pair, byte) in output
        .chunks_exact_mut(2)
        .zip(Sha224::digest(password.as_bytes()).as_slice())
    {
        pair[0] = HEX[usize::from(byte >> 4)];
        pair[1] = HEX[usize::from(byte & 15)];
    }
    output
}

pub enum Request {
    Connect(Destination),
    Associate,
}

pub async fn read_request(stream: &mut Stream, passwords: &Passwords) -> Result<(Uuid, Request)> {
    let mut password = [0; 56];
    stream.read_exact(&mut password).await?;
    let user = *passwords
        .get(&password)
        .context("invalid Trojan password")?;
    read_delimiter(stream).await?;
    let command = stream.read_u8().await?;
    let target = Destination::read_socks_endpoint(stream).await?;
    read_delimiter(stream).await?;
    match command {
        1 if target.port > 0 => Ok((user, Request::Connect(target))),
        3 => Ok((user, Request::Associate)),
        _ => bail!("unsupported Trojan request"),
    }
}

pub async fn write_request(
    stream: &mut Stream,
    password: &Password,
    target: &Destination,
    udp: bool,
) -> Result<()> {
    let mut bytes = Vec::with_capacity(80);
    bytes.extend_from_slice(password);
    bytes.extend_from_slice(DELIMITER);
    bytes.push(if udp { 3 } else { 1 });
    target.write_socks(&mut bytes);
    bytes.extend_from_slice(DELIMITER);
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_delimiter(reader: &mut (impl AsyncRead + Unpin)) -> Result<()> {
    let mut bytes = [0; 2];
    reader.read_exact(&mut bytes).await?;
    ensure!(bytes == DELIMITER, "invalid Trojan delimiter");
    Ok(())
}

pub async fn read_packet(reader: &mut (impl AsyncRead + Unpin)) -> Result<(Destination, Vec<u8>)> {
    let target = Destination::read_socks(reader).await?;
    let length = usize::from(reader.read_u16().await?);
    read_delimiter(reader).await?;
    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes).await?;
    Ok((target, bytes))
}

pub async fn write_packet(
    writer: &mut (impl AsyncWrite + Unpin),
    target: &Destination,
    data: &[u8],
) -> Result<()> {
    let mut bytes = Vec::with_capacity(23 + data.len());
    target.write_socks(&mut bytes);
    bytes.extend_from_slice(&u16::try_from(data.len())?.to_be_bytes());
    bytes.extend_from_slice(DELIMITER);
    bytes.extend_from_slice(data);
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

pub struct Datagrams {
    stream: Stream,
    input: BytesMut,
}

impl Datagrams {
    pub fn new(stream: Stream) -> Self {
        Self {
            stream,
            input: BytesMut::new(),
        }
    }

    pub async fn send(&mut self, destination: &Destination, data: &[u8]) -> Result<()> {
        write_packet(&mut self.stream, destination, data).await
    }

    pub async fn receive(&mut self) -> Result<(Vec<u8>, Destination)> {
        loop {
            let mut input = Cursor::new(&self.input[..]);
            match packet_from_buffer(&mut input).await {
                Ok(Some(data)) => {
                    let size = input.position() as usize;
                    self.input.advance(size);
                    return Ok(data);
                }
                Ok(None) => {}
                Err(error)
                    if error
                        .downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() == io::ErrorKind::UnexpectedEof) => {}
                Err(error) => return Err(error),
            }
            self.input.reserve(8192);
            ensure!(
                self.stream.read_buf(&mut self.input).await? != 0,
                "Trojan datagram stream closed"
            );
        }
    }
}

async fn packet_from_buffer(input: &mut Cursor<&[u8]>) -> Result<Option<(Vec<u8>, Destination)>> {
    let source = Destination::read_socks(input).await?;
    let length = usize::from(input.read_u16().await?);
    read_delimiter(input).await?;
    let start = input.position() as usize;
    let end = start + length;
    let data = input.get_ref().get(start..end).map(<[u8]>::to_vec);
    if data.is_some() {
        input.set_position(end as u64);
    }
    Ok(data.map(|payload| (payload, source)))
}
