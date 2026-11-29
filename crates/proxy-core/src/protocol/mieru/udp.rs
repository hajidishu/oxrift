use std::{io, io::Cursor};

use anyhow::{Result, ensure};
use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{Stream, protocol::Destination};

pub async fn read_packet(reader: &mut (impl AsyncRead + Unpin)) -> Result<(Destination, Vec<u8>)> {
    ensure!(
        reader.read_u8().await? == 0,
        "invalid Mieru UDP packet marker"
    );
    let length = usize::from(reader.read_u16().await?);
    ensure!(length >= 7, "invalid Mieru UDP packet length");
    let mut bytes = vec![0; length + 1];
    reader.read_exact(&mut bytes).await?;
    decode(&mut bytes).await
}

async fn decode(bytes: &mut [u8]) -> Result<(Destination, Vec<u8>)> {
    ensure!(
        bytes.starts_with(&[0, 0, 0]) && bytes.last() == Some(&255),
        "invalid Mieru UDP packet framing"
    );
    let mut input = Cursor::new(&bytes[3..bytes.len() - 1]);
    let destination = Destination::read_socks(&mut input).await?;
    let position = 3 + input.position() as usize;
    Ok((destination, bytes[position..bytes.len() - 1].to_vec()))
}

pub async fn write_packet(
    writer: &mut (impl AsyncWrite + Unpin),
    target: &Destination,
    data: &[u8],
) -> Result<()> {
    let mut bytes = vec![0; 6];
    target.write_socks(&mut bytes);
    bytes.extend_from_slice(data);
    let length = u16::try_from(bytes.len() - 3)?;
    bytes[1..3].copy_from_slice(&length.to_be_bytes());
    bytes.push(255);
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

pub struct Datagrams {
    stream: Stream,
    buffer: BytesMut,
}

impl Datagrams {
    pub fn new(stream: Stream) -> Self {
        Self {
            stream,
            buffer: BytesMut::new(),
        }
    }

    pub async fn send(&mut self, target: &Destination, data: &[u8]) -> Result<()> {
        write_packet(&mut self.stream, target, data).await
    }

    pub async fn receive(&mut self) -> Result<Vec<u8>> {
        loop {
            if self.buffer.len() >= 3 {
                ensure!(self.buffer[0] == 0, "invalid Mieru UDP packet marker");
                let size = usize::from(u16::from_be_bytes([self.buffer[1], self.buffer[2]]));
                ensure!(size >= 7, "invalid Mieru UDP packet length");
                if self.buffer.len() >= size + 4 {
                    self.buffer.advance(3);
                    let mut packet = self.buffer.split_to(size + 1);
                    return decode(&mut packet).await.map(|(_, data)| data);
                }
                self.buffer.reserve(size + 4 - self.buffer.len());
            } else {
                self.buffer.reserve(3);
            }
            if self.stream.read_buf(&mut self.buffer).await? == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
        }
    }
}
