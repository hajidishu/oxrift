use std::io::Cursor;

use anyhow::{Result, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::protocol::Destination;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Status {
    New,
    Keep,
    End,
    Ping,
}

pub struct Frame {
    pub id: u16,
    pub status: Status,
    pub destination: Option<Destination>,
    pub payload: Option<Vec<u8>>,
}

pub async fn read(stream: &mut (impl AsyncRead + Unpin + ?Sized)) -> Result<Frame> {
    let length = usize::from(stream.read_u16().await?);
    ensure!((4..=512).contains(&length), "invalid XUDP metadata length");
    let mut bytes = [0u8; 512];
    stream.read_exact(&mut bytes[..length]).await?;
    let id = u16::from_be_bytes([bytes[0], bytes[1]]);
    let status = match bytes[2] {
        1 => Status::New,
        2 => Status::Keep,
        3 => Status::End,
        4 => Status::Ping,
        _ => anyhow::bail!("unknown XUDP frame status"),
    };
    let destination = if status == Status::New || status == Status::Keep && length > 4 {
        ensure!(
            length > 5 && bytes[4] == 2,
            "only UDP multiplexed frames are supported"
        );
        Some(Destination::read_vless(&mut Cursor::new(&bytes[5..length])).await?)
    } else {
        None
    };
    let payload = if bytes[3] & 1 != 0 {
        let size = usize::from(stream.read_u16().await?);
        let mut data = vec![0; size];
        stream.read_exact(&mut data).await?;
        Some(data)
    } else {
        None
    };
    Ok(Frame {
        id,
        status,
        destination,
        payload,
    })
}

pub async fn reply(
    stream: &mut (impl AsyncWrite + Unpin + ?Sized),
    id: u16,
    destination: &Destination,
    data: &[u8],
) -> Result<()> {
    let mut header = Vec::with_capacity(40);
    header.extend([0, 0]);
    header.extend(id.to_be_bytes());
    header.extend([2, 1, 2]);
    destination.write_vless(&mut header);
    let size = (header.len() - 2) as u16;
    header[..2].copy_from_slice(&size.to_be_bytes());
    header.extend(u16::try_from(data.len())?.to_be_bytes());
    stream.write_all(&header).await?;
    stream.write_all(data).await?;
    stream.flush().await?;
    Ok(())
}
