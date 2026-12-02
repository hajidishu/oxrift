use std::io::Cursor;

use anyhow::{Result, bail, ensure};
use bytes::{Buf, BytesMut};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{Stream, protocol::Destination};

const SINGLE_SESSION: u16 = 0;
const MAX_METADATA: usize = 512;

pub type GlobalId = [u8; 8];

pub(crate) struct SessionIds([u8; 32]);

impl SessionIds {
    pub fn new() -> Result<Self> {
        let mut seed = [0; 32];
        SystemRandom::new()
            .fill(&mut seed)
            .map_err(|_| anyhow::anyhow!("XUDP session ID RNG failed"))?;
        Ok(Self(seed))
    }

    pub fn destination(&self, association: u64, destination: &Destination) -> GlobalId {
        let mut input = Vec::with_capacity(40);
        input.extend(association.to_be_bytes());
        destination.write_vless(&mut input);
        let digest = blake3::keyed_hash(&self.0, &input);
        digest.as_bytes()[..8].try_into().expect("eight ID bytes")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    New = 1,
    Keep = 2,
    End = 3,
    Ping = 4,
}

pub struct Frame {
    pub id: u16,
    pub status: Status,
    pub destination: Option<Destination>,
    pub payload: Option<Vec<u8>>,
    pub global_id: Option<GlobalId>,
}

#[derive(Default)]
pub struct Reader {
    input: BytesMut,
}

impl Reader {
    pub async fn read(&mut self, stream: &mut (impl AsyncRead + Unpin + ?Sized)) -> Result<Frame> {
        // DatagramLink may cancel reads while forwarding in the opposite direction.
        // Keep partial bytes on the reader until a complete frame has arrived.
        self.fill(stream, 2).await?;
        let length = usize::from(u16::from_be_bytes([self.input[0], self.input[1]]));
        ensure!(
            (4..=MAX_METADATA).contains(&length),
            "invalid XUDP metadata length"
        );
        let end = 2 + length;
        self.fill(stream, end).await?;
        let id = u16::from_be_bytes([self.input[2], self.input[3]]);
        let status = match self.input[4] {
            1 => Status::New,
            2 => Status::Keep,
            3 => Status::End,
            4 => Status::Ping,
            _ => bail!("unknown XUDP frame status"),
        };
        let payload = if self.input[5] & 1 != 0 {
            self.fill(stream, end + 2).await?;
            let size = usize::from(u16::from_be_bytes([self.input[end], self.input[end + 1]]));
            self.fill(stream, end + 2 + size).await?;
            Some(self.input[end + 2..end + 2 + size].to_vec())
        } else {
            None
        };
        let mut global_id = None;
        let destination = if status == Status::New || status == Status::Keep && length > 4 {
            ensure!(
                length > 5 && self.input[6] == 2,
                "only UDP multiplexed frames are supported"
            );
            let mut address = Cursor::new(&self.input[7..end]);
            let destination = Destination::read_vless(&mut address).await?;
            if status == Status::New && payload.is_some() {
                global_id = address.get_ref()[address.position() as usize..]
                    .get(..8)
                    .map(|id| id.try_into().expect("eight ID bytes"))
                    .filter(|id| *id != [0; 8]);
            }
            Some(destination)
        } else {
            None
        };
        self.input
            .advance(end + payload.as_ref().map_or(0, |data| data.len() + 2));
        Ok(Frame {
            id,
            status,
            destination,
            payload,
            global_id,
        })
    }

    async fn fill(
        &mut self,
        stream: &mut (impl AsyncRead + Unpin + ?Sized),
        length: usize,
    ) -> Result<()> {
        while self.input.len() < length {
            self.input.reserve(length - self.input.len());
            ensure!(
                stream.read_buf(&mut self.input).await? != 0,
                "XUDP stream closed"
            );
        }
        Ok(())
    }
}

pub async fn reply(
    stream: &mut (impl AsyncWrite + Unpin + ?Sized),
    id: u16,
    destination: &Destination,
    data: &[u8],
) -> Result<()> {
    write(stream, id, Status::Keep, Some(destination), None, data).await
}

async fn write(
    stream: &mut (impl AsyncWrite + Unpin + ?Sized),
    id: u16,
    status: Status,
    destination: Option<&Destination>,
    global_id: Option<GlobalId>,
    data: &[u8],
) -> Result<()> {
    let payload_length = u16::try_from(data.len())?;
    let mut header = Vec::with_capacity(40);
    header.extend([0, 0]);
    header.extend(id.to_be_bytes());
    header.extend([status as u8, 1]);
    if let Some(destination) = destination {
        header.push(2);
        destination.write_vless(&mut header);
    }
    if let Some(id) = global_id {
        header.extend(id);
    }
    let size = (header.len() - 2) as u16;
    header[..2].copy_from_slice(&size.to_be_bytes());
    header.extend(payload_length.to_be_bytes());
    stream.write_all(&header).await?;
    stream.write_all(data).await?;
    stream.flush().await?;
    Ok(())
}

pub struct Datagrams {
    stream: Stream,
    reader: Reader,
    destination: Option<Destination>,
    ended: bool,
    global_id: Option<GlobalId>,
}

impl Datagrams {
    pub fn new(stream: Stream, global_id: Option<GlobalId>) -> Self {
        Self {
            stream,
            reader: Reader::default(),
            destination: None,
            ended: false,
            global_id,
        }
    }

    pub async fn send(&mut self, destination: &Destination, data: &[u8]) -> Result<()> {
        ensure!(!self.ended, "XUDP session closed");
        let (status, address) = match &self.destination {
            None => (Status::New, Some(destination)),
            Some(initial) => (
                Status::Keep,
                (initial != destination).then_some(destination),
            ),
        };
        let global_id = if status == Status::New {
            self.global_id
        } else {
            None
        };
        write(
            &mut *self.stream,
            SINGLE_SESSION,
            status,
            address,
            global_id,
            data,
        )
        .await?;
        if self.destination.is_none() {
            self.destination = Some(destination.clone());
        }
        Ok(())
    }

    pub async fn receive(&mut self) -> Result<(Vec<u8>, Option<Destination>)> {
        while !self.ended {
            let frame = self.reader.read(&mut *self.stream).await?;
            if frame.status == Status::Ping {
                continue;
            }
            ensure!(frame.id == SINGLE_SESSION, "unexpected XUDP session ID");
            match frame.status {
                Status::Keep | Status::End => {
                    self.ended = frame.status == Status::End;
                    if let Some(data) = frame.payload {
                        return Ok((data, frame.destination));
                    }
                }
                _ => bail!("unexpected XUDP response"),
            }
        }
        bail!("XUDP session closed")
    }
}
