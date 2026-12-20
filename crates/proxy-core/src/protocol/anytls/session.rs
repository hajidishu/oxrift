use std::{collections::HashMap, future::poll_fn, pin::Pin, sync::Arc, task::Poll, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf, Bytes, BytesMut};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, WriteHalf},
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};
use tokio_util::sync::CancellationToken;

use super::{
    PaddingScheme,
    client::{Lease, Open},
};
use crate::Stream;

pub(super) const HEADER_SIZE: usize = 7;
const STREAM_BUFFER: usize = 8 * 1024;
// A larger server pipe amortizes task wakeups on bulk transfers. Tokio
// allocates the duplex storage on demand as bytes are written.
const SERVER_BUFFER: usize = 4 * STREAM_BUFFER;
const MAX_STREAMS: usize = 128;
const QUEUE_SIZE: usize = 16;

#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum Kind {
    Waste = 0,
    Syn = 1,
    Push = 2,
    Fin = 3,
    Settings = 4,
    Alert = 5,
    Padding = 6,
    SynAck = 7,
    HeartRequest = 8,
    HeartResponse = 9,
    ServerSettings = 10,
}

pub struct Incoming {
    pub stream: Stream,
    pub acknowledgment: Acknowledgment,
}

pub struct Acknowledgment(Option<(u32, mpsc::Sender<Vec<u8>>)>);

impl Acknowledgment {
    pub async fn send(self, error: Option<&str>) -> Result<()> {
        if let Some((id, writer)) = self.0 {
            let body = error.unwrap_or_default().as_bytes();
            writer
                .send(packet(Kind::SynAck, id, body))
                .await
                .context("AnyTLS session closed")?;
        }
        Ok(())
    }
}

struct Frame {
    command: u8,
    id: u32,
    body: Bytes,
}

#[derive(Default)]
struct Reader {
    buffer: BytesMut,
}

impl Reader {
    // Keep partial framing across select branches that service local stream events.
    async fn frame(&mut self, reader: &mut (impl AsyncRead + Unpin)) -> Result<Frame> {
        loop {
            let buffer = &mut self.buffer;
            if buffer.len() >= HEADER_SIZE {
                let length = usize::from(u16::from_be_bytes([buffer[5], buffer[6]]));
                if buffer.len() >= HEADER_SIZE + length {
                    let command = buffer.get_u8();
                    let id = buffer.get_u32();
                    buffer.advance(2);
                    return Ok(Frame {
                        command,
                        id,
                        body: buffer.split_to(length).freeze(),
                    });
                }
                // Grow with the received body rather than a large announced length.
                let missing = HEADER_SIZE + length - buffer.len();
                buffer.reserve(missing.min(buffer.len().max(STREAM_BUFFER)));
            } else {
                buffer.reserve(1024);
            }
            ensure!(reader.read_buf(buffer).await? > 0, "AnyTLS carrier closed");
        }
    }
}

pub(super) fn append_header(output: &mut Vec<u8>, command: Kind, id: u32, length: u16) {
    output.push(command as u8);
    output.extend_from_slice(&id.to_be_bytes());
    output.extend_from_slice(&length.to_be_bytes());
}

fn append_frame(output: &mut Vec<u8>, command: Kind, id: u32, body: &[u8]) {
    append_header(output, command, id, body.len() as u16);
    output.extend_from_slice(body);
}

fn packet(command: Kind, id: u32, body: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(HEADER_SIZE + body.len());
    append_frame(&mut output, command, id, body);
    output
}

enum Role {
    Server(mpsc::Sender<Incoming>),
    Client {
        requests: mpsc::Receiver<Open>,
        updated_padding: Arc<std::sync::RwLock<Arc<PaddingScheme>>>,
    },
}

struct Session {
    role: Role,
    streams: HashMap<u32, LogicalStream>,
    pumps: JoinSet<u32>,
    writer: mpsc::Sender<Vec<u8>>,
    settings: Arc<PaddingScheme>,
    client_version: Option<u32>,
    next_id: u32,
    last_remote_id: u32,
}

struct LogicalStream {
    inbound: WriteHalf<DuplexStream>,
    closed: CancellationToken,
    lease: Option<Lease>,
}

impl Drop for LogicalStream {
    fn drop(&mut self) {
        self.closed.cancel();
    }
}

impl Session {
    fn open(&mut self, id: u32, lease: Option<Lease>) -> Stream {
        let capacity = match self.role {
            Role::Server(_) => SERVER_BUFFER,
            Role::Client { .. } => STREAM_BUFFER,
        };
        let (local, carrier) = tokio::io::duplex(capacity);
        let (outbound, inbound) = tokio::io::split(carrier);
        let closed = CancellationToken::new();
        self.streams.insert(
            id,
            LogicalStream {
                inbound,
                closed: closed.clone(),
                lease,
            },
        );
        let writer = self.writer.clone();
        self.pumps.spawn(async move {
            tokio::select! {
                _ = closed.cancelled() => {}
                _ = pump(outbound, id, writer) => {}
            }
            id
        });
        Box::new(local)
    }

    async fn receive(&mut self, frame: Frame) -> Result<()> {
        let Frame { command, id, body } = frame;
        match command {
            x if x == Kind::Waste as u8 => {}
            x if x == Kind::Push as u8 => {
                if let Some(stream) = self.streams.get_mut(&id) {
                    let stalled =
                        timeout(Duration::from_secs(10), stream.inbound.write_all(&body)).await;
                    if !matches!(stalled, Ok(Ok(())))
                        && let Some(mut stream) = self.streams.remove(&id)
                    {
                        stream.inbound.shutdown().await?;
                        self.writer.send(packet(Kind::Fin, id, &[])).await?;
                        if let Some(lease) = stream.lease.take() {
                            lease.recycle();
                        }
                    }
                }
            }
            x if x == Kind::Fin as u8 || x == Kind::SynAck as u8 && !body.is_empty() => {
                if let Some(mut stream) = self.streams.remove(&id) {
                    stream.inbound.shutdown().await?;
                    if let Some(lease) = stream.lease.take() {
                        lease.recycle();
                    }
                }
            }
            x if x == Kind::Syn as u8 => {
                let Role::Server(incoming) = &self.role else {
                    bail!("unexpected AnyTLS SYN");
                };
                let Some(version) = self.client_version else {
                    self.writer
                        .send(packet(Kind::Alert, 0, b"missing client settings"))
                        .await?;
                    bail!("AnyTLS SYN before settings");
                };
                ensure!(
                    body.is_empty() && id > self.last_remote_id,
                    "invalid AnyTLS SYN"
                );
                self.last_remote_id = id;
                if self.streams.len() >= MAX_STREAMS || self.pumps.len() >= MAX_STREAMS {
                    self.writer.send(packet(Kind::Fin, id, &[])).await?;
                    return Ok(());
                }
                let incoming = incoming.clone();
                let stream = self.open(id, None);
                let acknowledgment =
                    Acknowledgment((version >= 2).then(|| (id, self.writer.clone())));
                incoming
                    .send(Incoming {
                        stream,
                        acknowledgment,
                    })
                    .await
                    .map_err(|_| anyhow::anyhow!("AnyTLS listener closed"))?;
            }
            x if x == Kind::Settings as u8 => {
                ensure!(
                    matches!(self.role, Role::Server(_)) && self.client_version.is_none(),
                    "unexpected AnyTLS settings"
                );
                let text = std::str::from_utf8(&body)?;
                let version = setting(text, "v")
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(1);
                self.client_version = Some(version);
                let mut output = Vec::new();
                if version >= 2 {
                    append_frame(&mut output, Kind::ServerSettings, 0, b"v=2");
                }
                if setting(text, "padding-md5") != Some(self.settings.checksum()) {
                    append_frame(&mut output, Kind::Padding, 0, self.settings.as_bytes());
                }
                if !output.is_empty() {
                    self.writer.send(output).await?;
                }
            }
            x if x == Kind::Padding as u8 => {
                if let Role::Client {
                    updated_padding, ..
                } = &self.role
                    && let Ok(text) = std::str::from_utf8(&body)
                    && let Ok(settings) = PaddingScheme::parse(text)
                {
                    *updated_padding.write().expect("padding lock poisoned") = Arc::new(settings);
                }
            }
            x if x == Kind::HeartRequest as u8 => {
                self.writer
                    .send(packet(Kind::HeartResponse, id, &[]))
                    .await?;
            }
            x if x == Kind::Alert as u8 => bail!("peer closed the AnyTLS session with an alert"),
            _ => {}
        }
        Ok(())
    }

    async fn open_client(
        &mut self,
        target: Vec<u8>,
        lease: Lease,
        response: oneshot::Sender<Stream>,
    ) -> Result<()> {
        if response.is_closed() {
            return Ok(());
        }
        let first = self.next_id == 1;
        let id = self.next_id;
        self.next_id = id.checked_add(1).context("AnyTLS stream IDs exhausted")?;
        let mut output = Vec::new();
        if first {
            let settings = format!("v=2\npadding-md5={}", self.settings.checksum());
            append_frame(&mut output, Kind::Settings, 0, settings.as_bytes());
        }
        append_frame(&mut output, Kind::Syn, id, &[]);
        append_frame(&mut output, Kind::Push, id, &target);
        self.writer.send(output).await?;
        let stream = self.open(id, Some(lease));
        let _ = response.send(stream);
        Ok(())
    }

    async fn run(mut self, mut socket: impl AsyncRead + Unpin, idle: Duration) -> Result<()> {
        let mut reader = Reader::default();
        let timer = sleep_until(Instant::now() + idle);
        tokio::pin!(timer);
        loop {
            let was_idle = self.streams.is_empty();
            tokio::select! {
                _ = &mut timer, if was_idle => return Ok(()),
                request = async {
                    match &mut self.role {
                        Role::Client { requests, .. } => requests.recv().await,
                        Role::Server(_) => std::future::pending().await,
                    }
                } => {
                    let Some(Open { target, lease, response }) = request else { return Ok(()); };
                    self.open_client(target, lease, response).await?;
                }
                result = self.pumps.join_next(), if !self.pumps.is_empty() => {
                    let id = result.expect("nonempty AnyTLS pump set")?;
                    if let Some(mut stream) = self.streams.remove(&id) {
                        stream.inbound.shutdown().await?;
                        self.writer.send(packet(Kind::Fin, id, &[])).await?;
                        if let Some(lease) = stream.lease.take() {
                            lease.recycle();
                        }
                    }
                }
                result = reader.frame(&mut socket) => self.receive(result?).await?,
            }
            if !was_idle && self.streams.is_empty() {
                timer.as_mut().reset(Instant::now() + idle);
            }
        }
    }
}

fn setting<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .find_map(|(name, value)| (name == key).then_some(value))
}

async fn pump(
    mut reader: impl AsyncRead + Unpin,
    id: u32,
    writer: mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    loop {
        let output = poll_fn(|cx| {
            let mut bytes = [std::mem::MaybeUninit::uninit(); SERVER_BUFFER];
            let mut buffer = ReadBuf::uninit(&mut bytes);
            match Pin::new(&mut reader).poll_read(cx, &mut buffer) {
                Poll::Ready(Ok(())) if buffer.filled().is_empty() => Poll::Ready(Ok(None)),
                Poll::Ready(Ok(())) => {
                    Poll::Ready(Ok(Some(packet(Kind::Push, id, buffer.filled()))))
                }
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await?;
        let Some(output) = output else {
            return Ok(());
        };
        writer.send(output).await?;
    }
}

async fn write_packets(
    mut writer: impl AsyncWrite + Unpin,
    mut packets: mpsc::Receiver<Vec<u8>>,
    padding: Option<&PaddingScheme>,
) -> Result<()> {
    let mut number = 0u32;
    while let Some(packet) = packets.recv().await {
        number = number.saturating_add(1);
        if let Some(padding) = padding {
            padding.write(&mut writer, number, &packet).await?;
        } else {
            writer.write_all(&packet).await?;
            writer.flush().await?;
        }
    }
    Ok(())
}

async fn drive(
    stream: Stream,
    role: Role,
    settings: Arc<PaddingScheme>,
    idle: Duration,
) -> Result<()> {
    let pad_writes = matches!(role, Role::Client { .. });
    // Keep the same upper bound on queued PUSH payloads in both roles.
    let slots = if pad_writes {
        QUEUE_SIZE
    } else {
        QUEUE_SIZE * STREAM_BUFFER / SERVER_BUFFER
    };
    let (writer, packets) = mpsc::channel(slots);
    let (read, write) = tokio::io::split(stream);
    let session = Session {
        role,
        streams: HashMap::new(),
        pumps: JoinSet::new(),
        writer,
        settings: settings.clone(),
        client_version: None,
        next_id: 1,
        last_remote_id: 0,
    };
    let writing = write_packets(write, packets, pad_writes.then_some(&*settings));
    tokio::pin!(writing);
    tokio::select! {
        result = session.run(read, idle) => {
            // Finish queued control frames before closing the carrier.
            let _ = timeout(Duration::from_secs(1), &mut writing).await;
            result
        },
        result = &mut writing => result,
    }
}

pub async fn serve(
    stream: Stream,
    incoming: mpsc::Sender<Incoming>,
    padding: Arc<PaddingScheme>,
    idle: Duration,
) -> Result<()> {
    drive(stream, Role::Server(incoming), padding, idle).await
}

pub(super) async fn client(
    stream: Stream,
    requests: mpsc::Receiver<Open>,
    padding: Arc<PaddingScheme>,
    updated_padding: Arc<std::sync::RwLock<Arc<PaddingScheme>>>,
    idle: Duration,
) -> Result<()> {
    drive(
        stream,
        Role::Client {
            requests,
            updated_padding,
        },
        padding,
        idle,
    )
    .await
}
