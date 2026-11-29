use std::{
    collections::{BTreeMap, VecDeque},
    io,
    ops::Bound::{Excluded, Unbounded},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use anyhow::{Result, ensure};
use bytes::{Buf, Bytes};
use futures_util::task::AtomicWaker;
use tokio::{
    io::{self as aio, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufWriter, ReadBuf},
    sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc},
    time::timeout,
};

use super::Open;
use crate::Stream;

const OPEN: u8 = 0;
const FIN: u8 = 1;
const DATA: u8 = 2;
const NOOP: u8 = 3;
const WRITE_CHUNK: usize = 16 * 1024;
const RECEIVE_PER_STREAM: usize = 64 * 1024;
const RECEIVE_PER_CARRIER: usize = 256 * 1024;
const RECEIVE_GRACE: Duration = Duration::from_millis(20);

type ReceiveSlot = (
    mpsc::OwnedPermit<Received>,
    OwnedSemaphorePermit,
    OwnedSemaphorePermit,
);

struct Carrier {
    entries: Mutex<Entries>,
    output_ready: Notify,
    slot_available: Notify,
    receive: Arc<Semaphore>,
    limit: usize,
}

struct Entries {
    streams: BTreeMap<u32, Entry>,
    refused: VecDeque<u32>,
    next_id: u32,
}

struct Entry {
    flow: Arc<Flow>,
    receive: Option<mpsc::Sender<Received>>,
}

struct Flow {
    state: Mutex<FlowState>,
    writer: AtomicWaker,
    receive: Arc<Semaphore>,
}

#[derive(Default)]
struct FlowState {
    output: Option<Bytes>,
    in_flight: bool,
    opening: bool,
    finish: bool,
    fin_sent: bool,
    remote_closed: bool,
    abandoned: bool,
    failed: bool,
}

struct Received {
    data: Bytes,
    _stream_budget: OwnedSemaphorePermit,
    _carrier_budget: OwnedSemaphorePermit,
}

struct Substream {
    id: u32,
    carrier: Arc<Carrier>,
    flow: Arc<Flow>,
    incoming: mpsc::Receiver<Received>,
    input: Option<Received>,
}

struct Frame {
    id: u32,
    command: u8,
    data: Bytes,
    flow: Option<Arc<Flow>>,
}

pub(super) async fn accept(
    stream: Stream,
    incoming: mpsc::Sender<Stream>,
    limit: usize,
) -> Result<()> {
    let carrier = Arc::new(Carrier::new(limit));
    let _lifetime = Lifetime(carrier.clone());
    let (reader, writer) = aio::split(stream);
    tokio::select! {
        result = carrier.read(reader, Some(&incoming)) => result,
        result = carrier.write(writer) => result,
    }
}

pub(super) async fn connect(
    stream: Stream,
    opens: &mut mpsc::Receiver<Open>,
    limit: usize,
) -> Result<()> {
    let carrier = Arc::new(Carrier::new(limit));
    let _lifetime = Lifetime(carrier.clone());
    let (reader, writer) = aio::split(stream);
    tokio::select! {
        result = carrier.read(reader, None) => result,
        result = carrier.write(writer) => result,
        _ = carrier.open_requests(opens) => Ok(()),
    }
}

impl Carrier {
    fn new(limit: usize) -> Self {
        Self {
            entries: Mutex::new(Entries {
                streams: BTreeMap::new(),
                refused: VecDeque::new(),
                next_id: 3,
            }),
            output_ready: Notify::new(),
            slot_available: Notify::new(),
            receive: Arc::new(Semaphore::new(RECEIVE_PER_CARRIER)),
            limit,
        }
    }

    fn add(self: &Arc<Self>, entries: &mut Entries, id: u32, opening: bool) -> Result<Stream> {
        ensure!(
            entries.streams.len() < self.limit,
            "smux stream limit reached"
        );
        ensure!(!entries.streams.contains_key(&id), "duplicate smux stream");
        let (receive, incoming) = mpsc::channel(32);
        let flow = Arc::new(Flow {
            state: Mutex::new(FlowState {
                opening,
                ..Default::default()
            }),
            writer: AtomicWaker::new(),
            receive: Arc::new(Semaphore::new(RECEIVE_PER_STREAM)),
        });
        entries.streams.insert(
            id,
            Entry {
                flow: flow.clone(),
                receive: Some(receive),
            },
        );
        self.output_ready.notify_one();
        Ok(Box::new(Substream {
            id,
            carrier: self.clone(),
            flow,
            incoming,
            input: None,
        }))
    }

    async fn open_requests(self: &Arc<Self>, opens: &mut mpsc::Receiver<Open>) {
        while let Some(open) = opens.recv().await {
            if open.is_closed() {
                continue;
            }
            let result = loop {
                let available = self.slot_available.notified();
                {
                    let mut entries = self.entries.lock().expect("smux table poisoned");
                    if entries.streams.len() < self.limit {
                        let id = entries.next_id;
                        break if let Some(next) = id.checked_add(2) {
                            entries.next_id = next;
                            self.add(&mut entries, id, true)
                        } else {
                            Err(anyhow::anyhow!("smux stream IDs exhausted"))
                        };
                    }
                }
                available.await;
            };
            let _ = open.send(result);
        }
    }

    fn remove(&self, id: u32, flow: &Arc<Flow>) {
        let mut entries = self.entries.lock().expect("smux table poisoned");
        if entries
            .streams
            .get(&id)
            .is_some_and(|entry| Arc::ptr_eq(&entry.flow, flow))
        {
            entries.streams.remove(&id);
            self.slot_available.notify_one();
        }
    }

    fn remote_open(self: &Arc<Self>, id: u32, incoming: &mpsc::Sender<Stream>) -> Result<()> {
        let mut entries = self.entries.lock().expect("smux table poisoned");
        ensure!(!entries.streams.contains_key(&id), "duplicate smux stream");
        if entries.streams.len() < self.limit
            && let Ok(slot) = incoming.try_reserve()
        {
            slot.send(self.add(&mut entries, id, false)?);
        } else {
            ensure!(
                entries.refused.len() < self.limit,
                "too many refused smux streams"
            );
            entries.refused.push_back(id);
            self.output_ready.notify_one();
        }
        Ok(())
    }

    fn remote_fin(&self, id: u32, failed: bool) {
        let mut entries = self.entries.lock().expect("smux table poisoned");
        let Some(entry) = entries.streams.get_mut(&id) else {
            return;
        };
        entry.receive = None;
        let mut state = entry.flow.state.lock().expect("smux flow poisoned");
        state.remote_closed = true;
        if failed {
            state.failed = true;
            state.finish = true;
            state.output = None;
            entry.flow.writer.wake();
            self.output_ready.notify_one();
        }
        let remove = state.fin_sent;
        drop(state);
        if remove {
            entries.streams.remove(&id);
            self.slot_available.notify_one();
        }
    }

    async fn read(
        self: &Arc<Self>,
        mut reader: impl AsyncRead + Unpin,
        incoming: Option<&mpsc::Sender<Stream>>,
    ) -> Result<()> {
        loop {
            let mut header = [0; 8];
            if reader.read(&mut header[..1]).await? == 0 {
                return Ok(());
            }
            reader.read_exact(&mut header[1..]).await?;
            let [version, command, low, high, a, b, c, d] = header;
            let size = usize::from(u16::from_le_bytes([low, high]));
            let id = u32::from_le_bytes([a, b, c, d]);
            ensure!(version == 1, "unsupported smux version");
            if command == DATA {
                self.read_data(&mut reader, id, size).await?;
                continue;
            }
            ensure!(size == 0, "invalid smux control frame");
            match command {
                OPEN if id != 0 => self.remote_open(
                    id,
                    incoming.ok_or_else(|| anyhow::anyhow!("unexpected smux server stream"))?,
                )?,
                FIN => self.remote_fin(id, false),
                NOOP => {}
                _ => anyhow::bail!("invalid smux command"),
            }
        }
    }

    async fn read_data(
        &self,
        reader: &mut (impl AsyncRead + Unpin),
        id: u32,
        size: usize,
    ) -> Result<()> {
        if size == 0 {
            return Ok(());
        }
        let receiver = {
            let entries = self.entries.lock().expect("smux table poisoned");
            entries.streams.get(&id).and_then(|entry| {
                Some((entry.receive.as_ref()?.clone(), entry.flow.receive.clone()))
            })
        };
        if let Some((sender, flow_budget)) = receiver {
            if let Some((slot, stream_budget, carrier_budget)) =
                self.receive_slot(sender, flow_budget, size as u32).await
            {
                let mut data = vec![0; size];
                reader.read_exact(&mut data).await?;
                slot.send(Received {
                    data: Bytes::from(data),
                    _stream_budget: stream_budget,
                    _carrier_budget: carrier_budget,
                });
                return Ok(());
            }
            self.remote_fin(id, true);
        }
        let mut scratch = [0; 2048];
        let mut remaining = size;
        while remaining > 0 {
            let size = remaining.min(scratch.len());
            reader.read_exact(&mut scratch[..size]).await?;
            remaining -= size;
        }
        Ok(())
    }

    async fn receive_slot(
        &self,
        sender: mpsc::Sender<Received>,
        flow_budget: Arc<Semaphore>,
        size: u32,
    ) -> Option<ReceiveSlot> {
        if let (Ok(slot), Ok(stream), Ok(carrier)) = (
            sender.clone().try_reserve_owned(),
            flow_budget.clone().try_acquire_many_owned(size),
            self.receive.clone().try_acquire_many_owned(size),
        ) {
            return Some((slot, stream, carrier));
        }
        // Version 1 has no per-stream credit on the wire. A short wait
        // absorbs bursts without letting a stalled reader block every stream.
        timeout(RECEIVE_GRACE, async {
            let slot = sender.reserve_owned().await.ok()?;
            let stream = flow_budget.acquire_many_owned(size).await.ok()?;
            let carrier = self.receive.clone().acquire_many_owned(size).await.ok()?;
            Some((slot, stream, carrier))
        })
        .await
        .ok()?
    }

    async fn write(&self, writer: impl AsyncWrite + Unpin) -> Result<()> {
        let mut writer = BufWriter::with_capacity(WRITE_CHUNK + 8, writer);
        let mut cursor = 0;
        loop {
            let ready = self.output_ready.notified();
            let Some(frame) = self.next_frame(cursor) else {
                ready.await;
                continue;
            };
            cursor = frame.id;
            let size = (frame.data.len() as u16).to_le_bytes();
            let [a, b, c, d] = frame.id.to_le_bytes();
            writer
                .write_all(&[1, frame.command, size[0], size[1], a, b, c, d])
                .await?;
            writer.write_all(&frame.data).await?;
            writer.flush().await?;
            if let Some(flow) = frame.flow {
                let mut state = flow.state.lock().expect("smux flow poisoned");
                state.in_flight = false;
                let remove = state.fin_sent && (state.remote_closed || state.abandoned);
                drop(state);
                flow.writer.wake();
                if remove {
                    self.remove(frame.id, &flow);
                }
            }
        }
    }

    fn next_frame(&self, cursor: u32) -> Option<Frame> {
        let mut entries = self.entries.lock().expect("smux table poisoned");
        if let Some(id) = entries.refused.pop_front() {
            return Some(Frame {
                id,
                command: FIN,
                data: Bytes::new(),
                flow: None,
            });
        }
        // Round-robin across the ready streams, with one staged frame per stream.
        for (&id, entry) in entries
            .streams
            .range((Excluded(cursor), Unbounded))
            .chain(entries.streams.range(..=cursor))
        {
            let mut state = entry.flow.state.lock().expect("smux flow poisoned");
            let (command, data) = if state.opening {
                state.opening = false;
                (OPEN, Bytes::new())
            } else if let Some(data) = state.output.take() {
                (DATA, data)
            } else if state.finish && !state.fin_sent {
                state.fin_sent = true;
                (FIN, Bytes::new())
            } else {
                continue;
            };
            state.in_flight = true;
            return Some(Frame {
                id,
                command,
                data,
                flow: Some(entry.flow.clone()),
            });
        }
        None
    }
}

struct Lifetime(Arc<Carrier>);

impl Drop for Lifetime {
    fn drop(&mut self) {
        let mut entries = self.0.entries.lock().expect("smux table poisoned");
        for (_, entry) in std::mem::take(&mut entries.streams) {
            entry.flow.state.lock().expect("smux flow poisoned").failed = true;
            entry.flow.writer.wake();
        }
    }
}

impl Drop for Substream {
    fn drop(&mut self) {
        let mut state = self.flow.state.lock().expect("smux flow poisoned");
        state.finish = true;
        state.abandoned = true;
        let remove = state.fin_sent;
        drop(state);
        if remove {
            self.carrier.remove(self.id, &self.flow);
        }
        self.carrier.output_ready.notify_one();
    }
}

impl AsyncRead for Substream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.flow.state.lock().expect("smux flow poisoned").failed {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        if self.input.is_none() {
            match self.incoming.poll_recv(cx) {
                Poll::Ready(Some(item)) => self.input = Some(item),
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
        let frame = self.input.as_mut().expect("polled a frame");
        let size = output.remaining().min(frame.data.len());
        output.put_slice(&frame.data[..size]);
        frame.data.advance(size);
        if frame.data.is_empty() {
            self.input = None;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Substream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut state = self.flow.state.lock().expect("smux flow poisoned");
        if state.failed || state.finish {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if state.output.is_some() {
            self.flow.writer.register(cx.waker());
            return Poll::Pending;
        }
        let size = data.len().min(WRITE_CHUNK);
        state.output = Some(Bytes::copy_from_slice(&data[..size]));
        self.carrier.output_ready.notify_one();
        Poll::Ready(Ok(size))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let state = self.flow.state.lock().expect("smux flow poisoned");
        if state.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if state.in_flight || state.output.is_some() || state.opening {
            self.flow.writer.register(cx.waker());
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.flow.state.lock().expect("smux flow poisoned");
        if state.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        state.finish = true;
        if !state.fin_sent || state.in_flight {
            self.flow.writer.register(cx.waker());
            self.carrier.output_ready.notify_one();
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
}
