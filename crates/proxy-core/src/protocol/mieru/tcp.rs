use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use chacha20poly1305::XChaCha20Poly1305;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};

use super::{
    auth::{self, Account, Accounts},
    frame::{self, Crypto, Frame},
};
use crate::Stream;

const BUFFER: usize = 8192;
const MAX_STREAMS: usize = 128;

pub struct Accepted {
    pub user: uuid::Uuid,
    stream: Stream,
    crypto: Crypto,
    output: XChaCha20Poly1305,
    initial: Frame,
}

impl Accepted {
    pub async fn authenticate(mut stream: Stream, accounts: &Accounts) -> Result<Self> {
        let (user, crypto, output, initial) = Crypto::authenticate(&mut stream, accounts).await?;
        Ok(Self {
            user,
            stream,
            crypto,
            output,
            initial,
        })
    }

    pub async fn serve(self, incoming: mpsc::Sender<Stream>, idle: Duration) -> Result<()> {
        let (mut driver, output) = Driver::new(Some(incoming));
        driver.receive(self.initial).await?;
        drive(
            self.stream,
            driver,
            self.crypto,
            Crypto::new(self.output),
            output,
            None,
            idle,
        )
        .await
    }
}

pub async fn connect(
    mut stream: Stream,
    account: Arc<Account>,
    request: Vec<u8>,
) -> Result<Stream> {
    let cipher = account.cipher();
    let mut writer = Crypto::new(cipher.clone());
    let nonce = auth::fresh_nonce(None)?;
    let id = u32::from_be_bytes(nonce[..4].try_into()?);
    writer
        .write(
            &mut stream,
            Frame::new(frame::OPEN, id, 0, request),
            Some(&account),
        )
        .await?;
    let (mut driver, output) = Driver::new(None);
    let local = driver.open(id, 1)?;
    let end = driver.closed.clone();
    tokio::spawn(async move {
        let _ = drive(
            stream,
            driver,
            Crypto::new(cipher),
            writer,
            output,
            Some(end),
            Duration::from_secs(300),
        )
        .await;
    });
    Ok(local)
}

struct Driver {
    incoming: Option<mpsc::Sender<Stream>>,
    active: Arc<Mutex<HashMap<u32, Option<mpsc::Sender<Frame>>>>>,
    output: mpsc::Sender<Frame>,
    streams: JoinSet<()>,
    closed: tokio_util::sync::CancellationToken,
}

impl Driver {
    fn new(incoming: Option<mpsc::Sender<Stream>>) -> (Self, mpsc::Receiver<Frame>) {
        let (output, receive) = mpsc::channel(16);
        (
            Self {
                incoming,
                active: Arc::default(),
                output,
                streams: JoinSet::new(),
                closed: Default::default(),
            },
            receive,
        )
    }

    fn open(&mut self, id: u32, first_sequence: u32) -> Result<Stream> {
        let mut active = self.active.lock().expect("Mieru session lock poisoned");
        ensure!(active.len() < MAX_STREAMS, "Mieru carrier stream limit");
        ensure!(!active.contains_key(&id), "duplicate Mieru stream");
        let (local, carrier) = tokio::io::duplex(BUFFER);
        let (send, receive) = mpsc::channel(4);
        active.insert(id, Some(send));
        drop(active);
        let side = if self.incoming.is_some() {
            frame::FROM_SERVER
        } else {
            frame::FROM_CLIENT
        };
        let active = self.active.clone();
        let output = self.output.clone();
        let closed = self.closed.clone();
        self.streams.spawn(async move {
            let _ = bridge(carrier, receive, output, id, first_sequence, side).await;
            active
                .lock()
                .expect("Mieru session lock poisoned")
                .remove(&id);
            if side == frame::FROM_CLIENT {
                closed.cancel();
            }
        });
        Ok(Box::new(local))
    }

    async fn receive(&mut self, frame: Frame) -> Result<()> {
        while self.streams.try_join_next().is_some() {}
        let id = frame.session;
        if frame.command == frame::OPEN {
            let incoming = self
                .incoming
                .clone()
                .context("unexpected Mieru open request")?;
            ensure!(frame.sequence == 0, "invalid Mieru open sequence");
            let Ok(stream) = self.open(id, 1) else {
                self.output
                    .send(Frame::new(frame::CLOSE, id, 0, Vec::new()))
                    .await?;
                return Ok(());
            };
            self.output
                .send(Frame::new(frame::OPENED, id, 0, Vec::new()))
                .await?;
            incoming
                .send(stream)
                .await
                .map_err(|_| anyhow::anyhow!("Mieru listener closed"))?;
        } else {
            let allowed = match frame.command {
                frame::FROM_CLIENT | frame::LOW_CLIENT | frame::ACK_CLIENT => {
                    self.incoming.is_some()
                }
                frame::OPENED | frame::FROM_SERVER | frame::LOW_SERVER | frame::ACK_SERVER => {
                    self.incoming.is_none()
                }
                frame::CLOSE | frame::CLOSED => true,
                _ => false,
            };
            ensure!(allowed, "unexpected Mieru frame");
        }
        if !frame.data.is_empty() || matches!(frame.command, frame::CLOSE | frame::CLOSED) {
            let active = self
                .active
                .lock()
                .expect("Mieru session lock poisoned")
                .get(&id)
                .and_then(Clone::clone);
            if let Some(active) = active
                && !matches!(
                    timeout(Duration::from_secs(5), active.send(frame)).await,
                    Ok(Ok(()))
                )
            {
                let removed = self
                    .active
                    .lock()
                    .expect("Mieru session lock poisoned")
                    .get_mut(&id)
                    .and_then(Option::take);
                if removed.is_some() {
                    self.output
                        .send(Frame::new(frame::CLOSE, id, 0, Vec::new()))
                        .await?;
                }
            }
        }
        Ok(())
    }

    async fn run(
        mut self,
        mut socket: impl AsyncRead + Unpin,
        mut crypto: Crypto,
        idle: Duration,
    ) -> Result<()> {
        loop {
            let frame = timeout(idle, crypto.read(&mut socket)).await??;
            self.receive(frame).await?;
        }
    }
}

async fn drive(
    stream: Stream,
    driver: Driver,
    reader: Crypto,
    mut writer: Crypto,
    mut outgoing: mpsc::Receiver<Frame>,
    finished: Option<tokio_util::sync::CancellationToken>,
    idle: Duration,
) -> Result<()> {
    let (read, mut write) = tokio::io::split(stream);
    let writing = async {
        while let Some(frame) = outgoing.recv().await {
            writer.write(&mut write, frame, None).await?;
        }
        Ok(())
    };
    tokio::pin!(writing);
    tokio::select! {
        result = driver.run(read, reader, idle) => result,
        result = &mut writing => result,
        _ = async {
            if let Some(finished) = finished { finished.cancelled().await; }
            else { std::future::pending::<()>().await; }
        } => {
            // Drain the close frame already queued by the final stream.
            let _ = timeout(Duration::from_millis(250), &mut writing).await;
            Ok(())
        }
    }
}

async fn bridge(
    stream: DuplexStream,
    mut frames: mpsc::Receiver<Frame>,
    output: mpsc::Sender<Frame>,
    id: u32,
    mut sequence: u32,
    data: u8,
) -> Result<()> {
    let (mut read, mut write) = tokio::io::split(stream);
    let incoming = async {
        while let Some(frame) = frames.recv().await {
            write.write_all(&frame.data).await?;
            if matches!(frame.command, frame::CLOSE | frame::CLOSED) {
                write.shutdown().await?;
                return Ok::<_, anyhow::Error>(frame.command == frame::CLOSE);
            }
        }
        Ok(false)
    };
    let outgoing = async {
        let mut buffer = Vec::with_capacity(BUFFER);
        loop {
            if read.read_buf(&mut buffer).await? == 0 {
                return Ok::<_, anyhow::Error>(());
            }
            output
                .send(Frame::new(data, id, sequence, std::mem::take(&mut buffer)))
                .await?;
            sequence = sequence.wrapping_add(1);
            buffer.reserve(BUFFER);
        }
    };
    let reason = tokio::select! {
        result = incoming => result?.then_some(frame::CLOSED),
        result = outgoing => { result?; Some(frame::CLOSE) }
    };
    if let Some(reason) = reason {
        output
            .send(Frame::new(reason, id, sequence, Vec::new()))
            .await?;
    }
    Ok(())
}
