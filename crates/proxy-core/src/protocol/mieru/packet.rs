use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use chacha20poly1305::XChaCha20Poly1305;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
    time::{Instant, interval, timeout},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::Stream;

use super::{
    auth::{self, Account, Accounts},
    frame::{self, Frame},
};

const WINDOW: usize = 32;
const MAX_SESSIONS: usize = 4096;
const MAX_SESSIONS_PER_PEER: usize = 128;
const MAX_PACKET: usize = 2048;
const RTO: Duration = Duration::from_millis(300);

pub struct AcceptedPacket {
    pub user: Uuid,
    pub peer: SocketAddr,
    pub stream: Stream,
}

pub async fn connect(
    server: &str,
    port: u16,
    account: Arc<Account>,
    request: Vec<u8>,
    mtu: u16,
) -> Result<Stream> {
    let destination = crate::protocol::Destination {
        host: server.parse().map_or_else(
            |_| crate::protocol::address::Host::Domain(server.to_owned()),
            crate::protocol::address::Host::Ip,
        ),
        port,
    };
    let socket = Arc::new(destination.connect_udp().await?);
    let peer = socket.peer_addr()?;
    let nonce = auth::fresh_nonce(None)?;
    let id = u32::from_be_bytes(nonce[..4].try_into()?);
    let (local, pipe) = tokio::io::duplex(8192);
    let state = Wire {
        socket,
        peer,
        cipher: account.cipher(),
        input: Input::Socket,
        account: Some(account),
    };
    tokio::spawn(async move {
        let _ = run(state, pipe, id, request, mtu, Duration::from_secs(90)).await;
    });
    Ok(Box::new(local))
}

struct Peer {
    user: Uuid,
    cipher: XChaCha20Poly1305,
    sessions: HashMap<u32, mpsc::Sender<Frame>>,
}

pub async fn serve(
    socket: UdpSocket,
    settings: impl Fn() -> Option<(Arc<Accounts>, u16)>,
    accepted: mpsc::Sender<AcceptedPacket>,
    idle: Duration,
    cancellation: CancellationToken,
) -> Result<()> {
    let socket = Arc::new(socket);
    let mut peers = HashMap::<SocketAddr, Peer>::new();
    let mut tasks = JoinSet::new();
    let mut scratch = [0; MAX_PACKET];
    loop {
        let (len, peer) = tokio::select! {
            _ = cancellation.cancelled() => return Ok(()),
            joined = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Ok((address, session))) = joined && let Some(peer) = peers.get_mut(&address) {
                    peer.sessions.remove(&session);
                    if peer.sessions.is_empty() {
                        peers.remove(&address);
                    }
                }
                continue;
            }
            result = socket.recv_from(&mut scratch) => result?,
        };
        let bytes = &scratch[..len];
        if let Some(known) = peers.get(&peer) {
            let Ok(frame) = frame::read_packet(bytes, &known.cipher) else {
                continue;
            };
            if let Some(session) = known.sessions.get(&frame.session) {
                let _ = session.try_send(frame);
                continue;
            }
            if known.sessions.len() >= MAX_SESSIONS_PER_PEER {
                continue;
            }
            if frame.command != frame::OPEN {
                continue;
            }
        }
        let Some((accounts, mtu)) = settings() else {
            continue;
        };
        let Ok((user, cipher, first)) = frame::authenticate_packet(bytes, &accounts) else {
            continue;
        };
        if peers.get(&peer).is_some_and(|known| known.user != user) {
            continue;
        }
        if first.command != frame::OPEN || first.sequence != 0 || tasks.len() >= MAX_SESSIONS {
            continue;
        }
        let id = first.session;
        let (near, pipe) = tokio::io::duplex(8192);
        if accepted
            .try_send(AcceptedPacket {
                user,
                peer,
                stream: Box::new(near),
            })
            .is_err()
        {
            continue;
        }
        let (send, receive) = mpsc::channel(2 * WINDOW);
        peers
            .entry(peer)
            .or_insert_with(|| Peer {
                user,
                cipher: cipher.clone(),
                sessions: HashMap::new(),
            })
            .sessions
            .insert(id, send);
        let state = Wire {
            socket: socket.clone(),
            peer,
            cipher,
            input: Input::Channel(receive),
            account: None,
        };
        tasks.spawn(async move {
            let _ = run(state, pipe, id, first.data, mtu, idle).await;
            (peer, id)
        });
    }
}

enum Input {
    Socket,
    Channel(mpsc::Receiver<Frame>),
}

struct Wire {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    cipher: XChaCha20Poly1305,
    input: Input,
    account: Option<Arc<Account>>,
}

impl Wire {
    async fn send(&self, frame: &Frame) -> Result<()> {
        let packet = frame::write_packet(&self.cipher, frame, self.account.as_deref())?;
        match self.input {
            Input::Socket => self.socket.send(&packet).await?,
            Input::Channel(_) => self.socket.send_to(&packet, self.peer).await?,
        };
        Ok(())
    }

    async fn receive(&mut self, scratch: &mut [u8]) -> Result<Frame> {
        match &mut self.input {
            Input::Socket => loop {
                let size = self.socket.recv(scratch).await?;
                if let Ok(frame) = frame::read_packet(&scratch[..size], &self.cipher) {
                    return Ok(frame);
                }
            },
            Input::Channel(input) => input.recv().await.context("Mieru UDP listener closed"),
        }
    }
}

struct Pending {
    frame: Frame,
    last_sent: Instant,
    retries: u8,
}

struct Session {
    wire: Wire,
    id: u32,
    outbound: u8,
    ack_command: u8,
    client: bool,
    established: bool,
    next_send: u32,
    next_receive: u32,
    remote_window: usize,
    sent: BTreeMap<u32, Pending>,
    reordered: BTreeMap<u32, Vec<u8>>,
}

impl Session {
    fn new(wire: Wire, id: u32) -> Self {
        let client = wire.account.is_some();
        let (outbound, ack_command) = if client {
            (frame::FROM_CLIENT, frame::ACK_CLIENT)
        } else {
            (frame::FROM_SERVER, frame::ACK_SERVER)
        };
        Self {
            wire,
            id,
            outbound,
            ack_command,
            client,
            established: !client,
            next_send: 0,
            next_receive: u32::from(!client),
            remote_window: WINDOW,
            sent: BTreeMap::new(),
            reordered: BTreeMap::new(),
        }
    }

    fn frame(&self, command: u8, sequence: u32, data: Vec<u8>) -> Frame {
        let mut frame = Frame::new(command, self.id, sequence, data);
        frame.ack = self.next_receive;
        frame.window = (WINDOW - self.reordered.len()) as u16;
        frame
    }

    async fn send(&mut self, command: u8, data: Vec<u8>) -> Result<()> {
        let frame = self.frame(command, self.next_send, data);
        self.wire.send(&frame).await?;
        self.sent.insert(
            self.next_send,
            Pending {
                frame,
                last_sent: Instant::now(),
                retries: 0,
            },
        );
        self.next_send = self
            .next_send
            .checked_add(1)
            .context("Mieru sequence exhausted")?;
        Ok(())
    }

    async fn acknowledge(&self) -> Result<()> {
        let ack = self.frame(
            self.ack_command,
            self.next_send.saturating_sub(1),
            Vec::new(),
        );
        self.wire.send(&ack).await
    }

    async fn receive(&mut self, frame: Frame, app: &mpsc::Sender<Vec<u8>>) -> Result<bool> {
        if frame.session != self.id {
            return Ok(true);
        }
        if frame.command == frame::CLOSE {
            let close = self.frame(frame::CLOSED, self.next_send, Vec::new());
            self.wire.send(&close).await?;
            return Ok(false);
        }
        if frame.command == frame::CLOSED {
            return Ok(false);
        }
        let (data, low, ack) = if self.client {
            (frame::FROM_SERVER, frame::LOW_SERVER, frame::ACK_SERVER)
        } else {
            (frame::FROM_CLIENT, frame::LOW_CLIENT, frame::ACK_CLIENT)
        };
        if matches!(frame.command, frame::OPEN | frame::OPENED) {
            if self.client != (frame.command == frame::OPENED) {
                return Ok(true);
            }
            if self.client {
                ensure!(frame.status == 0, "Mieru upstream rejected the session");
                self.established = true;
                self.sent.remove(&0);
            }
        } else if frame.command == data || frame.command == low || frame.command == ack {
            if frame.ack <= self.next_send {
                while self
                    .sent
                    .first_key_value()
                    .is_some_and(|(&sequence, _)| sequence < frame.ack)
                {
                    self.sent.pop_first();
                }
                self.remote_window = usize::from(frame.window).min(WINDOW);
            }
            if frame.command == ack {
                return Ok(true);
            }
            self.established = true;
        } else {
            return Ok(true);
        }
        let sequence = frame.sequence;
        if sequence >= self.next_receive && sequence - self.next_receive < WINDOW as u32 {
            self.reordered.entry(sequence).or_insert(frame.data);
            while let Some(payload) = self.reordered.remove(&self.next_receive) {
                if !payload.is_empty() {
                    app.send(payload).await?;
                }
                self.next_receive = self
                    .next_receive
                    .checked_add(1)
                    .context("Mieru sequence exhausted")?;
            }
        }
        if self.established {
            self.acknowledge().await?;
        }
        Ok(true)
    }

    async fn retry(&mut self) -> Result<()> {
        let now = Instant::now();
        for pending in self.sent.values_mut() {
            let delay = RTO * u32::from(1 + pending.retries.min(4));
            if now.duration_since(pending.last_sent) >= delay {
                ensure!(pending.retries < 8, "Mieru UDP acknowledgement timed out");
                pending.frame.ack = self.next_receive;
                self.wire.send(&pending.frame).await?;
                pending.last_sent = now;
                pending.retries += 1;
            }
        }
        Ok(())
    }

    async fn transfer(
        mut self,
        mut app: impl AsyncRead + Unpin,
        reply: mpsc::Sender<Vec<u8>>,
        request: Vec<u8>,
        mtu: u16,
        idle: Duration,
    ) -> Result<()> {
        if self.client {
            self.send(frame::OPEN, request).await?;
        } else {
            self.send(frame::OPENED, Vec::new()).await?;
            if !request.is_empty() {
                reply.send(request).await?;
            }
        }
        let max_fragment = usize::from(mtu) - 136;
        let mut outgoing = [0; MAX_PACKET];
        let mut incoming = [0; MAX_PACKET];
        let mut tick = interval(Duration::from_millis(100));
        let mut last_activity = Instant::now();
        let mut ended = false;
        loop {
            if ended && self.sent.is_empty() {
                let close = self.frame(frame::CLOSE, self.next_send, Vec::new());
                return self.wire.send(&close).await;
            }
            tokio::select! {
                _ = tick.tick() => {
                    if last_activity.elapsed() > idle { return Ok(()); }
                    self.retry().await?;
                }
                result = app.read(&mut outgoing[..max_fragment]), if self.established && !ended && self.sent.len() < self.remote_window => {
                    let length = result?;
                    ended = length == 0;
                    if length > 0 {
                        self.send(self.outbound, outgoing[..length].to_vec()).await?;
                    }
                    last_activity = Instant::now();
                }
                result = self.wire.receive(&mut incoming) => {
                    if !self.receive(result?, &reply).await? { return Ok(()); }
                    last_activity = Instant::now();
                }
            }
        }
    }
}

async fn run(
    wire: Wire,
    pipe: DuplexStream,
    id: u32,
    initial: Vec<u8>,
    mtu: u16,
    idle: Duration,
) -> Result<()> {
    let session = Session::new(wire, id);
    let (read, mut write) = tokio::io::split(pipe);
    let (send, mut receive) = mpsc::channel::<Vec<u8>>(8);
    let deliver = async {
        while let Some(data) = receive.recv().await {
            write.write_all(&data).await?;
        }
        write.shutdown().await?;
        Ok(())
    };
    tokio::pin!(deliver);
    tokio::select! {
        result = session.transfer(read, send, initial, mtu, idle) => {
            let _ = timeout(Duration::from_millis(250), &mut deliver).await;
            result
        }
        result = &mut deliver => result,
    }
}
