mod legacy;
mod packet;
mod session;

use std::{collections::HashMap, io, net::SocketAddr, path::Path, sync::Arc, time::Duration};

use anyhow::Result;
use bytes::Bytes;
use proxy_config::Mkcp;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::{
    io::{DuplexStream, duplex},
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
};

use crate::Stream;

use self::{
    legacy::PacketFormat,
    packet::{DATA_HEADER, MAX_DATAGRAM, Message},
    session::{Input, Peer},
};

const APPLICATION_BUFFER: usize = 16 * 1024;
const DATAGRAM_QUEUE: usize = 32;
const MAX_CONNECTIONS: usize = 4096;

pub(super) struct Config {
    format: PacketFormat,
    mss: usize,
    tti: Duration,
    send_window: usize,
    send_burst: usize,
    receive_window: u32,
}

impl Config {
    pub(super) fn new(settings: &Mkcp, base: &Path) -> Result<Self> {
        settings.validate()?;
        let format = PacketFormat::new(settings, base)?;
        let flight_size = |rate: u32| {
            (u64::from(rate) * 1024 * 1024 * u64::from(settings.tti_ms)
                / (1000 * settings.mtu as u64))
                .clamp(8, 8192) as usize
        };
        let send_window = settings.max_sending_window_bytes / settings.mtu;
        let send_burst = (flight_size(settings.uplink_mb_per_sec)
            * usize::from(settings.cwnd_multiplier))
        .min(send_window);
        let receive_window = flight_size(settings.downlink_mb_per_sec) as u32;
        Ok(Self {
            mss: settings.mtu - DATA_HEADER - format.overhead(),
            tti: Duration::from_millis(settings.tti_ms.into()),
            send_window,
            send_burst,
            receive_window,
            format,
        })
    }
}

pub(super) async fn connect(config: Arc<Config>, addresses: Vec<SocketAddr>) -> Result<Stream> {
    let mut last_error = None;
    for address in addresses {
        let bind = if address.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = crate::network::outbound::udp_async(bind.parse()?, address.ip())?;
        if let Err(error) = socket.connect(address).await {
            last_error = Some(error);
            continue;
        }
        let mut id = [0; 2];
        SystemRandom::new()
            .fill(&mut id)
            .map_err(|_| anyhow::anyhow!("generate mKCP conversation ID"))?;
        let peer = Peer {
            socket: Arc::new(socket),
            address,
            conversation: u16::from_be_bytes(id),
            input: Input::Socket,
        };
        let (application, io) = duplex(APPLICATION_BUFFER);
        tokio::spawn(async move {
            let _ = session::run(config, peer, io).await;
        });
        return Ok(Box::new(application));
    }
    Err(last_error.map_or_else(
        || anyhow::anyhow!("mKCP server has no address"),
        |error| anyhow::Error::from(error).context("connect mKCP"),
    ))
}

type Key = (SocketAddr, u16);

pub struct Listener {
    socket: Arc<UdpSocket>,
    config: Arc<Config>,
    peers: HashMap<Key, mpsc::Sender<Bytes>>,
    tasks: JoinSet<Key>,
}

impl Listener {
    pub(super) fn new(socket: UdpSocket, config: Arc<Config>) -> Self {
        Self {
            socket: Arc::new(socket),
            config,
            peers: HashMap::new(),
            tasks: JoinSet::new(),
        }
    }

    pub(super) fn update(&mut self, config: Arc<Config>, format_changed: bool) {
        if format_changed {
            // Sessions keep their original codec, so a wire format change needs new sessions.
            self.tasks = JoinSet::new();
            let mut segment = Vec::new();
            let mut wrapped = Vec::new();
            for ((address, conversation), _) in self.peers.drain() {
                packet::control(
                    &mut segment,
                    conversation,
                    0,
                    0,
                    self.config.tti.as_millis() as u32,
                    true,
                );
                if let Ok(data) = self
                    .config
                    .format
                    .seal(&segment, &mut wrapped, 0, conversation)
                {
                    let _ = self.socket.try_send_to(data, address);
                }
            }
        }
        self.config = config;
    }

    pub async fn accept(&mut self) -> io::Result<(Stream, SocketAddr)> {
        let mut buffer = [0; MAX_DATAGRAM];
        loop {
            let (length, address) = tokio::select! {
                finished = self.tasks.join_next(), if !self.tasks.is_empty() => {
                    if let Some(Ok(key)) = finished { self.peers.remove(&key); }
                    continue;
                }
                decoded = self.socket.recv_from(&mut buffer) => decoded?,
            };
            let Some(data) = self.config.format.open(&mut buffer[..length]) else {
                continue;
            };
            let mut segments = data;
            let Ok(Some(segment)) = packet::next(&mut segments) else {
                continue;
            };
            let key = (address, segment.conversation);
            if let Some(current) = self.peers.get(&key) {
                if let Ok(permit) = current.try_reserve() {
                    permit.send(Bytes::copy_from_slice(data));
                }
                continue;
            }
            if self.peers.len() >= MAX_CONNECTIONS
                || !matches!(segment.message, Message::Data { sequence, .. } if sequence < self.config.receive_window)
            {
                continue;
            }
            let (sender, receiver) = mpsc::channel(DATAGRAM_QUEUE);
            let _ = sender.try_send(Bytes::copy_from_slice(data));
            let (stream, io): (DuplexStream, _) = duplex(APPLICATION_BUFFER);
            let config = self.config.clone();
            let peer = Peer {
                socket: self.socket.clone(),
                address,
                conversation: key.1,
                input: Input::Listener(receiver),
            };
            self.peers.insert(key, sender);
            self.tasks.spawn(async move {
                let _ = session::run(config, peer, io).await;
                key
            });
            return Ok((Box::new(stream), address));
        }
    }
}
