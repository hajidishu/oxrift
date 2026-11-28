use std::{
    cell::RefCell, collections::HashMap, future::pending, io, net::SocketAddr, sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use bytes::Bytes;
use proxy_config::UdpRelayMode;
use proxy_core::{
    protocol::{
        Destination,
        address::Host,
        quic::{Packet, Reassembly, Wire},
    },
    relay::Flow,
    users::Session,
};
use quinn::Connection;
use tokio::{
    net::{UdpSocket, lookup_host},
    sync::{OwnedSemaphorePermit, mpsc},
    task::{AbortHandle, Id, JoinSet},
    time::timeout,
};

use super::{NodeState, Shared};

const MAX_SESSIONS: usize = 256;
thread_local! {
    static UDP_RECEIVE: RefCell<[u8; 65_536]> = const { RefCell::new([0; 65_536]) };
}

struct Queued {
    packet: Packet,
    _budget: OwnedSemaphorePermit,
}

pub(super) struct Sessions {
    wire: Wire,
    reassembly: Reassembly,
    sessions: HashMap<u32, Association>,
    tasks: JoinSet<u32>,
}

struct Association {
    mode: UdpRelayMode,
    input: mpsc::Sender<Queued>,
    task: AbortHandle,
}

impl Sessions {
    pub fn new(wire: Wire) -> Self {
        Self {
            wire,
            reassembly: Reassembly::default(),
            sessions: HashMap::new(),
            tasks: JoinSet::new(),
        }
    }

    pub fn has_tasks(&self) -> bool {
        !self.tasks.is_empty()
    }

    pub async fn reap(&mut self) {
        match self.tasks.join_next_with_id().await {
            Some(Ok((id, session))) if self.matches_task(session, id) => {
                self.sessions.remove(&session);
            }
            _ => {}
        }
    }

    fn matches_task(&self, session: u32, task: Id) -> bool {
        self.sessions
            .get(&session)
            .is_some_and(|association| association.task.id() == task)
    }

    pub fn remove(&mut self, session: u32) {
        if let Some(association) = self.sessions.remove(&session) {
            association.task.abort();
        }
        self.reassembly.discard_session(session);
    }

    pub fn receive(
        &mut self,
        data: Bytes,
        mode: UdpRelayMode,
        connection: &Connection,
        node: &Arc<NodeState>,
        shared: &Arc<Shared>,
        session: &Arc<Session>,
    ) {
        let Ok(fragment) = self.wire.decode(data) else {
            return;
        };
        if self
            .sessions
            .get(&fragment.session)
            .is_some_and(|association| association.mode != mode)
        {
            return;
        }
        let Some(packet) = self.reassembly.push(fragment) else {
            return;
        };
        let Ok(budget) = shared.budget.try_packet(packet.data.len()) else {
            return;
        };
        let id = packet.session;
        let packet = Queued {
            packet,
            _budget: budget,
        };
        if let Some(association) = self.sessions.get(&id) {
            match association.input.try_send(packet) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => (),
                Err(mpsc::error::TrySendError::Closed(packet)) => {
                    self.sessions.remove(&id);
                    self.start(packet, mode, connection, node, shared, session);
                }
            }
        } else {
            self.start(packet, mode, connection, node, shared, session);
        }
    }

    fn start(
        &mut self,
        packet: Queued,
        mode: UdpRelayMode,
        connection: &Connection,
        node: &Arc<NodeState>,
        shared: &Arc<Shared>,
        session: &Arc<Session>,
    ) {
        if self.sessions.len() >= MAX_SESSIONS || self.tasks.len() >= MAX_SESSIONS || !node.fresh()
        {
            return;
        }
        let Ok(permit) = shared.permits.clone().try_acquire_owned() else {
            return;
        };
        let id = packet.packet.session;
        let (input, recv) = mpsc::channel(8);
        let _ = input.try_send(packet);
        let carrier = Carrier {
            wire: self.wire,
            connection: connection.clone(),
            peer: connection.remote_address(),
            node: node.clone(),
            shared: shared.clone(),
            session: session.clone(),
        };
        let task = self.tasks.spawn(async move {
            let _connection = permit;
            associate(carrier, id, mode, recv).await
        });
        self.sessions.insert(id, Association { mode, input, task });
    }
}

struct Carrier {
    wire: Wire,
    connection: Connection,
    peer: SocketAddr,
    node: Arc<NodeState>,
    shared: Arc<Shared>,
    session: Arc<Session>,
}

async fn associate(
    carrier: Carrier,
    id: u32,
    mode: UdpRelayMode,
    mut incoming: mpsc::Receiver<Queued>,
) -> u32 {
    let mut v4 = None;
    let mut v6 = None;
    let mut next_packet = 0u16;
    let mut resolved = None;
    let idle = carrier.shared.idle.min(Duration::from_secs(120));
    loop {
        let activity = async {
            tokio::select! {
                packet = incoming.recv() => {
                    let Some(Queued { packet, _budget }) = packet else { return Ok::<_, anyhow::Error>(false); };
                    if carrier.node.router.validate_direct_udp(&carrier.node.name, carrier.peer, &packet.destination).is_err() {
                        return Ok(true);
                    }
                    let target = if let Some((previous, address)) = &resolved
                        && previous == &packet.destination
                    {
                        *address
                    } else {
                        let address = timeout(carrier.shared.connect, resolve(&packet.destination)).await??;
                        resolved = Some((packet.destination, address));
                        address
                    };
                    let socket = if target.is_ipv4() { &mut v4 } else { &mut v6 };
                    if socket.is_none() {
                        *socket = Some(UdpSocket::bind(if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?);
                    }
                    let socket = socket.as_ref().expect("UDP socket initialized");
                    if let Some(rate) = carrier.session.rate() {
                        rate.wait(packet.data.len()).await;
                    }
                    let count = socket.send_to(&packet.data, target).await?;
                    carrier.session.count(Flow::Upload, count);
                    Ok(true)
                }
                selected = readable(&v4, &v6) => {
                    let socket = selected?;
                    let Some((data, source, _budget)) = receive(socket, &carrier.shared)? else { return Ok(true); };
                    let size = data.len();
                    let source = Destination { host: Host::Ip(source.ip()), port: source.port() };
                    if let Some(rate) = carrier.session.rate() {
                        rate.wait(size).await;
                    }
                    next_packet = next_packet.wrapping_add(1);
                    if carrier.wire.send(&carrier.connection, mode, id, next_packet, source, data).await.is_ok() {
                        carrier.session.count(Flow::Download, size);
                    }
                    Ok(true)
                }
            }
        };
        match timeout(idle, activity).await {
            Ok(Ok(true)) => {}
            Ok(Err(error)) => {
                if carrier.shared.debug {
                    eprintln!("{} QUIC datagrams: {error:#}", carrier.node.name);
                }
                break;
            }
            _ => break,
        }
    }
    id
}

fn receive(
    socket: &UdpSocket,
    shared: &Shared,
) -> io::Result<Option<(Bytes, SocketAddr, OwnedSemaphorePermit)>> {
    UDP_RECEIVE.with_borrow_mut(|buffer| match socket.try_recv_from(buffer) {
        Ok((size, from)) => Ok(shared
            .budget
            .try_packet(size)
            .ok()
            .map(|budget| (Bytes::copy_from_slice(&buffer[..size]), from, budget))),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(error) => Err(error),
    })
}

async fn resolve(target: &Destination) -> Result<SocketAddr> {
    match &target.host {
        Host::Ip(ip) => Ok(SocketAddr::new(*ip, target.port)),
        Host::Domain(host) => lookup_host((host.as_str(), target.port))
            .await?
            .next()
            .context("UDP target not resolved"),
    }
}

async fn readable<'a>(
    v4: &'a Option<UdpSocket>,
    v6: &'a Option<UdpSocket>,
) -> Result<&'a UdpSocket> {
    async fn wait(socket: Option<&UdpSocket>) -> Result<&UdpSocket> {
        if let Some(socket) = socket {
            socket.readable().await?;
            Ok(socket)
        } else {
            pending().await
        }
    }
    tokio::select! {
        ready = wait(v4.as_ref()) => ready,
        ready = wait(v6.as_ref()) => ready,
    }
}
