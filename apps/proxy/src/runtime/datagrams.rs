use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Result;
use proxy_core::{
    dns::Resolver,
    protocol::{
        Destination,
        shadowsocks::{PacketWindow, ServerDatagram, UdpServer},
    },
    relay::Flow,
    users::Session,
};
use tokio::{
    sync::{OwnedSemaphorePermit, mpsc},
    task::JoinSet,
    time::{Instant, sleep},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::connections::{NodeState, Shared};

const MAX_PACKET: usize = 65_536;
const IDLE_LIMIT: Duration = Duration::from_secs(90);

#[derive(Clone, Eq, Hash, PartialEq)]
struct Association {
    peer: SocketAddr,
    client_session_id: u64,
    user: Option<Uuid>,
    destination: Destination,
}

struct Packet {
    bytes: Box<[u8]>,
    _budget: OwnedSemaphorePermit,
}

struct Entry {
    sender: mpsc::Sender<Packet>,
    replay: PacketWindow,
}

pub async fn serve(
    server: UdpServer,
    node: Arc<NodeState>,
    shared: Arc<Shared>,
    shutdown: CancellationToken,
) {
    let server = Arc::new(server);
    let mut jobs = JoinSet::new();
    let mut peers = HashMap::<Association, Entry>::new();
    let mut buffer = vec![0; MAX_PACKET];
    let prune = sleep(Duration::from_secs(1));
    tokio::pin!(prune);
    loop {
        let packet = tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = &mut prune => {
                peers.retain(|_, entry| !entry.sender.is_closed());
                prune.as_mut().reset(Instant::now() + Duration::from_secs(1));
                continue;
            }
            _ = jobs.join_next(), if !jobs.is_empty() => continue,
            packet = server.recv(&mut buffer) => packet,
        };
        let Ok(packet) = packet else {
            continue;
        };
        let Ok(budget) = shared.budget.try_packet(packet.len) else {
            continue;
        };
        let key = Association {
            peer: packet.peer,
            user: packet.user,
            destination: packet.destination.clone(),
            client_session_id: packet.client_session_id(),
        };
        let payload = Packet {
            bytes: buffer[..packet.len].into(),
            _budget: budget,
        };
        if let Some(entry) = peers.get_mut(&key)
            && !entry.sender.is_closed()
        {
            if packet.packet_id().is_none_or(|id| entry.replay.accept(id)) {
                let _ = entry.sender.try_send(payload);
            }
            continue;
        }
        if node
            .router
            .validate_direct_udp(&node.name, packet.peer, &packet.destination)
            .is_err()
        {
            continue;
        }
        let Ok(connection) = shared.permits.clone().try_acquire_owned() else {
            continue;
        };
        let Ok(session) = packet
            .user
            .map(|id| node.users.connect(id, packet.peer.ip()))
            .transpose()
        else {
            continue;
        };
        let (sender, receiver) = mpsc::channel(4);
        let mut replay = PacketWindow::default();
        if let Some(sequence) = packet.packet_id() {
            replay.accept(sequence);
        }
        if sender.try_send(payload).is_err() {
            continue;
        }
        peers.insert(key, Entry { sender, replay });
        let server = server.clone();
        let shutdown = shutdown.clone();
        let timeout = shared.connect;
        let resolver = node.router.resolver().clone();
        jobs.spawn(async move {
            let _connection = connection;
            let result = associate(
                server,
                packet,
                receiver,
                session.as_ref(),
                &resolver,
                timeout,
            );
            if let Some(state) = &session {
                tokio::select! {
                    _ = shutdown.cancelled() => {}
                    _ = state.cancel().cancelled() => {}
                    _ = result => {}
                }
            } else {
                tokio::select! {
                    _ = shutdown.cancelled() => {}
                    _ = result => {}
                }
            }
        });
    }
    while jobs.join_next().await.is_some() {}
}

async fn associate(
    server: Arc<UdpServer>,
    first: ServerDatagram,
    mut packets: mpsc::Receiver<Packet>,
    session: Option<&Session>,
    resolver: &Resolver,
    timeout: Duration,
) -> Result<()> {
    let socket = tokio::time::timeout(timeout, resolver.udp(&first.destination)).await??;
    let mut control = server.reply_control(&first)?;
    let idle = sleep(IDLE_LIMIT);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = &mut idle => return Ok(()),
            packet = packets.recv() => {
                let Some(packet) = packet else { return Ok(()); };
                if let Some(rate) = session.and_then(Session::rate) { rate.wait(packet.bytes.len()).await; }
                let count = socket.send(&packet.bytes).await?;
                if let Some(session) = session { session.count(Flow::Upload, count); }
            }
            available = socket.readable() => {
                available?;
                let mut buffer = vec![0; MAX_PACKET];
                let size = match socket.try_recv(&mut buffer) {
                    Ok(size) => size,
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(err) => return Err(err.into()),
                };
                if let Some(rate) = session.and_then(Session::rate) { rate.wait(size).await; }
                control.packet_id = control.packet_id.checked_add(1).ok_or_else(|| anyhow::anyhow!("UDP packet counter exhausted"))?;
                server.reply(&first, &control, &buffer[..size]).await?;
                if let Some(session) = session { session.count(Flow::Download, size); }
            }
        }
        idle.as_mut().reset(Instant::now() + IDLE_LIMIT);
    }
}
