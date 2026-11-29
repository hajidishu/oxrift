use std::{
    collections::HashMap,
    io::Cursor,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::Result;
use proxy_core::{
    Stream,
    protocol::{Destination, datagram::DatagramLink, socks5},
};
use tokio::{
    io::AsyncReadExt,
    net::UdpSocket,
    sync::{OwnedSemaphorePermit, mpsc},
    task::JoinSet,
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::CancellationToken;

use super::connections::{NodeState, Shared};

static NEXT_ASSOCIATION: AtomicU64 = AtomicU64::new(0);

struct Packet {
    data: Box<[u8]>,
    _budget: OwnedSemaphorePermit,
}

pub(super) async fn serve(
    mut control: Stream,
    client: IpAddr,
    node: Arc<NodeState>,
    shared: Arc<Shared>,
    cancellation: CancellationToken,
) -> Result<()> {
    let listen = if client.is_ipv4() {
        "127.0.0.1:0"
    } else {
        "[::1]:0"
    };
    let socket = Arc::new(UdpSocket::bind(listen).await?);
    let association = NEXT_ASSOCIATION.fetch_add(1, Ordering::Relaxed);
    socks5::respond_at(&mut control, 0, socket.local_addr()?).await?;
    let shutdown = cancellation.child_token();
    let _cancel = shutdown.clone().drop_guard();
    let mut jobs = JoinSet::new();
    let mut peers = HashMap::<Destination, mpsc::Sender<Packet>>::new();
    let mut buffer = vec![0; 65_536];
    let mut client_endpoint = None;
    let idle = sleep(shared.idle);
    tokio::pin!(idle);
    loop {
        let (length, peer) = tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = &mut idle => break,
            result = control.read_u8() => {
                let _ = result;
                break;
            }
            _ = jobs.join_next(), if !jobs.is_empty() => {
                peers.retain(|_, sender| !sender.is_closed());
                continue;
            }
            packet = socket.recv_from(&mut buffer) => packet?,
        };
        let data = &buffer[..length];
        if peer.ip() != client
            || client_endpoint.is_some_and(|endpoint| endpoint != peer)
            || data.get(..3) != Some(&[0, 0, 0])
        {
            continue;
        }
        let mut header = Cursor::new(&data[3..]);
        let Ok(destination) = Destination::read_socks(&mut header).await else {
            continue;
        };
        let payload = &data[3 + header.position() as usize..];
        let Ok(budget) = shared.budget.try_packet(payload.len()) else {
            continue;
        };
        let packet = Packet {
            data: payload.into(),
            _budget: budget,
        };
        client_endpoint = Some(peer);
        idle.as_mut().reset(Instant::now() + shared.idle);
        if let Some(sender) = peers.get(&destination)
            && !sender.is_closed()
        {
            let _ = sender.try_send(packet);
            continue;
        }
        let Ok(permit) = shared.permits.clone().try_acquire_owned() else {
            continue;
        };
        let (send, receive) = mpsc::channel(4);
        if send.try_send(packet).is_err() {
            continue;
        }
        peers.insert(destination.clone(), send);
        let server = socket.clone();
        let node = node.clone();
        let shutdown = shutdown.clone();
        let duration = shared.connect;
        jobs.spawn(async move {
            let _permit = permit;
            let link = tokio::select! {
                _ = shutdown.cancelled() => return,
                link = timeout(duration, node.router.udp_for_association(&node.name, peer, &destination, Some(association))) => link,
            };
            if let Ok(Ok(link)) = link {
                let _ = forward(server, peer, destination, link, receive, shutdown).await;
            }
        });
    }
    shutdown.cancel();
    while jobs.join_next().await.is_some() {}
    Ok(())
}

async fn forward(
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    destination: Destination,
    mut link: DatagramLink,
    mut packets: mpsc::Receiver<Packet>,
    shutdown: CancellationToken,
) -> Result<()> {
    let mut header = vec![0, 0, 0];
    destination.write_socks(&mut header);
    let idle = sleep(Duration::from_secs(90));
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            _ = &mut idle => return Ok(()),
            packet = packets.recv() => {
                let Some(packet) = packet else { return Ok(()); };
                link.send(&destination, &packet.data).await?;
            }
            packet = link.receive() => {
                let packet = packet?;
                let mut output = Vec::with_capacity(header.len() + packet.len());
                output.extend_from_slice(&header);
                output.extend_from_slice(&packet);
                socket.send_to(&output, peer).await?;
            }
        }
        idle.as_mut()
            .reset(Instant::now() + Duration::from_secs(90));
    }
}
