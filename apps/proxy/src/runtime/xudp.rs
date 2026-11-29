use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Result, ensure};
use proxy_core::{
    Stream,
    protocol::{Destination, datagram::DatagramLink, vless::xudp},
    relay::Flow,
    users::Session,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{OwnedSemaphorePermit, mpsc},
    task::JoinSet,
    time::{Instant, sleep, timeout},
};

use super::connections::{NodeState, Shared};

const MAX_TARGETS: usize = 128;

struct Payload {
    data: Vec<u8>,
    _budget: OwnedSemaphorePermit,
}

struct Reply {
    id: u16,
    destination: Destination,
    payload: Payload,
}

pub(super) async fn serve(
    stream: Stream,
    node: Arc<NodeState>,
    shared: Arc<Shared>,
    user: Arc<Session>,
    peer: SocketAddr,
) -> Result<()> {
    let (reader, writer) = tokio::io::split(stream);
    let (send, receive) = mpsc::channel(8);
    tokio::select! {
        result = receive_frames(reader, node, shared, user.clone(), send, peer) => result,
        result = send_frames(writer, &user, receive) => result,
        _ = user.cancel().cancelled() => Ok(()),
    }
}

async fn receive_frames(
    mut reader: impl AsyncRead + Unpin,
    node: Arc<NodeState>,
    shared: Arc<Shared>,
    user: Arc<Session>,
    replies: mpsc::Sender<Reply>,
    peer: SocketAddr,
) -> Result<()> {
    let mut destinations = HashMap::<u16, Destination>::new();
    let mut targets = HashMap::<(u16, Destination), mpsc::Sender<Payload>>::new();
    let mut jobs = JoinSet::new();
    let mut frames = xudp::Reader::default();
    loop {
        let frame = timeout(shared.idle, frames.read(&mut reader)).await??;
        while jobs.try_join_next().is_some() {}
        targets.retain(|_, send| !send.is_closed());
        let destination = match frame.status {
            xudp::Status::New => {
                ensure!(
                    destinations.len() < MAX_TARGETS || destinations.contains_key(&frame.id),
                    "too many XUDP sessions"
                );
                let Some(destination) = frame.destination else {
                    continue;
                };
                destinations.insert(frame.id, destination.clone());
                targets.retain(|(id, _), _| *id != frame.id);
                destination
            }
            xudp::Status::Keep => {
                let Some(initial) = destinations.get(&frame.id) else {
                    continue;
                };
                frame.destination.unwrap_or_else(|| initial.clone())
            }
            xudp::Status::End => {
                destinations.remove(&frame.id);
                targets.retain(|(id, _), _| *id != frame.id);
                continue;
            }
            xudp::Status::Ping => continue,
        };
        let Some(data) = frame.payload else {
            continue;
        };
        let Ok(budget) = shared.budget.try_packet(data.len()) else {
            continue;
        };
        let payload = Payload {
            data,
            _budget: budget,
        };
        let key = (frame.id, destination.clone());
        if let Some(send) = targets.get(&key) {
            let _ = send.try_send(payload);
            continue;
        }
        if targets.len() >= MAX_TARGETS {
            continue;
        }
        let Ok(permit) = shared.permits.clone().try_acquire_owned() else {
            continue;
        };
        let (send, receive) = mpsc::channel(4);
        if send.try_send(payload).is_err() {
            continue;
        }
        targets.insert(key, send);
        let replies = replies.clone();
        let node = node.clone();
        let shared = shared.clone();
        let user = user.clone();
        jobs.spawn(async move {
            let _permit = permit;
            let link = timeout(
                shared.connect,
                node.router.udp(&node.name, peer, &destination),
            )
            .await;
            if let Ok(Ok(link)) = link {
                let _ = datagrams(
                    link,
                    (frame.id, destination),
                    receive,
                    replies,
                    &shared,
                    &user,
                )
                .await;
            }
        });
    }
}

async fn datagrams(
    mut link: DatagramLink,
    (id, destination): (u16, Destination),
    mut receive: mpsc::Receiver<Payload>,
    replies: mpsc::Sender<Reply>,
    shared: &Shared,
    user: &Session,
) -> Result<()> {
    let limit = Duration::from_secs(90).min(shared.idle);
    let timer = sleep(limit);
    tokio::pin!(timer);
    loop {
        tokio::select! {
            _ = &mut timer => return Ok(()),
            next = receive.recv() => {
                let Some(payload) = next else { return Ok(()); };
                if let Some(rate) = user.rate() { rate.wait(payload.data.len()).await; }
                link.send(&destination, &payload.data).await?;
                user.count(Flow::Upload, payload.data.len());
            }
            data = link.receive() => {
                let data = data?;
                if let Ok(budget) = shared.budget.try_packet(data.len()) {
                    let _ = replies.try_send(Reply { id, destination: destination.clone(), payload: Payload { data, _budget: budget } });
                }
            }
        }
        timer.as_mut().reset(Instant::now() + limit);
    }
}

async fn send_frames(
    mut writer: impl AsyncWrite + Unpin,
    user: &Session,
    mut replies: mpsc::Receiver<Reply>,
) -> Result<()> {
    while let Some(reply) = replies.recv().await {
        let size = reply.payload.data.len();
        if let Some(rate) = user.rate() {
            rate.wait(size).await;
        }
        xudp::reply(
            &mut writer,
            reply.id,
            &reply.destination,
            &reply.payload.data,
        )
        .await?;
        user.count(Flow::Download, size);
    }
    Ok(())
}
