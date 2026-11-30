use std::{collections::HashMap, net::SocketAddr, sync::Arc};

use anyhow::Result;
use proxy_core::{
    Stream,
    protocol::{
        Destination,
        anytls::udp,
        datagram::{DatagramBuffer, DatagramLink},
        mieru, trojan,
    },
    relay::Flow,
    users::Session,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{OwnedSemaphorePermit, mpsc},
    task::JoinSet,
    time::timeout,
};

use super::connections::{NodeState, Shared};

pub(super) enum Framing {
    Uot(Option<Destination>),
    Trojan,
    Mieru,
}

impl Framing {
    async fn read(&self, reader: &mut (impl AsyncRead + Unpin)) -> Result<(Destination, Vec<u8>)> {
        match self {
            Self::Uot(fixed) => udp::read_packet(reader, fixed.as_ref()).await,
            Self::Trojan => trojan::read_packet(reader).await,
            Self::Mieru => mieru::udp::read_packet(reader).await,
        }
    }

    async fn write(
        &self,
        writer: &mut (impl AsyncWrite + Unpin),
        address: &Destination,
        data: &[u8],
    ) -> Result<()> {
        match self {
            Self::Uot(fixed) => {
                udp::write_packet(writer, fixed.is_none().then_some(address), data).await
            }
            Self::Trojan => trojan::write_packet(writer, address, data).await,
            Self::Mieru => mieru::udp::write_packet(writer, address, data).await,
        }
    }
}

struct Packet {
    data: DatagramBuffer,
    _permit: OwnedSemaphorePermit,
}

pub(super) async fn forward(
    stream: Stream,
    framing: Framing,
    mut link: Option<DatagramLink>,
    node: &NodeState,
    shared: &Shared,
    peer: SocketAddr,
    account: &Arc<Session>,
) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (send, mut replies) = mpsc::channel::<(Destination, Packet)>(16);
    let pull = async {
        let mut jobs = JoinSet::new();
        let mut peers = HashMap::<Destination, mpsc::Sender<Packet>>::new();
        loop {
            let (target, data) = timeout(shared.idle, framing.read(&mut reader)).await??;
            if let Some(rate) = account.rate() {
                rate.wait(data.len()).await;
            }
            let Ok(permit) = shared.budget.try_packet(data.len()) else {
                continue;
            };
            while jobs.try_join_next().is_some() {
                peers.retain(|_, sender| !sender.is_closed());
            }
            if let Some(sender) = peers.get(&target) {
                let _ = sender.try_send(Packet {
                    data: data.into(),
                    _permit: permit,
                });
                continue;
            }
            if peers.len() >= 64 {
                continue;
            }
            let Ok(connection) = shared.permits.clone().try_acquire_owned() else {
                continue;
            };
            let (packets, mut queue) = mpsc::channel::<Packet>(4);
            packets
                .send(Packet {
                    data: data.into(),
                    _permit: permit,
                })
                .await?;
            peers.insert(target.clone(), packets);
            let mut prepared = link.take();
            let router = node.router.clone();
            let inbound = node.name.clone();
            let budget = shared.budget.clone();
            let account = account.clone();
            let send = send.clone();
            let connect = shared.connect;
            let idle = shared.idle;
            jobs.spawn(async move {
                let _connection = connection;
                let mut link = match prepared.take() {
                    Some(link) => link,
                    None => timeout(connect, router.udp(&inbound, peer, &target)).await??,
                };
                loop {
                    tokio::select! {
                        _ = send.closed() => return Ok::<(), anyhow::Error>(()),
                        packet = queue.recv() => {
                            let Some(packet) = packet else { return Ok(()); };
                            link.send(&target, &packet.data).await?;
                            account.count(Flow::Upload, packet.data.len());
                        }
                        data = timeout(idle, link.receive()) => {
                            let data = data??;
                            let Ok(permit) = budget.try_packet(data.len()) else { continue; };
                            send.send((target.clone(), Packet { data, _permit: permit })).await?;
                        }
                    }
                }
            });
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    let push = async {
        while let Some((source, packet)) = replies.recv().await {
            if let Some(rate) = account.rate() {
                rate.wait(packet.data.len()).await;
            }
            framing.write(&mut writer, &source, &packet.data).await?;
            account.count(Flow::Download, packet.data.len());
        }
        Ok(())
    };
    tokio::select! { result = pull => result, result = push => result }
}
