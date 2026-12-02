use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use bytes::Bytes;
use proxy_core::{
    network::packet::{Packet, inspect, udp_reply},
    protocol::{Destination, address::Host},
    relay,
};
use tokio::{
    sync::{OwnedSemaphorePermit, mpsc},
    task::JoinSet,
    time::{self, timeout},
};

use super::{Active, Shared};

const MAX_UDP_FLOWS: usize = 1024;

struct Payload {
    bytes: Bytes,
    _memory: OwnedSemaphorePermit,
}

type Flow = (SocketAddr, SocketAddr);

impl Active {
    pub(super) async fn forward(&self, shared: Arc<Shared>) -> Result<()> {
        let mtu = usize::from(self.selection.settings.mtu);
        let mut packet = vec![0; mtu];
        let mut task = JoinSet::new();
        let mut udp = HashMap::<Flow, mpsc::Sender<Payload>>::new();
        let (output, mut replies) = mpsc::channel::<Bytes>(64);
        let mut route_check = time::interval(Duration::from_secs(3));
        let mut wake = Duration::from_secs(2);
        loop {
            let mut input = None;
            tokio::select! {
                _ = shared.shutdown.cancelled() => return Ok(()),
                _ = route_check.tick(), if self.routes.is_some() => {
                    if let Some(routes) = &self.routes {
                        routes.refresh()?;
                    }
                }
                _ = self.stack.update.notified() => {}
                _ = time::sleep(wake) => {}
                done = task.join_next(), if !task.is_empty() => {
                    if let Some(Ok(Err(error))) = done {
                        log::debug!("TUN flow ended: {error:#}");
                    }
                    udp.retain(|_, sender| !sender.is_closed());
                }
                Some(reply) = replies.recv() => self.send(&reply).await?,
                read = self.device.recv(&mut packet) => {
                    let read = read.context("read TUN packet")?;
                    match inspect(&packet[..read], &self.addresses) {
                        Some(Packet::Tcp { source, target, syn }) => {
                            if syn
                                && let Ok(permit) = shared.permits.clone().try_acquire_owned()
                                && let Ok(Some(stream)) = self.stack.accept_tcp(source, target)
                            {
                                let flow = Forward::new(self, &shared, source, target, mtu, permit);
                                task.spawn(flow.tcp(stream));
                            }
                            input = Some(Bytes::copy_from_slice(&packet[..read]));
                        }
                        Some(Packet::Udp { source, target, data }) => {
                            let Ok(memory) = shared.budget.try_packet(data.len()) else { continue };
                            let payload = Payload { bytes: Bytes::copy_from_slice(data), _memory: memory };
                            let key = (source, target);
                            if let Some(sender) = udp.get(&key).filter(|sender| !sender.is_closed()) {
                                let _ = sender.try_send(payload);
                            } else if udp.len() < MAX_UDP_FLOWS
                                && let Ok(permit) = shared.permits.clone().try_acquire_owned()
                            {
                                let flow = Forward::new(self, &shared, source, target, mtu, permit);
                                let (send, receive) = mpsc::channel(4);
                                let _ = send.try_send(payload);
                                udp.insert(key, send);
                                task.spawn(flow.udp(receive, output.clone()));
                            }
                        }
                        None => {}
                    }
                }
            }
            let (packets, delay) = self.stack.pump(input);
            for packet in packets {
                self.send(&packet).await?;
            }
            wake = delay;
        }
    }

    async fn send(&self, packet: &[u8]) -> Result<()> {
        let sent = self.device.send(packet).await.context("write TUN packet")?;
        anyhow::ensure!(sent == packet.len(), "incomplete TUN packet write");
        Ok(())
    }
}

struct Forward {
    router: Arc<proxy_core::routing::Router>,
    inbound: String,
    shared: Arc<Shared>,
    source: SocketAddr,
    target: SocketAddr,
    mtu: usize,
    _permit: OwnedSemaphorePermit,
}

impl Forward {
    fn new(
        tun: &Active,
        shared: &Arc<Shared>,
        source: SocketAddr,
        target: SocketAddr,
        mtu: usize,
        permit: OwnedSemaphorePermit,
    ) -> Self {
        Self {
            router: Arc::clone(&tun.selection.router),
            inbound: tun.selection.name.clone(),
            shared: Arc::clone(shared),
            source,
            target,
            mtu,
            _permit: permit,
        }
    }

    fn destination(&self) -> Destination {
        Destination {
            host: Host::Ip(self.target.ip()),
            port: self.target.port(),
        }
    }

    async fn tcp(self, mut stream: proxy_core::network::Tcp) -> Result<()> {
        timeout(self.shared.connect, stream.ready()).await??;
        let mut remote = timeout(
            self.shared.connect,
            self.router
                .connect(&self.inbound, self.source, &self.destination()),
        )
        .await??;
        relay::relay(
            &mut stream,
            &mut *remote,
            &self.shared.budget,
            self.shared.idle,
            None,
            |_, _| {},
        )
        .await?;
        Ok(())
    }

    async fn udp(
        self,
        mut receive: mpsc::Receiver<Payload>,
        output: mpsc::Sender<Bytes>,
    ) -> Result<()> {
        let target = self.destination();
        let mut remote = timeout(
            self.shared.connect,
            self.router.udp(&self.inbound, self.source, &target),
        )
        .await??;
        loop {
            let work = async {
                tokio::select! {
                    payload = receive.recv() => {
                        let Some(payload) = payload else { return Ok::<_, anyhow::Error>(false) };
                        remote.send(&target, &payload.bytes).await?;
                    }
                    packet = remote.receive_from() => {
                        let (data, _) = packet?;
                        if let Some(packet) = udp_reply(self.target, self.source, &data, self.mtu) {
                            let _ = output.try_send(packet);
                        }
                    }
                }
                Ok(true)
            };
            match timeout(self.shared.idle, work).await {
                Ok(Ok(true)) => {}
                Ok(Err(error)) => return Err(error),
                _ => return Ok(()),
            }
        }
    }
}
