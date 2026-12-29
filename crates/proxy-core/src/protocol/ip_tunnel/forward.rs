use super::address;
use crate::{
    network::{
        Stack,
        packet::{Packet, inspect, udp_reply},
    },
    protocol::{Destination, address::Host},
    relay::{self, BufferBudget},
    routing::Router,
    users::Session,
};
use anyhow::Result;
use bytes::Bytes;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

const MAX_UDP_FLOWS: usize = 128;
type Deliver = Arc<dyn Fn(Bytes) + Send + Sync>;

pub struct Forward {
    pub inbound: String,
    pub router: Arc<Router>,
    pub permits: Arc<Semaphore>,
    pub budget: BufferBudget,
    pub handshake: Duration,
    pub connect: Duration,
    pub idle: Duration,
    pub stop: CancellationToken,
}

struct Payload {
    data: Bytes,
    _budget: OwnedSemaphorePermit,
}

pub(crate) struct Flows {
    pub tasks: JoinSet<Result<()>>,
    udp: HashMap<(SocketAddr, SocketAddr), mpsc::Sender<Payload>>,
    mtu: usize,
    deliver: Deliver,
}

impl Flows {
    pub fn new(mtu: usize, deliver: impl Fn(Bytes) + Send + Sync + 'static) -> Self {
        Self {
            tasks: JoinSet::new(),
            udp: HashMap::new(),
            mtu,
            deliver: Arc::new(deliver),
        }
    }
    pub fn reap(&mut self) {
        self.udp.retain(|_, queue| !queue.is_closed());
    }
    pub fn dispatch(
        &mut self,
        forward: &Forward,
        stack: &Arc<Stack>,
        packet: Bytes,
        assigned: &[IpAddr],
        account: Option<Arc<Session>>,
    ) -> Option<Bytes> {
        let udp = &mut self.udp;
        let flows = &mut self.tasks;
        let mtu = self.mtu;
        match inspect(&packet, assigned) {
            Some(Packet::Tcp {
                source,
                target,
                syn,
            }) => {
                if syn
                    && let Ok(permit) = forward.permits.clone().try_acquire_owned()
                    && let Ok(Some(stream)) = stack.accept_tcp(source, target)
                {
                    let router = forward.router.clone();
                    let inbound = forward.inbound.clone();
                    let budget = forward.budget.clone();
                    let connect = forward.connect;
                    let idle = forward.idle;
                    flows.spawn(crate::network::outbound::inherit_receiver(async move {
                        let _permit = permit;
                        timeout(connect, stream.ready()).await??;
                        let mut stream = stream;
                        let mut remote = router
                            .tcp_ingress(&inbound, source, &budget, connect)
                            .open(&address(target), &mut stream, account.as_deref())
                            .await?;
                        relay::relay(
                            &mut stream,
                            &mut *remote,
                            &budget,
                            idle,
                            account.as_ref().and_then(|a| a.rate()),
                            |up, down| {
                                if let Some(a) = &account {
                                    a.count_transfer(up, down);
                                }
                            },
                        )
                        .await?;
                        Ok(())
                    }));
                }
                return Some(packet);
            }
            Some(Packet::Udp {
                source,
                target,
                data,
            }) => {
                if let Ok(budget) = forward.budget.try_packet(data.len()) {
                    let payload = Payload {
                        // Avoid retaining an oversized padded packet for a tiny datagram.
                        data: if packet.len() <= data.len() + 64 {
                            packet.slice_ref(data)
                        } else {
                            Bytes::copy_from_slice(data)
                        },
                        _budget: budget,
                    };
                    let key = (source, target);
                    if let Some(queue) = udp.get(&key).filter(|queue| !queue.is_closed()) {
                        let _ = queue.try_send(payload);
                    } else if udp.len() < MAX_UDP_FLOWS
                        && let Ok(permit) = forward.permits.clone().try_acquire_owned()
                    {
                        let (queue, receive) = mpsc::channel(8);
                        let _ = queue.try_send(payload);
                        udp.insert(key, queue);
                        let router = forward.router.clone();
                        let inbound = forward.inbound.clone();
                        let connect = forward.connect;
                        let idle = forward.idle;
                        let write = self.deliver.clone();
                        let budget = forward.budget.clone();
                        flows.spawn(crate::network::outbound::inherit_receiver(async move {
                            let _permit = permit;
                            let context = UdpFlow {
                                router,
                                inbound,
                                source,
                                target,
                                connect,
                                idle,
                                budget,
                                account,
                                mtu,
                            };
                            context.run(receive, write).await
                        }));
                    }
                }
            }
            None => {}
        }

        None
    }
}

struct UdpFlow {
    mtu: usize,
    account: Option<Arc<Session>>,
    budget: BufferBudget,
    router: Arc<Router>,
    inbound: String,
    source: SocketAddr,
    target: SocketAddr,
    connect: Duration,
    idle: Duration,
}

impl UdpFlow {
    async fn run(self, receive: mpsc::Receiver<Payload>, write: Deliver) -> Result<()> {
        let destination = address(self.target);
        let (mut receive, found) = self
            .router
            .udp_packets(
                &self.inbound,
                &destination,
                receive,
                |p| &p.data,
                &self.budget,
            )
            .await;
        let mut remote = timeout(
            self.connect,
            crate::users::Session::route(
                self.account.as_deref(),
                self.router.udp_tunnel(
                    &self.inbound,
                    self.source,
                    &destination,
                    found.as_ref(),
                    None,
                ),
            ),
        )
        .await??;
        loop {
            let active = timeout(self.idle, async {
                tokio::select! {
                    payload = receive.recv() => {
                        let Some(payload) = payload else { return Ok::<_, anyhow::Error>(false); };
                        if let Some(account)=&self.account {
                            if let Some(rate)=account.rate(){rate.wait(payload.data.len()).await;}
                            account.count_transfer(payload.data.len(),0);
                        }
                        remote.send(&destination, &payload.data).await?;
                    }
                    result = remote.receive_from() => {
                        let (data, endpoint) = result?;
                        let reply = endpoint.and_then(socket_addr).filter(|addr| addr.is_ipv4() == self.source.is_ipv4()).unwrap_or(self.target);
                        if let Some(packet) = udp_reply(reply, self.source, &data, self.mtu) {
                            if let Some(account)=&self.account {
                                if let Some(rate)=account.rate(){rate.wait(data.len()).await;}
                                account.count_transfer(0,data.len());
                            }
                            write(packet);
                        }
                    }
                }
                Ok(true)
            }).await;
            match active {
                Ok(Ok(true)) => {}
                Ok(Err(error)) => return Err(error),
                _ => return Ok(()),
            }
        }
    }
}

fn socket_addr(destination: Destination) -> Option<SocketAddr> {
    match destination.host {
        Host::Ip(ip) => Some(SocketAddr::new(ip, destination.port)),
        Host::Domain(_) => None,
    }
}
