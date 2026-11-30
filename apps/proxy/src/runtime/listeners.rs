use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Result;

use proxy_core::transport::Incoming;
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::watch,
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use super::connections::{NodeState, Shared, connection};

pub(super) enum Bound {
    Tcp(TcpListener),
    MieruUdp(UdpSocket),
    Mkcp(UdpSocket),
    Quic(quinn::Endpoint),
}

impl Bound {
    pub async fn bind(address: SocketAddr, node: &NodeState) -> Result<Self> {
        if node
            .ingress
            .as_ref()
            .is_some_and(proxy_core::transport::Ingress::uses_mkcp)
        {
            return Ok(Self::Mkcp(UdpSocket::bind(address).await?));
        }
        if node
            .mieru
            .as_ref()
            .is_some_and(|config| config.network == proxy_config::MieruNetwork::Udp)
        {
            return Ok(Self::MieruUdp(UdpSocket::bind(address).await?));
        }
        match &node.quic {
            Some(config) => Ok(Self::Quic(config.bind(address)?)),
            None => match &node.quic_transport {
                Some(config) => Ok(Self::Quic(proxy_core::protocol::quic::bind(
                    address,
                    Some(config.clone()),
                    None,
                )?)),
                None => Ok(Self::Tcp(TcpListener::bind(address).await?)),
            },
        }
    }

    pub fn endpoint(&self) -> Option<quinn::Endpoint> {
        match self {
            Self::Tcp(_) | Self::MieruUdp(_) | Self::Mkcp(_) => None,
            Self::Quic(endpoint) => Some(endpoint.clone()),
        }
    }

    pub async fn serve(
        self,
        state: watch::Receiver<Arc<NodeState>>,
        shared: Arc<Shared>,
        cancellation: CancellationToken,
    ) {
        match self {
            Self::Tcp(listener) => serve_tcp(listener, state, shared, cancellation).await,
            Self::Mkcp(socket) => super::mkcp::serve(socket, state, shared, cancellation).await,
            Self::MieruUdp(socket) => {
                super::mieru::serve_udp(socket, state, shared, cancellation).await
            }
            Self::Quic(endpoint) if state.borrow().quic_transport.is_some() => {
                super::quic_transport::serve(endpoint, state, shared, cancellation).await
            }
            Self::Quic(endpoint) => super::quic::serve(endpoint, state, shared, cancellation).await,
        }
    }
}

async fn serve_tcp(
    listener: TcpListener,
    states: watch::Receiver<Arc<NodeState>>,
    shared: Arc<Shared>,
    cancellation: CancellationToken,
) {
    if let Ok(address) = listener.local_addr() {
        eprintln!("{} listening on {address}", states.borrow().label);
    }
    let mut carriers = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => break,
            _ = carriers.join_next(), if !carriers.is_empty() => {}
            incoming = listener.accept() => {
                match incoming {
                    Ok((socket, peer)) => {
                        let Ok(carrier) = shared.permits.clone().try_acquire_owned() else { continue; };
                        let Ok(handshake) = shared.handshakes.clone().try_acquire_owned() else { continue; };
                        let states = states.clone();
                        let shared = shared.clone();
                        let cancellation = cancellation.clone();
                        carriers.spawn(async move {
                            let node = states.borrow().clone();
                            let debug = shared.debug;
                            let Some(ingress) = &node.ingress else { return; };
                            let accepted = timeout(shared.handshake, ingress.accept(socket, shared.handshake)).await;
                            let session_handshake = (node.anytls.is_some() || node.mieru.is_some()).then_some(handshake);
                            match accepted {
                                Ok(Ok(Incoming::One(stream))) if node.mieru.is_some() => {
                                    let _carrier = carrier;
                                    let handshake = session_handshake.expect("Mieru handshake permit");
                                    if let Err(error) = super::mieru::serve(node, states, shared, stream, peer, cancellation, handshake).await
                                        && debug {
                                        eprintln!("Mieru carrier from {peer}: {error:#}");
                                    }
                                }
                                Ok(Ok(Incoming::One(stream))) if node.anytls.is_some() => {
                                    let _carrier = carrier;
                                    let handshake = session_handshake.expect("AnyTLS handshake permit");
                                    if let Err(error) = super::anytls::serve(node, states, shared, stream, peer, cancellation, handshake).await
                                        && debug {
                                        eprintln!("AnyTLS carrier from {peer}: {error:#}");
                                    }
                                }
                                Ok(Ok(Incoming::One(stream))) => {
                                    if let Err(error) = connection(node, shared, stream, peer, cancellation, carrier).await
                                        && debug {
                                        eprintln!("connection from {peer}: {error:#}");
                                    }
                                }
                                Ok(Ok(Incoming::Fallback(mut stream, target, reason))) => {
                                    let _carrier = carrier;
                                    if debug {
                                        eprintln!("REALITY fallback from {peer}: {reason:#}");
                                    }
                                    if let Ok(Ok(mut remote)) = timeout(shared.connect, tokio::net::TcpStream::connect(&target)).await {
                                        tokio::select! {
                                            _ = cancellation.cancelled() => {}
                                            _ = proxy_core::relay::relay(&mut *stream, &mut remote, &shared.budget, shared.idle, None, |_, _| {}) => {}
                                        }
                                    }
                                }
                                Ok(Ok(Incoming::Multiplexed(mut streams))) => {
                                    let _carrier = carrier;
                                    let mut tasks = JoinSet::new();
                                    loop {
                                        tokio::select! {
                                            _ = cancellation.cancelled() => break,
                                            _ = tasks.join_next(), if !tasks.is_empty() => {}
                                            stream = streams.recv() => {
                                                let Some(stream) = stream else { break; };
                                                let Ok(permit) = shared.permits.clone().try_acquire_owned() else { continue; };
                                                let node = states.borrow().clone();
                                                let shared = shared.clone();
                                                let cancellation = cancellation.clone();
                                                tasks.spawn(async move {
                                                    if let Err(error) = connection(node, shared, stream, peer, cancellation, permit).await
                                                        && debug {
                                                        eprintln!("connection from {peer}: {error:#}");
                                                    }
                                                });
                                            }
                                        }
                                    }
                                }
                                Ok(Err(error)) if debug => eprintln!("transport from {peer}: {error:#}"),
                                Err(_) if debug => eprintln!("transport handshake timeout from {peer}"),
                                _ => {}
                            }
                        });
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => {
                        eprintln!("listener accept: {error}");
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        }
    }
    while carriers.join_next().await.is_some() {}
}
