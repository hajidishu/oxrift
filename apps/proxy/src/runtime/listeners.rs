use std::{io, sync::Arc, time::Duration};

use proxy_core::transport::Incoming;
use tokio::{net::TcpListener, sync::watch, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;

use super::connections::{NodeState, Shared, connection};

pub async fn serve(
    listener: TcpListener,
    states: watch::Receiver<Arc<NodeState>>,
    shared: Arc<Shared>,
    cancellation: CancellationToken,
) {
    if let Ok(address) = listener.local_addr() {
        eprintln!("{} listening on {address}", states.borrow().name);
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
                            let accepted = timeout(shared.handshake, node.ingress.accept(socket, shared.handshake)).await;
                            drop(handshake);
                            match accepted {
                                Ok(Ok(Incoming::One(stream))) => {
                                    if let Err(error) = connection(node, shared, stream, peer.ip(), cancellation, carrier).await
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
                                                    if let Err(error) = connection(node, shared, stream, peer.ip(), cancellation, permit).await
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
