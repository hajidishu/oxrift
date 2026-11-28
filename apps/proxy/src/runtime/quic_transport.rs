use std::sync::Arc;

use proxy_core::protocol::quic::StreamPair;
use tokio::{sync::watch, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;

use super::connections::{NodeState, Shared, connection};

pub(super) async fn serve(
    endpoint: quinn::Endpoint,
    states: watch::Receiver<Arc<NodeState>>,
    shared: Arc<Shared>,
    cancellation: CancellationToken,
) {
    if let Ok(address) = endpoint.local_addr() {
        eprintln!("{} listening on {address} (QUIC)", states.borrow().name);
    }
    let mut carriers = JoinSet::new();
    loop {
        tokio::select! {
            _ = cancellation.cancelled() => break,
            _ = carriers.join_next(), if !carriers.is_empty() => {},
            accepted = endpoint.accept() => {
                let Some(accepted) = accepted else { break; };
                let Ok(carrier) = shared.permits.clone().try_acquire_owned() else { accepted.refuse(); continue; };
                let Ok(handshake) = shared.handshakes.clone().try_acquire_owned() else { accepted.refuse(); continue; };
                let states = states.clone();
                let shared = shared.clone();
                let cancellation = cancellation.child_token();
                carriers.spawn(async move {
                    let _carrier = carrier;
                    let conn = tokio::select! {
                        _ = cancellation.cancelled() => return,
                        connected = timeout(shared.handshake, accepted) => connected,
                    };
                    drop(handshake);
                    let Ok(Ok(conn)) = conn else { return; };
                    let mut tasks = JoinSet::new();
                    loop {
                        tokio::select! {
                            _ = cancellation.cancelled() => break,
                            _ = tasks.join_next(), if !tasks.is_empty() => {},
                            stream = conn.accept_bi() => {
                                let Ok((send, receive)) = stream else { break; };
                                let Ok(permit) = shared.permits.clone().try_acquire_owned() else { continue; };
                                let node = states.borrow().clone();
                                let shared = shared.clone();
                                let cancellation = cancellation.clone();
                                let peer = conn.remote_address();
                                tasks.spawn(async move {
                                    let stream = Box::new(StreamPair(send, receive));
                                    if let Err(error) = connection(node, shared.clone(), stream, peer, cancellation, permit).await
                                        && shared.debug {
                                        eprintln!("QUIC stream from {peer}: {error:#}");
                                    }
                                });
                            }
                        }
                    }
                    cancellation.cancel();
                    while tasks.join_next().await.is_some() {}
                });
            }
        }
    }
    endpoint.close(0u32.into(), b"listener closed");
    while carriers.join_next().await.is_some() {}
}
