use std::sync::Arc;

use proxy_core::protocol::masque::Forward;
use tokio::{sync::watch, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;

use super::connections::{NodeState, Shared};

pub(super) fn forward(node: &NodeState, shared: &Shared, stop: CancellationToken) -> Forward {
    Forward {
        inbound: node.name.clone(),
        router: node.router.clone(),
        permits: shared.permits.clone(),
        budget: shared.budget.clone(),
        handshake: shared.handshake,
        connect: shared.connect,
        idle: shared.idle,
        stop,
    }
}

pub(super) async fn serve_h3(
    endpoint: quinn::Endpoint,
    states: watch::Receiver<Arc<NodeState>>,
    shared: Arc<Shared>,
    cancellation: CancellationToken,
) {
    if let Ok(address) = endpoint.local_addr() {
        log::info!(
            "{} listening on {address} (MASQUE HTTP/3)",
            states.borrow().label
        );
    }
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => break,
            _ = connections.join_next(), if !connections.is_empty() => {}
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break; };
                let Ok(connection) = shared.permits.clone().try_acquire_owned() else {
                    incoming.refuse();
                    continue;
                };
                let Ok(handshake) = shared.handshakes.clone().try_acquire_owned() else {
                    incoming.refuse();
                    continue;
                };
                let node = states.borrow().clone();
                let forward = forward(&node, &shared, cancellation.clone());
                connections.spawn(async move {
                    let _connection = connection;
                    let peer = incoming.remote_address();
                    let Some(server) = &node.masque else { return; };
                    match timeout(forward.handshake, incoming).await {
                        Ok(Ok(connection)) => {
                            if let Err(error) = server.h3(connection, forward, move || drop(handshake)).await {
                                log::debug!("MASQUE HTTP/3 connection from {peer}: {error:#}");
                            }
                        }
                        Ok(Err(error)) => log::debug!("MASQUE HTTP/3 handshake from {peer}: {error:#}"),
                        Err(_) => log::debug!("MASQUE HTTP/3 handshake timeout from {peer}"),
                    }
                });
            }
        }
    }
    endpoint.close(0u32.into(), b"");
    connections.shutdown().await;
}
