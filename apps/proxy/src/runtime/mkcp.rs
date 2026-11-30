use std::{io, sync::Arc};

use tokio::{
    net::UdpSocket,
    sync::watch,
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;

use super::connections::{NodeState, Shared, connection};

pub(super) async fn serve(
    socket: UdpSocket,
    states: watch::Receiver<Arc<NodeState>>,
    shared: Arc<Shared>,
    cancellation: CancellationToken,
) {
    if let Ok(address) = socket.local_addr() {
        eprintln!("{} listening on {address} (mKCP)", states.borrow().label);
    }
    let Some(mut listener) = states
        .borrow()
        .ingress
        .as_ref()
        .and_then(|ingress| ingress.mkcp_listener(socket))
    else {
        return;
    };
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = cancellation.cancelled() => break,
            _ = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let Ok(permit) = shared.permits.clone().try_acquire_owned() else { continue; };
                        let Ok(handshake) = shared.handshakes.clone().try_acquire_owned() else { continue; };
                        let node = states.borrow().clone();
                        let shared = shared.clone();
                        let cancellation = cancellation.child_token();
                        connections.spawn(async move {
                            let Some(ingress) = &node.ingress else { return; };
                            let stream = tokio::select! {
                                _ = cancellation.cancelled() => return,
                                accepted = timeout(shared.handshake, ingress.accept_mkcp(stream)) => accepted,
                            };
                            drop(handshake);
                            let Ok(Ok(stream)) = stream else { return; };
                            let debug = shared.debug;
                            if let Err(error) = connection(node, shared, stream, peer, cancellation, permit).await
                                && debug {
                                    eprintln!("mKCP connection from {peer}: {error:#}");
                                }
                        });
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => {
                        eprintln!("mKCP listener: {error}");
                        sleep(std::time::Duration::from_millis(200)).await;
                    }
                }
            }
        }
    }
    drop(listener);
    while connections.join_next().await.is_some() {}
}
