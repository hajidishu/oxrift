use std::{net::SocketAddr, sync::Arc};

use anyhow::Result;
use proxy_config::MultiplexInbound;
use proxy_core::{Stream, protocol::mux, relay, users::Session};
use tokio::{
    sync::Semaphore,
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;

use super::connections::{NodeState, Shared};

pub(super) async fn serve(
    stream: Stream,
    node: &Arc<NodeState>,
    shared: &Arc<Shared>,
    account: Session,
    settings: &MultiplexInbound,
    peer: SocketAddr,
    cancellation: CancellationToken,
) -> Result<()> {
    let mut incoming = tokio::select! {
        result = timeout(shared.handshake, mux::accept(stream, settings)) => result??,
        _ = account.cancel().cancelled() => return Ok(()),
        _ = cancellation.cancelled() => return Ok(()),
    };
    let limit = settings.stream_limit()?;
    let slots = Arc::new(Semaphore::new(limit));
    let account = Arc::new(account);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            _ = account.cancel().cancelled() => return Ok(()),
            _ = cancellation.cancelled() => return Ok(()),
            _ = sleep(shared.idle), if tasks.is_empty() => return Ok(()),
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Ok(Err(error)) = result && shared.debug {
                    eprintln!("sing-mux stream from {peer}: {error:#}");
                }
            }
            next = incoming.next() => {
                let Some(stream) = next else { return Ok(()); };
                if !node.fresh() {
                    return Ok(());
                }
                let (Ok(slot), Ok(permit)) = (
                    slots.clone().try_acquire_owned(),
                    shared.permits.clone().try_acquire_owned(),
                ) else { continue; };
                let (node, shared, account) = (node.clone(), shared.clone(), account.clone());
                tasks.spawn(async move {
                    let (_slot, _permit) = (slot, permit);
                    forward(stream, &node, &shared, &account, peer).await
                });
            }
        }
    }
}

async fn forward(
    mut stream: Stream,
    node: &NodeState,
    shared: &Shared,
    account: &Session,
    peer: SocketAddr,
) -> Result<()> {
    let target = async {
        let destination = timeout(shared.handshake, mux::read_target(&mut stream)).await??;
        timeout(
            shared.connect,
            node.router.connect(&node.name, peer, &destination),
        )
        .await?
    }
    .await;
    let mut target = match target {
        Ok(target) => target,
        Err(error) => {
            let _ = timeout(shared.handshake, mux::respond(&mut stream, false)).await;
            return Err(error);
        }
    };
    timeout(shared.handshake, mux::respond(&mut stream, true)).await??;
    relay::relay(
        &mut *stream,
        &mut *target,
        &shared.budget,
        shared.idle,
        account.rate(),
        |flow, bytes| {
            account.count(flow, bytes);
        },
    )
    .await?;
    Ok(())
}
