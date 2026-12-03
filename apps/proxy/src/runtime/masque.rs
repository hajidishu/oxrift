use proxy_core::protocol::masque::Forward;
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
