use std::{net::SocketAddr, sync::Arc};

use anyhow::Result;
use proxy_core::{
    Stream,
    protocol::datagram::DatagramLink,
    relay::stream_udp::{self, Forward},
    users::Session,
};

use super::connections::{NodeState, Shared};

pub(super) use proxy_core::relay::stream_udp::Framing;

pub(super) async fn forward(
    stream: Stream,
    framing: Framing,
    prepared: Option<DatagramLink>,
    node: &NodeState,
    shared: &Shared,
    peer: SocketAddr,
    account: &Arc<Session>,
) -> Result<()> {
    stream_udp::forward(
        stream,
        framing,
        prepared,
        context(node, shared, peer),
        Some(account.clone()),
    )
    .await
}

pub(super) fn context<'a>(
    node: &'a NodeState,
    shared: &'a Shared,
    peer: SocketAddr,
) -> Forward<'a> {
    Forward {
        inbound: &node.name,
        router: &node.router,
        permits: &shared.permits,
        budget: &shared.budget,
        handshake: shared.handshake,
        connect: shared.connect,
        idle: shared.idle,
        peer,
    }
}
