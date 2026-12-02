use std::net::SocketAddr;

use anyhow::{Context, Result, ensure};
use proxy_core::{
    Stream,
    network::outbound,
    protocol::{Destination, address::Host},
    relay,
};
use socket2::{Domain, SockRef, Socket, Type};
use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use super::connections::{NodeState, Shared};

pub(super) fn listen_tcp(address: SocketAddr, transparent: bool) -> Result<TcpListener> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    if transparent {
        set_transparent(&socket, address)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(1024)?;
    Ok(TcpListener::from_std(socket.into())?)
}

fn set_transparent(socket: &Socket, address: SocketAddr) -> std::io::Result<()> {
    if address.is_ipv4() {
        socket.set_ip_transparent_v4(true)
    } else {
        socket.set_ip_transparent_v6(true)
    }
}

pub(super) async fn tcp(
    node: &NodeState,
    shared: &Shared,
    mut stream: Stream,
    peer: SocketAddr,
    cancellation: &CancellationToken,
) -> Result<()> {
    let socket = (&*stream as &dyn std::any::Any)
        .downcast_ref::<TcpStream>()
        .context("transparent ingress requires a TCP socket")?;
    let local = socket.local_addr()?;
    let sock = SockRef::from(socket);
    let original = if local.is_ipv4() {
        sock.original_dst_v4()
    } else {
        sock.original_dst_v6()
    }?
    .as_socket()
    .context("REDIRECT did not supply an IP destination")?;
    ensure!(
        original != local
            && original.port() != 0
            && !original.ip().is_unspecified()
            && !original.ip().is_multicast(),
        "invalid REDIRECT destination {original}"
    );
    outbound::mark_socket(&sock, peer.ip())?;
    let destination = Destination {
        host: Host::Ip(original.ip()),
        port: original.port(),
    };
    let mut remote = timeout(
        shared.connect,
        node.router.connect(&node.name, peer, &destination),
    )
    .await??;
    tokio::select! {
        _ = cancellation.cancelled() => {},
        result = relay::relay(&mut *stream, &mut *remote, &shared.budget, shared.idle, None, |_, _| {}) => result?,
    }
    Ok(())
}
