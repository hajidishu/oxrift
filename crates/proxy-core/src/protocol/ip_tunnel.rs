//! Shared stream and datagram sockets for userspace IP tunnels.
use crate::{
    Stream,
    dns::{self, ProxyDial},
    network::stack::{Stack, Udp},
    protocol::{
        Destination,
        address::Host,
        datagram::{DatagramBuffer, DatagramLink},
    },
};
use anyhow::{Context, Result, ensure};
use futures_util::future::BoxFuture;
mod forward;
pub(crate) use forward::Flows;
pub use forward::Forward;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::time::timeout;

pub(crate) struct Session {
    pub allowed: Vec<ipnet::IpNet>,
    pub stack: Arc<Stack>,
    pub assigned: Vec<IpAddr>,
}

impl Session {
    fn source(&self, target: SocketAddr) -> Result<IpAddr> {
        ensure!(
            self.allowed.is_empty() || self.allowed.iter().any(|net| net.contains(&target.ip())),
            "target outside allowed_ips"
        );
        self.assigned
            .iter()
            .copied()
            .find(|source| source.is_ipv4() == target.is_ipv4())
            .context("tunnel has no address of this family")
    }

    async fn tcp(&self, target: SocketAddr) -> Result<Stream> {
        let socket = self.stack.client_tcp(self.source(target)?, target)?;
        socket.ready().await?;
        Ok(Box::new(socket))
    }

    fn udp(&self, target: SocketAddr) -> Result<Datagrams> {
        Ok(Datagrams {
            socket: self.stack.client_udp(self.source(target)?)?,
            target,
        })
    }
}

impl ProxyDial for Session {
    fn tcp(&self, target: Destination) -> BoxFuture<'_, Result<Stream>> {
        Box::pin(async move { self.tcp(ip_endpoint(&target)?).await })
    }

    fn udp(&self, target: Destination) -> BoxFuture<'_, Result<DatagramLink>> {
        Box::pin(async move {
            Ok(DatagramLink::IpTunnel(Box::new(
                self.udp(ip_endpoint(&target)?)?,
            )))
        })
    }
}

impl Session {
    async fn targets(
        &self,
        target: &Destination,
        remote_nameserver: Option<&[IpAddr]>,
    ) -> Result<Vec<SocketAddr>> {
        let addresses = match &target.host {
            Host::Ip(ip) => vec![SocketAddr::new(*ip, target.port)],
            Host::Domain(name) => {
                let defaults = [
                    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    "2606:4700:4700::1111".parse()?,
                ];
                let servers = remote_nameserver.unwrap_or(&defaults);
                if servers.is_empty() {
                    tokio::net::lookup_host((name.as_str(), target.port))
                        .await?
                        .collect()
                } else {
                    let servers = servers
                        .iter()
                        .copied()
                        .map(|ip| SocketAddr::new(ip, 53))
                        .filter(|ip| self.source(*ip).is_ok())
                        .collect::<Vec<_>>();
                    dns::resolve_tunnel(name, target.port, &servers, self).await?
                }
            }
        };
        let addresses = addresses
            .into_iter()
            .filter(|ip| self.source(*ip).is_ok())
            .collect::<Vec<_>>();
        ensure!(
            !addresses.is_empty(),
            "no tunnel address available for target"
        );
        Ok(addresses)
    }

    pub async fn connect(
        &self,
        target: &Destination,
        servers: Option<&[IpAddr]>,
    ) -> Result<Stream> {
        let targets = self.targets(target, servers).await?;
        let mut last = None;
        for target in targets {
            match timeout(Duration::from_secs(3), self.tcp(target)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(error)) => last = Some(error),
                Err(error) => last = Some(error.into()),
            }
        }
        Err(last.expect("resolved at least one target"))
    }

    pub async fn datagrams(
        &self,
        target: &Destination,
        servers: Option<&[IpAddr]>,
    ) -> Result<Datagrams> {
        let targets = self.targets(target, servers).await?;
        self.udp(targets[0])
    }
}

pub struct Datagrams {
    socket: Udp,
    target: SocketAddr,
}

impl Datagrams {
    pub async fn send(&self, data: &[u8]) -> Result<()> {
        self.socket.send(self.target, data).await
    }

    pub async fn receive(&self) -> Result<(DatagramBuffer, Destination)> {
        let (packet, source) = self.socket.receive().await?;
        Ok((packet, address(source)))
    }
}

pub(super) fn address(endpoint: SocketAddr) -> Destination {
    Destination {
        host: Host::Ip(endpoint.ip()),
        port: endpoint.port(),
    }
}

fn ip_endpoint(target: &Destination) -> Result<SocketAddr> {
    let Host::Ip(ip) = target.host else {
        anyhow::bail!("tunnel internal target must be an IP address");
    };
    Ok(SocketAddr::new(ip, target.port))
}
