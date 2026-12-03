mod cache;
mod config;
mod doh;
mod doh3;
mod doq;
mod fake_ip;
mod quic;
mod service;
pub mod system;
mod upstream;

pub use fake_ip::{FakeIp, Lease};
pub use service::Service;

use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, anyhow};
use hickory_proto::rr::{Name, RecordType};
use proxy_config::{Dns, Outbound};
use tokio::net::{TcpStream, UdpSocket};

use crate::{
    protocol::{
        Destination,
        address::{Host, connect_udp_address},
    },
    routing::matcher::normalize_domain,
};

use self::{
    cache::{Cache, Key, Work},
    config::Settings,
    upstream::{Upstream, domain_name},
};

pub(crate) use upstream::ProxyDial;

const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Clone, Default)]
pub struct Resolver {
    state: Option<Arc<State>>,
    proxy: Option<Arc<BTreeMap<String, Arc<dyn ProxyDial>>>>,
}

#[derive(Clone, Default)]
pub(crate) struct NodeResolver(Option<Arc<State>>);

struct State {
    settings: Settings,
    cache: Arc<Cache>,
}

impl Resolver {
    pub(crate) fn new(config: Option<Dns>, outbounds: &BTreeMap<String, Outbound>) -> Result<Self> {
        let state = config
            .map(|config| {
                let capacity = config.cache.max_entries;
                let settings = Settings::new(config, outbounds).context("dns")?;
                Ok::<_, anyhow::Error>(Arc::new(State {
                    settings,
                    cache: Arc::new(Cache::new(capacity)),
                }))
            })
            .transpose()?;
        Ok(Self { state, proxy: None })
    }

    pub(crate) fn via_names(&self) -> impl Iterator<Item = &str> {
        self.state
            .iter()
            .flat_map(|state| state.settings.upstreams.iter())
            .filter_map(|nameserver| nameserver.via.as_deref())
    }

    pub(crate) fn with_proxy(mut self, proxies: BTreeMap<String, Arc<dyn ProxyDial>>) -> Self {
        if !proxies.is_empty() {
            self.proxy = Some(Arc::new(proxies));
        }
        self
    }

    pub(crate) fn nodes(&self) -> NodeResolver {
        NodeResolver(self.state.clone())
    }

    pub(crate) async fn tcp(&self, target: &Destination, ipv4: Option<bool>) -> Result<TcpStream> {
        if let Host::Domain(host) = &target.host {
            let mut addresses = self.target_addresses(host, target.port).await?;
            if let Some(ipv4) = ipv4 {
                addresses.retain(|addr| addr.is_ipv4() == ipv4);
            }
            return Ok(crate::network::outbound::tcp_any(&addresses).await?);
        }
        Ok(target.connect().await?)
    }

    pub async fn udp(&self, target: &Destination) -> Result<UdpSocket> {
        connect_udp_address(self.udp_address(target).await?).await
    }

    pub async fn udp_address(&self, target: &Destination) -> Result<SocketAddr> {
        self.udp_address_family(target, None).await
    }

    pub(crate) async fn udp_family(
        &self,
        target: &Destination,
        ipv4: Option<bool>,
    ) -> Result<UdpSocket> {
        connect_udp_address(self.udp_address_family(target, ipv4).await?).await
    }

    async fn udp_address_family(
        &self,
        target: &Destination,
        ipv4: Option<bool>,
    ) -> Result<SocketAddr> {
        match &target.host {
            Host::Ip(ip) => Ok(SocketAddr::new(*ip, target.port)),
            Host::Domain(host) => self
                .target_addresses(host, target.port)
                .await?
                .into_iter()
                .find(|addr| ipv4.is_none_or(|ipv4| addr.is_ipv4() == ipv4))
                .context("UDP target not resolved"),
        }
    }

    async fn target_addresses(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        match &self.state {
            Some(state) => self.target(state, host, port).await,
            None => system::lookup(host, port).await,
        }
    }

    async fn target(&self, state: &Arc<State>, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        let domain = normalize_domain(host);
        let settings = &state.settings;
        let id = settings
            .rules
            .iter()
            .find(|(rule, _)| rule.matches(&domain))
            .map_or(settings.direct, |(_, id)| *id);
        let via = settings.upstreams[id]
            .via
            .as_ref()
            .map(|name| {
                self.proxy
                    .as_ref()
                    .and_then(|proxies| proxies.get(name))
                    .cloned()
                    .with_context(|| format!("DNS proxy outbound {name:?} is unavailable"))
            })
            .transpose()?;
        state
            .addresses(host, port, Some(id), Work::Target, via)
            .await
    }
}

pub(crate) async fn resolve_tunnel(
    domain: &str,
    port: u16,
    servers: &[SocketAddr],
    dial: &dyn ProxyDial,
) -> Result<Vec<SocketAddr>> {
    let first = servers
        .first()
        .context("MASQUE DNS has no reachable resolver")?;
    let upstream = upstream::Endpoint::bootstrap(&format!("udp://{first}"))?;
    let name = domain_name(domain)?;
    let options = upstream::Connectors::default();
    let lookup = |kind| {
        let name = name.clone();
        let upstream = &upstream;
        let options = &options;
        async move {
            tokio::time::timeout(
                QUERY_TIMEOUT,
                upstream.lookup(servers, name, kind, options, Some(dial)),
            )
            .await?
            .map(|answer| answer.addresses)
        }
    };
    let (v4, v6) = tokio::join!(lookup(RecordType::A), lookup(RecordType::AAAA));
    combine(v4, v6, port)
}

impl NodeResolver {
    pub(crate) async fn addresses(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        if let Some(state) = &self.0 {
            return state
                .addresses(host, port, state.settings.node, Work::Node, None)
                .await;
        }
        system::lookup(host, port).await
    }

    pub(crate) async fn tcp(&self, host: &str, port: u16) -> Result<TcpStream> {
        if self.0.is_none() {
            return Ok(crate::network::outbound::tcp_host(host, port).await?);
        }
        Ok(crate::network::outbound::tcp_any(&self.addresses(host, port).await?).await?)
    }

    pub(crate) async fn udp_address(&self, host: &str, port: u16) -> Result<SocketAddr> {
        self.addresses(host, port)
            .await?
            .into_iter()
            .next()
            .context("UDP peer not resolved")
    }
}

impl State {
    async fn addresses(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        id: Option<usize>,
        work: Work,
        via: Option<Arc<dyn ProxyDial>>,
    ) -> Result<Vec<SocketAddr>> {
        let name = domain_name(host).with_context(|| format!("invalid DNS name {host:?}"))?;
        if let Some(ips) = self.settings.hosts.get(&name) {
            return Ok(socket_addresses(ips.iter().copied(), port));
        }
        let Some(id) =
            id.filter(|&id| matches!(self.settings.upstreams[id].upstream, Upstream::Network(_)))
        else {
            return system::lookup(host, port).await;
        };
        let nameserver = &self.settings.upstreams[id];
        let (v4, v6) = tokio::join!(
            self.query(id, name.clone(), RecordType::A, work, via.clone()),
            self.query(id, name, RecordType::AAAA, work, via),
        );
        combine(v4, v6, port)
            .with_context(|| format!("resolve {host:?} with dns.nameserver.{}", nameserver.name))
    }

    async fn query(
        self: &Arc<Self>,
        id: usize,
        name: Name,
        kind: RecordType,
        work: Work,
        via: Option<Arc<dyn ProxyDial>>,
    ) -> Result<Arc<[IpAddr]>> {
        let state = self.clone();
        let key = Key {
            upstream: id,
            name: name.clone(),
            kind,
        };
        self.cache
            .lookup(key, work, QUERY_TIMEOUT, move || async move {
                let Upstream::Network(endpoint) = &state.settings.upstreams[id].upstream else {
                    unreachable!("system resolver does not issue wire queries");
                };
                let addresses = match &endpoint.host {
                    Host::Ip(ip) => vec![SocketAddr::new(*ip, endpoint.port)],
                    Host::Domain(host) => state.bootstrap(host, endpoint.port).await?,
                };
                endpoint
                    .lookup(
                        &addresses,
                        name,
                        kind,
                        &state.settings.connectors,
                        via.as_deref(),
                    )
                    .await
            })
            .await
    }

    async fn bootstrap(self: &Arc<Self>, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        let name = domain_name(host)?;
        if let Some(ips) = self.settings.hosts.get(&name) {
            return Ok(socket_addresses(ips.iter().copied(), port));
        }
        if self.settings.bootstrap.is_empty() {
            return system::lookup(host, port).await;
        }
        let mut last = None;
        for index in 0..self.settings.bootstrap.len() {
            let (v4, v6) = tokio::join!(
                self.bootstrap_query(index, name.clone(), RecordType::A),
                self.bootstrap_query(index, name.clone(), RecordType::AAAA),
            );
            match combine(v4, v6, port) {
                Ok(addresses) => return Ok(addresses),
                Err(error) => last = Some(error),
            }
        }
        Err(last.expect("nonempty bootstrap list"))
            .with_context(|| format!("bootstrap DNS host {host:?}"))
    }

    async fn bootstrap_query(
        self: &Arc<Self>,
        index: usize,
        name: Name,
        kind: RecordType,
    ) -> Result<Arc<[IpAddr]>> {
        let state = self.clone();
        let key = Key {
            upstream: self.settings.upstreams.len() + index,
            name: name.clone(),
            kind,
        };
        self.cache
            .lookup(
                key,
                Work::Bootstrap,
                BOOTSTRAP_TIMEOUT,
                move || async move {
                    let endpoint = &state.settings.bootstrap[index];
                    let Host::Ip(ip) = endpoint.host else {
                        unreachable!("bootstrap has an IP address")
                    };
                    endpoint
                        .lookup(
                            &[SocketAddr::new(ip, endpoint.port)],
                            name,
                            kind,
                            &state.settings.connectors,
                            None,
                        )
                        .await
                },
            )
            .await
    }
}

fn socket_addresses(ips: impl Iterator<Item = IpAddr>, port: u16) -> Vec<SocketAddr> {
    ips.map(|ip| SocketAddr::new(ip, port)).collect()
}

fn combine(
    v4: Result<Arc<[IpAddr]>>,
    v6: Result<Arc<[IpAddr]>>,
    port: u16,
) -> Result<Vec<SocketAddr>> {
    let ips = v4
        .as_deref()
        .unwrap_or_default()
        .iter()
        .chain(v6.as_deref().unwrap_or_default())
        .copied();
    let addresses = socket_addresses(ips, port);
    if addresses.is_empty() {
        return Err(v4
            .err()
            .or_else(|| v6.err())
            .unwrap_or_else(|| anyhow!("no IPv4 or IPv6 address")));
    }
    Ok(addresses)
}
