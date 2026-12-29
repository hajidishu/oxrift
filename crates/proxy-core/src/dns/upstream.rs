use std::{
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::Arc,
};

use anyhow::{Context, Result, bail, ensure};
use futures_util::future::BoxFuture;
use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};
use http::Uri;
use rustls::{ClientConfig, pki_types::ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

use crate::{
    Stream,
    protocol::{
        Destination,
        address::{Host, connect_udp_address},
        datagram::DatagramLink,
    },
};

use super::{cache::Answer, doh, doq, quic};

const UDP_PAYLOAD: u16 = 1232;
const MAX_ALIASES: usize = 16;
const MAX_ADDRESSES: usize = 64;

pub(super) enum Upstream {
    System,
    Network(Endpoint),
}

pub(super) struct Endpoint {
    pub ecs: Option<ipnet::IpNet>,
    pub filter: Option<Box<super::filter::Filter>>,
    pub host: Host,
    pub port: u16,
    protocol: Wire,
}

enum Wire {
    Udp,
    Tcp,
    Dot(ServerName<'static>),
    Doh(ServerName<'static>, Uri),
    Quic(Box<quic::Client>),
}

#[derive(Default)]
pub(super) struct Connectors {
    dot: Option<TlsConnector>,
    doh: Option<TlsConnector>,
    doq: Option<::quinn::ClientConfig>,
    doh3: Option<::quinn::ClientConfig>,
}

pub(crate) trait ProxyDial: Send + Sync {
    fn tcp(&self, target: Destination) -> BoxFuture<'_, Result<Stream>>;
    fn udp(&self, target: Destination) -> BoxFuture<'_, Result<DatagramLink>>;
}

impl Upstream {
    pub(super) fn parse(address: &str) -> Result<Self> {
        if address == "system" {
            return Ok(Self::System);
        }
        Ok(Self::Network(Endpoint::parse(address)?))
    }
}

impl Endpoint {
    fn parse(address: &str) -> Result<Self> {
        let uri = Uri::from_str(address).context("invalid DNS address")?;
        let scheme = uri.scheme_str().context("DNS address requires a scheme")?;
        let authority = uri.authority().context("DNS address requires a host")?;
        ensure!(
            !authority.as_str().contains('@') && !address.contains('#'),
            "invalid DNS address"
        );
        let host = authority.host();
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        let host = match host.parse() {
            Ok(ip) => Host::Ip(ip),
            Err(_) => {
                domain_name(host).context("invalid DNS upstream host")?;
                Host::Domain(host.to_owned())
            }
        };
        ensure!(
            matches!(scheme, "https" | "h3") || (uri.path() == "/" && uri.query().is_none()),
            "DNS address does not accept a path or query"
        );
        let tls_name = || {
            let name = match &host {
                Host::Ip(ip) => ServerName::IpAddress((*ip).into()),
                Host::Domain(name) => ServerName::try_from(name.trim_end_matches('.').to_owned())
                    .context("invalid TLS server name for DNS")?,
            };
            Ok::<_, anyhow::Error>(name)
        };
        let (protocol, default_port) = match scheme {
            "udp" => (Wire::Udp, 53),
            "tcp" => (Wire::Tcp, 53),
            "tls" => (Wire::Dot(tls_name()?), 853),
            "https" | "h3" => {
                let (_, endpoint) = address.split_once("://").context("invalid DoH URL")?;
                ensure!(
                    endpoint
                        .strip_prefix(authority.as_str())
                        .is_some_and(|path| path.starts_with('/')),
                    "DoH URL requires an explicit query path"
                );
                let name = tls_name()?;
                if scheme == "https" {
                    (Wire::Doh(name, uri.clone()), 443)
                } else {
                    let mut parts = uri.clone().into_parts();
                    parts.scheme = Some(http::uri::Scheme::HTTPS);
                    let https = Uri::from_parts(parts)?;
                    (
                        Wire::Quic(Box::new(quic::Client::new(
                            name.to_str().into_owned(),
                            quic::Protocol::Doh3(https),
                        ))),
                        443,
                    )
                }
            }
            "quic" => (
                Wire::Quic(Box::new(quic::Client::new(
                    tls_name()?.to_str().into_owned(),
                    quic::Protocol::Doq,
                ))),
                853,
            ),
            _ => bail!("DNS address must use udp, tcp, tls, https, h3 or quic"),
        };
        let port = uri.port_u16().unwrap_or(default_port);
        ensure!(scheme != "quic" || port != 53, "DoQ cannot use UDP port 53");
        let suffix = if authority.host().starts_with('[') {
            authority
                .as_str()
                .split_once(']')
                .map_or("", |(_, suffix)| suffix)
        } else {
            authority
                .as_str()
                .strip_prefix(authority.host())
                .unwrap_or_default()
        };
        ensure!(
            (suffix.is_empty() || uri.port_u16().is_some()) && port != 0,
            "invalid DNS port"
        );
        Ok(Self {
            host,
            port,
            protocol,
            ecs: None,
            filter: None,
        })
    }

    pub(super) fn needs_udp(&self) -> bool {
        matches!(self.protocol, Wire::Udp | Wire::Quic(_))
    }

    pub(super) fn uses_quic(&self) -> bool {
        matches!(self.protocol, Wire::Quic(_))
    }

    pub(super) fn bootstrap(address: &str) -> Result<Self> {
        let endpoint = Self::parse(address)?;
        ensure!(
            matches!(endpoint.host, Host::Ip(_))
                && matches!(endpoint.protocol, Wire::Udp | Wire::Tcp),
            "bootstrap address must be a UDP or TCP IP endpoint"
        );
        Ok(endpoint)
    }

    pub(super) async fn lookup(
        &self,
        addresses: &[SocketAddr],
        name: Name,
        kind: RecordType,
        connectors: &Connectors,
        via: Option<&dyn ProxyDial>,
    ) -> Result<Answer> {
        if self.uses_quic() {
            return self.lookup_at(addresses, name, kind, connectors, via).await;
        }
        let mut last = None;
        for &address in addresses {
            match self
                .lookup_at(&[address], name.clone(), kind, connectors, via)
                .await
            {
                Ok(answer) => return Ok(answer),
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("DNS upstream has no usable address")))
    }

    async fn lookup_at(
        &self,
        addresses: &[SocketAddr],
        mut name: Name,
        kind: RecordType,
        connectors: &Connectors,
        via: Option<&dyn ProxyDial>,
    ) -> Result<Answer> {
        let mut ttl = u32::MAX;
        let mut visited = Vec::new();
        loop {
            let question = Query::query(name.clone(), kind);
            let (response, age) = self.exchange(addresses, question, connectors, via).await?;
            let mut followed = false;
            loop {
                let mut ips = Vec::new();
                let mut alias = None;
                for record in response
                    .answers
                    .iter()
                    .filter(|record| record.name == name && record.dns_class == DNSClass::IN)
                {
                    match &record.data {
                        RData::A(ip) if kind == RecordType::A => ips.push(IpAddr::V4(ip.0)),
                        RData::AAAA(ip) if kind == RecordType::AAAA => ips.push(IpAddr::V6(ip.0)),
                        RData::CNAME(target) => {
                            alias = Some((&target.0, record.ttl));
                            continue;
                        }
                        _ => continue,
                    }
                    ttl = ttl.min(record.ttl.saturating_sub(age));
                    if ips.len() == MAX_ADDRESSES {
                        break;
                    }
                }
                if !ips.is_empty() && response.metadata.response_code == ResponseCode::NoError {
                    return Ok(Answer {
                        addresses: ips.into(),
                        ttl,
                    });
                }
                let Some((target, lifetime)) = alias else {
                    break;
                };
                ensure!(
                    visited.len() < MAX_ALIASES && !visited.contains(target) && target != &name,
                    "DNS alias loop or chain too long"
                );
                visited.push(name);
                name = target.clone();
                ttl = ttl.min(lifetime.saturating_sub(age));
                followed = true;
            }
            let negative_ttl = response
                .authorities
                .iter()
                .filter_map(|record| match &record.data {
                    RData::SOA(soa)
                        if record.name.zone_of(&name) && record.dns_class == DNSClass::IN =>
                    {
                        Some(record.ttl.min(soa.minimum).saturating_sub(age))
                    }
                    _ => None,
                })
                .min();
            if response.metadata.response_code == ResponseCode::NXDomain
                || negative_ttl.is_some()
                || !followed
            {
                return Ok(Answer {
                    addresses: Arc::from([]),
                    ttl: ttl.min(negative_ttl.unwrap_or(0)),
                });
            }
            // A resolver may return the alias without the final address. Query the same upstream.
        }
    }

    async fn exchange(
        &self,
        addresses: &[SocketAddr],
        question: Query,
        connectors: &Connectors,
        via: Option<&dyn ProxyDial>,
    ) -> Result<(Message, u32)> {
        let mut request = Message::query();
        request.metadata.recursion_desired = true;
        request.queries.push(question);
        let mut edns = Edns::new();
        edns.set_max_payload(UDP_PAYLOAD);
        request.set_edns(edns);
        let (response, age) = self.query(addresses, request, connectors, via).await?;
        ensure!(!response.metadata.truncation, "truncated DNS response");
        ensure!(
            matches!(
                response.metadata.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            ),
            "DNS response {}",
            response.metadata.response_code
        );
        Ok((response, age))
    }

    pub(super) async fn query(
        &self,
        addresses: &[SocketAddr],
        mut request: Message,
        connectors: &Connectors,
        via: Option<&dyn ProxyDial>,
    ) -> Result<(Message, u32)> {
        use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
        if let Some(net) = self.ecs {
            let opt = request.edns.get_or_insert_with(Edns::new).options_mut();
            opt.remove(EdnsCode::Subnet);
            opt.insert(EdnsOption::Subnet(ClientSubnet::new(
                net.network(),
                net.prefix_len(),
                0,
            )));
        }
        let (mut response, age) = self.query_wire(addresses, request, connectors, via).await?;
        if let Some(filter) = &self.filter {
            filter.check(&response)?;
        }
        if let Some(edns) = &mut response.edns {
            edns.options_mut().remove(EdnsCode::Subnet);
        }
        Ok((response, age))
    }

    async fn query_wire(
        &self,
        addresses: &[SocketAddr],
        mut request: Message,
        connectors: &Connectors,
        via: Option<&dyn ProxyDial>,
    ) -> Result<(Message, u32)> {
        if let Wire::Quic(client) = &self.protocol {
            let (config, packet) = if client.is_doq() {
                (&connectors.doq, doq::packet(&mut request)?)
            } else {
                request.metadata.id = 0;
                (&connectors.doh3, request.to_vec()?)
            };
            let (response, age) = client
                .query(
                    addresses,
                    config.as_ref().expect("QUIC DNS connector configured"),
                    via,
                    packet,
                )
                .await?;
            validate_response(&request, &response)?;
            return Ok((response, age));
        }
        let mut last = None;
        for &address in addresses {
            match self
                .query_at(address, request.clone(), connectors, via)
                .await
            {
                Ok(response) => return Ok(response),
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("DNS upstream has no address")))
    }

    pub(super) async fn query_at(
        &self,
        address: SocketAddr,
        mut request: Message,
        connectors: &Connectors,
        via: Option<&dyn ProxyDial>,
    ) -> Result<(Message, u32)> {
        if matches!(self.protocol, Wire::Doh(..)) {
            request.metadata.id = 0;
        }
        let packet = request.to_vec()?;
        let mut age = 0;
        let endpoint = Destination {
            host: Host::Ip(address.ip()),
            port: address.port(),
        };
        let response = match &self.protocol {
            Wire::Udp => {
                let message = udp_query(&request, &packet, address, &endpoint, via).await?;
                if message.metadata.truncation {
                    let stream = tcp_stream(address, endpoint, via).await?;
                    tcp_query(stream, &packet).await?
                } else {
                    message
                }
            }
            Wire::Tcp => tcp_query(tcp_stream(address, endpoint, via).await?, &packet).await?,
            Wire::Dot(name) => {
                let stream = tcp_stream(address, endpoint, via).await?;
                let tls = connectors.dot.as_ref().expect("DoT connector configured");
                tcp_query(tls.connect(name.clone(), stream).await?, &packet).await?
            }
            Wire::Doh(name, uri) => {
                let stream = tcp_stream(address, endpoint, via).await?;
                let tls = connectors.doh.as_ref().expect("DoH connector configured");
                let stream = tls.connect(name.clone(), stream).await?;
                let use_h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                let (response, received_age) = doh::query(stream, use_h2, uri, packet).await?;
                age = received_age;
                response
            }
            Wire::Quic(_) => unreachable!("QUIC has its own query path"),
        };
        validate_response(&request, &response)?;
        Ok((response, age))
    }

    pub(super) fn system(address: SocketAddr) -> Self {
        Self {
            host: Host::Ip(address.ip()),
            port: address.port(),
            protocol: Wire::Udp,
            ecs: None,
            filter: None,
        }
    }
}

impl Connectors {
    pub(super) fn configure(&mut self, endpoint: &Endpoint) -> Result<()> {
        match endpoint.protocol {
            Wire::Dot(_) if self.dot.is_none() => self.dot = Some(tls(false)?),
            Wire::Doh(..) if self.doh.is_none() => self.doh = Some(tls(true)?),
            Wire::Quic(ref client) if client.is_doq() => {
                if self.doq.is_none() {
                    self.doq = Some(quic::client_config(b"doq", 0)?);
                }
            }
            Wire::Quic(_) if self.doh3.is_none() => {
                self.doh3 = Some(quic::client_config(b"h3", 8)?);
            }
            _ => {}
        }
        Ok(())
    }
}

pub(super) fn domain_name(domain: &str) -> Result<Name> {
    let mut name = Name::from_utf8(domain)?;
    ensure!(!name.is_root(), "DNS name is empty");
    name.set_fqdn(true);
    Ok(name.to_lowercase())
}

fn tls(http: bool) -> Result<TlsConnector> {
    let mut config: ClientConfig =
        crate::security::tls::client_config(None, None, std::path::Path::new("."))?;
    if http {
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    Ok(TlsConnector::from(Arc::new(config)))
}

fn validate_response(request: &Message, response: &Message) -> Result<()> {
    ensure!(
        matches_request(request, response) && !response.metadata.truncation,
        "invalid DNS response"
    );
    Ok(())
}

fn matches_request(request: &Message, response: &Message) -> bool {
    response.metadata.id == request.metadata.id
        && response.metadata.message_type == MessageType::Response
        && response.metadata.op_code == OpCode::Query
        && response.queries == request.queries
}

async fn tcp_stream(
    address: SocketAddr,
    target: Destination,
    via: Option<&dyn ProxyDial>,
) -> Result<Stream> {
    if let Some(outbound) = via {
        return outbound.tcp(target).await;
    }
    let socket = crate::network::outbound::tcp(address).await?;
    socket.set_nodelay(true)?;
    Ok(Box::new(socket))
}

async fn udp_query(
    request: &Message,
    packet: &[u8],
    address: SocketAddr,
    target: &Destination,
    via: Option<&dyn ProxyDial>,
) -> Result<Message> {
    if let Some(outbound) = via {
        let mut link = outbound.udp(target.clone()).await?;
        link.send(target, packet).await?;
        loop {
            if let Ok(message) = Message::from_vec(&link.receive().await?)
                && matches_request(request, &message)
            {
                return Ok(message);
            }
        }
    }
    let socket = connect_udp_address(address).await?;
    socket.send(packet).await?;
    let mut buffer = [0; UDP_PAYLOAD as usize];
    loop {
        let count = socket.recv(&mut buffer).await?;
        if let Ok(message) = Message::from_vec(&buffer[..count])
            && matches_request(request, &message)
        {
            return Ok(message);
        }
    }
}

async fn tcp_query(
    mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    packet: &[u8],
) -> Result<Message> {
    stream.write_u16(packet.len().try_into()?).await?;
    stream.write_all(packet).await?;
    stream.flush().await?;
    let mut response = vec![0; stream.read_u16().await? as usize];
    stream.read_exact(&mut response).await?;
    Ok(Message::from_vec(&response)?)
}
