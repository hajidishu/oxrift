use std::{collections::BTreeMap, net::IpAddr, path::Path};

use anyhow::{Context, Result, bail, ensure};
use proxy_config::{Outbound, Protocol, Routing, Security, Transport};
use uuid::Uuid;

use crate::{
    Stream,
    protocol::{Destination, address::Host, datagram::DatagramLink, quic, shadowsocks, vless},
    transport::Egress,
};

pub struct Router {
    routes: Option<Routing>,
    outbounds: BTreeMap<String, RouteOutbound>,
}

enum RouteOutbound {
    Direct,
    Reject,
    Vless(Box<VlessOutbound>),
    Shadowsocks(Box<shadowsocks::Client>),
    Quic(Box<quic::Client>),
}

struct VlessOutbound {
    server: String,
    port: u16,
    uuid: Uuid,
    transport: Egress,
    encryption: Option<vless::encryption::Client>,
}

impl VlessOutbound {
    async fn open(&self, target: &Destination, command: vless::Command) -> Result<Stream> {
        let stream = self.transport.connect(&self.server, self.port).await?;
        let mut stream = match &self.encryption {
            Some(client) => client.connect(stream).await?,
            None => stream,
        };
        vless::write_request(&mut *stream, self.uuid, target, command).await?;
        Ok(vless::response_stream(stream))
    }
}

impl Router {
    pub fn new(
        routes: Option<Routing>,
        outbounds: BTreeMap<String, Outbound>,
        base: &Path,
    ) -> Result<Self> {
        if let Some(settings) = &routes {
            settings.validate_outbounds(&outbounds)?;
        }
        let outbounds = outbounds
            .into_iter()
            .map(|(name, config)| {
                let outbound =
                    RouteOutbound::new(config, base).with_context(|| format!("outbound {name}"))?;
                Ok((name, outbound))
            })
            .collect::<Result<_>>()?;
        if let Some(settings) = &routes {
            for rule in &settings.rules {
                ensure!(
                    rule.selector
                        .network
                        .as_deref()
                        .is_none_or(|n| matches!(n, "tcp" | "udp")),
                    "invalid routing network"
                );
                for cidr in &rule.selector.ip_cidrs {
                    parse_cidr(cidr).with_context(|| format!("invalid CIDR {cidr}"))?;
                }
            }
        }
        Ok(Self { routes, outbounds })
    }

    pub fn direct() -> Self {
        Self {
            routes: None,
            outbounds: BTreeMap::new(),
        }
    }

    pub async fn connect(&self, inbound: &str, target: &Destination) -> Result<Stream> {
        match self.select(inbound, target, "tcp")? {
            RouteOutbound::Direct => connect_direct(target).await,
            RouteOutbound::Reject => bail!("rejected by routing"),
            RouteOutbound::Shadowsocks(client) => client.connect(target).await,
            RouteOutbound::Quic(client) => client.connect(target).await,
            RouteOutbound::Vless(outbound) => outbound.open(target, vless::Command::Tcp).await,
        }
    }

    pub async fn udp(&self, inbound: &str, target: &Destination) -> Result<DatagramLink> {
        match self.select(inbound, target, "udp")? {
            RouteOutbound::Direct => Ok(DatagramLink::Direct(target.connect_udp().await?)),
            RouteOutbound::Reject => bail!("rejected by routing"),
            RouteOutbound::Shadowsocks(client) => {
                Ok(DatagramLink::Shadowsocks(Box::new(client.udp().await?)))
            }
            RouteOutbound::Quic(client) => Ok(DatagramLink::Quic(Box::new(client.udp().await?))),
            RouteOutbound::Vless(outbound) => Ok(DatagramLink::Vless {
                stream: outbound.open(target, vless::Command::Udp).await?,
                input: Default::default(),
            }),
        }
    }

    pub fn validate_direct_udp(&self, inbound: &str, target: &Destination) -> Result<()> {
        ensure!(
            matches!(self.select(inbound, target, "udp")?, RouteOutbound::Direct),
            "UDP requires a direct outbound"
        );
        Ok(())
    }

    fn select(&self, inbound: &str, target: &Destination, network: &str) -> Result<&RouteOutbound> {
        let Some(settings) = &self.routes else {
            return Ok(&RouteOutbound::Direct);
        };
        let route = settings
            .rules
            .iter()
            .find(|rule| matches_selector(&rule.selector, inbound, target, network))
            .map_or(settings.default_outbound.as_str(), |rule| {
                rule.outbound.as_str()
            });
        self.outbounds.get(route).context("outbound missing")
    }
}

impl RouteOutbound {
    fn new(config: Outbound, base: &Path) -> Result<Self> {
        proxy_config::validate_layers(&config.transport, &config.security)?;
        ensure!(
            config.protocol == Protocol::Vless || config.encryption.is_none(),
            "encryption requires VLESS"
        );
        ensure!(
            config.protocol == Protocol::Hysteria2 || config.hysteria2.is_none(),
            "hysteria2 settings require the Hysteria2 protocol"
        );
        ensure!(
            config.protocol == Protocol::Tuic || config.tuic.is_none(),
            "tuic settings require the TUIC protocol"
        );
        match config.protocol {
            Protocol::Direct => Ok(Self::Direct),
            Protocol::Reject => Ok(Self::Reject),
            Protocol::Shadowsocks => {
                ensure!(
                    matches!(config.transport, Transport::Raw)
                        && matches!(config.security, Security::None),
                    "Shadowsocks uses its native transport and encryption"
                );
                let server = config.server.context("server is required")?;
                let port = config.port.context("port is required")?;
                let cipher = config.cipher.context("cipher is required")?;
                let password = config
                    .password
                    .context("password is required")?
                    .read(base)?;
                Ok(Self::Shadowsocks(Box::new(shadowsocks::Client::new(
                    &server, port, &cipher, password,
                )?)))
            }
            Protocol::Hysteria2 | Protocol::Tuic => {
                Ok(Self::Quic(Box::new(quic_outbound(config, base)?)))
            }
            Protocol::Vless => {
                ensure!(config.flow.is_none(), "VLESS Vision is not implemented");
                let server = config.server.context("server is required")?;
                let port = config
                    .port
                    .filter(|&port| port > 0)
                    .context("port is required")?;
                let uuid = config
                    .uuid
                    .context("uuid is required")?
                    .read(base)?
                    .parse()
                    .context("invalid outbound UUID")?;
                let transport = Egress::new(config.transport, &config.security, &server, base)?;
                let encryption = config
                    .encryption
                    .as_ref()
                    .map(|secret| {
                        let value = secret.read(base)?;
                        proxy_config::vless_encryption::EncryptionProfile::outbound(&value)?
                            .map(vless::encryption::Client::from_profile)
                            .transpose()
                    })
                    .transpose()?
                    .flatten();
                Ok(Self::Vless(Box::new(VlessOutbound {
                    server,
                    port,
                    uuid,
                    transport,
                    encryption,
                })))
            }
            _ => bail!("unsupported outbound protocol"),
        }
    }
}

fn quic_outbound(config: Outbound, base: &Path) -> Result<quic::Client> {
    quic::validate_transport(&config.transport)?;
    let server = config.server.context("server is required")?;
    let port = config
        .port
        .filter(|&port| port > 0)
        .context("port is required")?;
    let password = config
        .password
        .context("password is required")?
        .read(base)?;
    ensure!(!password.is_empty(), "password is empty");
    let (controller, credentials, obfs) = if config.protocol == Protocol::Hysteria2 {
        http::HeaderValue::from_str(&password).context("invalid Hysteria2 password")?;
        let settings = config.hysteria2.unwrap_or_default();
        let [send, receive] = settings.bandwidth.bytes_per_second()?;
        let obfs = quic::read_obfs(settings.obfs.as_ref(), base)?;
        (
            proxy_config::Congestion::Bbr,
            quic::Credentials::Hysteria2 {
                password,
                send,
                receive,
            },
            obfs,
        )
    } else {
        let settings = config.tuic.unwrap_or_default();
        let uuid = config
            .uuid
            .context("uuid is required")?
            .read(base)?
            .parse()
            .context("invalid TUIC UUID")?;
        (
            settings.congestion_control,
            quic::Credentials::Tuic {
                uuid,
                password,
                mode: settings.udp_relay_mode,
            },
            None,
        )
    };
    quic::Client::new(
        server,
        port,
        &config.security,
        base,
        controller,
        credentials,
        obfs,
    )
}

async fn connect_direct(target: &Destination) -> Result<Stream> {
    let stream = target.connect().await?;
    stream.set_nodelay(true)?;
    Ok(Box::new(stream))
}

fn matches_selector(
    selector: &proxy_config::Selector,
    inbound: &str,
    target: &Destination,
    network: &str,
) -> bool {
    if selector
        .network
        .as_deref()
        .is_some_and(|value| value != network)
        || (!selector.inbounds.is_empty() && !selector.inbounds.iter().any(|name| name == inbound))
    {
        return false;
    }
    match &target.host {
        Host::Domain(domain) => {
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            (selector.domains.is_empty()
                || selector
                    .domains
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(&domain)))
                && (selector.domain_suffixes.is_empty()
                    || selector.domain_suffixes.iter().any(|suffix| {
                        let suffix = suffix.to_ascii_lowercase();
                        domain == suffix
                            || domain
                                .strip_suffix(&suffix)
                                .is_some_and(|prefix| prefix.ends_with('.'))
                    }))
                && selector.ip_cidrs.is_empty()
        }
        Host::Ip(ip) => {
            selector.domains.is_empty()
                && selector.domain_suffixes.is_empty()
                && (selector.ip_cidrs.is_empty()
                    || selector.ip_cidrs.iter().any(|cidr| matches_cidr(*ip, cidr)))
        }
    }
}

fn parse_cidr(text: &str) -> Result<(IpAddr, u32)> {
    let (address, prefix) = text.split_once('/').context("missing CIDR prefix")?;
    let address: IpAddr = address.parse()?;
    let prefix = prefix.parse()?;
    ensure!(
        prefix <= if address.is_ipv4() { 32 } else { 128 },
        "CIDR prefix too long"
    );
    Ok((address, prefix))
}

fn matches_cidr(ip: IpAddr, text: &str) -> bool {
    match (ip, parse_cidr(text)) {
        (IpAddr::V4(ip), Ok((IpAddr::V4(network), prefix))) => {
            prefix == 0 || (u32::from(ip) ^ u32::from(network)) >> (32 - prefix) == 0
        }
        (IpAddr::V6(ip), Ok((IpAddr::V6(network), prefix))) => {
            prefix == 0 || (u128::from(ip) ^ u128::from(network)) >> (128 - prefix) == 0
        }
        _ => false,
    }
}
