mod capsules;
mod server;
mod stack;
mod transport;

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use super::ip_tunnel::{Datagrams, Session};
use anyhow::{Context, Result, ensure};
use base64::Engine;
use http::{
    HeaderMap, HeaderValue, Uri,
    uri::{Authority, PathAndQuery},
};
use proxy_config::{MasqueOutbound, Security, Transport};
use rustls::pki_types::ServerName;
use tokio::{
    sync::Mutex,
    time::{sleep, timeout},
};

use crate::{
    Stream,
    dns::NodeResolver,
    network::stack::Stack,
    protocol::{Destination, quic},
    security::tls::{self, Connector},
};

use self::{
    capsules::Capsule,
    stack::{MAX_FLOWS, MTU},
    transport::Wire,
};
pub use super::ip_tunnel::Forward;
pub use server::Server;

const DEFAULT_PATH: &str = "/.well-known/masque/ip/*/*/";
const ASSIGN_TIMEOUT: Duration = Duration::from_secs(5);

struct Carrier {
    http2: bool,
    http3: bool,
}

impl Carrier {
    fn inbound(security: &Security) -> Result<Self> {
        let Security::Tls { alpn, .. } = security else {
            anyhow::bail!("MASQUE requires TLS");
        };
        ensure!(
            alpn.iter().all(|name| matches!(name.as_str(), "h2" | "h3")),
            "MASQUE ALPN must be h2 or h3"
        );
        Ok(Self {
            http2: alpn.iter().any(|name| name == "h2"),
            http3: alpn.is_empty() || alpn.iter().any(|name| name == "h3"),
        })
    }
}

enum ClientCarrier {
    H2 {
        connector: Connector,
        name: ServerName<'static>,
    },
    H3 {
        config: quinn::ClientConfig,
        name: String,
    },
}

pub(crate) struct Client {
    server: String,
    port: u16,
    uri: Uri,
    headers: HeaderMap,
    carrier: ClientCarrier,
    remote_nameserver: Option<Vec<IpAddr>>,
    resolver: NodeResolver,
    session: Mutex<crate::network::source::Cache<Arc<Session>>>,
}

impl Client {
    pub(crate) fn new(
        server: String,
        port: u16,
        settings: MasqueOutbound,
        security: &Security,
        base: &Path,
        resolver: NodeResolver,
    ) -> Result<Self> {
        ensure!(!server.is_empty() && port != 0, "invalid MASQUE endpoint");
        let versions = Carrier::inbound(security)?;
        let authority = if let Some(host) = settings.host {
            host.parse::<Authority>()?
        } else {
            let origin = match security {
                Security::Tls {
                    server_name: Some(name),
                    ..
                } => name,
                _ => &server,
            };
            let host = if origin.parse::<Ipv6Addr>().is_ok() {
                format!("[{origin}]")
            } else {
                origin.clone()
            };
            if port == 443 {
                host.parse()?
            } else {
                format!("{host}:{port}").parse()?
            }
        };
        ensure!(
            !authority.as_str().contains('@'),
            "MASQUE authority must not contain user information"
        );
        let uri = Uri::builder()
            .scheme("https")
            .authority(authority)
            .path_and_query(path(settings.path)?)
            .build()?;
        let mut headers = HeaderMap::new();
        for (name, value) in settings.headers {
            let name: http::HeaderName = name.parse()?;
            ensure!(
                !matches!(
                    name.as_str(),
                    "host" | "capsule-protocol" | "content-length" | "connection"
                ),
                "reserved MASQUE request header {name}"
            );
            headers.append(name, value.parse()?);
        }
        match (settings.username, settings.password) {
            (Some(username), Some(password)) => {
                ensure!(
                    !headers.contains_key(http::header::AUTHORIZATION),
                    "MASQUE authentication configured twice"
                );
                headers.insert(
                    http::header::AUTHORIZATION,
                    authorization(&username, &password.read(base)?)?,
                );
            }
            (None, None) => {}
            _ => anyhow::bail!("MASQUE username and password must be configured together"),
        }
        if let Some(dns) = &settings.remote_nameserver {
            ensure!(
                dns.len() <= 8
                    && dns
                        .iter()
                        .all(|ip| !ip.is_unspecified() && !ip.is_multicast()),
                "MASQUE remote_nameserver accepts up to eight unicast addresses"
            );
        }
        let carrier = if versions.http3 {
            let (mut config, name) = quic::client_config(
                &tls::with_alpn(security, "h3"),
                &server,
                base,
                false,
                proxy_config::Congestion::Cubic,
            )?;
            config.transport_config(Arc::new(quic_transport(true)));
            ClientCarrier::H3 { config, name }
        } else {
            let security = tls::with_alpn(security, "h2");
            let (connector, name) = tls::connector(&security, &Transport::Raw, &server, base)?;
            ClientCarrier::H2 {
                connector: connector.context("MASQUE TLS connector is required")?,
                name: name.context("MASQUE TLS server name is required")?,
            }
        };
        Ok(Self {
            server,
            port,
            uri,
            headers,
            carrier,
            remote_nameserver: settings.remote_nameserver,
            resolver,
            session: Mutex::new(crate::network::source::Cache::new()),
        })
    }

    async fn tunnel(&self) -> Result<Arc<Session>> {
        let source = crate::network::source::current();
        let mut cached = self.session.lock().await;
        if let Some(session) = cached
            .get(&source)
            .filter(|session| !session.stack.closed.is_cancelled())
        {
            return Ok(session.clone());
        }
        let request = transport::request(self.uri.clone(), self.headers.clone())?;
        let mut wire = match &self.carrier {
            ClientCarrier::H2 { connector, name } => {
                let socket = self.resolver.tcp(&self.server, self.port).await?;
                socket.set_nodelay(true)?;
                let stream = connector.connect(name.clone(), socket).await?;
                transport::dial_h2(stream, request).await?
            }
            ClientCarrier::H3 { config, name } => {
                let remote = self.resolver.udp_address(&self.server, self.port).await?;
                let ip = if remote.is_ipv4() {
                    IpAddr::from(Ipv4Addr::UNSPECIFIED)
                } else {
                    IpAddr::from(Ipv6Addr::UNSPECIFIED)
                };
                let endpoint = quic::bind_client(SocketAddr::new(ip, 0), remote, None)?;
                let connection = endpoint.connect_with(config.clone(), remote, name)?.await?;
                transport::dial_h3(endpoint, connection, request).await?
            }
        };
        let assigned = timeout(ASSIGN_TIMEOUT, async {
            while let Some(frame) = wire.pipe.read.recv().await {
                if let Capsule::Assigned(addresses) = frame {
                    let mut usable = Vec::with_capacity(2);
                    for address in addresses {
                        if !address.is_multicast()
                            && !usable
                                .iter()
                                .any(|ip: &IpAddr| ip.is_ipv4() == address.is_ipv4())
                        {
                            usable.push(address);
                        }
                    }
                    if !usable.is_empty() {
                        return Ok::<_, anyhow::Error>(usable);
                    }
                }
            }
            anyhow::bail!("MASQUE server closed before assigning an IP address");
        })
        .await??;
        let stack = Stack::new(&assigned, false, MTU, MAX_FLOWS)?;
        start_client(&stack, wire);
        let session = Arc::new(Session {
            stack,
            assigned,
            allowed: Vec::new(),
        });
        cached.put(source, session.clone());
        Ok(session)
    }

    pub async fn connect(&self, target: &Destination) -> Result<Stream> {
        self.tunnel()
            .await?
            .connect(target, self.remote_nameserver.as_deref())
            .await
    }

    pub async fn udp(&self, target: &Destination) -> Result<Datagrams> {
        self.tunnel()
            .await?
            .datagrams(target, self.remote_nameserver.as_deref())
            .await
    }
}

fn start_client(stack: &Arc<Stack>, wire: Wire) {
    let network = Arc::downgrade(stack);
    let update = stack.update.clone();
    let stop = stack.closed.clone();
    tokio::spawn(async move {
        let Wire {
            mut pipe,
            mut tasks,
        } = wire;
        let mut wake = Duration::ZERO;
        loop {
            let input = tokio::select! {
                _ = stop.cancelled() => break,
                _ = update.notified() => None,
                _ = sleep(wake) => None,
                _ = tasks.join_next() => break,
                frame = pipe.read.recv() => match frame {
                    Some(Capsule::Packet(packet)) if packet.len() <= stack::MTU => Some(packet),
                    Some(_) => None,
                    None => break,
                },
            };
            let Some(stack) = network.upgrade() else {
                break;
            };
            let (packets, delay) = stack.pump(input);
            if stack::flush(&pipe.write, packets).is_err() {
                break;
            }
            wake = delay;
        }
        if let Some(stack) = network.upgrade() {
            stack.shutdown();
        }
    });
}

fn path(value: Option<String>) -> Result<PathAndQuery> {
    let value = value
        .unwrap_or_else(|| DEFAULT_PATH.to_owned())
        .replace("{target}", "*")
        .replace("{ipproto}", "*")
        .replace("{?target,ipproto}", "?target=*&ipproto=*");
    ensure!(
        value.starts_with('/') && !value.contains(['{', '}', '#']),
        "invalid MASQUE CONNECT-IP path"
    );
    Ok(value.parse()?)
}

fn authorization(username: &str, password: &str) -> Result<HeaderValue> {
    ensure!(
        !username.is_empty() && !username.contains(':') && !password.is_empty(),
        "invalid MASQUE Basic credentials"
    );
    let mut value: HeaderValue = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"))
    )
    .parse()?;
    value.set_sensitive(true);
    Ok(value)
}

fn quic_transport(client: bool) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport
        .initial_mtu(1350)
        .max_concurrent_bidi_streams(if client { 0u32 } else { 16 }.into())
        .max_concurrent_uni_streams(8u32.into())
        .datagram_receive_buffer_size(Some(256 * 1024))
        .datagram_send_buffer_size(256 * 1024);
    if client {
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
    }
    transport
}
