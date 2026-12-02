mod mkcp;
mod routing;

use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use proxy_config::vless_encryption::EncryptionProfile;
use proxy_config::{MultiplexInbound, Transport};
use proxy_core::users::UserSpec;
use reqwest::{Client, Method, Response, StatusCode, Url, header};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use uuid::Uuid;

use crate::{
    Node, NodeProtocol, NodeSecurity, Panel, PanelFuture, PemIdentity, RoutingPolicy, TrafficError,
    Update, UserList,
};

const MAX_BODY: usize = 16 * 1024 * 1024;
const INLINE_DECODE_LIMIT: usize = 256 * 1024;

pub struct V2Node {
    base: Url,
    token: String,
    client: Client,
}

impl V2Node {
    pub fn origin(&self) -> String {
        self.base.origin().ascii_serialization()
    }

    pub fn new(url: &str, token: String) -> Result<Self> {
        let base = Url::parse(url).context("invalid panel URL")?;
        let local = base.host_str().is_some_and(|host| {
            host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
        });
        ensure!(
            base.scheme() == "https" || local && base.scheme() == "http",
            "panel URL requires HTTPS"
        );
        ensure!(
            base.username().is_empty()
                && base.password().is_none()
                && base.query().is_none()
                && base.fragment().is_none(),
            "panel URL contains authentication or extra components"
        );
        ensure!(!token.is_empty(), "panel token is empty");
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self {
            base,
            token,
            client,
        })
    }

    fn request(&self, id: u64, method: Method, path: &str) -> Result<reqwest::RequestBuilder> {
        let id = id.to_string();
        Ok(self.client.request(method, self.base.join(path)?).query(&[
            ("token", self.token.as_str()),
            ("node_type", "v2node"),
            ("node_id", id.as_str()),
        ]))
    }

    async fn get<T: DeserializeOwned + Send + 'static>(
        &self,
        id: u64,
        path: &str,
        etag: Option<&str>,
        msgpack: bool,
    ) -> Result<Update<T>> {
        let mut request = self.request(id, Method::GET, path)?;
        if path == CONFIG {
            request = request.query(&[
                ("routing_format", "oxrift-v1"),
                ("dns_format", "oxrift-v1"),
                ("geodata_format", "oxrift-v2"),
                ("mkcp_format", "oxrift-v1"),
                ("tuic_format", "oxrift-v1"),
            ]);
        }
        if let Some(tag) = etag {
            request = request.header(header::IF_NONE_MATCH, tag);
        }
        if msgpack {
            request = request.header("X-Response-Format", "msgpack");
        }
        let response = request.send().await.map_err(reqwest::Error::without_url)?;
        if response.status() == StatusCode::NOT_MODIFIED {
            ensure!(etag.is_some(), "unexpected panel 304");
            return Ok(Update::Unchanged);
        }
        if path == CONFIG && response.status() == StatusCode::CONFLICT {
            bail!(
                "panel rejected the assigned routing policy for node {id} (HTTP 409); check the node's route assignment"
            );
        }
        ensure!(
            response.status().is_success(),
            "panel returned HTTP {}",
            response.status()
        );
        let etag = response
            .headers()
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok())
            .map(|tag| tag.trim_matches('"').to_owned());
        let is_msgpack = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.contains("msgpack"));
        let body = read_body(response).await?;
        let value = if body.len() > INLINE_DECODE_LIMIT {
            tokio::task::spawn_blocking(move || decode(&body, is_msgpack)).await??
        } else {
            decode(&body, is_msgpack)?
        };
        Ok(Update::Changed { value, etag })
    }

    async fn post<T: Serialize>(&self, id: u64, path: &str, value: &T) -> Result<(), TrafficError> {
        let request = self
            .request(id, Method::POST, path)
            .map_err(TrafficError::NotApplied)?
            .json(value)
            .build()
            .map_err(|error| TrafficError::NotApplied(error.without_url().into()))?;
        let response = self.client.execute(request).await.map_err(|error| {
            let connect = error.is_connect();
            let error = error.without_url().into();
            if connect {
                TrafficError::NotApplied(error)
            } else {
                TrafficError::Unconfirmed(error)
            }
        })?;
        if !response.status().is_success() {
            let status = response.status();
            let error = anyhow::anyhow!("panel report HTTP {status}");
            return Err(match status {
                StatusCode::BAD_REQUEST
                | StatusCode::UNAUTHORIZED
                | StatusCode::FORBIDDEN
                | StatusCode::NOT_FOUND
                | StatusCode::METHOD_NOT_ALLOWED => TrafficError::NotApplied(error),
                _ => TrafficError::Unconfirmed(error),
            });
        }
        let result = async {
            let response: Value = serde_json::from_slice(&read_body(response).await?)
                .context("invalid report acknowledgement")?;
            ensure!(
                response.get("data").and_then(Value::as_bool) == Some(true),
                "panel report was not acknowledged"
            );
            Ok(())
        }
        .await;
        result.map_err(TrafficError::Unconfirmed)
    }
}

fn decode<T: DeserializeOwned>(bytes: &[u8], is_msgpack: bool) -> Result<T> {
    if is_msgpack {
        return rmp_serde::from_slice(bytes).context("invalid panel MessagePack");
    }
    #[derive(Deserialize)]
    struct Status {
        status: Option<Value>,
    }
    // Skip large fields during the status check and deserialize them directly into T.
    let status: Status = serde_json::from_slice(bytes).context("invalid panel JSON")?;
    ensure!(
        status.status.as_ref().and_then(Value::as_str) != Some("fail"),
        "panel refused the node request"
    );
    serde_json::from_slice(bytes).context("invalid panel response shape")
}

const CONFIG: &str = "/api/v2/server/config";
const USERS: &str = "/api/v1/server/UniProxy/user";
const TRAFFIC: &str = "/api/v1/server/UniProxy/push";
const ONLINE: &str = "/api/v1/server/UniProxy/alive";

impl Panel for V2Node {
    fn node<'a>(&'a self, id: u64, etag: Option<&'a str>) -> PanelFuture<'a, Update<Node>> {
        Box::pin(async move {
            match self.get::<NodeResponse>(id, CONFIG, etag, false).await? {
                Update::Unchanged => Ok(Update::Unchanged),
                Update::Changed { value, etag } => Ok(Update::Changed {
                    value: value.decode()?,
                    etag,
                }),
            }
        })
    }

    fn users<'a>(&'a self, id: u64, etag: Option<&'a str>) -> PanelFuture<'a, Update<UserList>> {
        Box::pin(async move {
            match self.get::<UserResponse>(id, USERS, etag, true).await? {
                Update::Unchanged => Ok(Update::Unchanged),
                Update::Changed { value, etag } => {
                    let mut specs = Vec::with_capacity(value.users.len());
                    let mut password_overrides = HashMap::new();
                    for user in value.users {
                        let uuid: Uuid = user.uuid.parse().context("invalid panel user UUID")?;
                        let mut canonical = [0; 36];
                        if user.uuid.as_str() != uuid.hyphenated().encode_lower(&mut canonical) {
                            // Classic Shadowsocks subscriptions use the original UUID string as a password.
                            password_overrides.insert(uuid, user.uuid);
                        }
                        specs.push(UserSpec {
                            uid: user.id,
                            uuid,
                            flow: None,
                            speed_limit: user.speed_limit.unwrap_or(0),
                            device_limit: user.device_limit.unwrap_or(0),
                        });
                    }
                    Ok(Update::Changed {
                        value: UserList {
                            specs,
                            password_overrides,
                        },
                        etag,
                    })
                }
            }
        })
    }

    fn traffic<'a>(
        &'a self,
        id: u64,
        data: &'a BTreeMap<u64, [u64; 2]>,
    ) -> PanelFuture<'a, (), TrafficError> {
        Box::pin(async move { self.post(id, TRAFFIC, data).await })
    }

    fn online<'a>(&'a self, id: u64, data: &'a BTreeMap<u64, Vec<IpAddr>>) -> PanelFuture<'a, ()> {
        Box::pin(async move {
            let data: BTreeMap<_, Vec<_>> = data
                .iter()
                .map(|(uid, ips)| (uid, ips.iter().map(|ip| format!("{ip}_{id}")).collect()))
                .collect();
            self.post(id, ONLINE, &data)
                .await
                .map_err(|error| match error {
                    TrafficError::NotApplied(error) | TrafficError::Unconfirmed(error) => error,
                })
        })
    }
}

async fn read_body(mut response: Response) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        ensure!(
            data.len() + chunk.len() <= MAX_BODY,
            "panel response too large"
        );
        data.extend(chunk);
    }
    Ok(data)
}

#[derive(Deserialize)]
struct UserResponse {
    users: Vec<RemoteUser>,
}

#[derive(Deserialize)]
struct RemoteUser {
    id: u64,
    uuid: String,
    speed_limit: Option<u32>,
    device_limit: Option<usize>,
}

#[derive(Deserialize)]
struct NodeResponse {
    protocol: String,
    cipher: Option<String>,
    server_key: Option<String>,
    server_port: u16,
    listen_ip: Option<String>,
    network: Option<String>,
    #[serde(default)]
    network_settings: Value,
    tls: Option<u8>,
    #[serde(default)]
    tls_settings: Value,
    flow: Option<String>,
    up_mbps: Option<PanelBandwidth>,
    down_mbps: Option<PanelBandwidth>,
    ignore_client_bandwidth: Option<bool>,
    obfs: Option<String>,
    obfs_password: Option<String>,
    congestion_control: Option<String>,
    oxrift_tuic: Option<proxy_config::Congestion>,
    zero_rtt_handshake: Option<bool>,
    #[serde(default)]
    padding_scheme: Value,
    user_hint_is_mandatory: Option<bool>,
    mtu: Option<u16>,
    traffic_pattern: Option<String>,
    encryption: Option<String>,
    #[serde(default)]
    encryption_settings: Value,
    #[serde(default)]
    routes: Vec<Value>,
    #[serde(default, deserialize_with = "routing::deserialize")]
    oxrift_routing: Option<RoutingPolicy>,
    oxrift_multiplex: Option<MultiplexInbound>,
    base_config: BaseConfig,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PanelBandwidth {
    Number(f64),
    Text(String),
}

impl PanelBandwidth {
    fn value(self) -> Result<f64> {
        match self {
            Self::Number(value) => Ok(value),
            Self::Text(value) if value.is_empty() => Ok(0.0),
            Self::Text(value) => value.parse().context("invalid panel bandwidth"),
        }
    }
}

#[derive(Deserialize)]
struct BaseConfig {
    pull_interval: u64,
    push_interval: u64,
    #[serde(default)]
    node_report_min_traffic: u64,
}

#[derive(Deserialize)]
struct EncryptionSettings {
    mode: Option<String>,
    rtt: Option<String>,
    ticket: Option<String>,
    server_padding: Option<String>,
    private_key: Option<String>,
}

fn vless_decryption(scheme: Option<&str>, settings: Value) -> Result<Option<EncryptionProfile>> {
    match scheme.unwrap_or("none") {
        "" | "none" => return Ok(None),
        "mlkem768x25519plus" => {}
        _ => bail!("unsupported managed VLESS Encryption scheme"),
    }
    let settings: EncryptionSettings = serde_json::from_value(settings)
        .map_err(|_| anyhow::anyhow!("invalid managed VLESS encryption_settings"))?;
    let mode = settings.mode.as_deref().unwrap_or("native");
    let duration = match settings.rtt.as_deref() {
        Some("1rtt") => "0s",
        Some("0rtt") => settings.ticket.as_deref().unwrap_or("600s"),
        None => settings.ticket.as_deref().unwrap_or("0s"),
        _ => bail!("invalid managed VLESS Encryption RTT mode"),
    };
    let private_key = settings
        .private_key
        .context("missing managed VLESS Encryption private key")?;
    ensure!(
        !private_key.is_empty(),
        "empty managed VLESS Encryption private key"
    );
    let prefix = format!("mlkem768x25519plus.{mode}.{duration}");
    let specification = match settings
        .server_padding
        .as_deref()
        .filter(|padding| !padding.is_empty())
    {
        Some(padding) => format!("{prefix}.{padding}.{private_key}"),
        None => format!("{prefix}.{private_key}"),
    };
    EncryptionProfile::inbound(&specification)
        .context("invalid managed VLESS Encryption configuration")
}

fn decode_anytls_padding(value: Value) -> Result<Option<String>> {
    let text = match value {
        Value::Null => return Ok(None),
        Value::String(text) => text,
        Value::Array(_) => serde_json::from_value::<Vec<String>>(value)
            .context("invalid managed AnyTLS padding_scheme")?
            .join("\n"),
        _ => bail!("invalid managed AnyTLS padding_scheme"),
    };
    Ok((!text.is_empty()).then_some(text))
}

impl NodeResponse {
    fn decode(self) -> Result<Node> {
        ensure!(
            self.protocol == "tuic" || self.oxrift_tuic.is_none(),
            "oxrift_tuic requires TUIC"
        );
        let protocol = match self.protocol.as_str() {
            "trojan" => NodeProtocol::Trojan,
            "vmess" => NodeProtocol::Vmess,
            "mieru" => {
                let network = match self.network.as_deref() {
                    None | Some("tcp") => proxy_config::MieruNetwork::Tcp,
                    Some("udp") => proxy_config::MieruNetwork::Udp,
                    _ => bail!("invalid managed Mieru network"),
                };
                ensure!(
                    self.tls.unwrap_or(0) == 0,
                    "managed Mieru uses native encryption"
                );
                ensure!(
                    self.traffic_pattern.as_deref().is_none_or(str::is_empty),
                    "managed Mieru traffic_pattern is unsupported"
                );
                ensure!(
                    self.network_settings.get("server_port_range").is_none(),
                    "managed Mieru requires one listener port"
                );
                NodeProtocol::Mieru(proxy_config::MieruInbound {
                    network,
                    mtu: self.mtu,
                    require_user_hint: self.user_hint_is_mandatory.unwrap_or(false),
                })
            }
            "vless" => NodeProtocol::Vless {
                decryption: vless_decryption(self.encryption.as_deref(), self.encryption_settings)?,
                flow: match self.flow.as_deref() {
                    None | Some("") => None,
                    Some("xtls-rprx-vision") => Some(proxy_config::VlessFlow::Vision),
                    Some(_) => bail!("unknown managed VLESS flow"),
                },
            },
            "hysteria2" => {
                let [send, receive] = proxy_config::Bandwidth {
                    up_mbps: self.up_mbps.map_or(Ok(0.0), PanelBandwidth::value)?,
                    down_mbps: self.down_mbps.map_or(Ok(0.0), PanelBandwidth::value)?,
                }
                .bytes_per_second()?;
                let obfs = match self.obfs.as_deref() {
                    None | Some("" | "none") => None,
                    Some("salamander") => Some(
                        self.obfs_password
                            .filter(|value| !value.is_empty())
                            .context("missing Salamander password")?,
                    ),
                    Some(_) => bail!("unsupported managed Hysteria2 obfuscation"),
                };
                NodeProtocol::Hysteria2 {
                    send,
                    receive,
                    ignore_client_bandwidth: self
                        .ignore_client_bandwidth
                        .unwrap_or(send == 0 && receive == 0),
                    obfs,
                }
            }
            "tuic" => {
                let congestion_control = match self.congestion_control.as_deref() {
                    None | Some("" | "cubic") => proxy_config::Congestion::Cubic,
                    Some("bbr") => proxy_config::Congestion::Bbr,
                    Some("new_reno" | "reno" | "newreno") => proxy_config::Congestion::NewReno,
                    Some(_) => bail!("unsupported managed TUIC congestion control"),
                };
                let congestion_control = match self.oxrift_tuic {
                    Some(brutal @ proxy_config::Congestion::Brutal { .. }) => brutal,
                    Some(_) => bail!("oxrift_tuic requires a brutal_mbps object"),
                    None => congestion_control,
                };
                NodeProtocol::Tuic(proxy_config::TuicInbound {
                    congestion_control,
                    zero_rtt_handshake: self.zero_rtt_handshake.unwrap_or_default(),
                })
            }
            "anytls" => NodeProtocol::Anytls {
                padding_scheme: decode_anytls_padding(self.padding_scheme)?,
            },
            "shadowsocks" => {
                let cipher = self.cipher.context("missing Shadowsocks cipher")?;
                match cipher.as_str() {
                    "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm" => {
                        NodeProtocol::Shadowsocks2022 {
                            cipher,
                            server_key: self
                                .server_key
                                .context("missing Shadowsocks server key")?,
                        }
                    }
                    "aes-128-gcm" | "aes-256-gcm" | "chacha20-ietf-poly1305" => {
                        NodeProtocol::ShadowsocksAead { cipher }
                    }
                    _ => bail!("unsupported managed Shadowsocks cipher"),
                }
            }
            _ => bail!("unsupported managed node protocol"),
        };
        ensure!(
            self.protocol == "vless" || self.flow.as_deref().is_none_or(str::is_empty),
            "flow requires VLESS"
        );
        ensure!(
            self.routes.is_empty(),
            "panel returned legacy Xray routes; assign an Oxrift routing policy"
        );
        ensure!(self.server_port > 0, "managed listener port is zero");
        ensure!(
            self.base_config.pull_interval > 0 && self.base_config.push_interval > 0,
            "panel interval is zero"
        );
        let path = || {
            self.network_settings
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or("/")
                .to_owned()
        };
        ensure!(
            self.protocol != "trojan" || self.tls.unwrap_or(0) != 0,
            "managed Trojan requires TLS"
        );
        let quic = matches!(
            protocol,
            NodeProtocol::Hysteria2 { .. } | NodeProtocol::Tuic(_)
        );
        let transport = match self
            .network
            .as_deref()
            .unwrap_or(if quic { "udp" } else { "tcp" })
        {
            "udp" if matches!(protocol, NodeProtocol::Mieru(_)) => Transport::Raw,
            "udp" | "quic" if quic => Transport::Raw,
            "quic" => Transport::Quic,
            "tcp" | "raw" | "" => Transport::Raw,
            "kcp" | "mkcp" => Transport::Mkcp(mkcp::decode(&self.network_settings)?),
            "ws" | "websocket" => Transport::Ws {
                path: path(),
                host: None,
            },
            "xhttp" => Transport::Xhttp(decode_xhttp(
                &self.network_settings,
                &self.tls_settings,
                self.tls.unwrap_or(0),
            )?),
            "httpupgrade" => {
                let path = path();
                let settings = proxy_config::HttpUpgrade {
                    path: path
                        .split_once('?')
                        .map_or(path.as_str(), |(path, _)| path)
                        .into(),
                    host: self
                        .network_settings
                        .get("host")
                        .and_then(Value::as_str)
                        .filter(|host| !host.is_empty())
                        .map(str::to_owned),
                    ..Default::default()
                };
                settings.validate()?;
                Transport::HttpUpgrade(settings)
            }
            "h2" | "http" => Transport::H2 {
                path: path(),
                hosts: Vec::new(),
            },
            "grpc" => {
                let service_name = self
                    .network_settings
                    .get("serviceName")
                    .or_else(|| self.network_settings.get("service_name"))
                    .and_then(Value::as_str)
                    .filter(|name| !name.is_empty())
                    .context("managed gRPC service name is missing")?;
                Transport::Grpc {
                    service_name: service_name.to_owned(),
                    authority: None,
                }
            }
            other => bail!("unsupported managed transport {other}"),
        };
        let security = match self.tls.unwrap_or(0) {
            0 => NodeSecurity::None,
            1 => {
                let certificate = self
                    .tls_settings
                    .get("tls_cert")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .context("managed TLS certificate PEM is missing")?;
                let private_key = self
                    .tls_settings
                    .get("tls_key")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .context("managed TLS private key PEM is missing")?;
                NodeSecurity::Tls(PemIdentity {
                    certificate: certificate.to_owned(),
                    private_key: private_key.to_owned(),
                })
            }
            2 => decode_reality(&self.tls_settings)?,
            _ => bail!("invalid managed security type"),
        };
        ensure!(
            !quic
                || matches!(transport, Transport::Raw) && matches!(security, NodeSecurity::Tls(_)),
            "managed QUIC protocols require native transport and TLS"
        );
        ensure!(
            !matches!(transport, Transport::Quic) || matches!(security, NodeSecurity::Tls(_)),
            "managed QUIC transport requires TLS"
        );
        if matches!(transport, Transport::Mkcp(_)) {
            ensure!(
                matches!(
                    protocol,
                    NodeProtocol::Vless { .. } | NodeProtocol::Vmess | NodeProtocol::Trojan
                ),
                "managed mKCP requires VLESS, VMess or Trojan"
            );
            ensure!(
                !matches!(security, NodeSecurity::Reality { .. }),
                "managed mKCP supports plain UDP or TLS"
            );
        }
        ensure!(
            !matches!(protocol, NodeProtocol::Anytls { .. })
                || matches!(transport, Transport::Raw) && matches!(security, NodeSecurity::Tls(_)),
            "managed AnyTLS requires its native TCP transport and TLS"
        );
        ensure!(
            !transport.is_xhttp_h3() || matches!(security, NodeSecurity::Tls(_)),
            "managed XHTTP HTTP/3 requires TLS"
        );
        ensure!(
            !matches!(&transport, Transport::Xhttp(settings) if settings.http_version != proxy_config::HttpVersion::H2)
                || !matches!(security, NodeSecurity::Reality { .. }),
            "managed XHTTP REALITY requires HTTP/2"
        );
        ensure!(
            !matches!(transport, Transport::HttpUpgrade(_))
                || !matches!(security, NodeSecurity::Reality { .. }),
            "managed HTTPUpgrade supports plain TCP or TLS"
        );
        ensure!(
            !matches!(transport, Transport::H2 { .. }) || matches!(security, NodeSecurity::Tls(_)),
            "managed HTTP/2 requires TLS"
        );
        ensure!(
            !matches!(
                protocol,
                NodeProtocol::Shadowsocks2022 { .. } | NodeProtocol::ShadowsocksAead { .. }
            ) || matches!(transport, Transport::Raw) && matches!(security, NodeSecurity::None),
            "Shadowsocks uses its native transport and encryption"
        );
        if let Some(settings) = &self.oxrift_multiplex {
            ensure!(
                matches!(protocol, NodeProtocol::Vless { .. } | NodeProtocol::Vmess),
                "oxrift_multiplex requires VLESS or VMess"
            );
            settings.stream_limit().context("oxrift_multiplex")?;
        }
        Ok(Node {
            listen: SocketAddr::new(
                self.listen_ip
                    .as_deref()
                    .filter(|ip| !ip.is_empty())
                    .map::<Result<IpAddr>, _>(|ip| ip.parse().context("invalid panel listen_ip"))
                    .transpose()?
                    .unwrap_or_else(|| Ipv4Addr::UNSPECIFIED.into()),
                self.server_port,
            ),
            transport,
            security,
            protocol,
            multiplex: self.oxrift_multiplex,
            routing: self.oxrift_routing,
            pull_interval: Duration::from_secs(self.base_config.pull_interval),
            push_interval: Duration::from_secs(self.base_config.push_interval),
            report_min_bytes: self
                .base_config
                .node_report_min_traffic
                .saturating_mul(1000),
        })
    }
}

fn decode_xhttp(network: &Value, tls: &Value, security: u8) -> Result<proxy_config::Xhttp> {
    use proxy_config::{HttpVersion, Xhttp, XhttpMode};

    let mut result = Xhttp {
        path: network
            .get("path")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .unwrap_or("/")
            .to_owned(),
        host: network
            .get("host")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        mode: match network
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("auto")
        {
            "" | "auto" => XhttpMode::Auto,
            "packet-up" => XhttpMode::PacketUp,
            "stream-up" => XhttpMode::StreamUp,
            "stream-one" => XhttpMode::StreamOne,
            _ => bail!("invalid managed XHTTP mode"),
        },
        http_version: match network.get("http_version").and_then(Value::as_str) {
            Some("h1") => HttpVersion::H1,
            Some("h2") => HttpVersion::H2,
            Some("h3") => HttpVersion::H3,
            Some(_) => bail!("invalid managed XHTTP HTTP version"),
            None if security == 0 => HttpVersion::H1,
            None => match tls.get("alpn").and_then(Value::as_array).map(Vec::as_slice) {
                Some([alpn]) if alpn.as_str() == Some("h3") => HttpVersion::H3,
                Some([alpn]) if alpn.as_str() == Some("http/1.1") => HttpVersion::H1,
                _ => HttpVersion::H2,
            },
        },
        ..Xhttp::default()
    };
    if let Some(extra) = network.get("extra").and_then(Value::as_object) {
        ensure!(
            extra.get("xPaddingObfsMode").and_then(Value::as_bool) != Some(true),
            "managed XHTTP custom padding placement is unsupported"
        );
        for (field, default) in [
            ("sessionPlacement", "path"),
            ("seqPlacement", "path"),
            ("uplinkDataPlacement", "body"),
            ("uplinkHTTPMethod", "POST"),
        ] {
            ensure!(
                extra
                    .get(field)
                    .and_then(Value::as_str)
                    .is_none_or(|value| value.is_empty() || value == default),
                "unsupported managed XHTTP {field}"
            );
        }
        if let Some(padding) = extra.get("xPaddingBytes") {
            let number = |text: &str| text.parse::<u16>().context("invalid managed XHTTP padding");
            result.padding_bytes = if let Some(text) = padding.as_str() {
                let (min, max) = text.split_once('-').unwrap_or((text, text));
                [number(min)?, number(max)?]
            } else {
                let size = padding
                    .as_u64()
                    .and_then(|num| u16::try_from(num).ok())
                    .context("invalid managed XHTTP padding")?;
                [size, size]
            };
        }
        if let Some(size) = extra.get("scMaxEachPostBytes") {
            let max = if let Some(value) = size.as_str() {
                value
                    .rsplit('-')
                    .next()
                    .and_then(|value| value.parse::<usize>().ok())
            } else {
                size.as_u64().and_then(|value| usize::try_from(value).ok())
            };
            result.max_post_bytes = max.context("invalid managed XHTTP POST size")?;
        }
    }
    result.validate()?;
    Ok(result)
}

fn decode_reality(settings: &Value) -> Result<NodeSecurity> {
    let text = |name: &str| settings.get(name).and_then(Value::as_str);
    let list = |plural: &str, singular: &str| -> Result<Vec<String>> {
        match settings.get(plural) {
            Some(values) if !values.is_null() => {
                serde_json::from_value(values.clone()).context("invalid managed REALITY list")
            }
            _ => Ok(text(singular).map(str::to_owned).into_iter().collect()),
        }
    };
    let mut target = text("target")
        .or_else(|| text("dest"))
        .filter(|name| !name.is_empty())
        .context("missing managed REALITY target")?
        .to_owned();
    if !target.contains(':') {
        let port = settings
            .get("server_port")
            .and_then(|value| value.as_u64().or_else(|| value.as_str()?.parse().ok()))
            .unwrap_or(443);
        target = format!("{target}:{port}");
    }
    Ok(NodeSecurity::Reality {
        target,
        server_names: list("server_names", "server_name")?,
        private_key: text("private_key")
            .context("missing managed REALITY private key")?
            .to_owned(),
        short_ids: list("short_ids", "short_id")?,
    })
}
