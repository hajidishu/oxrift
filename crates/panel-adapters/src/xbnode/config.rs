use anyhow::{Context, Result, bail, ensure};
use proxy_config::{
    MultiplexInbound, MultiplexProtocol, PanelCertificateFiles, vless_encryption::EncryptionProfile,
};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    Node, NodeSecurity, PemIdentity, TlsIdentity,
    node::{BaseConfig, NodeOptions, NodeSettings},
};

const KNOWN_FIELDS: &[&str] = &[
    "protocol",
    "listen_ip",
    "server_port",
    "network",
    "networkSettings",
    "network_settings",
    "base_config",
    "cipher",
    "server_key",
    "plugin",
    "plugin_opts",
    "tls",
    "tls_settings",
    "flow",
    "decryption",
    "multiplex",
    "host",
    "server_name",
    "version",
    "up_mbps",
    "down_mbps",
    "obfs",
    "obfs-password",
    "obfs_password",
    "congestion_control",
    "quic_congestion_control",
    "zero_rtt_handshake",
    "ignore_client_bandwidth",
    "padding_scheme",
    "transport",
    "traffic_pattern",
    "accept_proxy_protocol",
    "acceptProxyProtocol",
    "routes",
    "custom_outbounds",
    "custom_routes",
    "custom_route_rules",
    "cert_config",
    "oxrift_routing",
    "auth_timeout",
    "heartbeat",
    "node_id",
    "user_hint_is_mandatory",
    "mtu",
    "auto_tls",
    "domain",
    "kernel_type",
    "kernel_log_level",
];

/// Reject unknown or unsupported node configuration fields instead of silently
/// ignoring them. Advanced Oxrift routing/DNS/Geo policy cannot be supplied by
/// Xboard, so legacy Xboard fields and future unknown fields must fail loudly.
pub(super) fn validate_node_fields(value: &Value) -> Result<()> {
    let object = value
        .as_object()
        .context("Xboard node configuration must be an object")?;
    for key in object.keys() {
        ensure!(
            KNOWN_FIELDS.contains(&key.as_str()),
            "unsupported Xboard node config field {key:?}"
        );
    }
    let reject = |field: &str, message: &str| -> Result<()> {
        match object.get(field) {
            None | Some(Value::Null) => Ok(()),
            Some(Value::Bool(false)) => Ok(()),
            Some(Value::String(text)) if text.is_empty() => Ok(()),
            Some(_) => bail!("{message}"),
        }
    };
    reject(
        "auto_tls",
        "Xboard auto_tls is not supported; configure cert_config instead",
    )?;
    reject(
        "domain",
        "Xboard deprecated domain field is not supported; configure cert_config instead",
    )?;
    if let Some(plugin_opts) = object.get("plugin_opts") {
        ensure!(
            plugin_opts.is_null()
                || plugin_opts.as_str().is_some_and(str::is_empty)
                || plugin_opts.as_array().is_some_and(Vec::is_empty)
                || plugin_opts.as_object().is_some_and(|map| map.is_empty()),
            "Xboard Shadowsocks plugin options are not supported"
        );
    }
    if object
        .get("kernel_type")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty())
    {
        bail!("Xboard kernel_type is not supported by Oxrift");
    }
    if object
        .get("kernel_log_level")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty())
    {
        bail!("Xboard kernel_log_level is not supported by Oxrift");
    }
    if let Some(cert) = object.get("cert_config").and_then(Value::as_object) {
        let mode = cert
            .get("cert_mode")
            .and_then(Value::as_str)
            .or_else(|| cert.get("mode").and_then(Value::as_str))
            .unwrap_or("none");
        if matches!(mode, "http" | "dns") {
            ensure!(
                cert.get("http_port")
                    .is_none_or(|port| port.is_null() || port.as_u64() == Some(0)),
                "Xboard per-node cert_config.http_port is not supported; configure acme.http_01 globally"
            );
        }
        if matches!(mode, "file" | "none") {
            let nonempty = |value: Option<&Value>| {
                value.is_some_and(|value| value.as_str().is_some_and(|text| !text.is_empty()))
            };
            ensure!(
                !nonempty(cert.get("cert_file")) && !nonempty(cert.get("key_file")),
                "Xboard cert_config file paths are not read for security; configure local tls_certificates instead"
            );
        }
    }
    if let Some(multiplex) = object.get("multiplex").and_then(Value::as_object) {
        const KNOWN_MULTIPLEX_FIELDS: &[&str] = &[
            "enabled",
            "protocol",
            "padding",
            "max_streams",
            "min_streams",
            "max_connections",
            "brutal",
        ];
        for key in multiplex.keys() {
            ensure!(
                KNOWN_MULTIPLEX_FIELDS.contains(&key.as_str()),
                "unsupported Xboard multiplex field {key:?}"
            );
        }
        ensure!(
            multiplex
                .get("max_connections")
                .is_none_or(Value::is_null),
            "Xboard multiplex.max_connections is not supported"
        );
        if let Some(brutal) = multiplex.get("brutal").and_then(Value::as_object) {
            const KNOWN_BRUTAL_FIELDS: &[&str] = &["enabled", "up_mbps", "down_mbps"];
            for key in brutal.keys() {
                ensure!(
                    KNOWN_BRUTAL_FIELDS.contains(&key.as_str()),
                    "unsupported Xboard multiplex.brutal field {key:?}"
                );
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
pub(super) struct NodeResponse {
    #[serde(flatten)]
    settings: NodeSettings,
    version: Option<u8>,
    transport: Option<String>,
    decryption: Option<String>,
    plugin: Option<String>,
    host: Option<String>,
    server_name: Option<String>,
    cert_config: Option<Certificate>,
    multiplex: Option<Multiplex>,
    #[serde(default)]
    accept_proxy_protocol: bool,
    #[serde(default)]
    routes: Value,
    #[serde(default)]
    custom_outbounds: Value,
    #[serde(default)]
    custom_routes: Value,
    #[serde(default)]
    custom_route_rules: Value,
    #[serde(default, deserialize_with = "crate::routing::deserialize")]
    oxrift_routing: Option<crate::RoutingPolicy>,
    base_config: BaseConfig,
}

#[derive(Deserialize)]
struct Certificate {
    cert_mode: Option<String>,
    mode: Option<String>,
    domain: Option<String>,
    dns_provider: Option<String>,
    #[serde(default)]
    dns_env: Value,
    email: Option<String>,
    cert_content: Option<String>,
    key_content: Option<String>,
}

impl Certificate {
    fn mode(&self) -> &str {
        self.cert_mode
            .as_deref()
            .or(self.mode.as_deref())
            .unwrap_or("none")
    }
}

#[derive(Deserialize)]
struct Multiplex {
    #[serde(default)]
    enabled: bool,
    protocol: Option<String>,
    #[serde(default)]
    padding: bool,
    max_streams: Option<usize>,
    min_streams: Option<usize>,
    #[serde(default)]
    #[allow(dead_code)]
    max_connections: Option<Value>,
    brutal: Option<Brutal>,
}

#[derive(Deserialize)]
struct Brutal {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    #[allow(dead_code)]
    up_mbps: Option<Value>,
    #[serde(default)]
    #[allow(dead_code)]
    down_mbps: Option<Value>,
}

impl NodeResponse {
    pub(super) async fn decode(
        mut self,
        local: Option<&PanelCertificateFiles>,
        strict_node: bool,
    ) -> Result<Node> {
        for (name, rules) in [
            ("routes", &self.routes),
            ("custom_routes", &self.custom_routes),
            ("custom_route_rules", &self.custom_route_rules),
            ("custom_outbounds", &self.custom_outbounds),
        ] {
            ensure!(
                rules.is_null()
                    || rules.as_array().is_some_and(Vec::is_empty)
                    || rules.as_object().is_some_and(|map| map.is_empty()),
                "Xboard {name} is not supported; use oxrift_routing"
            );
        }
        ensure!(
            !self.accept_proxy_protocol
                && self
                    .settings
                    .network_settings
                    .get("acceptProxyProtocol")
                    .and_then(Value::as_bool)
                    != Some(true)
                && self
                    .settings
                    .network_settings
                    .get("accept_proxy_protocol")
                    .and_then(Value::as_bool)
                    != Some(true),
            "Xboard PROXY protocol is not supported"
        );
        ensure!(
            self.plugin
                .as_deref()
                .is_none_or(|name| matches!(name, "" | "none")),
            "Xboard Shadowsocks plugins are not supported"
        );
        match self.settings.protocol.as_str() {
            "hysteria" | "hysteria2" => {
                ensure!(
                    self.version == Some(2)
                        || self.settings.protocol == "hysteria2" && self.version.is_none(),
                    "Xboard Hysteria requires version 2"
                );
                self.settings.protocol = "hysteria2".into();
                self.settings.tls = Some(1);
            }
            "tuic" => {
                ensure!(
                    self.version.is_none_or(|v| v == 5),
                    "Xboard TUIC requires version 5"
                );
                self.settings.tls = Some(1);
            }
            "anytls" => self.settings.tls = Some(1),
            "trojan"
                if self.settings.tls.unwrap_or(0) == 0
                    && (local.is_some()
                        || self
                            .cert_config
                            .as_ref()
                            .is_some_and(|config| config.mode() != "none")) =>
            {
                self.settings.tls = Some(1);
            }
            "mieru" => {
                self.settings.network = self
                    .transport
                    .take()
                    .map(|network| network.to_ascii_lowercase());
            }
            _ => {}
        }
        ensure!(
            self.settings
                .tls_settings
                .pointer("/ech/enabled")
                .and_then(Value::as_bool)
                != Some(true),
            "Xboard ECH is not supported"
        );
        ensure!(
            self.settings.tls_settings.get("ech") != Some(&Value::Bool(true)),
            "Xboard ECH is not supported"
        );
        ensure!(
            !matches!(self.settings.network.as_deref(), Some("tcp" | "raw"))
                || self
                    .settings
                    .network_settings
                    .pointer("/header/type")
                    .and_then(Value::as_str)
                    .is_none_or(|header| matches!(header, "" | "none")),
            "Xboard TCP header obfuscation is not supported"
        );
        if self.settings.network.as_deref() == Some("splithttp") {
            self.settings.network = Some("xhttp".into());
        }
        if matches!(self.settings.protocol.as_str(), "vless" | "trojan")
            && self.settings.tls == Some(2)
        {
            self.normalize_reality()?;
        }
        let security = if self.settings.tls == Some(1) {
            Some(NodeSecurity::Tls(self.certificate(local).await?))
        } else {
            None
        };
        let decryption = match self.decryption.as_deref() {
            None | Some("" | "none") => None,
            Some(profile) if self.settings.protocol == "vless" => {
                EncryptionProfile::inbound(profile).context("invalid Xboard VLESS decryption")?
            }
            Some(_) => bail!("Xboard decryption requires VLESS"),
        };
        let multiplex = self
            .multiplex
            .filter(|settings| settings.enabled)
            .map(|settings| settings.decode(strict_node))
            .transpose()?;
        let mut base = self.base_config;
        if strict_node {
            if base.pull_interval == 0 {
                base.pull_interval = 60;
            }
            if base.push_interval == 0 {
                base.push_interval = 60;
            }
        }
        self.settings.decode(NodeOptions {
            base,
            decryption,
            multiplex,
            routing: self.oxrift_routing,
            tuic: None,
            security,
        })
    }

    fn normalize_reality(&mut self) -> Result<()> {
        let settings = self
            .settings
            .tls_settings
            .as_object_mut()
            .context("Xboard REALITY tls_settings must be an object")?;
        for (singular, plural) in [("short_id", "short_ids"), ("server_name", "server_names")] {
            if !settings.contains_key(plural)
                && let Some(values @ Value::Array(_)) = settings.get(singular)
            {
                settings.insert(plural.into(), values.clone());
            }
        }
        let missing_target = ["dest", "target"].iter().all(|name| {
            settings
                .get(*name)
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
        });
        if missing_target {
            let name = settings
                .get("server_name")
                .and_then(Value::as_str)
                .or_else(|| {
                    settings
                        .get("server_names")
                        .and_then(Value::as_array)?
                        .first()?
                        .as_str()
                })
                .filter(|name| !name.is_empty())
                .context("Xboard REALITY requires dest or server_name")?;
            settings.insert("target".into(), Value::String(name.to_owned()));
        }
        Ok(())
    }

    async fn certificate(&self, local: Option<&PanelCertificateFiles>) -> Result<TlsIdentity> {
        if let Some(files) = local {
            return TlsIdentity::from_files(files).await;
        }
        let config = self
            .cert_config
            .as_ref()
            .context("Xboard TLS requires cert_config or a local tls_certificates entry")?;
        match config.mode() {
            "content" => {
                let certificate = config
                    .cert_content
                    .as_ref()
                    .filter(|pem| !pem.is_empty())
                    .context("missing Xboard cert_config.cert_content")?
                    .clone();
                let private_key = config
                    .key_content
                    .as_ref()
                    .filter(|pem| !pem.is_empty())
                    .context("missing Xboard cert_config.key_content")?
                    .clone();
                Ok(TlsIdentity::Pem(PemIdentity {
                    certificate,
                    private_key,
                }))
            }
            "self" => {
                let server_name = [
                    config.domain.as_deref(),
                    self.server_name.as_deref(),
                    self.settings
                        .tls_settings
                        .get("server_name")
                        .and_then(Value::as_str),
                    self.host.as_deref(),
                ]
                .into_iter()
                .flatten()
                .find(|name| !name.is_empty());
                Ok(TlsIdentity::SelfSigned {
                    server_names: server_name.into_iter().map(str::to_owned).collect(),
                })
            }
            mode @ ("http" | "dns") => {
                let domain = [
                    config.domain.as_deref(),
                    self.server_name.as_deref(),
                    self.settings
                        .tls_settings
                        .get("server_name")
                        .and_then(Value::as_str),
                    self.host.as_deref(),
                ]
                .into_iter()
                .flatten()
                .find(|name| !name.trim().is_empty());
                crate::acme::panel_request(
                    mode,
                    domain,
                    config.dns_provider.as_deref(),
                    &config.dns_env,
                    config.email.as_deref(),
                )
            }
            "file" | "none" => {
                bail!(
                    "Xboard TLS cert mode {} requires a local tls_certificates entry",
                    config.mode()
                )
            }
            _ => bail!("unsupported Xboard cert_config.cert_mode"),
        }
    }
}

impl Multiplex {
    fn decode(self, strict_node: bool) -> Result<MultiplexInbound> {
        if strict_node {
            ensure!(
                self.min_streams.is_none(),
                "Xboard multiplex.min_streams is not supported"
            );
        }
        ensure!(
            !self.brutal.is_some_and(|settings| settings.enabled),
            "Xboard multiplex Brutal is not supported"
        );
        let protocols = match self.protocol.as_deref() {
            None | Some("") => None,
            Some("h2mux") => Some(vec![MultiplexProtocol::H2mux]),
            Some("smux") => Some(vec![MultiplexProtocol::Smux]),
            Some("yamux") => Some(vec![MultiplexProtocol::Yamux]),
            _ => bail!("unsupported Xboard multiplex protocol"),
        };
        Ok(MultiplexInbound {
            enabled: true,
            protocols,
            max_streams_per_connection: self.max_streams.filter(|&n| n > 0),
            require_padding: self.padding,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NodeProtocol, NodeSecurity, TlsIdentity};
    use proxy_config::{Transport, VlessFlow};
    use serde_json::json;

    async fn decode(value: Value) -> Result<Node> {
        validate_node_fields(&value)?;
        let response: NodeResponse = serde_json::from_value(value)
            .map_err(|_| anyhow::anyhow!("invalid Xboard node configuration"))?;
        response.decode(None, true).await
    }

    async fn decode_error(value: Value) -> String {
        match decode(value).await {
            Ok(_) => panic!("expected configuration error"),
            Err(error) => format!("{error:#}"),
        }
    }

    fn base(protocol: &str, port: u16) -> Value {
        json!({
            "protocol": protocol,
            "listen_ip": "0.0.0.0",
            "server_port": port,
            "network": null,
            "networkSettings": null,
            "base_config": {"pull_interval": 60, "push_interval": 60}
        })
    }

    fn content_cert() -> Value {
        json!({
            "cert_mode": "content",
            "cert_content": "CERT-PEM",
            "key_content": "KEY-PEM"
        })
    }

    #[tokio::test]
    async fn decodes_vless_plain_tls_and_reality() {
        let plain = base("vless", 443);
        let node = decode(plain).await.unwrap();
        assert!(matches!(node.protocol, NodeProtocol::Vless { decryption: None, flow: None }));
        assert!(matches!(node.security, NodeSecurity::None));
        assert!(matches!(node.transport, Transport::Raw));

        let tls = json!({
            "protocol": "vless",
            "listen_ip": "0.0.0.0",
            "server_port": 443,
            "network": "ws",
            "networkSettings": {"path": "/vless"},
            "tls": 1,
            "flow": "xtls-rprx-vision",
            "tls_settings": {"server_name": "example.com", "allow_insecure": false, "ech": {"enabled": false}},
            "cert_config": content_cert(),
            "base_config": {"pull_interval": 60, "push_interval": 60}
        });
        let node = decode(tls).await.unwrap();
        assert!(matches!(node.protocol, NodeProtocol::Vless { decryption: None, flow: Some(VlessFlow::Vision) }));
        assert!(matches!(node.security, NodeSecurity::Tls(TlsIdentity::Pem(_))));
        assert!(matches!(node.transport, Transport::Ws { path, .. } if path == "/vless"));

        let reality = json!({
            "protocol": "vless",
            "listen_ip": "0.0.0.0",
            "server_port": 443,
            "network": "tcp",
            "networkSettings": {},
            "tls": 2,
            "flow": "",
            "tls_settings": {
                "server_name": "www.example.com",
                "server_port": "443",
                "private_key": "private-key-value",
                "short_id": "abcd"
            },
            "base_config": {"pull_interval": 60, "push_interval": 60}
        });
        let node = decode(reality).await.unwrap();
        match node.security {
            NodeSecurity::Reality { target, server_names, private_key, short_ids } => {
                assert_eq!(target, "www.example.com:443");
                assert_eq!(server_names, vec!["www.example.com"]);
                assert_eq!(private_key, "private-key-value");
                assert_eq!(short_ids, vec!["abcd"]);
            }
            _ => panic!("expected REALITY"),
        }
    }

    #[tokio::test]
    async fn decodes_vless_encryption_and_rejects_bad_profile() {
        let config = json!({
            "protocol": "vless",
            "listen_ip": "0.0.0.0",
            "server_port": 443,
            "tls": 0,
            "flow": "",
            "decryption": "mlkem768x25519plus.native.0rtt.plain:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "base_config": {"pull_interval": 60, "push_interval": 60}
        });
        // Validate that Oxrift's parser reports an explicit error or a profile.
        match decode(config).await {
            Ok(node) => assert!(matches!(node.protocol, NodeProtocol::Vless { decryption: Some(_), .. })),
            Err(error) => assert!(format!("{error:#}").contains("VLESS decryption")),
        }
        let invalid = json!({
            "protocol": "vless",
            "listen_ip": "0.0.0.0",
            "server_port": 443,
            "tls": 0,
            "flow": "",
            "decryption": "unsupported",
            "base_config": {"pull_interval": 60, "push_interval": 60}
        });
        let error = decode_error(invalid).await;
        assert!(error.contains("VLESS decryption"));
    }

    #[tokio::test]
    async fn decodes_shadowsocks_aead_and_2022_and_rejects_unavailable_modes() {
        let classic = json!({
            "protocol": "shadowsocks",
            "listen_ip": "0.0.0.0",
            "server_port": 8388,
            "cipher": "aes-256-gcm",
            "plugin": "",
            "plugin_opts": "",
            "server_key": null,
            "base_config": {"pull_interval": 60, "push_interval": 60}
        });
        let node = decode(classic).await.unwrap();
        assert!(matches!(node.protocol, NodeProtocol::ShadowsocksAead { ref cipher, .. } if cipher == "aes-256-gcm"));
        assert!(matches!(node.security, NodeSecurity::None));

        let modern = json!({
            "protocol": "shadowsocks",
            "listen_ip": "0.0.0.0",
            "server_port": 8388,
            "cipher": "2022-blake3-aes-128-gcm",
            "plugin": "none",
            "plugin_opts": null,
            "server_key": "server-key-value",
            "base_config": {"pull_interval": 60, "push_interval": 60}
        });
        let node = decode(modern).await.unwrap();
        assert!(matches!(node.protocol, NodeProtocol::Shadowsocks2022 { ref cipher, ref server_key, .. } if cipher == "2022-blake3-aes-128-gcm" && server_key == "server-key-value"));

        let chacha = json!({
            "protocol": "shadowsocks",
            "listen_ip": "0.0.0.0",
            "server_port": 8388,
            "cipher": "2022-blake3-chacha20-poly1305",
            "plugin": "",
            "server_key": "server-key-value",
            "base_config": {"pull_interval": 60, "push_interval": 60}
        });
        assert!(decode(chacha).await.is_err());

        let mut plugin = base("shadowsocks", 8388);
        plugin["cipher"] = json!("aes-128-gcm");
        plugin["plugin"] = json!("v2ray-plugin");
        assert!(decode_error(plugin).await.contains("plugin"));
        let mut plugin_opts = base("shadowsocks", 8388);
        plugin_opts["cipher"] = json!("aes-128-gcm");
        plugin_opts["plugin_opts"] = json!("mode=websocket");
        assert!(decode_error(plugin_opts).await.contains("plugin"));
    }

    #[tokio::test]
    async fn decodes_hysteria2_obfs_password_and_requires_version_2() {
        let mut config = base("hysteria", 443);
        config["version"] = json!(2);
        config["host"] = json!("example.com");
        config["server_name"] = json!("example.com");
        config["tls_settings"] = json!({"server_name": "example.com", "allow_insecure": false});
        config["cert_config"] = content_cert();
        config["up_mbps"] = json!(100);
        config["down_mbps"] = json!(200);
        config["obfs"] = json!("salamander");
        config["obfs-password"] = json!("salamander-secret");
        let node = decode(config.clone()).await.unwrap();
        assert!(matches!(
            node.protocol,
            NodeProtocol::Hysteria2 { obfs: Some(ref pass), send, receive, .. }
                if pass == "salamander-secret" && send > 0 && receive > 0
        ));
        assert!(matches!(node.security, NodeSecurity::Tls(TlsIdentity::Pem(_))));

        // The underscore spelling used by Oxrift remains accepted.
        config.as_object_mut().unwrap().remove("obfs-password");
        config["obfs_password"] = json!("salamander-secret");
        assert!(decode(config.clone()).await.is_ok());

        config["version"] = json!(1);
        assert!(decode(config).await.is_err());
    }

    #[tokio::test]
    async fn decodes_anytls_without_tls_scalar_and_padding_scheme() {
        let config = json!({
            "protocol": "anytls",
            "listen_ip": "0.0.0.0",
            "server_port": 443,
            "server_name": "example.com",
            "tls_settings": {"server_name": "example.com"},
            "cert_config": content_cert(),
            "padding_scheme": ["stop=8", "1=500-1000"],
            "base_config": {"pull_interval": 60, "push_interval": 60}
        });
        let node = decode(config).await.unwrap();
        assert!(matches!(node.protocol, NodeProtocol::Anytls { padding_scheme: Some(ref scheme) } if scheme == "stop=8\n1=500-1000"));
        assert!(matches!(node.security, NodeSecurity::Tls(TlsIdentity::Pem(_))));

        let mut missing = base("anytls", 443);
        missing["server_name"] = json!("example.com");
        missing["tls_settings"] = json!({"server_name": "example.com"});
        let error = decode_error(missing).await;
        assert!(error.contains("cert_config"));
    }

    #[tokio::test]
    async fn decodes_tuic_and_mieru() {
        let tuic = json!({
            "protocol": "tuic",
            "listen_ip": "0.0.0.0",
            "server_port": 443,
            "version": 5,
            "server_name": "example.com",
            "congestion_control": "bbr",
            "tls_settings": {"server_name": "example.com"},
            "auth_timeout": "3s",
            "zero_rtt_handshake": false,
            "heartbeat": "3s",
            "cert_config": content_cert(),
            "base_config": {"pull_interval": 60, "push_interval": 60}
        });
        let node = decode(tuic).await.unwrap();
        assert!(matches!(node.protocol, NodeProtocol::Tuic(_)));
        assert!(matches!(node.security, NodeSecurity::Tls(_)));

        let mieru = json!({
            "protocol": "mieru",
            "listen_ip": "0.0.0.0",
            "server_port": 8964,
            "transport": "UDP",
            "traffic_pattern": "",
            "base_config": {"pull_interval": 60, "push_interval": 60}
        });
        let node = decode(mieru).await.unwrap();
        assert!(matches!(node.protocol, NodeProtocol::Mieru(settings) if settings.network == proxy_config::MieruNetwork::Udp));

        let mut patterned = base("mieru", 8964);
        patterned["transport"] = json!("TCP");
        patterned["traffic_pattern"] = json!("fixed=1");
        assert!(decode(patterned).await.is_err());
    }

    #[tokio::test]
    async fn certificate_modes_and_interval_fallback() {
        let mut self_signed = base("vless", 443);
        self_signed["tls"] = json!(1);
        self_signed["tls_settings"] = json!({"server_name": "example.com"});
        self_signed["cert_config"] = json!({"cert_mode": "self", "domain": "example.com"});
        self_signed["base_config"] = json!({"pull_interval": 0, "push_interval": 0});
        let node = decode(self_signed).await.unwrap();
        assert!(matches!(node.security, NodeSecurity::Tls(TlsIdentity::SelfSigned { ref server_names }) if server_names.contains(&"example.com".to_string())));
        assert_eq!(node.pull_interval, std::time::Duration::from_secs(60));
        assert_eq!(node.push_interval, std::time::Duration::from_secs(60));

        let mut file_mode = base("vless", 443);
        file_mode["tls"] = json!(1);
        file_mode["tls_settings"] = json!({"server_name": "example.com"});
        file_mode["cert_config"] = json!({"cert_mode": "file", "cert_file": "/etc/ssl/cert.pem", "key_file": "/etc/ssl/key.pem"});
        let error = decode_error(file_mode).await;
        assert!(error.contains("cert_config"));

        let mut acme = base("vless", 443);
        acme["tls"] = json!(1);
        acme["tls_settings"] = json!({"server_name": "example.com"});
        acme["cert_config"] = json!({"cert_mode": "http", "domain": "example.com", "http_port": 8080});
        assert!(decode(acme).await.is_err());
    }

    #[tokio::test]
    async fn multiplex_decoding_and_unsupported_variants() {
        let mut config = base("vless", 443);
        config["tls"] = json!(0);
        config["multiplex"] = json!({"enabled": true, "protocol": "yamux", "padding": true, "max_connections": null, "brutal": {"enabled": false}});
        let node = decode(config.clone()).await.unwrap();
        assert!(node.multiplex.is_some());
        config["multiplex"] = json!({"enabled": true, "protocol": "yamux", "brutal": {"enabled": true}});
        assert!(decode(config.clone()).await.is_err());
        config["multiplex"] = json!({"enabled": true, "protocol": "yamux", "max_connections": 4});
        assert!(decode(config.clone()).await.is_err());
        config["multiplex"] = json!({
            "enabled": true,
            "protocol": "yamux",
            "max_connections": null,
            "min_streams": 2,
            "padding": false,
            "brutal": {"enabled": false, "up_mbps": 0, "down_mbps": 0}
        });
        let error = decode_error(config.clone()).await;
        assert!(error.contains("Xboard multiplex.min_streams is not supported"), "{error}");
        config["multiplex"] = json!({
            "enabled": true,
            "protocol": "yamux",
            "max_connections": null,
            "min_streams": null,
            "padding": false,
            "brutal": {"enabled": false, "up_mbps": 10, "down_mbps": 10}
        });
        assert!(decode(config.clone()).await.is_ok());
        config["multiplex"] = json!({"enabled": true, "protocol": "yamux", "unknown_field": true});
        assert!(decode(config).await.is_err());
    }

    #[tokio::test]
    async fn accepts_empty_objects_for_legacy_route_fields() {
        let mut config = base("vless", 443);
        config["routes"] = json!({});
        config["custom_outbounds"] = json!({});
        config["custom_routes"] = json!({});
        config["custom_route_rules"] = json!({});
        let node = decode(config).await.unwrap();
        assert!(matches!(node.protocol, NodeProtocol::Vless { .. }));
    }

    #[tokio::test]
    async fn rejects_unsupported_routing_ech_proxy_and_unknown_fields() {
        let cases: Vec<(Value, &str)> = vec![
            ({
                let mut c = base("vless", 443);
                c["routes"] = json!([{"id": 1}]);
                c
            }, "routes"),
            ({
                let mut c = base("vless", 443);
                c["custom_outbounds"] = json!([{"tag": "x"}]);
                c
            }, "custom_outbounds"),
            ({
                let mut c = base("vless", 443);
                c["custom_routes"] = json!([{"domain": ["example.com"]}]);
                c
            }, "custom_routes"),
            ({
                let mut c = base("vless", 443);
                c["custom_route_rules"] = json!([{"name": "rule"}]);
                c
            }, "custom_route_rules"),
            ({
                let mut c = base("vless", 443);
                c["tls"] = json!(1);
                c["tls_settings"] = json!({"server_name": "example.com", "ech": {"enabled": true}});
                c["cert_config"] = content_cert();
                c
            }, "ECH"),
            ({
                let mut c = base("vless", 443);
                c["tls"] = json!(1);
                c["tls_settings"] = json!({"server_name": "example.com"});
                c["cert_config"] = content_cert();
                c["accept_proxy_protocol"] = json!(true);
                c
            }, "PROXY protocol"),
            ({
                let mut c = base("vless", 443);
                c["tls"] = json!(1);
                c["tls_settings"] = json!({"server_name": "example.com"});
                c["cert_config"] = content_cert();
                c["network"] = json!("tcp");
                c["networkSettings"] = json!({"acceptProxyProtocol": true});
                c
            }, "PROXY protocol"),
            ({
                let mut c = base("vless", 443);
                c["auto_tls"] = json!(true);
                c
            }, "auto_tls"),
            ({
                let mut c = base("vless", 443);
                c["domain"] = json!("example.com");
                c
            }, "domain"),
            ({
                let mut c = base("vless", 443);
                c["kernel_type"] = json!("xray");
                c
            }, "kernel_type"),
            ({
                let mut c = base("vless", 443);
                c["network"] = json!("tcp");
                c["networkSettings"] = json!({"header": {"type": "http"}});
                c
            }, "header"),
            ({
                let mut c = base("vless", 443);
                c["custom_policy"] = json!({"dns": []});
                c
            }, "unsupported Xboard node config field"),
        ];
        for (config, needle) in cases {
            let text = decode_error(config).await;
            assert!(text.contains(needle), "expected {needle:?} in {text:?}");
        }
    }
}
