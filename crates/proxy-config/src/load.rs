use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::Path,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};

use crate::{
    Config, Fingerprint, LocalNodes, Mode, Outbound, Routing, SecretReference, SecretValue,
    Security, Transport,
};

pub fn load(path: &Path) -> Result<(Config, LocalNodes)> {
    let config: Config = read_yaml(path)?;
    ensure!(config.schema_version == 1, "unsupported schema_version");
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let mut manual = LocalNodes::default();
    if let Some(local_path) = &config.local_nodes_file {
        let local_path = base.join(local_path);
        manual = read_yaml(&local_path)?;
        let local_base = local_path.parent().unwrap_or(base);
        for node in manual.nodes.values_mut() {
            if let Security::Tls {
                certificate_file,
                private_key,
                ..
            } = &mut node.security
            {
                if let Some(path) = certificate_file {
                    *path = local_base.join(&*path);
                }
                if let Some(SecretReference::File { file }) = private_key {
                    *file = local_base.join(&*file);
                }
            }
            if let Security::Reality {
                private_key: Some(SecretReference::File { file }),
                ..
            } = &mut node.security
            {
                *file = local_base.join(&*file);
            }
            if let Some(secret) = &mut node.password {
                secret.make_absolute(local_base);
            }
            if let Some(secret) = &mut node.server_key {
                secret.make_absolute(local_base);
            }
            if let Some(crate::Hysteria2Obfs::Salamander { password }) = node
                .hysteria2
                .as_mut()
                .and_then(|settings| settings.obfs.as_mut())
            {
                password.make_absolute(local_base);
            }
            if let Transport::Mkcp(settings) = &mut node.transport
                && let Some(seed) = &mut settings.seed
            {
                seed.make_absolute(local_base);
            }
            if let Some(secret) = &mut node.decryption {
                secret.make_absolute(local_base);
            }
        }
        for users in manual.user_sets.values_mut() {
            for user in users.values_mut() {
                if let Some(secret) = &mut user.uuid {
                    secret.make_absolute(local_base);
                }
                if let Some(secret) = &mut user.password {
                    secret.make_absolute(local_base);
                }
                if let Some(secret) = &mut user.key {
                    secret.make_absolute(local_base);
                }
            }
        }
    }
    match config.mode {
        Mode::Client => {
            ensure!(
                !config.inbounds.is_empty(),
                "client mode requires an inbound"
            );
            ensure!(config.routing.is_some(), "client mode requires routing");
            ensure!(
                config.v2node.is_empty() && config.local_nodes_file.is_none(),
                "panel bindings and local_nodes_file require server mode"
            );
        }
        Mode::Server => {
            ensure!(
                !config.v2node.is_empty() || !manual.nodes.is_empty(),
                "server mode requires a panel binding or a manual node"
            );
            ensure!(
                config.inbounds.is_empty(),
                "server mode uses local_nodes_file for manual listeners"
            );
        }
    }
    for (name, panel) in &config.v2node {
        let mut ids = HashSet::new();
        ensure!(
            !panel.node_ids.is_empty(),
            "v2node.{name}.node_ids is empty"
        );
        for &id in &panel.node_ids {
            ensure!(
                id > 0 && ids.insert(id),
                "invalid or duplicate ID in v2node.{name}.node_ids"
            );
        }
        if let Some(value) = &panel.max_user_staleness {
            parse_duration(value).with_context(|| format!("v2node.{name}.max_user_staleness"))?;
        }
    }
    for (name, inbound) in config.inbounds.iter().chain(manual.nodes.iter()) {
        validate_inbound_layers(&inbound.transport, &inbound.security)
            .with_context(|| format!("inbound {name}"))?;
    }
    for (name, outbound) in &config.outbounds {
        validate_layers(&outbound.transport, &outbound.security)
            .with_context(|| format!("outbound {name}"))?;
    }
    if let Some(routing) = &config.routing {
        routing.validate_outbounds(&config.outbounds)?;
    }
    Ok((config, manual))
}

impl Routing {
    pub fn validate_outbounds(&self, outbounds: &BTreeMap<String, Outbound>) -> Result<()> {
        for name in std::iter::once(&self.default_outbound)
            .chain(self.rules.iter().map(|rule| &rule.outbound))
        {
            ensure!(outbounds.contains_key(name), "unknown outbound {name}");
        }
        Ok(())
    }
}

fn read_yaml<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    yaml_serde::from_str(&text).with_context(|| format!("parse {}", path.display()))
}

pub fn validate_layers(transport: &Transport, security: &Security) -> Result<()> {
    if security.fingerprint() != Fingerprint::Rustls {
        ensure!(
            !matches!(transport, Transport::Quic) && !transport.is_xhttp_h3(),
            "security.fingerprint requires TLS over a stream"
        );
        if let Security::Tls { alpn, .. } = security {
            let required = match transport {
                transport if transport.uses_h2() => Some("h2"),
                Transport::Ws { .. } | Transport::HttpUpgrade(_) | Transport::Xhttp(_) => {
                    Some("http/1.1")
                }
                _ => None,
            };
            if let Some(required) = required {
                ensure!(
                    alpn.is_empty() || alpn.as_slice() == [required],
                    "security.fingerprint with this transport requires {required} ALPN"
                );
            }
        }
    }
    match (transport, security) {
        (Transport::Ws { .. } | Transport::H2 { .. }, Security::Reality { .. }) => {
            bail!("REALITY requires RAW or gRPC")
        }
        (Transport::Quic, security) if !matches!(security, Security::Tls { .. }) => {
            bail!("QUIC transport requires TLS")
        }
        (Transport::H2 { .. }, Security::None) => bail!("HTTP/2 requires TLS"),
        (Transport::Mkcp(settings), security) => {
            ensure!(
                !matches!(security, Security::Reality { .. }),
                "mKCP supports plain UDP or TLS over the mKCP stream"
            );
            settings.validate()?;
        }
        (Transport::Xhttp(settings), security) => {
            use crate::HttpVersion;
            let supported = match settings.http_version {
                HttpVersion::H1 => matches!(security, Security::None | Security::Tls { .. }),
                HttpVersion::H2 => matches!(
                    security,
                    Security::None | Security::Tls { .. } | Security::Reality { .. }
                ),
                HttpVersion::H3 => matches!(security, Security::Tls { .. }),
            };
            ensure!(
                supported,
                "XHTTP HTTP version and security are incompatible"
            );
            if let Security::Tls { alpn, .. } = security {
                let required = match settings.http_version {
                    HttpVersion::H1 => "http/1.1",
                    HttpVersion::H2 => "h2",
                    HttpVersion::H3 => "h3",
                };
                ensure!(
                    alpn.is_empty() || alpn.as_slice() == [required],
                    "XHTTP requires {required} ALPN"
                );
            }
            settings.validate()?;
        }
        (Transport::HttpUpgrade(settings), security) => {
            ensure!(
                !matches!(security, Security::Reality { .. }),
                "HTTPUpgrade supports plain TCP or TLS"
            );
            if let Security::Tls { alpn, .. } = security {
                ensure!(
                    alpn.is_empty() || alpn.as_slice() == ["http/1.1"],
                    "HTTPUpgrade requires http/1.1 ALPN"
                );
            }
            settings.validate()?;
        }
        (Transport::Ws { path, .. } | Transport::H2 { path, .. }, _) => {
            ensure!(path.starts_with('/'), "transport.path must start with /");
        }
        (Transport::Grpc { service_name, .. }, _) => {
            ensure!(
                !service_name.is_empty() && !service_name.contains(['?', '#']),
                "invalid transport.service_name"
            );
        }
        _ => {}
    }
    Ok(())
}

pub fn validate_inbound_layers(transport: &Transport, security: &Security) -> Result<()> {
    ensure!(
        security.fingerprint() == Fingerprint::Rustls,
        "security.fingerprint applies to outbounds"
    );
    validate_layers(transport, security)
}

pub fn parse_duration(value: &str) -> Result<Duration> {
    let split = value
        .find(|ch: char| !ch.is_ascii_digit())
        .context("duration needs a unit")?;
    let amount = value[..split].parse()?;
    ensure!(amount > 0, "duration must be positive");
    let multiplier = match &value[split..] {
        "ms" => 1,
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        _ => bail!("invalid duration unit"),
    };
    let millis = u64::checked_mul(amount, multiplier).context("duration overflow")?;
    Ok(Duration::from_millis(millis))
}

impl SecretReference {
    pub fn read(&self, base: &Path) -> Result<String> {
        match self {
            Self::Env { env } => {
                std::env::var(env).with_context(|| format!("missing environment variable {env}"))
            }
            Self::File { file } => {
                let path = base.join(file);
                let text = fs::read_to_string(&path)
                    .with_context(|| format!("read secret file {}", path.display()))?;
                Ok(text.trim_end_matches(['\r', '\n']).to_owned())
            }
        }
    }
}

impl SecretValue {
    pub fn read(&self, base: &Path) -> Result<String> {
        match self {
            Self::Literal(value) => Ok(value.clone()),
            Self::Reference(reference) => reference.read(base),
        }
    }

    fn make_absolute(&mut self, base: &Path) {
        if let Self::Reference(SecretReference::File { file }) = self {
            *file = base.join(&*file);
        }
    }
}
