mod anytls;
mod connections;
mod datagrams;
mod geodata;
mod listeners;
mod managed;
mod mieru;
mod mkcp;
mod multiplex;
mod passwords;
mod quic;
mod quic_transport;
mod socks_udp;
mod stream_udp;
mod xudp;

use std::{collections::BTreeMap, net::SocketAddr, path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use panel_adapters::V2Node;
use proxy_config::{Config, Inbound, LocalNodes, Protocol, Security, Transport};
use proxy_core::{
    relay::BufferBudget,
    routing::Router,
    transport::Ingress,
    users::{UserSpec, Users},
};
use tokio::sync::{Semaphore, watch};
use tokio_util::sync::CancellationToken;

use self::connections::{NodeState, Shared};

pub struct Prepared {
    shared: Arc<Shared>,
    local: Vec<(SocketAddr, Arc<NodeState>)>,
    panels: Vec<managed::Binding>,
    geodata_refresh: Option<geodata::Refresh>,
}

pub async fn prepare(config: Config, manual: LocalNodes, base: &Path) -> Result<Prepared> {
    let limits = &config.limits;
    let duration = |value: &Option<String>, default| {
        value
            .as_deref()
            .map_or(Ok(default), proxy_config::parse_duration)
    };
    let max_connections = limits.max_connections.unwrap_or(65536);
    ensure!(
        max_connections > 0 && max_connections <= Semaphore::MAX_PERMITS,
        "invalid connection capacity"
    );
    let budget = limits
        .relay_buffer_budget
        .as_deref()
        .map_or(Ok(128 * 1024 * 1024), parse_bytes)?;
    let (geodata, mut geodata_refresh) = geodata::prepare(config.geodata, base).await?;
    let router = Arc::new(Router::with_dns(
        config.routing,
        config.outbounds,
        config.dns,
        base,
        &geodata,
    )?);
    let shared = Arc::new(Shared {
        default_resolver: router.resolver().clone(),
        geodata,
        permits: Arc::new(Semaphore::new(max_connections)),
        handshakes: Arc::new(Semaphore::new(max_connections.clamp(1, 2048))),
        budget: BufferBudget::new(budget),
        handshake: duration(&limits.handshake_timeout, Duration::from_secs(5))?,
        connect: duration(&limits.connect_timeout, Duration::from_secs(5))?,
        idle: duration(&limits.idle_timeout, Duration::from_secs(300))?,
        shutdown: CancellationToken::new(),
        debug: matches!(config.logging.level.as_deref(), Some("debug" | "trace")),
    });
    if let Some(level) = config.logging.level.as_deref() {
        ensure!(
            matches!(level, "error" | "warn" | "info" | "debug" | "trace"),
            "invalid logging.level"
        );
    }
    let mut local = Vec::new();
    for (name, spec) in config.inbounds.into_iter().chain(manual.nodes) {
        let listen = spec.listen;
        let node = prepare_local(name, spec, &manual.user_sets, Arc::clone(&router), base)?;
        local.push((listen, Arc::new(node)));
    }
    let mut panels = Vec::new();
    for (name, binding) in config.v2node {
        let panel = Arc::new(
            V2Node::new(&binding.url, binding.token.read(base)?)
                .with_context(|| format!("panel {name}"))?,
        );
        let max_staleness = duration(&binding.max_user_staleness, Duration::from_secs(30 * 60))?;
        for id in binding.node_ids {
            panels.push(managed::Binding {
                name: format!("v2node/{name}/{id}"),
                adapter: panel.clone(),
                id,
                max_staleness,
            });
        }
    }
    if let Some(refresh) = &mut geodata_refresh {
        refresh.commit_initial()?;
    }
    Ok(Prepared {
        shared,
        local,
        panels,
        geodata_refresh,
    })
}

fn prepare_local(
    name: String,
    spec: Inbound,
    groups: &BTreeMap<String, BTreeMap<String, proxy_config::LocalUser>>,
    router: Arc<Router>,
    base: &Path,
) -> Result<NodeState> {
    ensure!(
        spec.protocol == Protocol::Vless || spec.decryption.is_none(),
        "decryption requires VLESS"
    );
    let vless_encryption = spec
        .decryption
        .as_ref()
        .map(|secret| {
            let value = secret.read(base)?;
            proxy_config::vless_encryption::EncryptionProfile::inbound(&value)?
                .map(proxy_core::protocol::vless::encryption::Server::from_profile)
                .transpose()
        })
        .transpose()?
        .flatten()
        .map(Arc::new);
    let users = Arc::new(Users::default());
    let mut shadowsocks = None;
    let mut quic = None;
    let mut anytls = None;
    let mut trojan = None;
    let mut vmess = None;
    let mut mieru = None;
    let mut vision = false;
    ensure!(
        spec.protocol == Protocol::Hysteria2 || spec.hysteria2.is_none(),
        "hysteria2 settings require the Hysteria2 protocol"
    );
    ensure!(
        spec.protocol == Protocol::Tuic || spec.tuic.is_none(),
        "tuic settings require the TUIC protocol"
    );
    ensure!(
        spec.protocol == Protocol::Anytls || spec.anytls.is_none(),
        "anytls settings require the AnyTLS protocol"
    );
    ensure!(
        spec.protocol == Protocol::Mieru || spec.mieru.is_none(),
        "mieru settings require the Mieru protocol"
    );
    match spec.protocol {
        Protocol::Mieru => {
            ensure!(
                matches!(spec.transport, Transport::Raw) && matches!(spec.security, Security::None),
                "Mieru uses its native transport and encryption"
            );
            let group = spec
                .user_set
                .as_deref()
                .and_then(|name| groups.get(name))
                .context("Mieru user_set is required")?;
            let settings = spec.mieru.unwrap_or_default();
            mieru = Some(mieru::local(&users, group, base, settings)?);
        }
        Protocol::Socks5 => ensure!(
            spec.user_set.is_none() && spec.listen.ip().is_loopback(),
            "SOCKS5 no-auth listener must use a loopback address"
        ),
        Protocol::Hysteria2 | Protocol::Tuic => {
            let group = spec
                .user_set
                .as_deref()
                .and_then(|key| groups.get(key))
                .context("QUIC user_set is required")?;
            quic = Some(quic::local_config(&spec, group, &users, base)?);
        }
        Protocol::Trojan => {
            ensure!(
                !matches!(spec.security, Security::None),
                "Trojan requires TLS or REALITY"
            );
            let group = spec
                .user_set
                .as_deref()
                .and_then(|key| groups.get(key))
                .context("Trojan user_set is required")?;
            trojan = Some(passwords::local(
                group,
                &users,
                base,
                proxy_core::protocol::trojan::password_key,
            )?);
        }
        Protocol::Anytls => {
            let group = spec
                .user_set
                .as_deref()
                .and_then(|key| groups.get(key))
                .context("AnyTLS user_set is required")?;
            anytls = Some(anytls::InboundConfig::local(&spec, group, &users, base)?);
        }
        Protocol::Vless | Protocol::Vmess => {
            let group = spec
                .user_set
                .as_deref()
                .and_then(|key| groups.get(key))
                .context("user_set is required for UUID authentication")?;
            let users_to_load: Vec<UserSpec> = group
                .values()
                .enumerate()
                .map(|(i, user)| {
                    ensure!(
                        spec.protocol == Protocol::Vless || user.flow.is_none(),
                        "flow requires VLESS"
                    );
                    let uuid = user
                        .uuid
                        .as_ref()
                        .context("missing user UUID")?
                        .read(base)?
                        .parse()
                        .context("invalid user UUID")?;
                    let speed_limit = user.speed_limit.as_deref().map_or(Ok(0), parse_speed)?;
                    Ok(UserSpec {
                        uid: 1 + i as u64,
                        uuid,
                        flow: user.flow,
                        speed_limit,
                        device_limit: user.device_limit.unwrap_or(0),
                    })
                })
                .collect::<Result<_>>()?;
            vision = users_to_load.iter().any(|user| user.flow.is_some());
            if spec.protocol == Protocol::Vmess {
                ensure!(!users_to_load.is_empty(), "VMess user_set is empty");
                vmess = Some(proxy_core::protocol::vmess::Server::new(
                    users_to_load.iter().map(|spec| spec.uuid),
                    None,
                ));
            }
            users.replace(users_to_load)?;
        }
        Protocol::Shadowsocks => {
            ensure!(
                matches!(spec.transport, Transport::Raw) && matches!(spec.security, Security::None),
                "Shadowsocks uses its native transport and encryption"
            );
            let cipher = spec
                .cipher
                .as_deref()
                .context("Shadowsocks cipher is required")?;
            let secret = if cipher.starts_with("2022-") {
                spec.server_key.as_ref()
            } else {
                spec.password.as_ref()
            };
            let password = secret
                .context("Shadowsocks server credentials are required")?
                .read(base)?;
            let mut keys = Vec::new();
            let mut specs = Vec::new();
            if let Some(name) = &spec.user_set {
                for (i, user) in groups
                    .get(name)
                    .context("unknown Shadowsocks user_set")?
                    .values()
                    .enumerate()
                {
                    let uid = i as u64 + 1;
                    keys.push((
                        proxy_core::users::synthetic_uid(uid),
                        user.key
                            .as_ref()
                            .context("Shadowsocks user key is required")?
                            .read(base)?,
                    ));
                    specs.push(UserSpec {
                        uid,
                        uuid: proxy_core::users::synthetic_uid(uid),
                        flow: None,
                        speed_limit: user.speed_limit.as_deref().map_or(Ok(0), parse_speed)?,
                        device_limit: user.device_limit.unwrap_or(0),
                    });
                }
            }
            ensure!(
                !cipher.starts_with("2022-") || spec.user_set.is_none() || !keys.is_empty(),
                "Shadowsocks user_set is empty"
            );
            users.replace(specs)?;
            shadowsocks = Some(proxy_core::protocol::shadowsocks::Server::new(
                spec.listen,
                cipher,
                password,
                (!keys.is_empty()).then_some(keys),
            )?);
        }
        _ => anyhow::bail!("unsupported inbound protocol"),
    }
    if vision && vless_encryption.is_none() {
        ensure!(
            matches!(spec.transport, Transport::Raw) && !matches!(spec.security, Security::None),
            "Vision requires VLESS Encryption or RAW with TLS or REALITY"
        );
    }
    let xhttp_h3 = spec.transport.is_xhttp_h3();
    let quic_transport = if matches!(spec.transport, Transport::Quic) || xhttp_h3 {
        ensure!(
            matches!(
                spec.protocol,
                Protocol::Vless | Protocol::Trojan | Protocol::Vmess
            ),
            "protocol cannot use the QUIC transport"
        );
        Some(if xhttp_h3 {
            proxy_core::protocol::quic::server_from_files(
                &spec.security,
                base,
                false,
                proxy_config::Congestion::Cubic,
                false,
            )?
        } else {
            proxy_core::transport::quic::server_from_files(&spec.security, base)?
        })
    } else {
        None
    };
    let ingress = if quic.is_none() && (quic_transport.is_none() || xhttp_h3) {
        let mut ingress = Ingress::new(spec.transport, &spec.security, base)?;
        if vision && vless_encryption.is_none() {
            ingress.enable_vision()?;
        }
        Some(ingress)
    } else {
        None
    };
    let mut state = NodeState::local(name, spec.protocol, ingress, users, router);
    state.shadowsocks = shadowsocks;
    state.quic = quic;
    state.quic_transport = quic_transport;
    state.anytls = anytls;
    state.trojan = trojan;
    state.vmess = vmess;
    state.mieru = mieru;
    state.vless_encryption = vless_encryption;
    if let Some(settings) = &spec.multiplex {
        ensure!(
            matches!(spec.protocol, Protocol::Vless | Protocol::Vmess),
            "multiplex requires VLESS or VMess"
        );
        settings.stream_limit()?;
    }
    state.multiplex.update(spec.multiplex, &state.router);
    Ok(state)
}

fn parse_bytes(text: &str) -> Result<usize> {
    let index = text
        .find(|character: char| !character.is_ascii_digit())
        .context("buffer budget needs a unit")?;
    let n: usize = text[..index].parse()?;
    let multiplier = match &text[index..] {
        "KiB" => 1024,
        "MiB" => 1024 * 1024,
        "GiB" => 1024 * 1024 * 1024,
        _ => anyhow::bail!("invalid buffer budget unit"),
    };
    let bytes = n
        .checked_mul(multiplier)
        .context("buffer budget overflow")?;
    ensure!(
        (16 * 1024..=Semaphore::MAX_PERMITS).contains(&bytes),
        "invalid relay buffer budget"
    );
    Ok(bytes)
}

fn parse_speed(text: &str) -> Result<u32> {
    Ok(text
        .strip_suffix("Mbps")
        .context("speed_limit expects Mbps")?
        .parse()?)
}

pub async fn run(prepared: Prepared) -> Result<()> {
    let mut tasks = Vec::new();
    for (addr, node) in prepared.local {
        let listener = listeners::Bound::bind(addr, &node)
            .await
            .with_context(|| format!("bind {}", node.name))?;
        if let Some(server) = &node.shadowsocks {
            let udp = server
                .bind_udp()
                .await
                .with_context(|| format!("bind {} UDP", node.name))?;
            tasks.push(tokio::spawn(datagrams::serve(
                udp,
                node.clone(),
                prepared.shared.clone(),
                prepared.shared.shutdown.child_token(),
            )));
        }
        let (_updates, state) = watch::channel(node);
        tasks.push(tokio::spawn(listener.serve(
            state,
            prepared.shared.clone(),
            prepared.shared.shutdown.child_token(),
        )));
    }
    if !prepared.panels.is_empty() && prepared.shared.geodata.configured() {
        tasks.push(tokio::spawn(geodata::release_unused(
            Arc::clone(&prepared.shared.geodata),
            prepared.shared.shutdown.clone(),
        )));
    }
    for binding in prepared.panels {
        tasks.push(tokio::spawn(managed::run(binding, prepared.shared.clone())));
    }
    if let Some(refresh) = prepared.geodata_refresh {
        tasks.push(tokio::spawn(refresh.run(
            Arc::clone(&prepared.shared.geodata),
            prepared.shared.shutdown.clone(),
        )));
    }
    tokio::signal::ctrl_c().await?;
    prepared.shared.shutdown.cancel();
    for task in tasks {
        let _ = task.await;
    }
    Ok(())
}
