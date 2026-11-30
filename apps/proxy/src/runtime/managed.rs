use std::{
    collections::{BTreeMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use panel_adapters::{Node, NodeProtocol, NodeSecurity, Panel, RoutingPolicy, Update};
use proxy_config::Protocol;
use proxy_core::{
    routing::Router,
    transport::Ingress,
    users::{User, Users},
};
use tokio::{sync::watch, task::JoinHandle, time::sleep};
use tokio_util::sync::CancellationToken;

use super::{
    connections::{NodeState, Shared},
    listeners, quic,
};

#[derive(Clone)]
pub struct Binding {
    pub name: String,
    pub adapter: Arc<dyn Panel>,
    pub id: u64,
    pub max_staleness: Duration,
}

struct Running {
    addr: std::net::SocketAddr,
    state: watch::Sender<Arc<NodeState>>,
    endpoint: Option<quinn::Endpoint>,
    cancellation: CancellationToken,
    task: JoinHandle<()>,
    config: Node,
}

pub(super) async fn run(binding: Binding, shared: Arc<Shared>) {
    let users = Arc::new(Users::managed());
    let last_sync = Arc::new(Mutex::new(Instant::now()));
    let unconfirmed = Arc::new(Mutex::new(HashSet::new()));
    let mut node_tag = None;
    let mut user_tag = None;
    let mut running = None;
    let mut push = None;
    let mut pull_interval = Duration::from_secs(5);
    loop {
        let update = tokio::select! {
            _ = shared.shutdown.cancelled() => break,
            result = sync(&binding, &shared, &users, &last_sync, &mut node_tag, &mut user_tag, &mut running) => result
        };
        match update {
            Ok(Some((pull, report, threshold))) => {
                pull_interval = pull;
                if let Some((stop, task)) = push.take() {
                    stop_reporter(stop, task).await;
                }
                let stop = shared.shutdown.child_token();
                let reporter = tokio::spawn(report_loop(
                    binding.clone(),
                    users.clone(),
                    unconfirmed.clone(),
                    stop.clone(),
                    report,
                    threshold,
                ));
                push = Some((stop, reporter));
            }
            Ok(None) => {}
            Err(error) => eprintln!("{}: {error:#}", binding.name),
        }
        tokio::select! {
            _ = shared.shutdown.cancelled() => break,
            _ = sleep(pull_interval) => {}
        }
    }

    if let Some((stop, task)) = push {
        stop_reporter(stop, task).await;
    }
    if let Some(running) = running {
        running.cancellation.cancel();
        let _ = running.task.await;
    }
}

async fn stop_reporter(stop: CancellationToken, task: JoinHandle<()>) {
    stop.cancel();
    let _ = task.await;
}

async fn sync(
    binding: &Binding,
    shared: &Arc<Shared>,
    users: &Arc<Users>,
    last_sync: &Arc<Mutex<Instant>>,
    node_tag: &mut Option<String>,
    user_tag: &mut Option<String>,
    running: &mut Option<Running>,
) -> Result<Option<(Duration, Duration, u64)>> {
    let (node, user_update) = tokio::join!(
        binding.adapter.node(binding.id, node_tag.as_deref()),
        binding.adapter.users(binding.id, user_tag.as_deref())
    );
    let user_result = async {
        let changed = match user_update? {
            Update::Changed { value, etag } => {
                let registry = users.clone();
                tokio::task::spawn_blocking(move || registry.replace(value)).await??;
                *user_tag = etag;
                true
            }
            Update::Unchanged => false,
        };
        *last_sync.lock().expect("staleness lock poisoned") = Instant::now();
        Ok::<_, anyhow::Error>(changed)
    }
    .await;
    let node_result = match node {
        Ok(Update::Changed {
            value: mut node,
            etag,
        }) if running.is_some() || user_result.is_ok() => {
            async {
                let intervals = (
                    node.pull_interval,
                    node.push_interval,
                    node.report_min_bytes,
                );
                let router = match node.routing.take() {
                    Some(policy) => compile_policy(policy, shared).await?,
                    None => Router::direct(shared.default_resolver.clone()),
                };
                apply(
                    binding,
                    shared,
                    users,
                    last_sync,
                    running,
                    node,
                    Arc::new(router),
                )
                .await?;
                *node_tag = etag;
                Ok(Some(intervals))
            }
            .await
        }
        Ok(_) => Ok(None),
        Err(error) => Err(error.context("node synchronization")),
    };
    if user_result.as_ref().is_ok_and(|changed| *changed)
        && !matches!(node_result, Ok(Some(_)))
        && let Some(current) = running.as_ref()
        && matches!(
            current.config.protocol,
            NodeProtocol::Shadowsocks2022 { .. }
                | NodeProtocol::Anytls { .. }
                | NodeProtocol::Trojan
                | NodeProtocol::Vmess
                | NodeProtocol::Mieru(_)
        )
    {
        // A policy failure must not hold back the listener's user keys.
        let config = current.config.clone();
        let router = Arc::clone(&current.state.borrow().router);
        if let Err(error) = apply(binding, shared, users, last_sync, running, config, router).await
        {
            eprintln!("{}: user keys: {error:#}", binding.name);
        }
    }
    if let Err(error) = user_result {
        eprintln!("{}: user synchronization: {error:#}", binding.name);
    }
    node_result
}

async fn compile_policy(policy: RoutingPolicy, shared: &Shared) -> Result<Router> {
    let resolver = shared.default_resolver.clone();
    let geodata = Arc::clone(&shared.geodata);
    tokio::task::spawn_blocking(move || {
        let base = std::path::Path::new(".");
        let routes = Some(policy.routing);
        match policy.dns {
            Some(dns) => Router::with_dns(routes, policy.outbounds, Some(dns), base, &geodata)
                .context("invalid assigned routing and DNS policy"),
            None => Router::new(routes, policy.outbounds, base, resolver, &geodata)
                .context("invalid assigned routing policy"),
        }
    })
    .await?
}

async fn apply(
    binding: &Binding,
    shared: &Arc<Shared>,
    users: &Arc<Users>,
    last_sync: &Arc<Mutex<Instant>>,
    running: &mut Option<Running>,
    node: Node,
    router: Arc<Router>,
) -> Result<()> {
    let quic = quic::panel_config(&node.protocol, &node.security)?;
    let xhttp_h3 = node.transport.is_xhttp_h3();
    let quic_transport = if matches!(node.transport, proxy_config::Transport::Quic) || xhttp_h3 {
        ensure!(
            matches!(
                node.protocol,
                NodeProtocol::Vless { .. } | NodeProtocol::Trojan | NodeProtocol::Vmess
            ),
            "protocol cannot use managed QUIC transport"
        );
        let NodeSecurity::Tls(pem) = &node.security else {
            anyhow::bail!("managed QUIC transport requires TLS");
        };
        Some(if xhttp_h3 {
            proxy_core::protocol::quic::server_config(
                pem.certificate.as_bytes(),
                pem.private_key.as_bytes(),
                &[],
                false,
                proxy_config::Congestion::Cubic,
                false,
            )?
        } else {
            proxy_core::transport::quic::server_with_pem(&pem.certificate, &pem.private_key)?
        })
    } else {
        None
    };
    let mut ingress = if quic.is_some() || (quic_transport.is_some() && !xhttp_h3) {
        None
    } else {
        Some(match &node.security {
            NodeSecurity::Tls(pem) => {
                Ingress::with_pem(node.transport.clone(), &pem.certificate, &pem.private_key)?
            }
            NodeSecurity::Reality {
                target,
                server_names,
                private_key,
                short_ids,
            } => Ingress::with_reality(
                node.transport.clone(),
                target,
                server_names,
                private_key,
                short_ids,
            )?,
            NodeSecurity::None => Ingress::new(
                node.transport.clone(),
                &proxy_config::Security::None,
                std::path::Path::new("."),
            )?,
        })
    };
    let anytls = match &node.protocol {
        NodeProtocol::Anytls { padding_scheme } => Some(super::anytls::InboundConfig::managed(
            users,
            padding_scheme.as_deref(),
        )?),
        _ => None,
    };
    let trojan = matches!(&node.protocol, NodeProtocol::Trojan)
        .then(|| super::passwords::managed(users, proxy_core::protocol::trojan::password_key));
    let vmess = matches!(node.protocol, NodeProtocol::Vmess).then(|| {
        let previous = running.as_ref().map(|current| current.state.borrow());
        proxy_core::protocol::vmess::Server::new(
            users.active_specs().into_iter().map(|user| user.uuid),
            previous.as_ref().and_then(|state| state.vmess.as_ref()),
        )
    });
    let mieru = if let NodeProtocol::Mieru(settings) = &node.protocol {
        let previous = running.as_ref().map(|current| current.state.borrow());
        Some(super::mieru::managed(
            users,
            settings.clone(),
            previous.as_ref().and_then(|state| state.mieru.as_ref()),
        )?)
    } else {
        None
    };
    let vless_flow = match &node.protocol {
        NodeProtocol::Vless { flow, .. } => *flow,
        _ => None,
    };
    let (protocol, shadowsocks, vless_encryption) = match &node.protocol {
        NodeProtocol::Mieru(_) => (Protocol::Mieru, None, None),
        NodeProtocol::Vmess => (Protocol::Vmess, None, None),
        NodeProtocol::Trojan => (Protocol::Trojan, None, None),
        NodeProtocol::Hysteria2 { .. } => (Protocol::Hysteria2, None, None),
        NodeProtocol::Tuic(_) => (Protocol::Tuic, None, None),
        NodeProtocol::Anytls { .. } => (Protocol::Anytls, None, None),
        NodeProtocol::Vless { decryption, .. } => {
            let encryption = decryption
                .clone()
                .map(proxy_core::protocol::vless::encryption::Server::from_profile)
                .transpose()?
                .map(Arc::new);
            (Protocol::Vless, None, encryption)
        }
        NodeProtocol::Shadowsocks2022 { cipher, server_key } => {
            let size = if cipher == "2022-blake3-aes-128-gcm" {
                16
            } else {
                32
            };
            let keys = users
                .active_specs()
                .into_iter()
                .map(|user| {
                    let mut text = [0; 36];
                    let uuid = user.uuid.hyphenated().encode_lower(&mut text);
                    (user.uuid, STANDARD.encode(&uuid.as_bytes()[..size]))
                })
                .collect();
            let server = proxy_core::protocol::shadowsocks::Server::new(
                node.listen,
                cipher,
                server_key.clone(),
                Some(keys),
            )?;
            (Protocol::Shadowsocks, Some(server), None)
        }
    };
    if vless_flow.is_some() && vless_encryption.is_none() {
        ingress
            .as_mut()
            .context("managed Vision requires RAW with TLS or REALITY")?
            .enable_vision()?;
    }
    let mut state = NodeState {
        name: binding.name.clone(),
        protocol,
        ingress,
        quic,
        quic_transport,
        anytls,
        trojan,
        vmess,
        mieru,
        users: users.clone(),
        router,
        shadowsocks,
        vless_encryption,
        vless_flow,
        multiplex: Default::default(),
        xudp: Default::default(),
        staleness: Some((last_sync.clone(), binding.max_staleness)),
    };
    if let Some(current) = running.as_mut().filter(|current| {
        let udp_mieru = |node: &NodeState| {
            node.mieru
                .as_ref()
                .is_some_and(|config| config.network == proxy_config::MieruNetwork::Udp)
        };
        current.addr == node.listen
            && udp_mieru(&current.state.borrow()) == udp_mieru(&state)
            && current.endpoint.is_some()
                == (state.quic.is_some() || state.quic_transport.is_some())
    }) {
        ensure!(
            current.state.borrow().quic_transport.is_some() == state.quic_transport.is_some(),
            "changing the QUIC transport type requires a different listener address or a restart"
        );
        if let (Some(endpoint), Some(proposed)) = (&current.endpoint, &state.quic_transport) {
            endpoint.set_server_config(Some(proposed.clone()));
        }
        if let (Some(endpoint), Some(proposed)) = (&current.endpoint, &state.quic) {
            let previous = current.state.borrow();
            ensure!(
                previous
                    .quic
                    .as_ref()
                    .is_some_and(|config| config.obfs == proposed.obfs),
                "changing QUIC obfuscation requires a different listener address or a restart"
            );
            endpoint.set_server_config(Some(proposed.config.clone()));
        }
        state.multiplex = current.state.borrow().multiplex.clone();
        state
            .multiplex
            .update(node.multiplex.clone(), &state.router);
        let _ = current.state.send(Arc::new(state));
        current.config = node;
        return Ok(());
    }
    let listener = listeners::Bound::bind(node.listen, &state)
        .await
        .with_context(|| format!("bind {}", node.listen))?;
    let endpoint = listener.endpoint();
    state
        .multiplex
        .update(node.multiplex.clone(), &state.router);
    let (updates, rx) = watch::channel(Arc::new(state));
    let cancellation = shared.shutdown.child_token();
    let task = tokio::spawn(listener.serve(rx, shared.clone(), cancellation.clone()));
    if let Some(previous) = running.replace(Running {
        addr: node.listen,
        state: updates,
        endpoint,
        task,
        cancellation,
        config: node,
    }) {
        previous.cancellation.cancel();
    }
    Ok(())
}

async fn report_loop(
    binding: Binding,
    users: Arc<Users>,
    unconfirmed: Arc<Mutex<HashSet<u64>>>,
    stop: CancellationToken,
    interval: Duration,
    threshold: u64,
) {
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = sleep(interval) => {}
        }
        let (traffic, snapshots) = reportable(
            &users,
            threshold,
            &unconfirmed.lock().expect("report state poisoned"),
        );
        if !traffic.is_empty() {
            match binding.adapter.traffic(binding.id, &traffic).await {
                Ok(()) => {
                    for (user, upload, download) in snapshots {
                        user.acknowledge(upload, download);
                    }
                }
                Err(error) => {
                    unconfirmed
                        .lock()
                        .expect("report state poisoned")
                        .extend(traffic.keys().copied());
                    eprintln!(
                        "{}: traffic acknowledgement unknown, batch held: {error:#}",
                        binding.name
                    );
                }
            }
        }
        let online = users.online().into_iter().collect::<BTreeMap<_, _>>();
        if let Err(error) = binding.adapter.online(binding.id, &online).await {
            eprintln!("{}: online report: {error:#}", binding.name);
        }
    }
}

type Snapshots = Vec<(Arc<User>, u64, u64)>;

fn reportable(
    users: &Users,
    threshold: u64,
    unconfirmed: &HashSet<u64>,
) -> (BTreeMap<u64, [u64; 2]>, Snapshots) {
    let mut snapshots = users.counters();
    snapshots.retain(|(user, _, _)| !unconfirmed.contains(&user.spec.uid));
    let mut traffic = BTreeMap::<u64, [u64; 2]>::new();
    for (user, up, down) in &snapshots {
        let total = traffic.entry(user.spec.uid).or_default();
        total[0] = total[0].saturating_add(*up);
        total[1] = total[1].saturating_add(*down);
    }
    traffic.retain(|_, amount| amount[0].saturating_add(amount[1]) >= threshold);
    snapshots.retain(|(user, _, _)| traffic.contains_key(&user.spec.uid));
    (traffic, snapshots)
}
