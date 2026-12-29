//! Host-owned client operation. No control channel is created by normal CLI runs.
mod commands;
mod connections;
mod groups;
mod jobs;
use super::probe;
pub use super::tun::PacketPort;
pub use commands::Controller;

use super::{Instance, Prepared, Shared, connections::NodeState, local};
use anyhow::{Context, Result, ensure};
use proxy_core::{
    dns::{FakeIp, Service},
    routing::Router,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};
use tokio::{sync::watch, task::JoinSet};
use tokio_util::sync::CancellationToken;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    #[serde(default)]
    pub track_connections: bool,
    #[serde(default = "default_path")]
    pub path: PathBuf,
    pub yaml: Option<String>,
    #[serde(default)]
    pub configs: BTreeMap<String, String>,
}
fn default_path() -> PathBuf {
    PathBuf::from("oxrift.yaml")
}

pub(super) struct Policy {
    pub(super) router: Arc<Router>,
    pub(super) fake: Option<Arc<FakeIp>>,
    pub(super) dns: Option<Arc<Service>>,
}
impl Policy {
    fn new(source: &local::Prepared) -> Self {
        let router = source.router.clone();
        let fake = source.fake_ip.clone();
        let dns = Some(Arc::new(Service::new(
            router.resolver().clone(),
            fake.clone(),
        )));
        Self { router, fake, dns }
    }
}
pub(super) struct Binding {
    pub(super) addr: std::net::SocketAddr,
    pub(super) updates: watch::Sender<Arc<NodeState>>,
    pub(super) cancel: CancellationToken,
}
pub(super) struct Source {
    ports: JoinSet<()>,
    system_proxy: Option<String>,
    monitor: Arc<proxy_core::routing::monitor::Monitor>,
    path: PathBuf,
    fixed: blake3::Hash,
    policy: watch::Sender<Policy>,
    pub(super) senders: BTreeMap<String, Binding>,
    tasks: JoinSet<()>,
    stop: CancellationToken,
    reloadable: bool,
}
impl Source {
    pub(super) fn refresh(&mut self, source: &mut local::Prepared) {
        if source.router.has_checks() {
            self.tasks
                .spawn(probe::run(source.router.clone(), self.stop.clone()));
        }
        if let Some((data, task)) = source.refresh.take() {
            self.tasks.spawn(task.run(data, self.stop.clone()));
        }
        for task in source.rules.1.drain(..) {
            self.tasks
                .spawn(task.run(source.rules.0.clone(), self.stop.clone()));
        }
    }
}
pub(super) struct Live {
    pub(super) sources: BTreeMap<String, Source>,
    shared: Arc<Shared>,
    path: PathBuf,
    proxy: Option<reqwest::Proxy>,
    pub(super) level: proxy_config::LogLevel,
    since: Instant,
}

// Only the policy and referenced resources may change while the OS owns a listener.
fn fingerprint(yaml: &str) -> Result<blake3::Hash> {
    let mut value: yaml_serde::Value = yaml_serde::from_str(yaml.trim_start_matches('\u{feff}'))?;
    if let Some(inbounds) = value
        .get_mut("inbounds")
        .and_then(yaml_serde::Value::as_mapping_mut)
    {
        for (_, entry) in inbounds.iter_mut() {
            if matches!(
                entry["protocol"].as_str(),
                Some("http" | "mixed" | "socks5")
            ) && let Some(map) = entry.as_mapping_mut()
            {
                map.remove("listen");
            }
        }
    }
    let fixed = [&value["inbounds"], &value["user_sets"]];
    Ok(blake3::hash(yaml_serde::to_string(&fixed)?.as_bytes()))
}
impl Input {
    pub async fn prepare(mut self) -> Result<Prepared> {
        proxy_core::security::init_crypto();
        let path = self.path;
        let config = match self.yaml {
            Some(yaml) => proxy_config::parse_main(&yaml, &path)?,
            None => proxy_config::load(&path)?,
        };
        ensure!(
            config.remote_configs.is_empty(),
            "GUI hosts use local config_files only"
        );
        let system_proxy = config.system_proxy.as_ref().filter(|s| s.enabled).cloned();
        let selected = config
            .tun
            .as_ref()
            .filter(|t| t.enabled)
            .and_then(|t| t.config.clone());
        let mut files = BTreeMap::new();
        let base = path.parent().unwrap_or(Path::new("."));
        for (name, file) in &config.config_files {
            let file = base.join(file);
            if !self.configs.contains_key(name) {
                self.configs
                    .insert(name.clone(), tokio::fs::read_to_string(&file).await?);
            }
            files.insert(name.clone(), (file, fingerprint(&self.configs[name])?));
        }
        let level = config.logging.level;
        let mut prepared = super::prepare_input(config, &path, self.configs).await?;
        let mut sources = BTreeMap::new();
        for source in &prepared.local {
            let (file, fixed) = files
                .remove(&source.name)
                .context("missing config source")?;
            let monitor = Arc::new(proxy_core::routing::monitor::Monitor::new(
                self.track_connections,
            ));
            source.router.monitor(monitor.clone())?;
            let (policy, rx) = watch::channel(Policy::new(source));
            if selected.as_ref() == Some(&source.name)
                && let Some(tun) = prepared.tun.as_mut()
            {
                tun.live = Some(rx);
            }
            let reloadable = source.certificates.is_empty()
                && source
                    .listeners
                    .iter()
                    .all(|(_, node)| node.wireguard.is_none() && node.tproxy.is_none());
            sources.insert(
                source.name.clone(),
                Source {
                    ports: JoinSet::new(),
                    system_proxy: system_proxy
                        .as_ref()
                        .filter(|s| s.config.as_ref() == Some(&source.name))
                        .and_then(|s| s.inbound.clone()),
                    monitor,
                    path: file,
                    fixed,
                    policy,
                    senders: Default::default(),
                    tasks: JoinSet::new(),
                    stop: prepared.shared.shutdown.child_token(),
                    reloadable,
                },
            );
        }
        prepared.live = Some(Live {
            sources,
            shared: prepared.shared.clone(),
            path,
            proxy: prepared.control_egress.as_ref().map(|e| e.proxy()),
            level,
            since: Instant::now(),
        });
        Ok(prepared)
    }
}
impl Live {
    pub(super) async fn join(&mut self) {
        for source in self.sources.values_mut() {
            source.tasks.shutdown().await;
            source.ports.shutdown().await;
        }
    }

    fn status(&self) -> Value {
        let sources=self.sources.iter().map(|(name,source)|{
            let current=source.policy.borrow();let stats=source.monitor.totals();
            (name.clone(),json!({"upload":stats.up,"download":stats.down,"tcp":stats.tcp,"udp":stats.udp,"default_outbound":current.router.default_outbound(),"interrupt_existing_connections":current.router.interrupt_existing_connections(),
                "outbound_labels":current.router.outbound_labels(),"outbounds":current.router.outbound_names().collect::<Vec<_>>(),
                "dns_entries":current.router.resolver().cache_entries(),"fake_ip_entries":current.fake.as_ref().map_or(0,|f|f.len()),
                "closed":source.monitor.history_len(),"reloadable":source.reloadable}))
        }).collect::<BTreeMap<_,_>>();
        json!({"running":true,"uptime_ms":self.since.elapsed().as_millis(),"configs":sources})
    }
    async fn reload(&mut self, name: &str, yaml: Option<String>) -> Result<()> {
        let source = self.sources.get_mut(name).context("unknown config")?;
        ensure!(source.reloadable, "this listener requires restart");
        let yaml = match yaml {
            Some(text) => text,
            None => tokio::fs::read_to_string(&source.path).await?,
        };
        ensure!(
            fingerprint(&yaml)? == source.fixed,
            "inbounds or user_sets changed, restart required"
        );
        let settings = proxy_config::parse_proxy(&yaml, &source.path)?;
        let mut next = local::prepare(
            name,
            &source.path,
            settings,
            &self.path,
            self.proxy.clone(),
            &self.shared.acme,
        )
        .await?;
        {
            let old = source.policy.borrow();
            match (&mut next.fake_ip, &old.fake) {
                (Some(new), Some(previous)) => Arc::get_mut(new)
                    .context("shared candidate pool")?
                    .reuse_pool(previous)?,
                (None, None) => {}
                _ => anyhow::bail!("changing Fake-IP mode requires restart"),
            }
        }
        ensure!(
            next.listeners.iter().all(|(_, n)| source
                .senders
                .get(&n.name)
                .is_some_and(|s| !s.updates.is_closed())),
            "listener unavailable"
        );
        // Pre-bind all replacement sockets before publishing any part of this generation.
        let mut replacements = BTreeMap::new();
        for (addr, node) in &next.listeners {
            if source.senders[&node.name].addr == *addr {
                continue;
            }
            ensure!(
                source.system_proxy.as_ref() != Some(&node.name),
                "system proxy endpoint requires restart"
            );
            ensure!(
                matches!(
                    node.protocol,
                    proxy_config::Protocol::Socks5
                        | proxy_config::Protocol::Http
                        | proxy_config::Protocol::Mixed
                ),
                "listener change requires restart"
            );
            let listener = super::listeners::Bound::bind(*addr, node)
                .await
                .with_context(|| format!("bind {} on {addr}", node.name))?;
            replacements.insert(node.name.clone(), listener);
        }
        next.router.inherit_choices(&source.policy.borrow().router);
        next.router.monitor(source.monitor.clone())?;
        source.stop.cancel();
        source.tasks.shutdown().await;
        source.stop = self.shared.shutdown.child_token();
        source.refresh(&mut next);
        source.policy.send_replace(Policy::new(&next));
        while source.ports.try_join_next().is_some() {}
        for (addr, node) in next.listeners {
            let binding = source
                .senders
                .get_mut(&node.name)
                .expect("validated listener");
            if let Some(listener) = replacements.remove(&node.name) {
                let (updates, rx) = watch::channel(node);
                let cancel = self.shared.shutdown.child_token();
                source
                    .ports
                    .spawn(listener.serve(rx, self.shared.clone(), cancel.clone()));
                binding.cancel.cancel();
                *binding = Binding {
                    updates,
                    addr,
                    cancel,
                };
            } else {
                binding.updates.send_replace(node);
            }
        }
        crate::logging::event("reloaded", name);
        Ok(())
    }
}
