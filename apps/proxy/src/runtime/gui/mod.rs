//! Host-owned client operation. No control channel is created by normal CLI runs.
mod commands;
mod probe;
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
pub(super) struct Source {
    monitor: Arc<proxy_core::routing::monitor::Monitor>,
    path: PathBuf,
    fixed: blake3::Hash,
    policy: watch::Sender<Policy>,
    pub(super) senders: BTreeMap<String, watch::Sender<Arc<NodeState>>>,
    tasks: JoinSet<()>,
    stop: CancellationToken,
    reloadable: bool,
}
impl Source {
    pub(super) fn refresh(&mut self, source: &mut local::Prepared) {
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
    since: Instant,
}

// Only the policy and referenced resources may change while the OS owns a listener.
fn fingerprint(yaml: &str) -> Result<blake3::Hash> {
    let value: yaml_serde::Value = yaml_serde::from_str(yaml.trim_start_matches('\u{feff}'))?;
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
            since: Instant::now(),
        });
        Ok(prepared)
    }
}
impl Live {
    fn status(&self) -> Value {
        let sources=self.sources.iter().map(|(name,source)|{
            let current=source.policy.borrow();let stats=source.monitor.totals();
            (name.clone(),json!({"upload":stats.up,"download":stats.down,"tcp":stats.tcp,"udp":stats.udp,"outbounds":current.router.outbound_names().collect::<Vec<_>>(),
                "dns_entries":current.router.resolver().cache_entries(),"fake_ip_entries":current.fake.as_ref().map_or(0,|f|f.len()),
                "reloadable":source.reloadable}))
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
            next.listeners
                .iter()
                .all(|(_, n)| source.senders.get(&n.name).is_some_and(|s| !s.is_closed())),
            "listener unavailable"
        );
        next.router.monitor(source.monitor.clone())?;
        source.stop.cancel();
        source.tasks.shutdown().await;
        source.stop = self.shared.shutdown.child_token();
        source.refresh(&mut next);
        source.policy.send_replace(Policy::new(&next));
        for (_, node) in next.listeners {
            let sender = &source.senders[&node.name];
            sender.send_replace(node);
        }
        Ok(())
    }
}
