use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use panel_adapters::{NodeMetrics, NodeStatus, TrafficError};
use proxy_core::users::Users;
use tokio::{sync::watch, task::spawn_blocking, time::sleep};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{Binding, ListenerHealth, system_status::Sampler};

const READY_SUFFIX: &str = ".ready.json";
const UNCONFIRMED_SUFFIX: &str = ".unconfirmed.json";
const MAX_BATCHES_PER_REPORT: usize = 4;

type Traffic = BTreeMap<u64, [u64; 2]>;

pub(super) async fn run(
    binding: Binding,
    users: std::sync::Arc<Users>,
    mut schedule: watch::Receiver<Option<(Duration, u64)>>,
    stop: CancellationToken,
    listener_health: ListenerHealth,
) {
    let mut journal = None;
    let started = std::time::Instant::now();
    let mut status_sampler = binding
        .adapter
        .wants_node_status()
        .then(|| Sampler::new(&binding.config));
    let mut status_warned = false;
    loop {
        let settings = *schedule.borrow_and_update();
        let threshold = tokio::select! {
            _ = stop.cancelled() => break,
            changed = schedule.changed() => {
                if changed.is_err() { break; }
                continue;
            }
            threshold = wait_for_report(settings) => threshold,
        };
        if let Err(error) = report(&binding, &users, &mut journal, threshold).await {
            log::warn!("{}: traffic report: {error:#}", binding.name);
        }
        let healthy = listener_health.is_healthy();
        let online: BTreeMap<u64, Vec<std::net::IpAddr>> = if healthy {
            users.online().into_iter().collect()
        } else {
            BTreeMap::new()
        };
        if let Err(error) = binding.adapter.online(binding.id, &online).await {
            log::warn!("{}: online report: {error:#}", binding.name);
        }
        let active_users = online.len() as u64;
        let active_connections = if healthy { users.active_connections() } else { 0 };
        let total_connections = users.total_connections();
        if let Some(sampler) = &mut status_sampler {
            let status = match sampler.sample().await {
                Ok(sample) => Some(NodeStatus {
                    cpu: sample.cpu,
                    mem: sample.mem,
                    swap: sample.swap.unwrap_or_default(),
                    disk: sample.disk.unwrap_or_default(),
                }),
                Err(error) if !status_warned => {
                    status_warned = true;
                    log::warn!("{}: node status sample: {error:#}", binding.name);
                    None
                }
                Err(error) => {
                    log::debug!("{}: node status sample: {error:#}", binding.name);
                    None
                }
            };
            let total_users = users.active_specs().len() as u64;
            let metrics = node_metrics(
                active_users,
                total_users,
                active_connections,
                total_connections,
                healthy,
                started.elapsed().as_secs(),
            );
            if let Err(error) = binding
                .adapter
                .node_status(binding.id, status.as_ref(), &metrics)
                .await
            {
                log::warn!("{}: node status report: {error:#}", binding.name);
            }
        }
    }

    if schedule.borrow().is_some()
        && let Err(error) = async {
            while collect(&binding, &users, &mut journal, 0).await?.1 {}
            Ok::<_, anyhow::Error>(())
        }
        .await
    {
        log::warn!("{}: save traffic at shutdown: {error:#}", binding.name);
    }
}

fn node_metrics(
    active_users: u64,
    total_users: u64,
    active_connections: u64,
    total_connections: u64,
    kernel_status: bool,
    uptime: u64,
) -> NodeMetrics {
    NodeMetrics {
        uptime,
        active_users,
        total_users,
        active_connections,
        total_connections,
        kernel_status,
    }
}

async fn wait_for_report(settings: Option<(Duration, u64)>) -> u64 {
    if let Some((interval, threshold)) = settings {
        sleep(interval).await;
        threshold
    } else {
        std::future::pending().await
    }
}

async fn open_journal<'a>(
    binding: &Binding,
    journal: &'a mut Option<Journal>,
) -> Result<&'a Journal> {
    if journal.is_none() {
        let directory = binding.traffic_cache.clone();
        let (opened, unconfirmed) = spawn_blocking(move || Journal::open(directory)).await??;
        if unconfirmed > 0 {
            log::warn!(
                "{}: {unconfirmed} traffic batches require reconciliation in {}",
                binding.name,
                opened.directory.display()
            );
        }
        *journal = Some(opened);
    }
    Ok(journal.as_ref().expect("traffic journal opened"))
}

async fn report(
    binding: &Binding,
    users: &Users,
    journal: &mut Option<Journal>,
    threshold: u64,
) -> Result<()> {
    for _ in 0..MAX_BATCHES_PER_REPORT {
        let (uses_journal, more) = collect(binding, users, journal, threshold).await?;
        if uses_journal {
            break;
        }
        if !more {
            return Ok(());
        }
    }
    if binding.adapter.traffic_limits().is_some() {
        return Ok(());
    }
    let journal = open_journal(binding, journal).await?;
    for _ in 0..MAX_BATCHES_PER_REPORT {
        let directory = journal.directory.clone();
        let Some(batch) = spawn_blocking(move || Batch::start(&directory)).await?? else {
            break;
        };
        match binding.adapter.traffic(binding.id, &batch.traffic).await {
            Ok(()) => batch.finish(true).await?,
            Err(TrafficError::NotApplied(error)) => {
                batch.finish(false).await?;
                return Err(error.context("panel did not apply traffic, queued for retry"));
            }
            Err(TrafficError::Unconfirmed(error)) => {
                log::warn!(
                    "{}: traffic acknowledgement unknown, retained {}: {error:#}",
                    binding.name,
                    batch.unconfirmed.display()
                );
                break;
            }
        }
    }
    Ok(())
}

async fn collect(
    binding: &Binding,
    users: &Users,
    journal: &mut Option<Journal>,
    threshold: u64,
) -> Result<(bool, bool)> {
    let snapshots = users.counters();
    let mut traffic = Traffic::new();
    for (user, up, down) in &snapshots {
        let total = traffic.entry(user.spec.uid).or_default();
        total[0] = total[0].saturating_add(*up);
        total[1] = total[1].saturating_add(*down);
    }
    traffic.retain(|_, amount| amount[0].saturating_add(amount[1]) >= threshold);
    let mut more = false;
    if let Some((users, bytes)) = binding.adapter.traffic_limits() {
        if let Some(last) = traffic.keys().nth(users).copied() {
            let _ = traffic.split_off(&last);
            more = true;
        }
        for [upload, download] in traffic.values_mut() {
            let next_up = (*upload).min(bytes);
            let next_down = (*download).min(bytes - next_up);
            more |= (*upload, *download) != (next_up, next_down);
            (*upload, *download) = (next_up, next_down);
        }
    }
    let spooled = match binding.adapter.spool_traffic(&traffic) {
        Some(persist) => {
            persist.await?;
            true
        }
        None => false,
    };
    if !spooled && !traffic.is_empty() {
        traffic = open_journal(binding, journal).await?.store(traffic).await?;
    }
    for (user, up, down) in snapshots {
        if let Some([saved_up, saved_down]) = traffic.get_mut(&user.spec.uid) {
            let up = up.min(*saved_up);
            let down = down.min(*saved_down);
            user.acknowledge(up, down);
            *saved_up -= up;
            *saved_down -= down;
        }
    }
    Ok((!spooled, more))
}

struct Journal {
    directory: PathBuf,
    _lock: File,
}

impl Journal {
    fn open(directory: PathBuf) -> Result<(Self, usize)> {
        fs::create_dir_all(&directory).context("create traffic journal")?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join("writer.lock"))
            .context("open traffic journal lock")?;
        lock.try_lock().context("lock traffic journal")?;
        let mut unconfirmed = 0;
        for file in fs::read_dir(&directory)? {
            if file?
                .file_name()
                .to_string_lossy()
                .ends_with(UNCONFIRMED_SUFFIX)
            {
                unconfirmed += 1;
            }
        }
        Ok((
            Self {
                directory,
                _lock: lock,
            },
            unconfirmed,
        ))
    }

    async fn store(&self, traffic: Traffic) -> Result<Traffic> {
        let directory = self.directory.clone();
        spawn_blocking(move || -> Result<_> {
            let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
            let path = directory.join(format!("{timestamp:020}-{}{READY_SUFFIX}", Uuid::new_v4()));
            let mut file = tempfile::NamedTempFile::new_in(&directory)?;
            serde_json::to_writer(&mut file, &traffic)?;
            file.flush()?;
            file.as_file().sync_all()?;
            file.persist_noclobber(path)
                .context("persist traffic batch")?;
            // The file is visible now. Keep its counters out of the next batch
            // even if the filesystem cannot flush the directory entry.
            if let Err(error) = sync_directory(&directory) {
                log::warn!("sync traffic journal {}: {error}", directory.display());
            }
            Ok(traffic)
        })
        .await?
    }
}

struct Batch {
    traffic: Traffic,
    ready: PathBuf,
    unconfirmed: PathBuf,
    directory: PathBuf,
}

impl Batch {
    fn start(directory: &Path) -> Result<Option<Self>> {
        let mut first = None;
        for file in fs::read_dir(directory)? {
            let file = file?;
            let name = file.file_name();
            if name
                .to_str()
                .is_some_and(|name| name.ends_with(READY_SUFFIX))
                && first.as_ref().is_none_or(|first| &name < first)
            {
                first = Some(name);
            }
        }
        let Some(name) = first else {
            return Ok(None);
        };
        let ready = directory.join(&name);
        let base = name
            .to_str()
            .and_then(|name| name.strip_suffix(READY_SUFFIX))
            .expect("ready batch file");
        let unconfirmed = directory.join(format!("{base}{UNCONFIRMED_SUFFIX}"));
        let traffic =
            serde_json::from_reader(File::open(&ready)?).context("read saved traffic batch")?;
        // After this rename a crash could occur after the panel applies the
        // report. The unconfirmed file is never replayed automatically.
        fs::rename(&ready, &unconfirmed).context("stage traffic batch for submission")?;
        sync_directory(directory)?;
        Ok(Some(Self {
            traffic,
            ready,
            unconfirmed,
            directory: directory.into(),
        }))
    }

    async fn finish(self, acknowledged: bool) -> Result<()> {
        spawn_blocking(move || -> Result<()> {
            if acknowledged {
                fs::remove_file(&self.unconfirmed).context("remove acknowledged traffic batch")?;
            } else {
                fs::rename(&self.unconfirmed, &self.ready).context("requeue traffic batch")?;
            }
            sync_directory(&self.directory)?;
            Ok(())
        })
        .await?
    }
}

pub(super) fn sync_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        net::{IpAddr, Ipv4Addr},
        sync::{Arc, Mutex},
        time::Duration,
    };

    use panel_adapters::{Node, NodeMetrics, NodeStatus, Panel, PanelFuture, TrafficError, Update, UserList};
    use proxy_core::users::{UserSpec, Users};
    use tokio::sync::watch;
    use tokio_util::sync::CancellationToken;
    use uuid::Uuid;

    use super::{super::{Binding, ListenerHealth, RunningHealth}, node_metrics, run};

    #[derive(Default)]
    struct RecordingPanel {
        online: Mutex<Vec<BTreeMap<u64, Vec<IpAddr>>>>,
        metrics: Mutex<Vec<NodeMetrics>>,
    }

    impl Panel for RecordingPanel {
        fn node<'a>(&'a self, _id: u64, _etag: Option<&'a str>) -> PanelFuture<'a, Update<Node>> {
            Box::pin(async { Ok(Update::Unchanged) })
        }

        fn users<'a>(&'a self, _id: u64, _etag: Option<&'a str>) -> PanelFuture<'a, Update<UserList>> {
            Box::pin(async { Ok(Update::Unchanged) })
        }

        fn traffic<'a>(
            &'a self,
            _id: u64,
            _traffic: &'a BTreeMap<u64, [u64; 2]>,
        ) -> PanelFuture<'a, (), TrafficError> {
            Box::pin(async { Ok(()) })
        }

        fn online<'a>(
            &'a self,
            _id: u64,
            online: &'a BTreeMap<u64, Vec<IpAddr>>,
        ) -> PanelFuture<'a, ()> {
            let snapshot = online.clone();
            Box::pin(async move {
                self.online.lock().unwrap().push(snapshot);
                Ok(())
            })
        }

        fn wants_node_status(&self) -> bool {
            true
        }

        fn node_status<'a>(
            &'a self,
            _id: u64,
            _status: Option<&'a NodeStatus>,
            metrics: &'a NodeMetrics,
        ) -> PanelFuture<'a, ()> {
            let snapshot = metrics.clone();
            Box::pin(async move {
                self.metrics.lock().unwrap().push(snapshot);
                Ok(())
            })
        }
    }

    #[test]
    fn node_metrics_distinguishes_active_and_total_users() {
        let metrics = node_metrics(2, 5, 3, 9, true, 42);
        assert_eq!(metrics.uptime, 42);
        assert_eq!(metrics.active_users, 2);
        assert_eq!(metrics.total_users, 5);
        assert_eq!(metrics.active_connections, 3);
        assert_eq!(metrics.total_connections, 9);
        assert!(metrics.kernel_status);
        let unhealthy = node_metrics(0, 5, 0, 9, false, 43);
        assert!(!unhealthy.kernel_status);
    }

    #[tokio::test]
    async fn listener_task_exit_or_panic_marks_unhealthy_and_clears_online() {
        let dir = tempfile::tempdir().unwrap();
        let panel = Arc::new(RecordingPanel::default());
        let binding = Binding {
            name: "test/node/12".into(),
            config: dir.path().join("oxrift.yaml"),
            geo_cache: dir.path().join("geo"),
            proxy: None,
            traffic_cache: dir.path().join("traffic"),
            certificate_dir: dir.path().join("certs"),
            acme_scope: dir.path().join("acme"),
            adapter: panel.clone(),
            id: 12,
            max_staleness: Duration::from_secs(60),
            admission: None,
            shared_devices: None,
            applied: None,
        };
        let users = Arc::new(Users::managed(false));
        let uuid = Uuid::parse_str("11111111-2222-4333-8444-555555555555").unwrap();
        users
            .replace(vec![UserSpec {
                uid: 7,
                uuid,
                flow: None,
                speed_limit: 0,
                device_limit: 0,
            }])
            .unwrap();
        let session = users
            .connect(uuid, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
            .unwrap();

        let listener_health = ListenerHealth::default();
        let running_health = RunningHealth::new();
        let (_flag, guard) = running_health.register();
        let crash = CancellationToken::new();
        let crash_trigger = crash.clone();
        let listener_task = tokio::spawn(async move {
            let _guard = guard;
            crash_trigger.cancelled().await;
            panic!("simulated listener crash");
        });
        listener_health.set(Some(running_health));

        let (_tx, rx) = watch::channel(Some((Duration::from_millis(40), 0u64)));
        let stop = CancellationToken::new();
        let reporter = tokio::spawn(run(
            binding,
            users.clone(),
            rx,
            stop.clone(),
            listener_health.clone(),
        ));

        // While the listener task is alive, reporting emits kernel_status=true and online user 7.
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let metrics = panel.metrics.lock().unwrap();
                let online = panel.online.lock().unwrap();
                if metrics.last().is_some_and(|m| m.kernel_status && m.active_users == 1 && m.active_connections == 1)
                    && online.last().is_some_and(|map| map.contains_key(&7))
                {
                    break;
                }
                drop(metrics);
                drop(online);
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("healthy report before listener crash");

        // Trigger the listener task panic; health must immediately flip false even without a sync.
        crash.cancel();
        assert!(listener_task.await.is_err());
        assert!(!listener_health.is_healthy());

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let metrics = panel.metrics.lock().unwrap();
                let online = panel.online.lock().unwrap();
                if metrics.last().is_some_and(|m| !m.kernel_status && m.active_users == 0 && m.active_connections == 0)
                    && online.last().is_some_and(BTreeMap::is_empty)
                {
                    break;
                }
                drop(metrics);
                drop(online);
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("unhealthy report and online clear after listener crash");

        stop.cancel();
        let _ = reporter.await;
        drop(session);
    }
}
