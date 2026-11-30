use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use panel_adapters::TrafficError;
use proxy_core::users::Users;
use tokio::{sync::watch, task::spawn_blocking, time::sleep};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::Binding;

const READY_SUFFIX: &str = ".ready.json";
const UNCONFIRMED_SUFFIX: &str = ".unconfirmed.json";
const MAX_BATCHES_PER_REPORT: usize = 4;

type Traffic = BTreeMap<u64, [u64; 2]>;

pub(super) async fn run(
    binding: Binding,
    users: std::sync::Arc<Users>,
    mut schedule: watch::Receiver<Option<(Duration, u64)>>,
    stop: CancellationToken,
) {
    let mut journal = None;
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
        let online = users.online().into_iter().collect::<BTreeMap<_, _>>();
        if let Err(error) = binding.adapter.online(binding.id, &online).await {
            log::warn!("{}: online report: {error:#}", binding.name);
        }
    }

    if schedule.borrow().is_some()
        && let Err(error) = async {
            let journal = open_journal(&binding, &mut journal).await?;
            journal.collect(&users, 0).await
        }
        .await
    {
        log::warn!("{}: save traffic at shutdown: {error:#}", binding.name);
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
    let journal = open_journal(binding, journal).await?;
    journal.collect(users, threshold).await?;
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

    async fn collect(&self, users: &Users, threshold: u64) -> Result<()> {
        let snapshots = users.counters();
        let mut traffic = Traffic::new();
        for (user, up, down) in &snapshots {
            let total = traffic.entry(user.spec.uid).or_default();
            total[0] = total[0].saturating_add(*up);
            total[1] = total[1].saturating_add(*down);
        }
        traffic.retain(|_, amount| amount[0].saturating_add(amount[1]) >= threshold);
        if traffic.is_empty() {
            return Ok(());
        }
        let directory = self.directory.clone();
        let traffic = spawn_blocking(move || -> Result<_> {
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
        .await??;
        for (user, up, down) in snapshots {
            if traffic.contains_key(&user.spec.uid) {
                user.acknowledge(up, down);
            }
        }
        Ok(())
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

fn sync_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
