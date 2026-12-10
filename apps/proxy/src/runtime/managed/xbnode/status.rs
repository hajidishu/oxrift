use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::Result;
use panel_adapters::{MachineStatus, Usage, Xboard};
use tokio::{sync::watch, time::sleep};
use tokio_util::sync::CancellationToken;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[derive(Clone, Copy)]
struct Cpu {
    total: u64,
    idle: u64,
}

struct Sample {
    cpu: Cpu,
    mem: Usage,
    swap: Option<Usage>,
    disk: Option<Usage>,
}

pub(super) async fn report(
    panel: Arc<Xboard>,
    config: PathBuf,
    name: String,
    mut schedule: watch::Receiver<Option<Duration>>,
    stop: CancellationToken,
) {
    let path = config
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_owned();
    let mut previous = None;
    let mut delay = Duration::ZERO;
    loop {
        let interval = *schedule.borrow_and_update();
        tokio::select! {
            _ = stop.cancelled() => break,
            changed = schedule.changed() => {
                if changed.is_err() { break; }
                delay = Duration::ZERO;
                continue;
            },
            _ = sleep(delay), if interval.is_some() => {}
        }
        delay = interval.expect("machine has an active report schedule");
        let path = path.clone();
        let report = async {
            let sample = tokio::task::spawn_blocking(move || collect(&path)).await??;
            let (total, idle) = previous.replace(sample.cpu).map_or(
                (sample.cpu.total, sample.cpu.idle),
                |old: Cpu| {
                    (
                        sample.cpu.total.saturating_sub(old.total),
                        sample.cpu.idle.saturating_sub(old.idle),
                    )
                },
            );
            let cpu = if total == 0 {
                0.0
            } else {
                100.0 * (total.saturating_sub(idle) as f64 / total as f64)
            };
            panel
                .machine_status(MachineStatus {
                    cpu,
                    mem: sample.mem,
                    swap: sample.swap,
                    disk: sample.disk,
                })
                .await
        };
        tokio::select! {
            _ = stop.cancelled() => break,
            result = report => {
                if let Err(error) = result { log::warn!("{name}: Xboard machine status: {error:#}"); }
            }
        }
    }
}

fn collect(path: &Path) -> Result<Sample> {
    #[cfg(target_os = "linux")]
    return linux::collect(path);
    #[cfg(windows)]
    return windows::collect(path);
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = path;
        anyhow::bail!("machine status collection is available on Linux and Windows")
    }
}

fn usage(total: u64, free: u64) -> Usage {
    Usage {
        total,
        used: total.saturating_sub(free),
    }
}
