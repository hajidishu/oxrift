use super::{
    Target,
    platform::{self, Options},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{fs, io::Write, path::PathBuf};

#[derive(Serialize, Deserialize)]
struct Record {
    #[cfg(target_os = "linux")]
    #[serde(default)]
    partial: bool,
    previous: Options,
    applied: Options,
}
pub(super) struct Session {
    _lock: fs::File,
    path: PathBuf,
    record: Option<Record>,
}
impl Session {
    pub(super) fn open(target: Option<&Target>) -> Result<Option<Self>> {
        let Some(directory) = platform::directory() else {
            ensure!(target.is_none(), "missing user data directory");
            return Ok(None);
        };
        let path = directory.join("system-proxy.json");
        if target.is_none() && !path.try_exists()? {
            return Ok(None);
        }
        fs::create_dir_all(&directory)?;
        let lock = fs::File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join("system-proxy.lock"))?;
        if let Err(e) = lock.try_lock() {
            return if target.is_none() {
                Ok(None)
            } else {
                Err(e).context("another Oxrift instance may own the system proxy")
            };
        }
        let record = if path.try_exists()? {
            Some(
                serde_json::from_slice(&fs::read(&path)?)
                    .context("read system proxy recovery record")?,
            )
        } else {
            None
        };
        let mut session = Self {
            _lock: lock,
            path,
            record,
        };
        session.restore()?;
        let Some(target) = target else {
            return Ok(None);
        };
        let (previous, applied) = Options::pair(target)?;
        let record = Record {
            previous,
            applied,
            #[cfg(target_os = "linux")]
            partial: true,
        };
        session.record = Some(record);
        session.save()?;
        let r = session.record.as_ref().expect("saved record");
        r.applied.replace(&r.previous, false)?;
        ensure!(r.applied.matches()?, "system did not retain proxy settings");
        #[cfg(target_os = "linux")]
        {
            session.record.as_mut().expect("saved record").partial = false;
            session.save()?;
        }
        Ok(Some(session))
    }
    fn save(&self) -> Result<()> {
        let directory = self.path.parent().context("missing state directory")?;
        let record = self.record.as_ref().context("missing proxy record")?;
        let mut temp = tempfile::NamedTempFile::new_in(directory)?;
        serde_json::to_writer(&mut temp, &record)?;
        temp.flush()?;
        temp.as_file().sync_all()?;
        temp.persist(&self.path)?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    pub(super) fn on_service(&self, service: &str) -> bool {
        self.record
            .as_ref()
            .is_some_and(|r| r.applied.service == service)
    }
    pub(super) fn effective(&self) -> Result<bool> {
        self.record
            .as_ref()
            .context("missing proxy record")?
            .applied
            .matches()
    }
    pub(super) fn restore(&mut self) -> Result<()> {
        if let Some(r) = &self.record {
            #[cfg(target_os = "linux")]
            if r.partial || r.applied.matches()? {
                if !r.partial {
                    self.record.as_mut().expect("saved record").partial = true;
                    self.save()?;
                }
                let r = self.record.as_ref().expect("saved record");
                r.previous.replace(&r.applied, true)?;
            }
            #[cfg(not(target_os = "linux"))]
            if r.applied.matches()? {
                r.previous.replace(&r.applied, true)?;
            }
            fs::remove_file(&self.path)?;
            self.record = None;
        }
        Ok(())
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        if let Err(e) = self.restore() {
            log::error!("system proxy recovery: {e:#}");
        }
    }
}
