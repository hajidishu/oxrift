mod gsettings;
mod kde;
use super::Target;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    env,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub(super) fn directory() -> Option<PathBuf> {
    env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|d| d.is_absolute())
        .or_else(|| env::var_os("HOME").map(|p| PathBuf::from(p).join(".local/state")))
        .map(|d| d.join("oxrift"))
}
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Desktop {
    Gnome,
    Cinnamon,
    Kde5,
    Kde6,
}
impl Desktop {
    fn detect() -> Result<Self> {
        let session = [
            "XDG_CURRENT_DESKTOP",
            "XDG_SESSION_DESKTOP",
            "DESKTOP_SESSION",
        ]
        .iter()
        .filter_map(|key| env::var(key).ok())
        .collect::<Vec<_>>()
        .join(":")
        .to_ascii_lowercase();
        ensure!(
            !session.is_empty() || env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some(),
            "no desktop session"
        );
        if session.contains("kde") || session.contains("plasma") {
            return kde::detect();
        }
        gsettings::detect(session.contains("cinnamon"))
    }
    fn read(self) -> Result<Options> {
        let values = match self {
            Self::Gnome | Self::Cinnamon => gsettings::read(self)?,
            _ => kde::read(self)?,
        };
        Ok(Options {
            desktop: self,
            values,
        })
    }
}
pub(super) fn backend() -> Result<&'static str> {
    Ok(match Desktop::detect()? {
        Desktop::Gnome => "gnome",
        Desktop::Cinnamon => "cinnamon",
        Desktop::Kde5 => "kde5",
        Desktop::Kde6 => "kde6",
    })
}

// Run desktop tools without a shell. Never wait indefinitely for a broken session bus.
fn run(program: &str, args: &[&str]) -> Result<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("start {program}"))?;
    let start = Instant::now();
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        if start.elapsed() > Duration::from_secs(4) {
            let _ = child.kill();
            let _ = child.wait();
            bail!("{program} timed out")
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let result = child.wait_with_output()?;
    ensure!(
        result.status.success(),
        "{program} failed ({})",
        result.status
    );
    Ok(String::from_utf8(result.stdout)?
        .trim_end_matches('\n')
        .to_owned())
}

#[derive(Serialize, Deserialize, PartialEq)]
pub(super) struct Options {
    desktop: Desktop,
    values: Vec<String>,
}
impl Options {
    pub(super) fn pair(target: &Target) -> Result<(Self, Self)> {
        let desktop = Desktop::detect()?;
        let previous = desktop.read()?;
        let values = match desktop {
            Desktop::Gnome | Desktop::Cinnamon => gsettings::desired(target),
            _ => kde::desired(target),
        };
        Ok((previous, Self { desktop, values }))
    }
    pub(super) fn matches(&self) -> Result<bool> {
        Ok(&self.desktop.read()? == self)
    }
    pub(super) fn replace(&self, from: &Self, rollback: bool) -> Result<()> {
        let current = self.desktop.read()?;
        ensure!(
            self.desktop == from.desktop
                && self.values.len() == current.values.len()
                && from.values.len() == current.values.len(),
            "invalid desktop proxy backup"
        );
        if current == *self {
            return Ok(());
        }
        if !rollback {
            ensure!(&current == from, "proxy changed during update");
        }
        // Mode is written last. Recover an interrupted multi-key write only when
        // the observed state is a combination of our original and intended values.
        for (i, value) in current.values.iter().enumerate() {
            if value != &from.values[i] && value != &self.values[i] {
                return Ok(());
            }
        }
        for (i, value) in self.values.iter().enumerate() {
            if value == &current.values[i] {
                continue;
            }
            match self.desktop {
                Desktop::Gnome | Desktop::Cinnamon => gsettings::write(self.desktop, i, value)?,
                _ => kde::write(self.desktop, i, value)?,
            }
        }
        if rollback {
            ensure!(self.matches()?, "failed to restore desktop proxy");
        }
        Ok(())
    }
}
