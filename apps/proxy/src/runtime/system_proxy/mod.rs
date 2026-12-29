#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;
#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(windows)]
use windows as platform;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
mod recovery;

use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};

#[derive(Clone, PartialEq)]
pub(super) struct Target {
    pub config: String,
    pub inbound: String,
    address: SocketAddr,
    bypass: Vec<String>,
}
impl Target {
    pub fn new(
        config: &str,
        inbound: &str,
        protocol: proxy_config::Protocol,
        mut address: SocketAddr,
        bypass: Option<Vec<String>>,
    ) -> Result<Self> {
        ensure!(
            matches!(
                protocol,
                proxy_config::Protocol::Http | proxy_config::Protocol::Mixed
            ) && address.port() > 0,
            "system_proxy requires an HTTP or Mixed inbound with a fixed port"
        );
        if address.ip().is_unspecified() {
            address.set_ip(if address.is_ipv4() {
                std::net::Ipv4Addr::LOCALHOST.into()
            } else {
                std::net::Ipv6Addr::LOCALHOST.into()
            });
        }
        if let Some(list) = &bypass {
            proxy_config::validate_bypass(list)?;
        }
        let bypass = bypass.unwrap_or_else(|| {
            let loopback = if cfg!(windows) { "127.*" } else { "127.0.0.1" };
            vec!["localhost".into(), loopback.into(), "::1".into()]
        });
        Ok(Self {
            config: config.into(),
            inbound: inbound.into(),
            address,
            bypass,
        })
    }
}

#[derive(Default)]
struct State {
    target: Option<Target>,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    session: Option<recovery::Session>,
    stopped: bool,
}
#[derive(Clone, Default)]
pub(super) struct Manager(Arc<Mutex<State>>);
impl Manager {
    async fn run<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut State) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let state = self.0.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = state.lock().expect("system proxy");
            ensure!(!guard.stopped, "system proxy controller stopped");
            operation(&mut guard)
        })
        .await?
    }
    pub async fn set(&self, target: Option<Target>) -> Result<()> {
        self.run(move |s| s.set(target)).await
    }
    #[cfg(target_os = "macos")]
    pub async fn follow_network(self, shutdown: tokio_util::sync::CancellationToken) {
        loop {
            tokio::select! {
                _=shutdown.cancelled()=>break,
                _=tokio::time::sleep(std::time::Duration::from_secs(4))=>{}
            }
            if self.0.lock().expect("system proxy").target.is_none() {
                continue;
            }
            if let Err(error) = self
                .run(|s| {
                    let Some(session) = &s.session else {
                        return Ok(());
                    };
                    let Ok(service) = macos::primary() else {
                        return Ok(());
                    };
                    if session.on_service(&service) || !session.effective()? {
                        return Ok(());
                    }
                    let target = s.target.clone();
                    s.clear()?;
                    s.session = recovery::Session::open(target.as_ref())?;
                    s.target = target;
                    Ok(())
                })
                .await
            {
                log::warn!("updating macOS proxy after network change: {error:#}");
            }
        }
    }
    pub async fn stop(&self) -> Result<()> {
        self.run(|s| {
            s.stopped = true;
            s.clear()
        })
        .await
    }
    pub async fn status(&self) -> Result<Value> {
        self.run(|s| {
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            let (backend, effective) = (
                platform::backend().ok(),
                s.session
                    .as_ref()
                    .map(recovery::Session::effective)
                    .transpose()?
                    .unwrap_or(false),
            );
            #[cfg(target_os = "macos")]
            let effective = effective
                && macos::primary().is_ok_and(|id| {
                    s.session
                        .as_ref()
                        .is_some_and(|session| session.on_service(&id))
                });
            #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
            let (backend, effective) = (None::<&str>, false);
            let t = s.target.as_ref();
            Ok(json!({
                "supported": backend.is_some(), "backend": backend,
                "enabled": t.is_some(), "effective": effective,
                "config": t.map(|t| &t.config), "inbound": t.map(|t| &t.inbound),
                "address": t.map(|t| t.address), "bypass": t.map(|t| &t.bypass)
            }))
        })
        .await
    }
    pub fn owns(&self, config: &str, inbound: &str) -> bool {
        self.0
            .lock()
            .expect("system proxy")
            .target
            .as_ref()
            .is_some_and(|t| t.config == config && t.inbound == inbound)
    }
}
impl State {
    fn clear(&mut self) -> Result<()> {
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        if let Some(session) = &mut self.session {
            session.restore()?;
            self.session = None;
        }
        self.target = None;
        Ok(())
    }
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    fn set(&mut self, target: Option<Target>) -> Result<()> {
        let previous = self.target.clone();

        let retry = if let Some(session) = &self.session {
            session.effective()?
        } else {
            false
        };
        if previous == target && retry {
            return Ok(());
        }
        self.clear()?;
        match recovery::Session::open(target.as_ref()) {
            Ok(session) => {
                self.session = session;
                self.target = target;
                Ok(())
            }
            Err(e) => {
                if retry && target.is_some() {
                    self.session = recovery::Session::open(previous.as_ref())?;
                    self.target = previous;
                }
                Err(e)
            }
        }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    fn set(&mut self, target: Option<Target>) -> Result<()> {
        ensure!(
            target.is_none(),
            "system proxy unavailable on this platform"
        );
        Ok(())
    }
}
