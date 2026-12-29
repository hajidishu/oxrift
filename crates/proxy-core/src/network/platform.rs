//! Optional hooks supplied by the single embedded host. No callbacks in CLI mode.
use std::{
    net::SocketAddr,
    sync::{
        RwLock,
        atomic::{AtomicBool, Ordering},
    },
};

pub trait Platform: Send + Sync {
    #[cfg(unix)]
    fn protect(&self, fd: std::os::fd::RawFd) -> bool;
    fn owner(&self, source: SocketAddr, remote: SocketAddr, tcp: bool) -> Option<(u32, String)>;
}
static HOST: RwLock<Option<Box<dyn Platform>>> = RwLock::new(None);
static ENABLED: AtomicBool = AtomicBool::new(false);

/// Replacing a hook waits for all in-flight callbacks to finish.
pub fn install(host: Option<Box<dyn Platform>>) {
    let mut lock = HOST.write().expect("platform hooks");
    ENABLED.store(host.is_some(), Ordering::Release);
    *lock = host;
}
pub(super) fn enabled() -> bool {
    cfg!(unix) && ENABLED.load(Ordering::Acquire)
}
#[cfg(unix)]
pub(super) fn protect(fd: std::os::fd::RawFd) -> std::io::Result<()> {
    if enabled()
        && HOST
            .read()
            .expect("platform hooks")
            .as_ref()
            .is_some_and(|h| !h.protect(fd))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "host rejected outgoing socket",
        ));
    }
    Ok(())
}
tokio::task_local! {static REMOTE: SocketAddr;}
pub fn from_tun<F: Future>(target: SocketAddr, future: F) -> impl Future<Output = F::Output> {
    REMOTE.scope(target, future)
}
pub(crate) fn remote() -> Option<SocketAddr> {
    REMOTE.try_with(|v| *v).ok()
}
pub(crate) fn owner(
    source: SocketAddr,
    target: Option<SocketAddr>,
    tcp: bool,
) -> Option<(u32, String)> {
    let target = target?;
    HOST.read().ok()?.as_ref()?.owner(source, target, tcp)
}
