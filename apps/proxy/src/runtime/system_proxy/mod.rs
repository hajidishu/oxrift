#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub(super) use windows::apply;

#[cfg(not(windows))]
pub(super) struct Guard;

#[cfg(not(windows))]
impl Guard {
    pub fn restore(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

#[cfg(not(windows))]
pub(super) fn apply(address: Option<std::net::SocketAddr>) -> anyhow::Result<Guard> {
    anyhow::ensure!(address.is_none(), "system_proxy is supported on Windows");
    Ok(Guard)
}
