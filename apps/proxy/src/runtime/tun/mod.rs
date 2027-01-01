#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(windows)]
use windows as platform;

mod device;
mod forward;
use device::Device;
pub use device::PacketPort;

use std::{path::PathBuf, sync::Arc};

use anyhow::Result;
use proxy_config::Tun;
use proxy_core::{dns, routing::Router};

use super::connections::Shared;

pub(super) struct Selected {
    external: Option<Device>,
    pub(super) live: Option<tokio::sync::watch::Receiver<super::gui::Policy>>,
    name: String,
    settings: Tun,
    router: Arc<Router>,
    fake: Option<Arc<dns::FakeIp>>,
    other_pools: Vec<ipnet::IpNet>,
    #[cfg(windows)]
    wintun_dll: Option<PathBuf>,
}

impl Selected {
    pub fn new(
        name: String,
        settings: Tun,
        router: Arc<Router>,
        fake: Option<Arc<dns::FakeIp>>,
        pools: &[(&str, ipnet::IpNet)],
        wintun_dll: Option<PathBuf>,
    ) -> Result<Self> {
        #[cfg(not(windows))]
        let _ = wintun_dll;
        {
            let active = fake.as_ref().map_or_else(Vec::new, |fake| fake.ranges());
            if !active.is_empty() {
                anyhow::ensure!(
                    settings.auto_route && settings.dns_mode != proxy_config::TunDnsMode::Disabled,
                    "dns.fake_ip requires a selected TUN with auto_route and dns_mode: native or hijack"
                );
                for pool in &active {
                    anyhow::ensure!(
                        settings
                            .addresses
                            .iter()
                            .any(|net| net.addr().is_ipv4() == pool.addr().is_ipv4()),
                        "dns.fake_ip address family {pool} is absent from tun.addresses"
                    );
                    for net in settings.addresses.iter().chain(&settings.route_exclude) {
                        anyhow::ensure!(
                            !net.contains(&pool.network()) && !pool.contains(&net.network()),
                            "Fake-IP range {pool} overlaps TUN network {net}"
                        );
                    }
                }
            }
            let other_pools = pools
                .iter()
                .map(|(_, pool)| *pool)
                .filter(|pool| !active.contains(pool))
                .collect();
            Ok(Self {
                live: None,
                external: None,
                name,
                settings,
                router,
                fake,
                other_pools,
                #[cfg(windows)]
                wintun_dll,
            })
        }
    }
    #[cfg(target_os = "linux")]
    pub fn auto_route(&self) -> bool {
        self.settings.auto_route
    }

    pub(super) fn packets(&mut self) -> Arc<PacketPort> {
        let (device, port) = Device::packets(usize::from(self.settings.mtu));
        self.external = Some(device);
        port
    }
    #[cfg(unix)]
    pub(super) fn attach_fd(&mut self, fd: std::os::fd::OwnedFd) -> Result<()> {
        use std::os::fd::AsRawFd;
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        anyhow::ensure!(
            flags >= 0 && flags & libc::O_NONBLOCK != 0,
            "TUN fd must be nonblocking"
        );
        // File owns the duplicate and exposes that same descriptor until AsyncFd drops it.
        self.external = Some(Device::Fd(unsafe {
            tokio::io::unix::AsyncFd::register(fd.into())
        }?));
        Ok(())
    }
    pub fn open(mut self) -> Result<Active> {
        if let Some(device) = self.external.take() {
            let dns_addresses = self.settings.dns_addresses();
            let addresses = self.settings.addresses.iter().map(|a| a.addr()).collect();
            let stack = proxy_core::network::Stack::new(
                &dns_addresses,
                true,
                self.settings.mtu as usize,
                1024,
            )?;
            let service =
                (self.settings.dns_mode != proxy_config::TunDnsMode::Disabled).then(|| {
                    Arc::new(dns::Service::new(
                        self.router.resolver().clone(),
                        self.fake.clone(),
                    ))
                });
            return Ok(Active {
                #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
                _native_dns: None,
                #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
                _system_dns: None,
                #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
                routes: None,
                service,
                dns_addresses,
                addresses,
                stack,
                device,
                selection: self,
            });
        }

        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        {
            use anyhow::Context;
            let configure_dns = self.settings.dns_mode != proxy_config::TunDnsMode::Disabled;
            let system = configure_dns
                .then(|| {
                    dns::system::Guard::set(platform::system_dns()?)
                        .context("record original system DNS")
                })
                .transpose()?;
            if self.settings.auto_route {
                let mut networks: Vec<_> = self
                    .settings
                    .addresses
                    .iter()
                    .map(|address| address.trunc())
                    .collect();
                if let Some(fake) = &self.fake {
                    networks.extend(fake.ranges());
                }
                platform::validate_networks(&networks)?;
            }
            #[cfg(windows)]
            let device = platform::open(&self.settings, self.wintun_dll.as_deref());
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let device = platform::open(&self.settings);
            let device = Arc::new(
                device.with_context(|| format!("open TUN device {}", self.settings.device))?,
            );
            let mtu = usize::from(self.settings.mtu);
            let addresses = self
                .settings
                .addresses
                .iter()
                .map(|net| net.addr())
                .collect();
            let stack =
                proxy_core::network::Stack::new(&self.settings.dns_addresses(), true, mtu, 1024)?;
            let routes = self
                .settings
                .auto_route
                .then(|| {
                    platform::Routes::install(&self.settings, &device)
                        .with_context(|| format!("set system routes for {}", self.settings.device))
                })
                .transpose()?;
            log::info!("TUN inbound {} attached to {}", self.name, device.name()?);
            let native_dns = configure_dns
                .then(|| {
                    platform::NativeDns::enable(Arc::clone(&device), &self.settings)
                        .context("configure system DNS for TUN")
                })
                .transpose()?;
            let service = configure_dns.then(|| {
                Arc::new(dns::Service::new(
                    self.router.resolver().clone(),
                    self.fake.clone(),
                ))
            });
            Ok(Active {
                _native_dns: native_dns,
                _system_dns: system,
                service,
                dns_addresses: self.settings.dns_addresses(),
                routes,
                device: Device::Native(device),
                selection: self,
                addresses,
                stack,
            })
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        anyhow::bail!("TUN is supported on Windows, Linux and macOS")
    }
}

pub(super) struct Active {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    _native_dns: Option<platform::NativeDns>,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    _system_dns: Option<dns::system::Guard>,
    service: Option<Arc<dns::Service>>,
    dns_addresses: Vec<std::net::IpAddr>,
    // Remove system routes before closing the device.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    routes: Option<platform::Routes>,
    device: Device,
    selection: Selected,
    addresses: Vec<std::net::IpAddr>,
    stack: Arc<proxy_core::network::Stack>,
}

impl Active {
    fn refresh(&self) -> Result<()> {
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        if let Some(routes) = &self.routes {
            routes.refresh()?;
        }
        Ok(())
    }
    pub(super) async fn run(self, shared: Arc<Shared>) -> Result<()> {
        let result = tokio::select! {_=shared.shutdown.cancelled()=>Ok(()),result=self.forward(shared.clone())=>result};
        self.stack.shutdown();
        result
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn builder(settings: &Tun) -> tun_rs::DeviceBuilder {
    let mut builder = tun_rs::DeviceBuilder::new().mtu(settings.mtu);
    #[cfg(not(target_os = "macos"))]
    {
        builder = builder.name(&settings.device);
    }
    #[cfg(target_os = "macos")]
    if settings.device.starts_with("utun") && settings.device != "utun" {
        builder = builder.name(&settings.device);
    }
    for address in &settings.addresses {
        builder = match address.addr() {
            std::net::IpAddr::V4(ip) => builder.ipv4(ip, address.prefix_len(), None),
            std::net::IpAddr::V6(ip) => builder.ipv6(ip, address.prefix_len()),
        };
    }
    builder
}
