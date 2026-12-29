#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(windows)]
use windows as platform;

#[cfg(any(windows, target_os = "linux"))]
mod forward;

use std::{path::PathBuf, sync::Arc};

use anyhow::Result;
use proxy_config::Tun;
use proxy_core::{dns, routing::Router};

use super::connections::Shared;

pub(super) struct Selected {
    pub(super) live: Option<tokio::sync::watch::Receiver<super::gui::Policy>>,
    #[cfg(any(windows, target_os = "linux"))]
    name: String,
    #[cfg(any(windows, target_os = "linux"))]
    settings: Tun,
    #[cfg(any(windows, target_os = "linux"))]
    router: Arc<Router>,
    #[cfg(any(windows, target_os = "linux"))]
    fake: Option<Arc<dns::FakeIp>>,
    #[cfg(any(windows, target_os = "linux"))]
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
        #[cfg(any(windows, target_os = "linux"))]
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
                name,
                settings,
                router,
                fake,
                other_pools,
                #[cfg(windows)]
                wintun_dll,
            })
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = (name, settings, router, fake, pools);
            anyhow::bail!("TUN is supported on Windows and Linux")
        }
    }

    #[cfg(target_os = "linux")]
    pub fn auto_route(&self) -> bool {
        self.settings.auto_route
    }

    pub fn open(self) -> Result<Active> {
        #[cfg(any(windows, target_os = "linux"))]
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
            #[cfg(target_os = "linux")]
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
            log::info!(
                "TUN inbound {} attached to {}",
                self.name,
                self.settings.device
            );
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
                device,
                selection: self,
                addresses,
                stack,
            })
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        anyhow::bail!("TUN is supported on Windows and Linux")
    }
}

pub(super) struct Active {
    #[cfg(any(windows, target_os = "linux"))]
    _native_dns: Option<platform::NativeDns>,
    #[cfg(any(windows, target_os = "linux"))]
    _system_dns: Option<dns::system::Guard>,
    #[cfg(any(windows, target_os = "linux"))]
    service: Option<Arc<dns::Service>>,
    #[cfg(any(windows, target_os = "linux"))]
    dns_addresses: Vec<std::net::IpAddr>,
    // Remove system routes before closing the device.
    #[cfg(any(windows, target_os = "linux"))]
    routes: Option<platform::Routes>,
    #[cfg(any(windows, target_os = "linux"))]
    device: Arc<tun_rs::AsyncDevice>,
    #[cfg(any(windows, target_os = "linux"))]
    selection: Selected,
    #[cfg(any(windows, target_os = "linux"))]
    addresses: Vec<std::net::IpAddr>,
    #[cfg(any(windows, target_os = "linux"))]
    stack: Arc<proxy_core::network::Stack>,
}

impl Active {
    pub(super) async fn run(self, shared: Arc<Shared>) -> Result<()> {
        #[cfg(any(windows, target_os = "linux"))]
        {
            let result = self.forward(shared).await;
            self.stack.shutdown();
            result
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = shared;
            anyhow::bail!("TUN is supported on Windows and Linux")
        }
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn builder(settings: &Tun) -> tun_rs::DeviceBuilder {
    let mut builder = tun_rs::DeviceBuilder::new()
        .name(&settings.device)
        .mtu(settings.mtu);
    for address in &settings.addresses {
        builder = match address.addr() {
            std::net::IpAddr::V4(ip) => builder.ipv4(ip, address.prefix_len(), None),
            std::net::IpAddr::V6(ip) => builder.ipv6(ip, address.prefix_len()),
        };
    }
    builder
}
