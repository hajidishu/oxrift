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

use std::sync::Arc;

use anyhow::Result;
use proxy_config::Tun;
use proxy_core::routing::Router;

use super::connections::Shared;

pub(super) struct Selected {
    #[cfg(any(windows, target_os = "linux"))]
    name: String,
    #[cfg(any(windows, target_os = "linux"))]
    settings: Tun,
    #[cfg(any(windows, target_os = "linux"))]
    router: Arc<Router>,
}

impl Selected {
    pub fn new(name: String, settings: Tun, router: Arc<Router>) -> Result<Self> {
        #[cfg(any(windows, target_os = "linux"))]
        {
            Ok(Self {
                name,
                settings,
                router,
            })
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = (name, settings, router);
            anyhow::bail!("TUN is supported on Windows and Linux")
        }
    }

    pub fn open(self) -> Result<Active> {
        #[cfg(any(windows, target_os = "linux"))]
        {
            use anyhow::Context;
            let device = platform::open(&self.settings)
                .with_context(|| format!("open TUN device {}", self.settings.device))?;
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
            Ok(Active {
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
    // Remove system routes before closing the device.
    #[cfg(any(windows, target_os = "linux"))]
    routes: Option<platform::Routes>,
    #[cfg(any(windows, target_os = "linux"))]
    device: tun_rs::AsyncDevice,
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
