//! macOS utun. Keep the default routes intact for interface-bound upstream sockets.
use anyhow::{Result, ensure};
use ipnet::IpNet;
use proxy_config::Tun;
use proxy_core::network::outbound::Bypass;
use std::{
    ffi::CString,
    net::{IpAddr, SocketAddr},
    process::Command,
};
use tun_rs::AsyncDevice;

mod store;
pub(super) use store::NativeDns;

pub(super) fn open(settings: &Tun) -> Result<AsyncDevice> {
    Ok(super::builder(settings).build_async()?)
}

pub(super) fn system_dns() -> Result<Vec<SocketAddr>> {
    let output = Command::new("/usr/sbin/scutil").arg("--dns").output()?;
    ensure!(output.status.success(), "cannot read macOS DNS");
    let mut servers = Vec::new();
    for line in std::str::from_utf8(&output.stdout)?.lines() {
        if line.trim_start().starts_with("nameserver[")
            && let Some((_, value)) = line.split_once(" : ")
            && let Ok(ip) = value.trim().parse::<IpAddr>()
            && !ip.is_loopback()
            && !ip.is_unspecified()
        {
            let server = SocketAddr::new(ip, 53);
            if !servers.contains(&server) {
                servers.push(server);
            }
        }
    }
    servers.truncate(8);
    Ok(servers)
}

fn local_networks() -> Result<Vec<IpNet>> {
    let mut head = std::ptr::null_mut();
    // getifaddrs owns this list until freeifaddrs. Each family determines the sockaddr layout.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut networks = Vec::new();
    let mut current = head;
    while !current.is_null() {
        let entry = unsafe { &*current };
        current = entry.ifa_next;
        if entry.ifa_addr.is_null() || entry.ifa_netmask.is_null() {
            continue;
        }
        let (address, prefix) = unsafe {
            match i32::from((*entry.ifa_addr).sa_family) {
                libc::AF_INET => {
                    let addr =
                        |p: *const libc::sockaddr| (*p.cast::<libc::sockaddr_in>()).sin_addr.s_addr;
                    (
                        IpAddr::from(addr(entry.ifa_addr).to_ne_bytes()),
                        addr(entry.ifa_netmask).count_ones(),
                    )
                }
                libc::AF_INET6 => {
                    let addr = |p: *const libc::sockaddr| {
                        (*p.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr
                    };
                    (
                        IpAddr::from(addr(entry.ifa_addr)),
                        u128::from_be_bytes(addr(entry.ifa_netmask)).count_ones(),
                    )
                }
                _ => continue,
            }
        };
        if prefix > 0
            && let Ok(net) = IpNet::new(address, prefix as u8)
        {
            networks.push(net.trunc());
        }
    }
    unsafe { libc::freeifaddrs(head) };
    Ok(networks)
}

fn overlaps(a: &IpNet, b: &IpNet) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

pub(super) fn validate_networks(pools: &[IpNet]) -> Result<()> {
    for local in local_networks()? {
        for pool in pools {
            ensure!(
                !overlaps(pool, &local),
                "TUN or Fake-IP network {pool} overlaps macOS interface {local}"
            );
        }
    }
    Ok(())
}

// Subtract exclusions without changing existing gateways or their metrics.
fn include(net: IpNet, excluded: &[IpNet], out: &mut Vec<IpNet>) -> Result<()> {
    if excluded.iter().any(|e| e.contains(&net)) {
        return Ok(());
    }
    if net.prefix_len() == 0 || excluded.iter().any(|e| net.contains(e)) {
        for child in net.subnets(net.prefix_len() + 1)? {
            include(child, excluded, out)?;
        }
    } else {
        ensure!(
            out.len() < 512,
            "too many macOS TUN routes after splitting exclusions"
        );
        out.push(net);
    }
    Ok(())
}

pub(super) struct Routes {
    name: String,
    installed: Vec<IpNet>,
    bypass: Bypass,
}

impl Routes {
    pub(super) fn install(settings: &Tun, device: &AsyncDevice) -> Result<Self> {
        let name = device.name()?;
        let mut plan = Vec::new();
        let exclusions = IpNet::aggregate(&settings.route_exclude);
        for address in &settings.addresses {
            let root = if address.addr().is_ipv4() {
                "0.0.0.0/0"
            } else {
                "::/0"
            };
            include(root.parse()?, &exclusions, &mut plan)?;
        }
        // More specific connected routes already win. Never install an equal or
        // narrower route inside a connected LAN after splitting exclusions.
        let connected = local_networks()?;
        plan.retain(|net| !connected.iter().any(|local| local.contains(net)));
        let mut routes = Self {
            name,
            installed: Vec::new(),
            bypass: Bypass::set(u32::MAX, u32::MAX),
        };
        routes.refresh()?;
        for net in plan {
            routes.change("add", net)?;
            routes.installed.push(net);
        }
        Ok(routes)
    }

    fn change(&self, action: &str, net: IpNet) -> Result<()> {
        let family = if net.addr().is_ipv4() {
            "-inet"
        } else {
            "-inet6"
        };
        let result = Command::new("/sbin/route")
            .args([
                "-n",
                action,
                family,
                "-net",
                &net.to_string(),
                "-interface",
                &self.name,
            ])
            .output()?;
        ensure!(
            result.status.success(),
            "route {action} {net}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        Ok(())
    }

    pub(super) fn refresh(&self) -> Result<()> {
        let index = |family| {
            store::primary(family)
                .filter(|n| n != &self.name)
                .and_then(|name| CString::new(name).ok())
                .map(|name| unsafe { libc::if_nametoindex(name.as_ptr()) })
                .filter(|id| *id != 0)
                .unwrap_or(u32::MAX)
        };
        self.bypass.update(index("IPv4"), index("IPv6"));
        Ok(())
    }
}
impl Drop for Routes {
    fn drop(&mut self) {
        for &net in self.installed.iter().rev() {
            if let Err(error) = self.change("delete", net) {
                log::warn!("{error:#}");
            }
        }
    }
}
