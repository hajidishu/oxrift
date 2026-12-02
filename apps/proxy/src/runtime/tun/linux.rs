use std::{collections::BTreeSet, process::Command};

use anyhow::{Context, Result, ensure};
use proxy_config::Tun;
use proxy_core::network::outbound::Bypass;
use tun_rs::AsyncDevice;

const MARK: u32 = 0x4000_0000;
const UNMARKED: &str = "0/0x40000000";

pub(super) fn open(settings: &Tun) -> Result<AsyncDevice> {
    let name = std::ffi::CString::new(settings.device.as_str())?;
    // The kernel resolves the name in this process's network namespace.
    ensure!(
        unsafe { libc::if_nametoindex(name.as_ptr()) } == 0,
        "TUN device {} already exists",
        settings.device
    );
    Ok(super::builder(settings).build_async()?)
}

pub(super) struct Routes {
    undo: Vec<Vec<String>>,
    _bypass: Bypass,
}

impl Routes {
    pub(super) fn install(settings: &Tun, device: &AsyncDevice) -> Result<Self> {
        let table = (30_000u64 + u64::from(device.if_index()?)).to_string();
        let mut routes = Self {
            undo: Vec::new(),
            _bypass: Bypass::set(MARK, MARK),
        };
        for address in &settings.addresses {
            let ipv4 = address.addr().is_ipv4();
            let family = if ipv4 { "-4" } else { "-6" };
            routes.add(&[
                family,
                "route",
                "add",
                "default",
                "dev",
                &settings.device,
                "table",
                &table,
            ])?;
            let exclusions: BTreeSet<_> = settings
                .route_exclude
                .iter()
                .filter(|net| net.addr().is_ipv4() == ipv4)
                .map(ToString::to_string)
                .collect();
            for exclude in exclusions {
                routes.add(&[family, "route", "add", "throw", &exclude, "table", &table])?;
            }
            // Marked sockets and packets forwarded from other interfaces retain the original policy.
            routes.add(&[
                family,
                "rule",
                "add",
                "priority",
                "9999",
                "fwmark",
                UNMARKED,
                "iif",
                "lo",
                "lookup",
                "main",
                "suppress_prefixlength",
                "0",
            ])?;
            routes.add(&[
                family, "rule", "add", "priority", "10000", "fwmark", UNMARKED, "iif", "lo",
                "lookup", &table,
            ])?;
        }
        Ok(routes)
    }

    fn add(&mut self, arguments: &[&str]) -> Result<()> {
        ip(arguments)?;
        let mut undo: Vec<String> = arguments.iter().map(|value| (*value).to_owned()).collect();
        undo[2] = "del".to_owned();
        self.undo.push(undo);
        Ok(())
    }

    pub(super) fn refresh(&self) -> Result<()> {
        // Linux resolves the original route for each new marked socket.
        Ok(())
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        for arguments in self.undo.iter().rev() {
            let args: Vec<_> = arguments.iter().map(String::as_str).collect();
            if let Err(error) = ip(&args) {
                log::warn!("remove TUN policy route: {error:#}");
            }
        }
    }
}

fn ip(args: &[&str]) -> Result<String> {
    let output = Command::new("ip")
        .args(args)
        .output()
        .context("execute iproute2 ip")?;
    ensure!(
        output.status.success(),
        "ip {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim(),
    );
    Ok(String::from_utf8(output.stdout)?)
}

pub(super) fn system_dns() -> Result<Vec<std::net::SocketAddr>> {
    let output = resolved(&["dns"])?;
    let mut servers = Vec::new();
    for line in output.lines() {
        let Some((_, tail)) = line.split_once(": ") else {
            continue;
        };
        for candidate in tail.split_whitespace() {
            if let Ok(ip) = candidate.parse::<std::net::IpAddr>()
                && !ip.is_loopback()
                && !ip.is_unspecified()
            {
                let addr = std::net::SocketAddr::new(ip, 53);
                if !servers.contains(&addr) {
                    servers.push(addr);
                }
            }
        }
    }
    servers.truncate(8);
    Ok(servers)
}

pub(super) struct NativeDns(String);

impl NativeDns {
    pub(super) fn enable(_: std::sync::Arc<AsyncDevice>, settings: &Tun) -> Result<Self> {
        let mut dns = vec!["dns".to_owned(), settings.device.clone()];
        dns.extend(settings.dns_addresses().iter().map(ToString::to_string));
        let args: Vec<_> = dns.iter().map(String::as_str).collect();
        resolved(&args)?;
        let guard = Self(settings.device.clone());
        resolved(&["domain", &guard.0, "~."])?;
        resolved(&["default-route", &guard.0, "yes"])?;
        Ok(guard)
    }
}

impl Drop for NativeDns {
    fn drop(&mut self) {
        if let Err(error) = resolved(&["revert", &self.0]) {
            log::warn!("restore Linux interface DNS: {error:#}");
        }
    }
}

fn resolved(args: &[&str]) -> Result<String> {
    let output = Command::new("resolvectl")
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .context("native TUN DNS needs systemd-resolved and resolvectl")?;
    ensure!(
        output.status.success(),
        "resolvectl {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(String::from_utf8(output.stdout)?)
}

pub(super) fn validate_networks(pools: &[ipnet::IpNet]) -> Result<()> {
    for (ipv4, family) in [(true, "-4"), (false, "-6")] {
        let route = ip(&[family, "-json", "route", "show", "table", "all"])?;
        let existing: Vec<serde_json::Value> = serde_json::from_str(&route)?;
        for item in existing {
            let Some(network) = item["dst"]
                .as_str()
                .and_then(|dst| dst.parse::<ipnet::IpNet>().ok())
            else {
                continue;
            };
            if network.prefix_len() <= 1 {
                continue;
            }
            for pool in pools.iter().filter(|pool| pool.addr().is_ipv4() == ipv4) {
                ensure!(
                    !network.contains(&pool.network()) && !pool.contains(&network.network()),
                    "TUN or Fake-IP network {pool} overlaps Linux route {network}"
                );
            }
        }
    }
    Ok(())
}
