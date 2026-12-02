use std::net::IpAddr;

use anyhow::{Result, ensure};
use ipnet::IpNet;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tun {
    pub device: String,
    pub addresses: Vec<IpNet>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default)]
    pub auto_route: bool,
    #[serde(default)]
    pub route_exclude: Vec<IpNet>,
    #[serde(default)]
    pub dns_mode: TunDnsMode,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunDnsMode {
    #[default]
    Disabled,
    Native,
}

fn default_mtu() -> u16 {
    1500
}

impl Tun {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            !self.device.is_empty()
                && self.device.len() <= 15
                && self
                    .device
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
                && !self.device.starts_with('-')
                && !matches!(self.device.as_str(), "." | ".."),
            "tun.device needs a name of at most 15 letters, digits, dots, hyphens or underscores"
        );
        ensure!(
            (1280..=9000).contains(&self.mtu),
            "tun.mtu must be 1280 through 9000"
        );
        ensure!(
            !self.addresses.is_empty() && self.addresses.len() <= 2,
            "tun.addresses needs one or two addresses"
        );
        ensure!(
            self.addresses.len() != 2
                || self.addresses[0].addr().is_ipv4() != self.addresses[1].addr().is_ipv4(),
            "tun.addresses accepts one address per family"
        );
        for address in &self.addresses {
            let ip = address.addr();
            let limit = if ip.is_ipv4() { 30 } else { 126 };
            ensure!(
                !ip.is_unspecified()
                    && !ip.is_loopback()
                    && !ip.is_multicast()
                    && (8..=limit).contains(&address.prefix_len())
                    && ip != address.network()
                    && (ip.is_ipv6() || ip != address.broadcast()),
                "invalid TUN address {address}; use a host address with space for a peer"
            );
        }
        ensure!(
            self.route_exclude.len() <= 128,
            "tun.route_exclude accepts at most 128 networks"
        );
        for route in &self.route_exclude {
            ensure!(
                route.prefix_len() > 0 && *route == route.trunc(),
                "invalid TUN route exclusion {route}"
            );
        }
        ensure!(
            self.auto_route
                || (self.route_exclude.is_empty() && self.dns_mode == TunDnsMode::Disabled),
            "tun.route_exclude and automatic DNS require tun.auto_route"
        );
        Ok(())
    }

    pub fn dns_addresses(&self) -> Vec<IpAddr> {
        self.addresses
            .iter()
            .map(|address| {
                let first = address.hosts().next().expect("validated TUN subnet");
                if first == address.addr() {
                    address.hosts().nth(1).expect("TUN peer address")
                } else {
                    first
                }
            })
            .collect()
    }
}
