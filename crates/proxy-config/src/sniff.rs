use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::Deserialize;

use crate::{Inbound, PortSpec, Protocol};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sniff {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub inbounds: Vec<String>,
    #[serde(default)]
    pub mode: SniffMode,
    #[serde(default = "only_missing_domain")]
    pub only_missing_domain: bool,
    pub timeout: Option<String>,
    pub protocols: Option<BTreeMap<SniffProtocol, Vec<PortSpec>>>,
    #[serde(default)]
    pub skip_destination_cidrs: Vec<IpNet>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SniffMode {
    #[default]
    RouteOnly,
    OverrideDestination,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "snake_case")]
pub enum SniffProtocol {
    Http,
    Tls,
    Quic,
}

fn only_missing_domain() -> bool {
    true
}

impl Sniff {
    pub(crate) fn validate_inbounds(&self, inbounds: &BTreeMap<String, Inbound>) -> Result<()> {
        for name in &self.inbounds {
            let inbound = inbounds.get(name).with_context(|| {
                format!("routing.sniff.inbounds references unknown inbound {name}")
            })?;
            ensure!(
                matches!(
                    inbound.protocol,
                    Protocol::Tun | Protocol::Redirect | Protocol::Tproxy
                ),
                "routing.sniff.inbounds: {name} must be a TUN, REDIRECT or TPROXY inbound"
            );
        }
        Ok(())
    }
}
