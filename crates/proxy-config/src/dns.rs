use std::{collections::BTreeMap, net::IpAddr};

use serde::Deserialize;

use crate::named::unique_map;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dns {
    pub default_nameserver: NameserverSelection,
    pub fallback_nameserver: Option<NameserverSelection>,
    pub fallback_filter: Option<DnsFallbackFilter>,
    pub proxy_server_nameserver: Option<NameserverSelection>,
    pub direct_nameserver: Option<NameserverSelection>,
    #[serde(default)]
    pub bootstrap_nameserver: Vec<String>,
    #[serde(deserialize_with = "unique_map")]
    pub nameserver: BTreeMap<String, DnsNameserver>,
    #[serde(default, deserialize_with = "unique_map")]
    pub hosts: BTreeMap<String, Vec<IpAddr>>,
    #[serde(default)]
    pub rules: Vec<DnsRule>,
    #[serde(default)]
    pub cache: DnsCache,
    pub fake_ip: Option<FakeIp>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsFallbackFilter {
    #[serde(default)]
    pub ip_cidrs: Vec<String>,
    #[serde(default)]
    pub geoip: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum NameserverSelection {
    One(String),
    Many(Vec<String>),
}

impl NameserverSelection {
    pub fn names(&self) -> &[String] {
        match self {
            Self::One(name) => std::slice::from_ref(name),
            Self::Many(names) => names,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum DnsNameserver {
    Address(String),
    WithOutbound(DnsNameserverOptions),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsNameserverOptions {
    pub ecs: Option<ipnet::IpNet>,
    pub response_filter: Option<DnsFallbackFilter>,
    pub address: String,
    pub via: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRule {
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub domain_suffixes: Vec<String>,
    #[serde(default)]
    pub domain_keywords: Vec<String>,
    #[serde(default)]
    pub domain_wildcards: Vec<String>,
    #[serde(default)]
    pub domain_regexes: Vec<String>,
    #[serde(default)]
    pub geosite: Vec<String>,
    #[serde(default)]
    pub rule_set: Vec<String>,
    pub nameserver: NameserverSelection,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsCache {
    pub max_entries: usize,
}

impl Default for DnsCache {
    fn default() -> Self {
        Self { max_entries: 4096 }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FakeIp {
    pub enabled: bool,
    pub ipv4_range: Option<ipnet::IpNet>,
    pub ipv6_range: Option<ipnet::IpNet>,
    pub ttl: String,
    pub max_entries: usize,
    pub exclude: FakeIpExclude,
}

impl Default for FakeIp {
    fn default() -> Self {
        Self {
            enabled: false,
            ipv4_range: None,
            ipv6_range: None,
            ttl: "60s".to_owned(),
            max_entries: 4096,
            exclude: FakeIpExclude::default(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FakeIpExclude {
    pub geosite: Vec<String>,
    pub rule_set: Vec<String>,
    pub domains: Vec<String>,
    pub domain_suffixes: Vec<String>,
    pub domain_keywords: Vec<String>,
    pub domain_wildcards: Vec<String>,
    pub domain_regexes: Vec<String>,
}
