use std::{collections::BTreeMap, net::IpAddr, sync::Arc};

use anyhow::{Context, Result, ensure};
use hickory_proto::rr::Name;
use proxy_config::{Dns, DnsNameserver, NameserverSelection, Outbound, Protocol};

use crate::routing::{
    geodata::{Category, GeoData, Kind},
    matcher::{DomainMatcher, geo_categories},
    rule_sets::RuleSets,
};

use super::upstream::{Connectors, Endpoint, Upstream, domain_name};

pub(super) struct Settings {
    pub upstreams: Vec<Nameserver>,
    pub node: Option<Arc<[usize]>>,
    direct: Arc<[usize]>,
    default: Arc<[usize]>,
    pub bootstrap: Vec<Endpoint>,
    pub hosts: BTreeMap<Name, Arc<[IpAddr]>>,
    rules: Vec<Rule>,
    geodata: Option<Arc<GeoData>>,
    rule_sets: Option<Arc<RuleSets>>,
    pub connectors: Connectors,
}

struct Rule {
    domains: DomainMatcher,
    geosite: Vec<Arc<Category>>,
    rule_set: Vec<String>,
    nameservers: Arc<[usize]>,
}

pub(super) struct Nameserver {
    pub name: String,
    pub upstream: Upstream,
    pub via: Option<String>,
}

impl Settings {
    pub(super) fn new(
        config: Dns,
        outbounds: &BTreeMap<String, Outbound>,
        geodata: &Arc<GeoData>,
        rule_sets: &Arc<RuleSets>,
    ) -> Result<Self> {
        ensure!(
            config.fake_ip.is_none(),
            "dns.fake_ip is only available for a local TUN configuration"
        );
        ensure!(
            !config.nameserver.is_empty(),
            "nameserver must contain at least one entry"
        );
        ensure!(
            config.cache.max_entries <= 65536,
            "cache.max_entries exceeds 65536"
        );
        let mut ids = BTreeMap::new();
        let mut connectors = Connectors::default();
        let upstreams = config
            .nameserver
            .into_iter()
            .enumerate()
            .map(|(id, (name, value))| {
                let nameserver = Nameserver::new(name.clone(), value, outbounds, &mut connectors)
                    .with_context(|| format!("nameserver.{name}"))?;
                ids.insert(name, id);
                Ok(nameserver)
            })
            .collect::<Result<Vec<_>>>()?;
        let resolve = |selection: &NameserverSelection| -> Result<Arc<[usize]>> {
            let names = selection.names();
            ensure!(
                (1..=8).contains(&names.len()),
                "select 1 through 8 nameservers"
            );
            let mut group = Vec::with_capacity(names.len());
            for name in names {
                let id = *ids
                    .get(name)
                    .with_context(|| format!("unknown DNS nameserver {name:?}"))?;
                ensure!(!group.contains(&id), "duplicate DNS nameserver {name:?}");
                group.push(id);
            }
            group.sort_unstable();
            Ok(group.into())
        };
        let default = resolve(&config.default_nameserver).context("default_nameserver")?;
        let direct = config
            .direct_nameserver
            .as_ref()
            .map(resolve)
            .transpose()
            .context("direct_nameserver")?
            .unwrap_or_else(|| Arc::clone(&default));
        let node = config
            .proxy_server_nameserver
            .as_ref()
            .map(resolve)
            .transpose()
            .context("proxy_server_nameserver")?;
        for &id in node.iter().flat_map(|group| group.iter()) {
            if let Some(outbound) = &upstreams[id].via {
                anyhow::bail!(
                    "proxy_server_nameserver must be direct: nameserver.{} uses outbounds.{outbound}.server, which needs proxy_server_nameserver",
                    upstreams[id].name
                );
            }
        }
        ensure!(
            config.bootstrap_nameserver.len() <= 8,
            "bootstrap_nameserver accepts up to 8 addresses"
        );
        let bootstrap = config
            .bootstrap_nameserver
            .iter()
            .enumerate()
            .map(|(index, address)| {
                Endpoint::bootstrap(address)
                    .with_context(|| format!("bootstrap_nameserver[{index}]"))
            })
            .collect::<Result<_>>()?;
        let mut hosts = BTreeMap::new();
        for (name, addresses) in config.hosts {
            let domain = domain_name(&name).with_context(|| format!("hosts.{name}"))?;
            ensure!(!addresses.is_empty(), "hosts.{name} requires an IP address");
            ensure!(
                hosts.insert(domain, addresses.into()).is_none(),
                "duplicate DNS host {name:?}"
            );
        }
        let rules: Vec<_> = config
            .rules
            .into_iter()
            .enumerate()
            .map(|(index, rule)| {
                let compile = || {
                    let matcher = DomainMatcher::new(
                        rule.domains,
                        rule.domain_suffixes,
                        rule.domain_keywords,
                        rule.domain_wildcards,
                        rule.domain_regexes,
                    )?;
                    let geosite =
                        geo_categories(geodata, Kind::Site, &rule.geosite).context("geosite")?;
                    rule_sets
                        .validate_references(&rule.rule_set)
                        .context("rule_set")?;
                    ensure!(
                        !matcher.is_empty() || !geosite.is_empty() || !rule.rule_set.is_empty(),
                        "rule requires a domain condition"
                    );
                    Ok(Rule {
                        domains: matcher,
                        geosite,
                        rule_set: rule.rule_set,
                        nameservers: resolve(&rule.nameserver).context("nameserver")?,
                    })
                };
                compile().with_context(|| format!("rules[{index}]"))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            upstreams,
            node,
            direct,
            default,
            bootstrap,
            hosts,
            geodata: rules
                .iter()
                .any(|rule| !rule.geosite.is_empty())
                .then(|| geodata.clone()),
            rule_sets: rules
                .iter()
                .any(|rule| !rule.rule_set.is_empty())
                .then(|| rule_sets.clone()),
            rules,
            connectors,
        })
    }

    pub(super) fn select(&self, domain: &str, direct: bool) -> &Arc<[usize]> {
        let geo = self.geodata.as_ref().map(|data| data.snapshot());
        let sets = self.rule_sets.as_ref().map(|sets| sets.snapshot());
        let fallback = if direct { &self.direct } else { &self.default };
        self.rules
            .iter()
            .find(|rule| {
                rule.domains.matches(domain)
                    && (rule.geosite.is_empty()
                        || rule.geosite.iter().any(|category| {
                            geo.as_ref()
                                .expect("compiled GeoSite rule")
                                .domain(category, domain)
                        }))
                    && (rule.rule_set.is_empty()
                        || rule.rule_set.iter().any(|name| {
                            sets.as_ref()
                                .expect("validated rule provider")
                                .matches(name, domain)
                        }))
            })
            .map_or(fallback, |rule| &rule.nameservers)
    }
}

impl Nameserver {
    fn new(
        name: String,
        config: DnsNameserver,
        outbounds: &BTreeMap<String, Outbound>,
        connectors: &mut Connectors,
    ) -> Result<Self> {
        ensure!(
            !name.trim().is_empty() && name.trim() == name,
            "invalid nameserver name"
        );
        let (address, via) = match config {
            DnsNameserver::Address(address) => (address, None),
            DnsNameserver::WithOutbound(options) => (options.address, options.via),
        };
        let upstream = Upstream::parse(&address).context("address")?;
        let via = if let Some(via) = via {
            let outbound = outbounds
                .get(&via)
                .with_context(|| format!("via references unknown outbound {via:?}"))?;
            ensure!(
                outbound.protocol != Protocol::Reject,
                "via cannot use a reject outbound"
            );
            ensure!(
                !matches!(upstream, Upstream::System),
                "system nameserver cannot use via"
            );
            if let Upstream::Network(endpoint) = &upstream
                && endpoint.uses_quic()
                && outbound.protocol == Protocol::Snell
            {
                ensure!(
                    outbound
                        .snell
                        .as_ref()
                        .is_some_and(|snell| snell.version >= 3),
                    "QUIC DNS requires a UDP outbound; Snell v1 and v2 support TCP only"
                );
            }
            ensure!(
                outbound.protocol != Protocol::Naive
                    || !matches!(&upstream, Upstream::Network(endpoint) if endpoint.needs_udp()),
                "this DNS nameserver needs a UDP outbound; Naive supports TCP only"
            );
            (outbound.protocol != Protocol::Direct).then_some(via)
        } else {
            None
        };
        if let Upstream::Network(endpoint) = &upstream {
            connectors.configure(endpoint)?;
        }
        Ok(Self {
            name,
            upstream,
            via,
        })
    }
}
