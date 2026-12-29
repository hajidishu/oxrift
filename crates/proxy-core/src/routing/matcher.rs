use std::{
    borrow::Cow,
    net::{IpAddr, SocketAddr},
    ops::RangeInclusive,
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use proxy_config::{DomainSource, PortSpec, Routing, Selector, SniffProtocol};
use regex::{RegexSet, RegexSetBuilder};

use super::{
    RouteTarget,
    geodata::{Category, GeoData, Kind, Snapshot},
    metadata::{Conditions, Facts, Plan},
    rule_sets::{RuleSets, Snapshot as RuleSnapshot},
};
use crate::{
    dns::Resolver,
    protocol::{Destination, address::Host},
};

type ResolvedGroup<'a> = (Option<&'a Arc<[usize]>>, Vec<SocketAddr>);
pub(super) struct CompiledRouting {
    metadata: Plan,
    local_names: std::collections::BTreeMap<String, Vec<String>>,
    rules: Vec<Leaf>,
    default_outbound: Arc<str>,
    asn: Option<maxminddb::Reader<Vec<u8>>>,
    geodata: Option<Arc<GeoData>>,
    rule_sets: Option<Arc<RuleSets>>,
}

struct Entry {
    matcher: Arc<Matcher>,
    outbound: Option<Arc<str>>,
    child: Option<String>,
    resolve: bool,
    group: Option<Arc<[usize]>>,
}
struct Leaf {
    path: Vec<Arc<Matcher>>,
    outbound: Arc<str>,
    resolve: bool,
    group: Option<Arc<[usize]>>,
}
impl Leaf {
    fn matches(&self, request: &Request<'_>) -> Match {
        self.path
            .iter()
            .fold(Match::Yes, |state, m| state.and(|| m.matches(request)))
    }
}
fn expand(
    entries: &[Entry],
    groups: &std::collections::BTreeMap<String, Vec<Entry>>,
    path: &mut Vec<Arc<Matcher>>,
    out: &mut Vec<Leaf>,
    seen: &mut std::collections::BTreeSet<String>,
) -> Result<()> {
    ensure!(path.len() < 16, "cyclic or deeply nested sub_rule");
    for e in entries {
        path.push(e.matcher.clone());
        if let Some(name) = &e.child {
            seen.insert(name.clone());
            expand(&groups[name], groups, path, out, seen)?;
        } else {
            ensure!(out.len() < 65536, "too many expanded rules");
            out.push(Leaf {
                path: path.clone(),
                outbound: e.outbound.clone().context("missing outbound")?,
                resolve: e.resolve,
                group: e.group.clone(),
            });
        }
        path.pop();
    }
    Ok(())
}

impl CompiledRouting {
    pub fn new(
        config: Routing,
        geodata: &Arc<GeoData>,
        rule_sets: &Arc<RuleSets>,
        base: &std::path::Path,
        resolver: &Resolver,
    ) -> Result<Self> {
        let asn = config
            .asn_file
            .map(|f| maxminddb::Reader::open_readfile(base.join(f)))
            .transpose()
            .context("routing.asn_file")?;
        let compile = |rules: Vec<proxy_config::Rule>| -> Result<Vec<Entry>> {
            rules
                .into_iter()
                .enumerate()
                .map(|(i, rule)| {
                    let matcher = Matcher::new(rule.selector, 0, geodata, rule_sets)
                        .with_context(|| format!("rule [{i}].match"))?;
                    ensure!(
                        asn.is_some() || !matcher.uses_asn(),
                        "rule [{i}] requires routing.asn_file"
                    );
                    let group = rule
                        .nameserver
                        .as_ref()
                        .map(|s| resolver.routing_group(s))
                        .transpose()?;
                    Ok(Entry {
                        matcher: Arc::new(matcher),
                        outbound: rule.outbound.map(Into::into),
                        child: rule.sub_rule,
                        resolve: rule
                            .resolve_destination
                            .unwrap_or(group.is_some() || config.resolve_destination),
                        group,
                    })
                })
                .collect()
        };
        let groups = config
            .sub_rules
            .into_iter()
            .map(|(name, list)| {
                Ok((
                    name.clone(),
                    compile(list).with_context(|| format!("routing.sub_rules.{name}"))?,
                ))
            })
            .collect::<Result<std::collections::BTreeMap<_, _>>>()?;
        let root = compile(config.rules).context("routing.rules")?;
        let mut rules = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        expand(&root, &groups, &mut Vec::new(), &mut rules, &mut seen)?;
        ensure!(
            seen.len() == groups.len(),
            "routing.sub_rules contains unreachable groups"
        );
        Ok(Self {
            metadata: {
                let mut plan = Plan::default();
                for entry in &rules {
                    for m in &entry.path {
                        m.collect(&mut plan);
                    }
                }
                plan
            },
            local_names: Default::default(),
            asn,
            geodata: rules
                .iter()
                .any(|leaf| leaf.path.iter().any(|m| m.uses_geodata()))
                .then(|| geodata.clone()),
            rule_sets: (!rule_sets.is_empty()).then(|| rule_sets.clone()),
            rules,
            default_outbound: config.default_outbound.into(),
        })
    }

    pub fn local_accounts(
        &mut self,
        inbounds: &std::collections::BTreeMap<String, proxy_config::Inbound>,
        groups: &std::collections::BTreeMap<String, proxy_config::UserSet>,
    ) {
        if !self
            .rules
            .iter()
            .any(|leaf| leaf.path.iter().any(|m| m.uses_users()))
        {
            return;
        }
        // Local listeners assign IDs in BTreeMap order, starting at one.
        for (name, spec) in inbounds {
            if let Some(group) = spec.user_set.as_ref().and_then(|key| groups.get(key)) {
                self.local_names
                    .insert(name.clone(), group.0.keys().cloned().collect());
            } else if let Some(wg) = &spec.wireguard {
                self.local_names
                    .insert(name.clone(), wg.peers.keys().cloned().collect());
            }
        }
    }
    pub fn label(&self, i: usize) -> String {
        self.rules[i]
            .path
            .iter()
            .map(|m| m.label.as_str())
            .collect::<Vec<_>>()
            .join(" → ")
    }
    pub async fn outbound(
        &self,
        inbound: &str,
        source: SocketAddr,
        network: &str,
        target: RouteTarget<'_>,
        router: &super::Router,
        mut trace: Option<&mut super::diagnostics::Trace>,
    ) -> Choice<'_> {
        let sets = self.rule_sets.as_ref().map(|sets| sets.snapshot());
        let resolver = &router.resolver;
        let mut needs = self.metadata.needs(sets.as_deref().map(Arc::as_ref));
        if trace.is_none() && router.monitor.get().is_some_and(|m| m.detailed) {
            needs.process();
        }
        let facts = if needs.enabled() {
            Some(self.metadata.lookup(source, network, needs).await)
        } else {
            None
        };
        let geo = self.geodata.as_ref().map(|data| data.snapshot());
        let mut request = Request::new(inbound, source, target.destination, network, true);
        request.facts = facts.as_ref();
        request.asn = self.asn.as_ref();
        match crate::users::route_account() {
            Some((id, true)) => request.user_id = Some(id),
            Some((id, false)) => {
                request.user = self
                    .local_names
                    .get(inbound)
                    .and_then(|names| names.get(id.checked_sub(1)? as usize))
                    .map(String::as_str)
            }
            None => {}
        }
        request.sniffed = target.sniffed;
        if let Host::Domain(name) = &target.original.host {
            request.original = Some(normalize_domain(name));
        }
        request.geodata = geo.as_deref().map(Arc::as_ref);
        request.rule_sets = sets.as_deref().map(Arc::as_ref);
        let mut resolved: Vec<ResolvedGroup<'_>> = Vec::new();
        let address = request.address;
        let process = || facts.as_ref().and_then(|f| f.process_name());
        for (index, matcher) in self.rules.iter().enumerate() {
            let outbound = &matcher.outbound;
            request.address = if !matcher.resolve && matches!(address, Address::Unknown) {
                Address::Absent
            } else {
                address
            };
            let result = matcher.matches(&request);
            if let Some(t) = trace.as_deref_mut() {
                t.checked += 1;
                if t.steps.len() < 256 {
                    t.steps.push((
                        index,
                        self.label(index),
                        match result {
                            Match::Yes => "match",
                            Match::No => "miss",
                            Match::NeedsAddress => "resolve",
                        },
                    ));
                }
            }
            match result {
                Match::Yes => return Choice::unresolved(outbound, Some(index), process()),
                Match::No => continue,
                Match::NeedsAddress => {}
            }
            let group = matcher.group.as_ref();
            let addresses = match resolved.iter().position(|(g, _)| *g == group) {
                Some(i) => &resolved[i].1,
                None => {
                    let Host::Domain(domain) = &target.destination.host else {
                        unreachable!("only a domain needs address resolution")
                    };
                    let lookup = resolver
                        .routing_addresses(domain, target.destination.port, group)
                        .await;
                    if let Some(t) = trace.as_deref_mut() {
                        t.lookups.push(super::diagnostics::Lookup {
                            rule: index,
                            nameservers: resolver.routing_names(domain, group),
                            addresses: lookup.as_ref().cloned().unwrap_or_default(),
                            error: lookup.as_ref().err().map(ToString::to_string),
                        });
                    }
                    let mut addresses = lookup.unwrap_or_default();
                    if let Some(ipv4) = target.ipv4 {
                        addresses.retain(|address| address.is_ipv4() == ipv4);
                    }
                    resolved.push((group, addresses));
                    &resolved.last().unwrap().1
                }
            };
            // Domain conditions and every IP condition in the rule see the same candidate.
            let addresses: Vec<_> = addresses
                .iter()
                .copied()
                .filter(|address| {
                    let candidate = Request {
                        address: Address::Known(address.ip().to_canonical()),
                        ..request.borrowed()
                    };
                    matcher.matches(&candidate) == Match::Yes
                })
                .collect();
            if !addresses.is_empty() {
                return Choice {
                    rule: Some(index),
                    process: process(),
                    outbound,
                    addresses,
                };
            }
        }
        Choice::unresolved(&self.default_outbound, None, process())
    }
}

pub(super) struct Choice<'a> {
    pub rule: Option<usize>,
    pub process: Option<String>,
    pub outbound: &'a Arc<str>,
    pub addresses: Vec<SocketAddr>,
}

impl<'a> Choice<'a> {
    fn unresolved(outbound: &'a Arc<str>, rule: Option<usize>, process: Option<String>) -> Self {
        Self {
            rule,
            process,
            outbound,
            addresses: Vec::new(),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Address {
    Absent,
    Unknown,
    Known(IpAddr),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Match {
    No,
    NeedsAddress,
    Yes,
}

impl Match {
    pub(super) fn and(self, right: impl FnOnce() -> Self) -> Self {
        match self {
            Self::No => Self::No,
            Self::Yes => right(),
            Self::NeedsAddress => match right() {
                Self::No => Self::No,
                _ => Self::NeedsAddress,
            },
        }
    }

    pub(super) fn or(self, right: impl FnOnce() -> Self) -> Self {
        match self {
            Self::Yes => Self::Yes,
            Self::No => right(),
            Self::NeedsAddress => match right() {
                Self::Yes => Self::Yes,
                _ => Self::NeedsAddress,
            },
        }
    }

    pub(super) fn negate(self) -> Self {
        match self {
            Self::Yes => Self::No,
            Self::No => Self::Yes,
            Self::NeedsAddress => Self::NeedsAddress,
        }
    }
}

impl From<bool> for Match {
    fn from(value: bool) -> Self {
        if value { Self::Yes } else { Self::No }
    }
}

struct Request<'a> {
    facts: Option<&'a Facts>,
    user: Option<&'a str>,
    user_id: Option<u64>,
    asn: Option<&'a maxminddb::Reader<Vec<u8>>>,
    inbound: &'a str,
    source: SocketAddr,
    port: u16,
    original: Option<Cow<'a, str>>,
    address: Address,
    network: &'a str,
    sniffed: Option<&'a super::Sniffed>,
    geodata: Option<&'a Snapshot>,
    rule_sets: Option<&'a RuleSnapshot>,
}

impl<'a> Request<'a> {
    fn new(
        inbound: &'a str,
        source: SocketAddr,
        target: &'a Destination,
        network: &'a str,
        resolve_destination: bool,
    ) -> Self {
        let address = match &target.host {
            Host::Domain(_) if resolve_destination => Address::Unknown,
            Host::Domain(_) => Address::Absent,
            Host::Ip(ip) => Address::Known(*ip),
        };
        Self {
            facts: None,
            user: None,
            user_id: None,
            asn: None,
            inbound,
            source,
            port: target.port,
            original: None,
            address,
            network,
            sniffed: None,
            geodata: None,
            rule_sets: None,
        }
    }

    fn domain(&self, source: DomainSource) -> Option<&str> {
        let original = self.original.as_deref();
        let Some(sniffed) = self.sniffed else {
            return match source {
                DomainSource::Auto | DomainSource::Original => original,
                _ => None,
            };
        };
        let name = sniffed.domain.as_deref();
        match source {
            DomainSource::Original => original,
            DomainSource::Auto if sniffed.outer_name => original.or(name),
            DomainSource::Auto => name.or(original),
            DomainSource::Sniffed => name,
            DomainSource::Sni
                if matches!(sniffed.protocol, SniffProtocol::Tls | SniffProtocol::Quic) =>
            {
                name
            }
            DomainSource::HttpHost if sniffed.protocol == SniffProtocol::Http => name,
            _ => None,
        }
    }

    fn borrowed(&self) -> Request<'_> {
        Request {
            original: self.original.as_deref().map(Cow::Borrowed),
            ..*self
        }
    }

    fn lookup_asn(&self, ip: IpAddr) -> Option<u32> {
        self.asn?
            .lookup(ip.to_canonical())
            .ok()?
            .decode::<maxminddb::geoip2::Asn>()
            .ok()??
            .autonomous_system_number
    }
    fn match_address<T>(&self, items: &[T], mut matches: impl FnMut(&T, IpAddr) -> bool) -> Match {
        if items.is_empty() {
            return Match::Yes;
        }
        match self.address {
            Address::Absent => Match::No,
            Address::Unknown => Match::NeedsAddress,
            Address::Known(ip) => items.iter().any(|item| matches(item, ip)).into(),
        }
    }
}

pub(crate) fn normalize_domain(domain: &str) -> Cow<'_, str> {
    let domain = domain.trim_end_matches('.');
    if domain.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(domain.to_ascii_lowercase())
    } else {
        Cow::Borrowed(domain)
    }
}

struct Matcher {
    label: String,
    conditions: Option<Box<Conditions>>,
    users: Vec<String>,
    user_ids: Vec<u64>,
    ip_version: Option<u8>,
    asn: Vec<u32>,
    source_asn: Vec<u32>,
    domain_source: DomainSource,
    domains: DomainMatcher,
    rule_set: Vec<String>,
    ip_cidrs: Vec<IpRange>,
    source_ip_cidrs: Vec<IpRange>,
    geodata: Option<Box<GeoConditions>>,
    destination_ports: Vec<RangeInclusive<u16>>,
    source_ports: Vec<RangeInclusive<u16>>,
    network: Option<String>,
    sniffed_protocols: Vec<SniffProtocol>,
    inbounds: Vec<String>,
    and: Vec<Matcher>,
    or: Vec<Matcher>,
    not: Option<Box<Matcher>>,
}

impl Matcher {
    fn new(
        selector: Selector,
        depth: usize,
        geodata: &GeoData,
        rule_sets: &RuleSets,
    ) -> Result<Self> {
        ensure!(
            selector.users.is_empty() || selector.user_ids.is_empty(),
            "use users or user_ids separately"
        );
        ensure!(
            selector.users.iter().all(|u| !u.trim().is_empty()),
            "empty user name"
        );
        rule_sets
            .validate_references(&selector.rule_set)
            .context("rule_set")?;
        ensure!(depth < 32, "routing condition nesting exceeds 32 levels");
        ensure!(
            selector
                .network
                .as_deref()
                .is_none_or(|value| matches!(value, "tcp" | "udp")),
            "network must be tcp or udp"
        );
        ensure!(
            selector.domain_source == DomainSource::Auto
                || !selector.domains.is_empty()
                || !selector.domain_suffixes.is_empty()
                || !selector.domain_keywords.is_empty()
                || !selector.domain_wildcards.is_empty()
                || !selector.domain_regexes.is_empty()
                || !selector.geosite.is_empty()
                || !selector.rule_set.is_empty(),
            "domain_source requires a domain condition in the same match"
        );
        let geo = if selector.geosite.is_empty()
            && selector.geoip.is_empty()
            && selector.source_geoip.is_empty()
        {
            None
        } else {
            Some(Box::new(GeoConditions {
                sites: geo_categories(geodata, Kind::Site, &selector.geosite).context("geosite")?,
                targets: geo_categories(geodata, Kind::Ip, &selector.geoip).context("geoip")?,
                sources: geo_categories(geodata, Kind::Ip, &selector.source_geoip)
                    .context("source_geoip")?,
            }))
        };
        ensure!(
            matches!(selector.ip_version, None | Some(4 | 6)),
            "ip_version must be 4 or 6"
        );
        Ok(Self {
            label: if depth == 0 {
                super::diagnostics::describe(&selector)
            } else {
                String::new()
            },
            conditions: Conditions::compile(&selector)?,
            users: selector.users,
            user_ids: selector.user_ids,
            ip_version: selector.ip_version,
            asn: selector.asn,
            source_asn: selector.source_asn,
            domain_source: selector.domain_source,
            geodata: geo,
            rule_set: selector.rule_set,
            domains: DomainMatcher::new(
                selector.domains,
                selector.domain_suffixes,
                selector.domain_keywords,
                selector.domain_wildcards,
                selector.domain_regexes,
            )?,
            ip_cidrs: IpRange::list(selector.ip_cidrs).context("ip_cidrs")?,
            source_ip_cidrs: IpRange::list(selector.source_ip_cidrs).context("source_ip_cidrs")?,
            destination_ports: port_ranges(selector.destination_ports)
                .context("destination_ports")?,
            source_ports: port_ranges(selector.source_ports).context("source_ports")?,
            network: selector.network,
            sniffed_protocols: selector.sniffed_protocols,
            inbounds: selector.inbounds,
            and: Self::group(selector.and, "and", depth, geodata, rule_sets)?,
            or: Self::group(selector.or, "or", depth, geodata, rule_sets)?,
            not: selector
                .not
                .map(|selector| Self::new(*selector, depth + 1, geodata, rule_sets).map(Box::new))
                .transpose()
                .context("not")?,
        })
    }

    fn group(
        selectors: Option<Vec<Selector>>,
        name: &str,
        depth: usize,
        geodata: &GeoData,
        rule_sets: &RuleSets,
    ) -> Result<Vec<Self>> {
        let Some(selectors) = selectors else {
            return Ok(Vec::new());
        };
        ensure!(
            !selectors.is_empty(),
            "{name} requires at least one condition"
        );
        selectors
            .into_iter()
            .enumerate()
            .map(|(index, selector)| {
                Self::new(selector, depth + 1, geodata, rule_sets)
                    .with_context(|| format!("{name}[{index}]"))
            })
            .collect()
    }

    fn collect(&self, plan: &mut Plan) {
        plan.include(&self.rule_set);
        if let Some(conditions) = &self.conditions {
            conditions.register(plan);
        }
        for child in self.and.iter().chain(&self.or).chain(self.not.as_deref()) {
            child.collect(plan);
        }
    }
    fn uses_users(&self) -> bool {
        !self.users.is_empty()
            || self.and.iter().chain(&self.or).any(Self::uses_users)
            || self.not.as_deref().is_some_and(Self::uses_users)
    }

    fn uses_asn(&self) -> bool {
        !self.asn.is_empty()
            || !self.source_asn.is_empty()
            || self.and.iter().chain(&self.or).any(Self::uses_asn)
            || self.not.as_deref().is_some_and(Self::uses_asn)
    }

    fn uses_geodata(&self) -> bool {
        self.geodata.is_some()
            || self.and.iter().chain(&self.or).any(Self::uses_geodata)
            || self.not.as_deref().is_some_and(Self::uses_geodata)
    }

    fn matches(&self, request: &Request<'_>) -> Match {
        let immediate = self
            .network
            .as_deref()
            .is_none_or(|network| network == request.network)
            && optional_match(&self.users, |u| request.user == Some(u.as_str()))
            && optional_match(&self.user_ids, |id| request.user_id == Some(*id))
            && optional_match(&self.inbounds, |name| name == request.inbound)
            && optional_match(&self.destination_ports, |range| {
                range.contains(&request.port)
            })
            && optional_match(&self.source_ports, |range| {
                range.contains(&request.source.port())
            })
            && optional_match(&self.source_ip_cidrs, |range| {
                range.contains(request.source.ip().to_canonical())
            })
            && optional_match(&self.sniffed_protocols, |protocol| {
                request
                    .sniffed
                    .is_some_and(|found| found.protocol == *protocol)
            })
            && self
                .conditions
                .as_ref()
                .is_none_or(|c| request.facts.is_some_and(|f| c.matches(f)))
            && self.matches_domain(request)
            && (self.source_asn.is_empty()
                || request
                    .lookup_asn(request.source.ip())
                    .is_some_and(|n| self.source_asn.contains(&n)));
        if !immediate {
            return Match::No;
        }
        let mut result = request.match_address(&self.ip_cidrs, |range, ip| range.contains(ip));
        if !self.rule_set.is_empty() {
            result = result.and(|| {
                let sets = request.rule_sets.expect("validated rule_set");
                let domain = request.domain(self.domain_source);
                self.rule_set.iter().fold(Match::No, |state, name| {
                    state.or(|| {
                        sets.route(
                            name,
                            domain,
                            request.address,
                            super::rule_sets::Flow {
                                network: request.network,
                                source: request.source,
                                port: request.port,
                                facts: request.facts,
                            },
                        )
                    })
                })
            });
        }
        result = result.and(|| {
            request.match_address(self.ip_version.as_slice(), |v, ip| {
                (*v == 4) == ip.is_ipv4()
            })
        });
        if !self.asn.is_empty() {
            result = result.and(|| {
                request.match_address(&[()], |_, ip| {
                    request
                        .lookup_asn(ip)
                        .is_some_and(|n| self.asn.contains(&n))
                })
            });
        }
        if let Some(geo) = &self.geodata {
            result = result.and(|| geo.matches(request, self.domain_source));
        }
        for matcher in &self.and {
            result = result.and(|| matcher.matches(request));
            if result == Match::No {
                return Match::No;
            }
        }
        if !self.or.is_empty() {
            result = result.and(|| {
                let mut any = Match::No;
                for matcher in &self.or {
                    any = any.or(|| matcher.matches(request));
                    if any == Match::Yes {
                        break;
                    }
                }
                any
            });
        }
        result.and(|| {
            self.not
                .as_ref()
                .map_or(Match::Yes, |matcher| matcher.matches(request).negate())
        })
    }

    fn matches_domain(&self, request: &Request<'_>) -> bool {
        let Some(domain) = request.domain(self.domain_source) else {
            return self.domains.is_empty();
        };
        self.domains.matches(domain)
    }
}

struct GeoConditions {
    sites: Vec<Arc<Category>>,
    targets: Vec<Arc<Category>>,
    sources: Vec<Arc<Category>>,
}

impl GeoConditions {
    fn matches(&self, request: &Request<'_>, source: DomainSource) -> Match {
        let snapshot = request.geodata.expect("Geo conditions require a snapshot");
        let immediate =
            optional_match(&self.sites, |key| {
                request
                    .domain(source)
                    .is_some_and(|domain| snapshot.domain(key, domain))
            }) && optional_match(&self.sources, |key| snapshot.ip(key, request.source.ip()));
        Match::from(immediate)
            .and(|| request.match_address(&self.targets, |key, ip| snapshot.ip(key, ip)))
    }
}

pub(crate) fn geo_categories(
    loader: &GeoData,
    kind: Kind,
    names: &[String],
) -> Result<Vec<Arc<Category>>> {
    names
        .iter()
        .enumerate()
        .map(|(index, name)| {
            loader
                .resolve(kind, name)
                .with_context(|| format!("entry [{index}]"))
        })
        .collect()
}

fn optional_match<T>(items: &[T], matches: impl FnMut(&T) -> bool) -> bool {
    items.is_empty() || items.iter().any(matches)
}

pub(crate) struct DomainMatcher {
    exact: Vec<String>,
    suffixes: Vec<String>,
    keywords: Vec<String>,
    wildcards: Option<RegexSet>,
    regexes: Option<RegexSet>,
}

impl DomainMatcher {
    pub(crate) fn new(
        exact: Vec<String>,
        suffixes: Vec<String>,
        keywords: Vec<String>,
        wildcards: Vec<String>,
        regexes: Vec<String>,
    ) -> Result<Self> {
        let domains = |names: Vec<String>| -> Result<_> {
            names
                .iter()
                .map(|name| {
                    let name = normalize_domain(name);
                    ensure!(!name.is_empty(), "empty domain name");
                    Ok(name.into_owned())
                })
                .collect::<Result<Vec<_>>>()
        };
        ensure!(
            keywords.iter().all(|keyword| !keyword.is_empty()),
            "empty domain_keywords entry"
        );
        ensure!(
            wildcards.iter().all(|pattern| !pattern.is_empty()),
            "empty domain_wildcards entry"
        );
        ensure!(
            regexes.iter().all(|pattern| !pattern.is_empty()),
            "empty domain_regexes entry"
        );
        Ok(Self {
            exact: domains(exact).context("domains")?,
            suffixes: domains(suffixes).context("domain_suffixes")?,
            keywords: keywords
                .into_iter()
                .map(|keyword| keyword.to_ascii_lowercase())
                .collect(),
            wildcards: compile_regexes(wildcards.iter().map(|pattern| wildcard_regex(pattern)))
                .context("domain_wildcards")?,
            regexes: compile_regexes(regexes.into_iter()).context("domain_regexes")?,
        })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.exact.is_empty()
            && self.suffixes.is_empty()
            && self.keywords.is_empty()
            && self.wildcards.is_none()
            && self.regexes.is_none()
    }

    pub(crate) fn matches_any(&self, domain: &str) -> bool {
        self.exact.iter().any(|s| s == domain)
            || self
                .suffixes
                .iter()
                .any(|s| s == domain || domain.strip_suffix(s).is_some_and(|p| p.ends_with('.')))
            || self.keywords.iter().any(|s| domain.contains(s))
            || self
                .wildcards
                .iter()
                .chain(&self.regexes)
                .any(|set| set.is_match(domain))
    }
    pub(crate) fn matches(&self, domain: &str) -> bool {
        optional_match(&self.exact, |candidate| domain == candidate)
            && optional_match(&self.suffixes, |suffix| {
                domain == suffix
                    || domain
                        .strip_suffix(suffix)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            })
            && optional_match(&self.keywords, |keyword| domain.contains(keyword))
            && self
                .wildcards
                .as_ref()
                .is_none_or(|set| set.is_match(domain))
            && self.regexes.as_ref().is_none_or(|set| set.is_match(domain))
    }
}

fn compile_regexes(patterns: impl Iterator<Item = String>) -> Result<Option<RegexSet>> {
    let mut patterns = patterns.peekable();
    if patterns.peek().is_none() {
        return Ok(None);
    }
    Ok(Some(
        RegexSetBuilder::new(patterns)
            .case_insensitive(true)
            .build()?,
    ))
}

pub(super) fn wildcard_regex(pattern: &str) -> String {
    let mut regex = String::from(r"\A");
    for character in pattern.trim_end_matches('.').chars() {
        match character {
            '*' => regex.push_str(".*"),
            '?' => regex.push('.'),
            literal => regex.push_str(&regex::escape(literal.encode_utf8(&mut [0; 4]))),
        }
    }
    regex.push_str(r"\z");
    regex
}

pub(crate) enum IpRange {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl IpRange {
    pub(crate) fn list(entries: Vec<String>) -> Result<Vec<Self>> {
        entries
            .into_iter()
            .map(|text| Self::parse(&text).with_context(|| format!("invalid IP or CIDR {text}")))
            .collect()
    }

    fn parse(text: &str) -> Result<Self> {
        let (address, prefix) = text
            .split_once('/')
            .map_or((text, None), |(ip, length)| (ip, Some(length)));
        let address: IpAddr = address.parse()?;
        let prefix: u32 = prefix
            .map(str::parse)
            .transpose()?
            .unwrap_or(if address.is_ipv4() { 32 } else { 128 });
        match address {
            IpAddr::V4(ip) => {
                ensure!(prefix <= 32, "IPv4 prefix exceeds 32");
                let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
                Ok(Self::V4 {
                    network: u32::from(ip) & mask,
                    mask,
                })
            }
            IpAddr::V6(ip) => {
                ensure!(prefix <= 128, "IPv6 prefix exceeds 128");
                let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
                Ok(Self::V6 {
                    network: u128::from(ip) & mask,
                    mask,
                })
            }
        }
    }

    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(ip)) => u32::from(ip) & mask == *network,
            (Self::V6 { network, mask }, IpAddr::V6(ip)) => u128::from(ip) & mask == *network,
            _ => false,
        }
    }
}

pub(super) fn port_ranges(specs: Vec<PortSpec>) -> Result<Vec<RangeInclusive<u16>>> {
    specs
        .into_iter()
        .map(|spec| {
            let (start, end) = match spec {
                PortSpec::Port(port) => (port, port),
                PortSpec::Range(text) => {
                    let (start, end) = text.split_once('-').unwrap_or((&text, &text));
                    (start.trim().parse()?, end.trim().parse()?)
                }
            };
            ensure!(
                start != 0 && start <= end,
                "port range must be ordered and within 1–65535"
            );
            Ok(start..=end)
        })
        .collect()
}
