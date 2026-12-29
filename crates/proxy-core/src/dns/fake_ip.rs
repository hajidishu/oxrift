use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Result, bail, ensure};
use ipnet::IpNet;

use crate::routing::{
    geodata::{Category, GeoData, Kind},
    matcher::{DomainMatcher, geo_categories},
    rule_sets::RuleSets,
};

pub struct FakeIp {
    ttl: u32,
    capacity: usize,
    exclude: DomainMatcher,
    geo: Arc<GeoData>,
    sites: Vec<Arc<Category>>,
    sets: Arc<RuleSets>,
    rules: Vec<String>,
    state: Arc<Mutex<State>>,
}

pub struct Lease {
    pub domain: Arc<str>,
    pub address: IpAddr,
}

struct Entry {
    lease: Arc<Lease>,
    reusable_after: Instant,
}

struct State {
    pools: Vec<Pool>,
    by_name: HashMap<(Arc<str>, bool), IpAddr>,
    by_address: HashMap<IpAddr, Entry>,
    last_cleanup: Instant,
}

struct Pool {
    network: IpNet,
    cursor: u128,
    max: u128,
}

impl FakeIp {
    pub fn new(
        settings: proxy_config::FakeIp,
        geo: &Arc<GeoData>,
        sets: &Arc<RuleSets>,
    ) -> Result<Self> {
        let ttl = proxy_config::parse_duration(&settings.ttl)?;
        ensure!(
            (Duration::from_secs(1)..=Duration::from_secs(600)).contains(&ttl)
                && ttl.subsec_nanos() == 0,
            "dns.fake_ip.ttl must be 1s through 600s"
        );
        ensure!(
            (1..=65_536).contains(&settings.max_entries),
            "dns.fake_ip.max_entries must be 1 through 65536"
        );
        let mut pools = Vec::with_capacity(2);
        for (range, v4) in [(settings.ipv4_range, true), (settings.ipv6_range, false)] {
            let Some(network) = range else { continue };
            let prefix = network.prefix_len();
            let host_bits = if v4 { 32u8 } else { 128u8 };
            ensure!(
                network.addr().is_ipv4() == v4
                    && network == network.trunc()
                    && (8..=host_bits - 2).contains(&prefix),
                "invalid fake IP range {network}"
            );
            let allowed: IpNet = if v4 { "198.18.0.0/15" } else { "fd00::/8" }
                .parse()
                .expect("fixed fake-IP ranges");
            ensure!(
                allowed.contains(&network),
                "fake IP range {network} must be inside {allowed}"
            );
            let max = (1u128 << (host_bits - prefix)) - 2;
            let mut seed = [0u8; 16];
            ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed)
                .map_err(|_| anyhow::anyhow!("fake IP address randomness unavailable"))?;
            pools.push(Pool {
                network,
                cursor: u128::from_le_bytes(seed) % max + 1,
                max,
            });
        }
        ensure!(!pools.is_empty(), "dns.fake_ip requires an address range");
        let spec = settings.exclude;
        sets.validate_references(&spec.rule_set)?;
        let exclude = DomainMatcher::new(
            spec.domains,
            spec.domain_suffixes,
            spec.domain_keywords,
            spec.domain_wildcards,
            spec.domain_regexes,
        )?;
        Ok(Self {
            ttl: ttl.as_secs() as u32,
            capacity: settings.max_entries,
            exclude,
            geo: geo.clone(),
            sites: geo_categories(geo, Kind::Site, &spec.geosite)?,
            sets: sets.clone(),
            rules: spec.rule_set,
            state: Arc::new(Mutex::new(State {
                pools,
                by_name: HashMap::new(),
                by_address: HashMap::new(),
                last_cleanup: Instant::now(),
            })),
        })
    }

    /// Used only when the pool definitions and limits have not changed.
    pub fn reuse_pool(&mut self, previous: &Self) -> Result<()> {
        ensure!(
            self.ranges() == previous.ranges()
                && self.capacity == previous.capacity
                && self.ttl == previous.ttl,
            "changing Fake-IP pools requires restart"
        );
        self.state = previous.state.clone();
        Ok(())
    }
    pub fn len(&self) -> usize {
        self.state
            .lock()
            .expect("fake IP map lock")
            .by_address
            .len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn ranges(&self) -> Vec<IpNet> {
        self.state
            .lock()
            .expect("fake IP map lock")
            .pools
            .iter()
            .map(|pool| pool.network)
            .collect()
    }

    pub fn resolve(&self, address: IpAddr) -> Result<Option<Arc<Lease>>> {
        let state = self.state.lock().expect("fake IP map lock");
        if !state
            .pools
            .iter()
            .any(|pool| pool.network.contains(&address))
        {
            return Ok(None);
        }
        if let Some(entry) = state.by_address.get(&address)
            && (entry.reusable_after > Instant::now() || Arc::strong_count(&entry.lease) > 1)
        {
            return Ok(Some(Arc::clone(&entry.lease)));
        }
        bail!("no Fake-IP mapping for {address}")
    }

    pub(super) fn uses(&self, domain: &str, v4: bool) -> bool {
        !self.exclude.matches_any(domain)
            && (self.sites.is_empty() || {
                let geo = self.geo.snapshot();
                !self.sites.iter().any(|key| geo.domain(key, domain))
            })
            && (self.rules.is_empty() || {
                let sets = self.sets.snapshot();
                !self.rules.iter().any(|name| sets.matches(name, domain))
            })
            && self
                .state
                .lock()
                .expect("fake IP map lock")
                .pools
                .iter()
                .any(|pool| pool.network.addr().is_ipv4() == v4)
    }

    pub(super) fn allocate(&self, domain: &str, v4: bool) -> Result<(IpAddr, u32)> {
        let mut state = self.state.lock().expect("fake IP map lock");
        let now = Instant::now();
        if now.duration_since(state.last_cleanup) >= Duration::from_secs(2) {
            state.reap(now);
        }
        let domain: Arc<str> = Arc::from(domain);
        let name = (domain.clone(), v4);
        let reusable_after = now + Duration::from_secs(u64::from(self.ttl) + 120);
        if let Some(&address) = state.by_name.get(&name) {
            let entry = state
                .by_address
                .get_mut(&address)
                .expect("both Fake-IP indices contain the mapping");
            entry.reusable_after = reusable_after;
            return Ok((address, self.ttl));
        }
        ensure!(
            state.by_address.len() < self.capacity,
            "fake IP map capacity reached"
        );
        let pool = state
            .pools
            .iter()
            .position(|pool| pool.network.addr().is_ipv4() == v4)
            .expect("matching pool");
        let attempts = u128::try_from(state.by_address.len() + 1)?.min(state.pools[pool].max);
        for _ in 0..attempts {
            let address = state.pools[pool].next();
            if state.by_address.contains_key(&address) {
                continue;
            }
            let lease = Arc::new(Lease { domain, address });
            state.by_name.insert(name, address);
            state.by_address.insert(
                address,
                Entry {
                    lease,
                    reusable_after,
                },
            );
            return Ok((address, self.ttl));
        }
        bail!("fake IP address pool exhausted")
    }
}

impl State {
    fn reap(&mut self, now: Instant) {
        self.last_cleanup = now;
        let by_name = &mut self.by_name;
        self.by_address.retain(|_, entry| {
            if entry.reusable_after > now || Arc::strong_count(&entry.lease) > 1 {
                return true;
            }
            by_name.remove(&(entry.lease.domain.clone(), entry.lease.address.is_ipv4()));
            false
        });
    }
}

impl Pool {
    fn next(&mut self) -> IpAddr {
        let address = match self.network.network() {
            IpAddr::V4(ip) => Ipv4Addr::from(u32::from(ip) + self.cursor as u32).into(),
            IpAddr::V6(ip) => Ipv6Addr::from(u128::from(ip) + self.cursor).into(),
        };
        self.cursor = self.cursor % self.max + 1;
        address
    }
}
