use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

use crate::{Dns, DnsNameserver, Routing, Selector, named::unique_map};

use serde::Deserialize;

#[derive(Clone, Debug, Eq, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoData {
    #[serde(default, deserialize_with = "sources")]
    pub geosite: GeoSources,
    #[serde(default, deserialize_with = "sources")]
    pub geoip: GeoSources,
    pub refresh_interval: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum GeoSource {
    File {
        file: PathBuf,
    },
    Remote {
        url: String,
        sha256: Option<String>,
        refresh_interval: Option<String>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Default)]
pub struct GeoSources {
    pub entries: BTreeMap<String, GeoSource>,
    pub shorthand: bool,
}

impl GeoSources {
    fn retain(&mut self, used: &BTreeSet<&str>) {
        self.entries.retain(|name, _| {
            if self.shorthand {
                !used.is_empty()
            } else {
                used.contains(name.as_str())
            }
        });
    }
}

fn sources<'de, D: serde::Deserializer<'de>>(de: D) -> Result<GeoSources, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Sources {
        Single(GeoSource),
        Named(#[serde(deserialize_with = "unique_map")] BTreeMap<String, GeoSource>),
    }
    match Option::<Sources>::deserialize(de)? {
        None => Ok(GeoSources::default()),
        Some(Sources::Single(source)) => Ok(GeoSources {
            entries: BTreeMap::from([("default".into(), source)]),
            shorthand: true,
        }),
        Some(Sources::Named(map)) => {
            if map.is_empty()
                || map.keys().any(|name| {
                    name.is_empty()
                        || name.contains([':', '@'])
                        || name.contains(char::is_whitespace)
                        || name.contains(char::is_control)
                })
            {
                return Err(serde::de::Error::custom(
                    "expected Geo source names without whitespace, : or @",
                ));
            }
            Ok(GeoSources {
                entries: map,
                shorthand: false,
            })
        }
    }
}

pub fn geo_selector(value: &str) -> (&str, &str) {
    value.split_once(':').unwrap_or(("default", value))
}

#[derive(Default)]
struct References<'a> {
    sites: BTreeSet<&'a str>,
    ips: BTreeSet<&'a str>,
}

fn names(values: &[String]) -> impl Iterator<Item = &str> {
    values.iter().map(|v| geo_selector(v).0)
}

impl<'a> References<'a> {
    fn selector(&mut self, s: &'a Selector) {
        self.sites.extend(names(&s.geosite));
        self.ips.extend(names(&s.geoip));
        self.ips.extend(names(&s.source_geoip));
        for child in s
            .and
            .iter()
            .flatten()
            .chain(s.or.iter().flatten())
            .chain(s.not.as_deref())
        {
            self.selector(child);
        }
    }
}

impl GeoData {
    // Filter before comparing managed policies so newly referenced sources get loaded.
    pub fn retain_referenced(&mut self, routing: Option<&Routing>, dns: Option<&Dns>) {
        let mut used = References::default();
        if let Some(r) = routing {
            for rule in r.rules.iter().chain(r.sub_rules.values().flatten()) {
                used.selector(&rule.selector);
            }
        }
        if let Some(d) = dns {
            for rule in &d.rules {
                used.sites.extend(names(&rule.geosite));
            }
            if let Some(fake) = d.fake_ip.as_ref().filter(|fake| fake.enabled) {
                used.sites.extend(names(&fake.exclude.geosite));
            }
            if let Some(filter) = &d.fallback_filter {
                used.ips.extend(names(&filter.geoip));
            }
            for server in d.nameserver.values() {
                if let DnsNameserver::WithOutbound(options) = server
                    && let Some(filter) = &options.response_filter
                {
                    used.ips.extend(names(&filter.geoip));
                }
            }
        }
        self.geosite.retain(&used.sites);
        self.geoip.retain(&used.ips);
    }
}
