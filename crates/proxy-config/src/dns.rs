use std::{
    collections::{BTreeMap, btree_map::Entry},
    fmt,
    marker::PhantomData,
    net::IpAddr,
};

use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, Visitor},
};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dns {
    pub default_nameserver: String,
    pub proxy_server_nameserver: Option<String>,
    pub direct_nameserver: Option<String>,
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
    pub nameserver: String,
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

fn unique_map<'de, D, V>(deserializer: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: Deserializer<'de>,
    V: Deserialize<'de>,
{
    struct UniqueMap<V>(PhantomData<V>);

    impl<'de, V: Deserialize<'de>> Visitor<'de> for UniqueMap<V> {
        type Value = BTreeMap<String, V>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a mapping with unique keys")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut source: A) -> Result<Self::Value, A::Error> {
            let mut result = BTreeMap::new();
            while let Some((key, value)) = source.next_entry()? {
                match result.entry(key) {
                    Entry::Vacant(entry) => {
                        entry.insert(value);
                    }
                    Entry::Occupied(entry) => {
                        return Err(A::Error::custom(format!("duplicate key {:?}", entry.key())));
                    }
                }
            }
            Ok(result)
        }
    }

    deserializer.deserialize_map(UniqueMap(PhantomData))
}
