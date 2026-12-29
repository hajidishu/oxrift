mod binary;
use proxy_config::RuleProviderFormat;
use std::{collections::BTreeMap, sync::Arc};

use anyhow::{Context, Result, ensure};
use arc_swap::{ArcSwap, Guard};
use proxy_config::{DomainRule, DomainRuleFile};

use super::{
    geodata::domains::{Domains, EXACT, SUFFIX},
    matcher::{DomainMatcher, normalize_domain, wildcard_regex},
};

pub const MAX_RULE_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_COMBINED_RULES: usize = 64;

pub struct DomainRuleSet {
    binary: Option<binary::Rules>,
    domains: Domains,
    combined: Vec<DomainMatcher>,
}

impl DomainRuleSet {
    pub fn parse(bytes: &[u8], format: RuleProviderFormat) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_RULE_FILE_BYTES,
            "rule file exceeds size limit"
        );
        if !matches!(format, RuleProviderFormat::NativeYaml) {
            return Ok(Self {
                binary: Some(binary::Rules::parse(bytes, format)?),
                domains: Domains::compile(vec![], vec![], vec![], true)?,
                combined: vec![],
            });
        }
        ensure!(bytes.len() <= 2 * 1024 * 1024, "native_yaml exceeds 2 MiB");
        let file = DomainRuleFile::parse(bytes)?;
        let mut names = Vec::new();
        let mut keywords = Vec::new();
        let mut patterns = Vec::new();
        let mut combined = Vec::new();
        for (index, rule) in file.rules.into_iter().enumerate() {
            let DomainRule {
                domains,
                domain_suffixes,
                domain_keywords,
                domain_wildcards,
                domain_regexes,
            } = rule;
            let fields = [
                &domains,
                &domain_suffixes,
                &domain_keywords,
                &domain_wildcards,
                &domain_regexes,
            ];
            ensure!(
                fields
                    .iter()
                    .flat_map(|field| field.iter())
                    .all(|value| !value.is_empty()),
                "rules[{index}] has an empty pattern"
            );
            match fields.iter().filter(|field| !field.is_empty()).count() {
                0 => anyhow::bail!("rules[{index}] requires a domain condition"),
                1 => {
                    for (names_for_kind, flag) in [(domains, EXACT), (domain_suffixes, SUFFIX)] {
                        for value in names_for_kind {
                            let value = normalize_domain(&value);
                            ensure!(!value.is_empty(), "rules[{index}] has an empty domain");
                            names.push((value.into_owned(), flag));
                        }
                    }
                    keywords.extend(
                        domain_keywords
                            .into_iter()
                            .map(|value| value.to_ascii_lowercase()),
                    );
                    patterns.extend(domain_wildcards.iter().map(|value| wildcard_regex(value)));
                    patterns.extend(domain_regexes);
                }
                _ => {
                    ensure!(
                        combined.len() < MAX_COMBINED_RULES,
                        "rule file exceeds {MAX_COMBINED_RULES} multi-condition rules"
                    );
                    combined.push(
                        DomainMatcher::new(
                            domains,
                            domain_suffixes,
                            domain_keywords,
                            domain_wildcards,
                            domain_regexes,
                        )
                        .with_context(|| format!("rules[{index}]"))?,
                    );
                }
            }
        }
        Ok(Self {
            binary: None,
            domains: Domains::compile(names, keywords, patterns, true)?,
            combined,
        })
    }

    fn contains(&self, domain: &str) -> bool {
        self.binary.as_ref().is_some_and(|b| b.domain(domain))
            || self.domains.contains(domain)
            || self.combined.iter().any(|rule| rule.matches(domain))
    }
}

#[derive(Default)]
pub struct RuleSets(ArcSwap<Snapshot>);

#[derive(Clone, Default)]
pub(crate) struct Snapshot(BTreeMap<String, Arc<DomainRuleSet>>);

impl RuleSets {
    pub fn install(&self, name: &str, rules: DomainRuleSet) {
        let rules = Arc::new(rules);
        self.0.rcu(|previous| {
            let mut next = (**previous).clone();
            next.0.insert(name.to_owned(), rules.clone());
            next
        });
    }

    pub(crate) fn snapshot(&self) -> Guard<Arc<Snapshot>> {
        self.0.load()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.load().0.is_empty()
    }

    pub(crate) fn validate_references(&self, names: &[String]) -> Result<()> {
        let sets = self.snapshot();
        for name in names {
            ensure!(sets.0.contains_key(name), "unknown rule provider {name:?}");
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) struct Flow<'a> {
    pub source: std::net::SocketAddr,
    pub network: &'a str,
    pub port: u16,
    pub facts: Option<&'a super::metadata::Facts>,
}
impl Snapshot {
    pub(super) fn needs(&self, name: &str) -> super::metadata::Needs {
        self.0[name]
            .binary
            .as_ref()
            .map(|b| b.needs())
            .unwrap_or_default()
    }
    pub(super) fn route(
        &self,
        name: &str,
        domain: Option<&str>,
        ip: super::matcher::Address,
        flow: Flow<'_>,
    ) -> super::matcher::Match {
        let set = &self.0[name];
        if let Some(binary) = &set.binary {
            return binary.route(domain, ip, Some(flow));
        }
        domain.is_some_and(|d| set.contains(d)).into()
    }

    pub(crate) fn matches(&self, name: &str, domain: &str) -> bool {
        self.0.get(name).is_some_and(|rules| rules.contains(domain))
    }
}
