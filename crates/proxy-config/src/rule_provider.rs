use std::path::PathBuf;

use anyhow::{Result, ensure};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum RuleProvider {
    Local {
        file: PathBuf,
        format: RuleProviderFormat,
    },
    Remote {
        url: String,
        format: RuleProviderFormat,
        refresh_interval: Option<String>,
    },
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleProviderFormat {
    NativeYaml,
    Mrs,
    Srs,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainRuleFile {
    schema_version: u32,
    pub rules: Vec<DomainRule>,
}

impl DomainRuleFile {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let file: Self = yaml_serde::from_slice(bytes)?;
        ensure!(
            file.schema_version == 1,
            "unsupported rule file schema_version"
        );
        ensure!(
            !file.rules.is_empty(),
            "rule file must contain at least one rule"
        );
        Ok(file)
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DomainRule {
    pub domains: Vec<String>,
    pub domain_suffixes: Vec<String>,
    pub domain_keywords: Vec<String>,
    pub domain_wildcards: Vec<String>,
    pub domain_regexes: Vec<String>,
}
