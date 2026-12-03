use anyhow::{Context, Result, bail, ensure};
use fst::{Map, MapBuilder};
use regex::{RegexSet, RegexSetBuilder};

use super::{
    super::matcher::normalize_domain,
    dat::{Database, Message},
};

pub(in crate::routing) const EXACT: u64 = 1;
pub(in crate::routing) const SUFFIX: u64 = 2;

pub(in crate::routing) struct Domains {
    names: Option<Map<Vec<u8>>>,
    keywords: Vec<String>,
    regexes: Option<RegexSet>,
}

impl Domains {
    pub(super) fn load(
        database: &mut Database,
        category: &str,
        attributes: &[String],
    ) -> Result<Self> {
        let mut names = Vec::new();
        let mut keywords = Vec::new();
        let mut regexes = Vec::new();
        database.records(category, |bytes| {
            let Some((kind, value)) = domain(bytes, attributes)? else {
                return Ok(());
            };
            let value = std::str::from_utf8(value).context("invalid GeoSite domain text")?;
            ensure!(!value.is_empty(), "empty GeoSite domain entry");
            match kind {
                0 => keywords.push(value.to_ascii_lowercase()),
                1 => regexes.push(value.to_owned()),
                2 | 3 => {
                    let name = normalize_domain(value);
                    ensure!(!name.is_empty(), "empty GeoSite domain name");
                    names.push((name.into_owned(), if kind == 2 { SUFFIX } else { EXACT }));
                }
                _ => bail!("unknown GeoSite domain type {kind}"),
            }
            Ok(())
        })?;
        ensure!(
            !names.is_empty() || !keywords.is_empty() || !regexes.is_empty(),
            "GeoSite category or attribute selection is empty"
        );
        Self::compile(names, keywords, regexes, false)
    }

    pub(in crate::routing) fn compile(
        mut names: Vec<(String, u64)>,
        mut keywords: Vec<String>,
        mut regexes: Vec<String>,
        case_insensitive: bool,
    ) -> Result<Self> {
        names.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let names = if names.is_empty() {
            None
        } else {
            let mut builder = MapBuilder::memory();
            let mut names = names.into_iter().peekable();
            while let Some((name, mut flags)) = names.next() {
                while let Some((_, extra)) = names.next_if(|entry| entry.0 == name) {
                    flags |= extra;
                }
                builder.insert(name, flags)?;
            }
            Some(Map::new(builder.into_inner()?)?)
        };
        keywords.sort_unstable();
        keywords.dedup();
        let regexes = if regexes.is_empty() {
            None
        } else {
            regexes.sort_unstable();
            regexes.dedup();
            Some(
                RegexSetBuilder::new(regexes)
                    .case_insensitive(case_insensitive)
                    .size_limit(4 * 1024 * 1024)
                    .build()?,
            )
        };
        Ok(Self {
            names,
            keywords,
            regexes,
        })
    }

    pub(in crate::routing) fn contains(&self, domain: &str) -> bool {
        self.names.as_ref().is_some_and(|names| {
            names.contains_key(domain)
                || domain.match_indices('.').any(|(index, _)| {
                    names
                        .get(&domain[index + 1..])
                        .is_some_and(|flags| flags & SUFFIX != 0)
                })
        }) || self.keywords.iter().any(|keyword| domain.contains(keyword))
            || self
                .regexes
                .as_ref()
                .is_some_and(|set| set.is_match(domain))
    }
}

fn domain<'a>(bytes: &'a [u8], attributes: &[String]) -> Result<Option<(u64, &'a [u8])>> {
    let mut entry = Message::new(bytes, bytes.len() as u64);
    let mut kind = 0;
    let mut value = None;
    let mut matched = 0u64;
    while let Some((number, wire)) = entry.field()? {
        match number {
            1 => kind = entry.number(wire)?,
            2 => value = Some(entry.slice(wire)?),
            3 if !attributes.is_empty() => {
                let bytes = entry.slice(wire)?;
                let mut attribute = Message::new(bytes, bytes.len() as u64);
                while let Some((number, wire)) = attribute.field()? {
                    if number == 1 {
                        let key = attribute.slice(wire)?;
                        if let Some(index) = attributes
                            .iter()
                            .position(|name| name.as_bytes().eq_ignore_ascii_case(key))
                        {
                            matched |= 1 << index;
                        }
                    } else {
                        attribute.skip(wire)?;
                    }
                }
            }
            _ => entry.skip(wire)?,
        }
    }
    let value = value.context("missing GeoSite domain text")?;
    Ok((matched.count_ones() as usize == attributes.len()).then_some((kind, value)))
}
