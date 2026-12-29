use super::{Address, Context, Flow, Input, Match, Node, Result, bail, ensure};
use crate::routing::metadata::Conditions;
use std::ops::RangeInclusive;

#[derive(Default)]
pub(super) struct Fields {
    network: Vec<String>,
    source: Option<Node>,
    source_ports: Vec<RangeInclusive<u16>>,
    ports: Vec<RangeInclusive<u16>>,
    metadata: Option<Box<Conditions>>,
}
impl Fields {
    pub fn test(&self, f: Flow<'_>) -> Match {
        let ports = |ranges: &[RangeInclusive<u16>], port| {
            ranges.is_empty() || ranges.iter().any(|r| r.contains(&port))
        };
        (ports(&self.ports, f.port)
            && ports(&self.source_ports, f.source.port())
            && (self.network.is_empty() || self.network.iter().any(|net| net == f.network))
            && self.source.as_ref().is_none_or(|ranges| {
                ranges.test(None, Address::Known(f.source.ip()), None) == Match::Yes
            })
            && self
                .metadata
                .as_ref()
                .is_none_or(|matcher| f.facts.is_some_and(|facts| matcher.matches(facts))))
        .into()
    }
}

impl Input<'_> {
    fn strings(&mut self) -> Result<Vec<String>> {
        let n = self.count()?;
        ensure!((1..=65536).contains(&n), "invalid SRS string count");
        let mut strings = Vec::new();
        for _ in 0..n {
            let len = self.count()?;
            ensure!(len > 0, "empty SRS string");
            strings.push(std::str::from_utf8(self.take(len)?)?.to_owned());
        }
        Ok(strings)
    }
    fn ports(&mut self, range: bool, output: &mut Vec<RangeInclusive<u16>>) -> Result<()> {
        if range {
            for text in self.strings()? {
                let (a, b) = text.split_once(':').context("invalid SRS port range")?;
                let start = if a.is_empty() { 0 } else { a.parse()? };
                let end = if b.is_empty() { u16::MAX } else { b.parse()? };
                ensure!(start <= end, "invalid SRS port range");
                output.push(start..=end);
            }
        } else {
            let count = self.count()?;
            ensure!((1..=65536).contains(&count), "invalid port count");
            for _ in 0..count {
                let port = u16::from_be_bytes(self.take(2)?.try_into()?);
                output.push(port..=port);
            }
        }
        Ok(())
    }
    pub(super) fn fields(&mut self) -> Result<Node> {
        let mut destination = Vec::new();
        let mut fields = Fields::default();
        let mut selector = proxy_config::Selector::default();
        let mut seen = 0u32;
        loop {
            let kind = self.byte()?;
            if kind == 255 {
                break;
            }
            ensure!(
                kind < 32 && seen & (1 << kind) == 0,
                "invalid or duplicate SRS field {kind}"
            );
            seen |= 1 << kind;
            match kind {
                1 => fields.network = self.strings()?,
                2 => destination.push(Node::Tree(super::Trie::read(self)?)),
                3 | 4 => {
                    let mut patterns = self.strings()?;
                    if kind == 3 {
                        for text in &mut patterns {
                            *text = regex::escape(text);
                        }
                    }
                    destination.push(Node::Text(
                        regex::RegexSetBuilder::new(patterns)
                            .size_limit(4 * 1024 * 1024)
                            .build()?,
                    ));
                }
                5 => fields.source = Some(self.ranges()?),
                6 => destination.push(self.ranges()?),
                7 | 8 => self.ports(kind == 8, &mut fields.source_ports)?,
                9 | 10 => self.ports(kind == 10, &mut fields.ports)?,
                11 => selector.process_names = self.strings()?,
                12 => selector.process_paths = self.strings()?,
                13 => selector.package_names = self.strings()?,
                14 => selector.wifi_ssids = self.strings()?,
                17 => selector.process_path_regexes = self.strings()?,
                _ => bail!("unsupported SRS field {kind}"),
            }
        }
        ensure!(seen != 0, "empty SRS rule");
        // Target domain and IP entries form one OR group. Other field groups constrain it.
        if seen.count_ones() as usize == destination.len() {
            return Ok(Node::Any(destination));
        }
        fields.metadata = Conditions::compile(&selector)?;
        if let Some(c) = &fields.metadata {
            c.register(&mut self.plan);
        }
        let extra = Node::Fields(Box::new(fields));
        if destination.is_empty() {
            Ok(extra)
        } else {
            Ok(Node::All(vec![extra, Node::Any(destination)]))
        }
    }
}
