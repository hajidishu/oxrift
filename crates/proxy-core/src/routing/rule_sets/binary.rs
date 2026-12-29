mod trie;
use crate::routing::matcher::{Address, Match};
use anyhow::{Context, Result, bail, ensure};
use proxy_config::RuleProviderFormat;
use std::net::{IpAddr, Ipv6Addr};
use trie::Trie;

const LIMIT: usize = 64 * 1024 * 1024;
pub(super) struct Rules(Node);
enum Node {
    Tree(Trie),
    Ranges(Vec<(IpAddr, IpAddr)>),
    Text(regex::RegexSet),
    Any(Vec<Node>),
    All(Vec<Node>),
    Not(Box<Node>),
}

impl Rules {
    pub fn parse(bytes: &[u8], format: RuleProviderFormat) -> Result<Self> {
        let mrs = matches!(format, RuleProviderFormat::Mrs);
        let data = if mrs {
            inflate_mrs(bytes)?
        } else {
            ensure!(
                bytes.starts_with(b"SRS") && matches!(bytes.get(3), Some(1..=5)),
                "unknown SRS header"
            );
            let mut data = Vec::new();
            let mut decoder = flate2::Decompress::new(true);
            let mut buf = vec![0u8; 65536];
            loop {
                let offset = decoder.total_in() as usize;
                let status = decoder.decompress(
                    &bytes[4 + offset..],
                    &mut buf,
                    flate2::FlushDecompress::None,
                )?;
                let n = decoder.total_out() as usize - data.len();
                ensure!(n + data.len() <= LIMIT, "SRS exceeds 64 MiB");
                data.extend_from_slice(&buf[..n]);
                if status == flate2::Status::StreamEnd {
                    break;
                }
                ensure!(
                    n != 0 || decoder.total_in() as usize > offset,
                    "incomplete SRS stream"
                );
            }
            ensure!(
                decoder.total_in() as usize + 4 == bytes.len(),
                "trailing SRS data"
            );
            data
        };
        let mut input = Input {
            rest: &data,
            mrs,
            remaining: 65536,
        };
        let root = if mrs {
            ensure!(input.take(4)? == b"MRS\x01", "invalid MRS header");
            let kind = input.byte()?;
            input.fixed()?;
            let extensions = input.fixed()?;
            input.take(extensions)?;
            match kind {
                0 => Node::Tree(Trie::read(&mut input)?),
                1 => input.ranges()?,
                _ => bail!("unsupported MRS type {kind}"),
            }
        } else {
            Node::Any(input.list(0)?)
        };
        ensure!(input.rest.is_empty(), "trailing binary rules");
        Ok(Self(root))
    }
    pub fn domain(&self, d: &str) -> bool {
        self.route(Some(d), Address::Unknown) == Match::Yes
    }
    pub fn route(&self, d: Option<&str>, ip: Address) -> Match {
        self.0.test(d, ip)
    }
}
impl Node {
    fn test(&self, d: Option<&str>, ip: Address) -> Match {
        match self {
            Self::Tree(tree) => d.is_some_and(|v| tree.contains(v)).into(),
            Self::Text(text) => d.is_some_and(|v| text.is_match(v)).into(),
            Self::Ranges(ranges) => match ip {
                Address::Absent => Match::No,
                Address::Unknown => Match::NeedsAddress,
                Address::Known(ip) => {
                    let ip = ip.to_canonical();
                    let i = ranges.partition_point(|(start, _)| *start <= ip);
                    (i > 0 && ranges[i - 1].1 >= ip).into()
                }
            },
            Self::Not(n) => n.test(d, ip).negate(),
            Self::Any(nodes) => nodes.iter().fold(Match::No, |v, n| v.or(|| n.test(d, ip))),
            Self::All(nodes) => nodes
                .iter()
                .fold(Match::Yes, |v, n| v.and(|| n.test(d, ip))),
        }
    }
}

struct Input<'a> {
    rest: &'a [u8],
    mrs: bool,
    remaining: usize,
}
impl<'a> Input<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (data, rest) = self
            .rest
            .split_at_checked(n)
            .context("truncated binary rule")?;
        self.rest = rest;
        Ok(data)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn fixed(&mut self) -> Result<usize> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into()?).try_into()?)
    }
    fn count(&mut self) -> Result<usize> {
        if self.mrs {
            return self.fixed();
        }
        let mut n = 0;
        for shift in (0..=28).step_by(7) {
            let v = self.byte()?;
            n |= usize::from(v & 127) << shift;
            if v < 128 {
                return Ok(n);
            }
        }
        bail!("invalid SRS length")
    }
    fn addr(&mut self) -> Result<IpAddr> {
        let size = if self.mrs { 16 } else { self.count()? };
        match size {
            4 => Ok(IpAddr::from(<[u8; 4]>::try_from(self.take(4)?)?)),
            16 => Ok(Ipv6Addr::from(<[u8; 16]>::try_from(self.take(16)?)?).to_canonical()),
            _ => bail!("invalid IP address size"),
        }
    }
    fn ranges(&mut self) -> Result<Node> {
        ensure!(self.byte()? == 1, "unsupported IP range encoding");
        let n = self.fixed()?;
        ensure!(
            n > 0 && n <= self.rest.len() / 10 && n <= 1_500_000,
            "invalid IP range count"
        );
        let mut ranges = Vec::with_capacity(n);
        for _ in 0..n {
            let (a, b) = (self.addr()?, self.addr()?);
            ensure!(
                a.is_ipv4() == b.is_ipv4() && a <= b,
                "invalid address range"
            );
            ranges.push((a, b));
        }
        ranges.sort_unstable();
        for i in 1..ranges.len() {
            ranges[i].1 = ranges[i].1.max(ranges[i - 1].1);
        }
        Ok(Node::Ranges(ranges))
    }
    fn list(&mut self, depth: u8) -> Result<Vec<Node>> {
        let n = self.count()?;
        ensure!(
            depth < 24 && n > 0 && n <= self.remaining,
            "invalid SRS rule count or nesting"
        );
        self.remaining -= n;
        (0..n).map(|_| self.rule(depth)).collect()
    }
    fn rule(&mut self, depth: u8) -> Result<Node> {
        let node = match self.byte()? {
            1 => {
                let mode = self.byte()?;
                let children = self.list(depth + 1)?;
                match mode {
                    0 => Node::All(children),
                    1 => Node::Any(children),
                    _ => bail!("unknown SRS logical mode"),
                }
            }
            0 => {
                let mut items = Vec::new();
                loop {
                    let kind = self.byte()?;
                    if kind == 255 {
                        break;
                    }
                    ensure!(items.len() < 4, "too many SRS fields");
                    let item = match kind {
                        2 => Node::Tree(Trie::read(self)?),
                        3 | 4 => {
                            let n = self.count()?;
                            ensure!((1..=65536).contains(&n), "invalid SRS pattern count");
                            let mut patterns = Vec::new();
                            for _ in 0..n {
                                let len = self.count()?;
                                let s = std::str::from_utf8(self.take(len)?)?;
                                ensure!(!s.is_empty(), "empty SRS pattern");
                                patterns.push(if kind == 3 {
                                    regex::escape(s)
                                } else {
                                    s.to_owned()
                                });
                            }
                            Node::Text(
                                regex::RegexSetBuilder::new(patterns)
                                    .size_limit(4 * 1024 * 1024)
                                    .build()?,
                            )
                        }
                        6 => self.ranges()?,
                        _ => bail!("unsupported SRS field {kind}"),
                    };
                    items.push(item);
                }
                ensure!(!items.is_empty(), "empty SRS rule");
                Node::Any(items)
            }
            _ => bail!("unknown SRS rule type"),
        };
        match self.byte()? {
            0 => Ok(node),
            1 => Ok(Node::Not(Box::new(node))),
            _ => bail!("invalid SRS invert flag"),
        }
    }
}

fn inflate_mrs(bytes: &[u8]) -> Result<Vec<u8>> {
    use zstd_safe::{DCtx, DParameter, InBuffer, OutBuffer};
    let mut decoder = DCtx::create();
    decoder
        .set_parameter(DParameter::WindowLogMax(26))
        .map_err(|_| anyhow::anyhow!("invalid zstd window"))?;
    let mut input = InBuffer { src: bytes, pos: 0 };
    let mut data = Vec::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let start = input.pos;
        let mut dest = OutBuffer::around(buf.as_mut_slice());
        let left = decoder
            .decompress_stream(&mut dest, &mut input)
            .map_err(|_| anyhow::anyhow!("invalid MRS zstd frame"))?;
        let n = dest.pos();
        ensure!(data.len() + n <= LIMIT, "MRS exceeds 64 MiB");
        data.extend_from_slice(&buf[..n]);
        if left == 0 {
            ensure!(input.pos == bytes.len(), "trailing MRS data");
            return Ok(data);
        }
        ensure!(input.pos > start || n > 0, "truncated MRS");
    }
}
