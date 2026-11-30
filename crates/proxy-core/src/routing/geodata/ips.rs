use std::net::IpAddr;

use anyhow::{Context, Result, bail, ensure};

use super::dat::{Database, Message};

pub(super) struct Ips {
    v4: Box<[(u32, u32)]>,
    v6: Box<[(u128, u128)]>,
    reverse: bool,
}

impl Ips {
    pub(super) fn load(database: &mut Database, category: &str) -> Result<Self> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let reverse = database.records(category, |bytes| {
            let mut cidr = Message::new(bytes, bytes.len() as u64);
            let mut ip = None;
            let mut prefix = 0;
            while let Some((number, wire)) = cidr.field()? {
                match number {
                    1 => ip = Some(cidr.slice(wire)?),
                    2 => prefix = cidr.number(wire)?,
                    _ => cidr.skip(wire)?,
                }
            }
            let ip = ip.context("missing GeoIP address")?;
            match ip.len() {
                4 => {
                    ensure!(prefix <= 32, "invalid GeoIP IPv4 prefix {prefix}");
                    let address = u32::from_be_bytes(ip.try_into()?);
                    let mask = u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0);
                    v4.push((address & mask, address | !mask));
                }
                16 => {
                    ensure!(prefix <= 128, "invalid GeoIP IPv6 prefix {prefix}");
                    let address = u128::from_be_bytes(ip.try_into()?);
                    let mask = u128::MAX.checked_shl(128 - prefix as u32).unwrap_or(0);
                    v6.push((address & mask, address | !mask));
                }
                _ => bail!("invalid GeoIP address size"),
            }
            Ok(())
        })?;
        ensure!(!v4.is_empty() || !v6.is_empty(), "GeoIP category is empty");
        Ok(Self {
            v4: merge(v4, |value| value.saturating_add(1)),
            v6: merge(v6, |value| value.saturating_add(1)),
            reverse,
        })
    }

    pub(super) fn contains(&self, ip: IpAddr) -> bool {
        let found = match ip.to_canonical() {
            IpAddr::V4(ip) => contains(&self.v4, u32::from(ip)),
            IpAddr::V6(ip) => contains(&self.v6, u128::from(ip)),
        };
        found != self.reverse
    }
}

fn merge<T: Copy + Ord>(mut ranges: Vec<(T, T)>, next: impl Fn(T) -> T) -> Box<[(T, T)]> {
    ranges.sort_unstable();
    let mut used = 0;
    for i in 0..ranges.len() {
        let (start, end) = ranges[i];
        if used > 0 && start <= next(ranges[used - 1].1) {
            ranges[used - 1].1 = ranges[used - 1].1.max(end);
        } else {
            ranges[used] = (start, end);
            used += 1;
        }
    }
    ranges.truncate(used);
    ranges.into_boxed_slice()
}

fn contains<T: Copy + Ord>(ranges: &[(T, T)], ip: T) -> bool {
    let index = ranges.partition_point(|(start, _)| *start <= ip);
    index > 0 && ip <= ranges[index - 1].1
}
