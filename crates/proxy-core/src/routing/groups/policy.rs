use super::*;
use std::hash::{DefaultHasher, Hash, Hasher};

#[derive(Default)]
pub(super) struct Candidates {
    indices: Vec<usize>,
    ring: Arc<Vec<(u64, usize)>>,
}
fn hash(value: impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    value.hash(&mut h);
    h.finish()
}
impl Group {
    pub(super) fn selected(&self, udp: bool) -> Option<&str> {
        if self.spec.kind == GroupKind::LoadBalance {
            return None;
        }
        self.candidates[udp as usize]
            .indices
            .first()
            .map(|&i| self.spec.members[i].as_str())
    }
    pub(super) fn pick(
        &self,
        udp: bool,
        source: Option<IpAddr>,
        target: &Destination,
        preview: bool,
    ) -> Option<usize> {
        let c = &self.candidates[udp as usize];
        let first = *c.indices.first()?;
        if c.indices.len() == 1 {
            return Some(first);
        }
        let key = match self.spec.strategy.unwrap_or_default() {
            BalanceStrategy::RoundRobin => {
                let counter = &self.counter[udp as usize];
                let index = if preview {
                    counter.load(Relaxed)
                } else {
                    counter.fetch_add(1, Relaxed)
                };
                return Some(c.indices[index % c.indices.len()]);
            }
            BalanceStrategy::ConsistentHashing => hash(&target.host),
            BalanceStrategy::StickySessions => hash((source, &target.host)),
        };
        let slot = c.ring.partition_point(|(point, _)| *point < key);
        Some(c.ring[slot % c.ring.len()].1)
    }
    fn candidates(&self, udp: bool, available: impl Fn(&str) -> bool) -> Candidates {
        let mut c = Candidates::default();
        if self.spec.kind == GroupKind::Select {
            if available(&self.spec.members[self.manual]) {
                c.indices.push(self.manual);
            }
            return c;
        }
        let check = self.check.as_ref().expect("automatic group");
        let delay = |i: usize| check.results[i].delay_ms.unwrap_or(u64::MAX);
        for (i, name) in self.spec.members.iter().enumerate() {
            if !available(name) || check.results[i].alive == Some(false) {
                continue;
            }
            c.indices.push(i);
            if self.spec.kind == GroupKind::Fallback {
                break;
            }
        }
        if self.spec.kind == GroupKind::UrlTest
            && let Some(&best) = c.indices.iter().min_by_key(|&&i| delay(i))
        {
            let previous = self.candidates[udp as usize].indices.first().copied();
            let chosen = previous
                .filter(|i| {
                    c.indices.contains(i)
                        && delay(*i)
                            <= delay(best).saturating_add(self.spec.tolerance.unwrap_or(50))
                })
                .unwrap_or(best);
            c.indices = vec![chosen];
        }
        if c.indices.len() > 1 && self.spec.strategy != Some(BalanceStrategy::RoundRobin) {
            let prev = &self.candidates[udp as usize];
            if prev.indices == c.indices {
                c.ring = prev.ring.clone();
                return c;
            }
            let ring = Arc::make_mut(&mut c.ring);
            for &i in &c.indices {
                for replica in 0..32 {
                    ring.push((hash((&self.spec.members[i], replica)), i));
                }
            }
            ring.sort_unstable();
        }
        c
    }
}
impl State {
    pub(super) fn rebuild(
        &mut self,
        udp_names: &BTreeSet<String>,
        monitor: Option<&Arc<monitor::Monitor>>,
    ) {
        for id in &self.order {
            // A parent's last measurement belongs to the previous child selection.
            if let Some(check) = &self.groups[id].check {
                let stale = check
                    .results
                    .iter()
                    .enumerate()
                    .filter_map(|(i, h)| {
                        let tested = h.tested.as_deref()?;
                        (self.leaf(&h.member).unwrap_or(&h.member) != tested).then_some(i)
                    })
                    .collect::<Vec<_>>();
                if !stale.is_empty() {
                    let check = self
                        .groups
                        .get_mut(id)
                        .expect("group")
                        .check
                        .as_mut()
                        .expect("schedule");
                    for i in stale {
                        let h = &mut check.results[i];
                        h.alive = None;
                        h.tested = None;
                        h.delay_ms = None;
                    }
                    check.forced = true;
                }
            }
            for udp in [false, true] {
                let g = &self.groups[id];
                let next = g.candidates(udp, |name| {
                    self.groups.get(name).map_or_else(
                        || !udp || udp_names.contains(name),
                        |child| !child.candidates[udp as usize].indices.is_empty(),
                    )
                });
                let prev = &g.candidates[udp as usize];
                if self.interrupt
                    && g.spec.kind != GroupKind::LoadBalance
                    && prev.indices != next.indices
                    && let Some(m) = monitor
                {
                    m.switched(Some(id), Some(if udp { "udp" } else { "tcp" }));
                }
                self.groups.get_mut(id).expect("group").candidates[udp as usize] = next;
            }
        }
    }
}
