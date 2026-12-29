use super::*;

#[derive(Clone)]
pub struct Measurement {
    pub member: String,
    pub alive: Option<bool>,
    pub delay_ms: Option<u64>,
    pub(super) tested: Option<String>,
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub struct Check {
    pub outbound: String,
    pub url: String,
    pub timeout: Duration,
}

pub(super) struct Schedule {
    pub(super) used: AtomicBool,
    pub(super) results: Vec<Measurement>,
    url: String,
    timeout: Duration,
    interval: Duration,
    next: Option<Instant>,
    pub(super) forced: bool,
    lazy: bool,
}

impl Schedule {
    pub(super) fn new(s: &OutboundGroup) -> Result<Option<Self>> {
        if s.kind == GroupKind::Select {
            ensure!(
                s.url.is_none() && s.timeout.is_none() && s.interval.is_none() && s.lazy.is_none(),
                "select has no scheduled checks"
            );
            return Ok(None);
        }
        let url = url::Url::parse(
            s.url
                .as_deref()
                .unwrap_or("https://www.gstatic.com/generate_204"),
        )?;
        ensure!(
            matches!(url.scheme(), "http" | "https")
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none(),
            "expected HTTP(S) URL without credentials"
        );
        let interval = proxy_config::parse_duration(s.interval.as_deref().unwrap_or("300s"))?;
        let timeout = proxy_config::parse_duration(s.timeout.as_deref().unwrap_or("5s"))?;
        ensure!(
            interval >= Duration::from_secs(1) && interval <= Duration::from_secs(86400 * 365),
            "interval must be 1s to 8760h"
        );
        ensure!(timeout <= Duration::from_secs(300), "timeout exceeds 300s");
        Ok(Some(Self {
            url: url.into(),
            interval,
            timeout,
            next: None,
            forced: false,
            lazy: s.lazy.unwrap_or(true),
            used: AtomicBool::new(false),
            results: s
                .members
                .iter()
                .map(|name| Measurement {
                    member: name.clone(),
                    alive: None,
                    delay_ms: None,
                    tested: None,
                })
                .collect(),
        }))
    }
}
pub struct Batch {
    pub checks: Vec<Check>,
    consumers: Vec<Vec<(String, usize)>>,
}
impl State {
    pub(super) fn activate_children(&self, id: &str) {
        let mut stack = vec![id];
        let mut seen = BTreeSet::new();
        while let Some(name) = stack.pop() {
            if !seen.insert(name) {
                continue;
            }
            if let Some(group) = self.groups.get(name) {
                if let Some(check) = &group.check {
                    check.used.store(true, Relaxed);
                }
                if group.spec.kind == GroupKind::Select {
                    stack.push(&group.spec.members[group.manual]);
                } else {
                    stack.extend(group.spec.members.iter().map(String::as_str));
                }
            }
        }
    }
}
impl Router {
    pub fn has_checks(&self) -> bool {
        self.groups
            .state
            .read()
            .expect("groups")
            .groups
            .values()
            .any(|g| g.check.is_some())
    }
    pub fn test_group(&self, id: &str) -> Result<()> {
        let mut state = self.groups.state.write().expect("groups");
        let check = state
            .groups
            .get_mut(id)
            .context("unknown group")?
            .check
            .as_mut()
            .context("select has no health checks")?;
        check.forced = true;
        state.activate_children(id);
        self.groups.wake.notify_one();
        Ok(())
    }
    pub async fn next_checks(&self) -> Batch {
        loop {
            let (batch, wait) = self.collect_checks();
            if !batch.checks.is_empty() {
                return batch;
            }
            tokio::select! {_=self.groups.wake.notified()=>{},_=tokio::time::sleep(wait)=>{}}
        }
    }
    fn collect_checks(&self) -> (Batch, Duration) {
        let mut state = self.groups.state.write().expect("groups");
        let mut wait = Duration::from_secs(86400);
        let mut jobs = BTreeMap::<Check, Vec<(String, usize)>>::new();
        let now = Instant::now();
        for id in state.order.clone() {
            let group = state.groups.get_mut(&id).expect("group");
            let Some(c) = group.check.as_mut() else {
                continue;
            };
            if !c.forced {
                if c.lazy && !c.used.load(Relaxed) {
                    continue;
                }
                if let Some(next) = c.next
                    && next > now
                {
                    wait = wait.min(next - now);
                    continue;
                }
            }
            c.forced = false;
            c.used.store(false, Relaxed);
            c.next = Some(now + c.interval);
            let timeout = c.timeout;
            let url = c.url.clone();
            for (i, n) in state.groups[&id].spec.members.iter().enumerate() {
                let outbound = state.leaf(n).unwrap_or(n).to_owned();
                let key = Check {
                    outbound,
                    url: url.clone(),
                    timeout,
                };
                jobs.entry(key).or_default().push((id.clone(), i));
            }
        }
        let (checks, consumers) = jobs.into_iter().unzip();
        (Batch { checks, consumers }, wait)
    }
    pub fn apply_checks(&self, batch: &Batch, results: &[(usize, Option<u64>)]) {
        let mut state = self.groups.state.write().expect("groups");
        if results.is_empty() {
            return;
        }
        for &(index, delay_ms) in results {
            let check = &batch.checks[index];
            for (id, i) in &batch.consumers[index] {
                let i = *i;
                let member = &state.groups[id].spec.members[i];
                if state.leaf(member).unwrap_or(member) != check.outbound {
                    continue;
                }
                let c = state
                    .groups
                    .get_mut(id)
                    .expect("group")
                    .check
                    .as_mut()
                    .expect("schedule");
                let result = &mut c.results[i];
                result.tested = Some(check.outbound.clone());
                result.delay_ms = delay_ms;
                result.alive = Some(delay_ms.is_some());
            }
        }
        state.rebuild(&self.groups.udp, self.monitor.get());
    }
}
