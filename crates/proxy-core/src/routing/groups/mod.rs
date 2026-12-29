//! A configuration owns its selections. Only a terminal outbound ever dials.
mod health;
mod policy;
use super::*;
pub use health::{Check, Measurement};
use policy::Candidates;
use proxy_config::{BalanceStrategy, GroupKind, OutboundGroup};
use std::{
    collections::BTreeSet,
    sync::{
        RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
use tokio::sync::Notify;

pub struct Snapshot {
    pub id: String,
    pub name: Option<String>,
    pub kind: GroupKind,
    pub members: Vec<String>,
    pub selected: Option<String>,
    pub resolved: Option<String>,
    pub udp_selected: Option<String>,
    pub health: Vec<Measurement>,
}
struct Group {
    spec: OutboundGroup,
    manual: usize,
    overridden: bool,
    candidates: [Candidates; 2],
    counter: [AtomicUsize; 2],
    check: Option<health::Schedule>,
}
#[derive(Default)]
struct State {
    default: Option<String>,
    overridden: bool,
    interrupt: bool,
    interrupt_override: bool,
    groups: BTreeMap<String, Group>,
    // Children precede their parents, even for a shared subtree.
    order: Vec<String>,
}
#[derive(Default)]
pub(super) struct Registry {
    names: BTreeMap<String, Arc<str>>,
    udp: BTreeSet<String>,
    state: RwLock<State>,
    wake: Notify,
    pub(super) changed: AtomicBool,
    pub(super) has_groups: bool,
}

fn visit(
    id: &str,
    groups: &BTreeMap<String, Group>,
    stack: &mut Vec<String>,
    depths: &mut BTreeMap<String, usize>,
    order: &mut Vec<String>,
) -> Result<usize> {
    if let Some(depth) = depths.get(id) {
        return Ok(*depth);
    }
    ensure!(
        stack.len() < 32,
        "outbound groups nested too deeply at {id}"
    );
    if stack.iter().any(|x| x == id) {
        bail!("circular outbound groups: {} -> {id}", stack.join(" -> "))
    }
    stack.push(id.to_owned());
    let mut depth = 1;
    for child in &groups[id].spec.members {
        if groups.contains_key(child) {
            depth = depth.max(1 + visit(child, groups, stack, depths, order)?);
        }
    }
    stack.pop();
    ensure!(depth <= 32, "outbound groups nested too deeply at {id}");
    depths.insert(id.into(), depth);
    order.push(id.into());
    Ok(depth)
}

impl Registry {
    pub(super) fn new(
        routes: Option<&Routing>,
        out: &BTreeMap<String, Outbound>,
        configs: BTreeMap<String, OutboundGroup>,
    ) -> Result<Self> {
        let names: BTreeMap<String, Arc<str>> = out
            .keys()
            .chain(configs.keys())
            .map(|n| (n.clone(), Arc::from(n.as_str())))
            .collect();
        let udp = out
            .iter()
            .filter(|(_, o)| match o.protocol {
                Protocol::Http | Protocol::Ssh => false,
                Protocol::Naive => o
                    .udp_over_tcp
                    .and_then(proxy_config::UdpOverTcp::version)
                    .is_some(),
                Protocol::Snell => o.snell.as_ref().is_some_and(|s| s.version >= 3),
                _ => true,
            })
            .map(|(n, _)| n.clone())
            .collect();
        let mut state = State {
            default: routes.map(|v| v.default_outbound.clone()),
            interrupt: routes.is_some_and(|v| v.interrupt_existing_connections),
            ..Default::default()
        };
        for (id, spec) in configs {
            ensure!(
                !id.trim().is_empty() && !out.contains_key(&id),
                "empty or conflicting outbound group ID {id:?}"
            );
            let mut seen = BTreeSet::new();
            ensure!(
                !spec.members.is_empty(),
                "outbound_groups.{id}.members is empty"
            );
            for member in &spec.members {
                ensure!(
                    names.contains_key(member) && seen.insert(member),
                    "outbound_groups.{id}: unknown or duplicate member {member}"
                );
            }
            ensure!(
                spec.kind == GroupKind::Select || spec.default.is_none(),
                "outbound_groups.{id}.default requires select"
            );
            ensure!(
                spec.kind == GroupKind::LoadBalance || spec.strategy.is_none(),
                "outbound_groups.{id}.strategy requires load-balance"
            );
            ensure!(
                spec.kind == GroupKind::UrlTest || spec.tolerance.is_none(),
                "outbound_groups.{id}.tolerance requires url-test"
            );
            let manual = match &spec.default {
                Some(name) => spec
                    .members
                    .iter()
                    .position(|n| n == name)
                    .with_context(|| format!("outbound_groups.{id}.default is not a member"))?,
                None => 0,
            };
            let check =
                health::Schedule::new(&spec).with_context(|| format!("outbound_groups.{id}"))?;
            state.groups.insert(
                id,
                Group {
                    spec,
                    manual,
                    overridden: false,
                    candidates: Default::default(),
                    counter: Default::default(),
                    check,
                },
            );
        }
        let mut depths = BTreeMap::new();
        for id in state.groups.keys() {
            visit(
                id,
                &state.groups,
                &mut Vec::new(),
                &mut depths,
                &mut state.order,
            )?;
        }
        state.rebuild(&udp, None);
        Ok(Self {
            names,
            udp,
            has_groups: !state.groups.is_empty(),
            state: RwLock::new(state),
            wake: Notify::new(),
            changed: AtomicBool::new(false),
        })
    }

    pub(super) fn resolve(
        &self,
        id: Option<&str>,
        udp: bool,
        source: Option<IpAddr>,
        target: &Destination,
        mut path: Option<&mut Vec<Arc<str>>>,
        preview: bool,
    ) -> Result<&Arc<str>> {
        let state = self.state.read().expect("groups");
        let mut id = id
            .or(state.default.as_deref())
            .context("no default outbound")?;
        while let Some(group) = state.groups.get(id) {
            if let Some(p) = &mut path {
                p.push(self.names[id].clone());
            }
            if !preview
                && let Some(check) = &group.check
                && !check.used.swap(true, Relaxed)
            {
                self.wake.notify_one();
            }
            let index = group.pick(udp, source, target, preview).with_context(|| {
                // If a child failed its last check the parent has no candidate to visit.
                // Reactivate its lazy checks on demand so this branch can recover.
                if !preview {
                    state.activate_children(id);
                    self.wake.notify_one();
                }
                format!(
                    "no usable {} member in {id}",
                    if udp { "UDP" } else { "TCP" }
                )
            })?;
            id = &group.spec.members[index];
        }
        let name = self.names.get(id).context("unknown outbound")?;
        Ok(name)
    }
}

impl Router {
    pub fn default_outbound(&self) -> Option<String> {
        self.groups.state.read().expect("groups").default.clone()
    }
    pub fn interrupt_existing_connections(&self) -> bool {
        self.groups.state.read().expect("groups").interrupt
    }
    pub fn set_interrupt(&self, value: bool) {
        let mut state = self.groups.state.write().expect("groups");
        state.interrupt = value;
        state.interrupt_override = true;
    }
    pub fn set_default_outbound(&self, name: &str) -> Result<()> {
        ensure!(
            self.routes.is_some(),
            "routing.default_outbound is not configured"
        );
        ensure!(
            self.groups.names.contains_key(name),
            "unknown outbound {name}"
        );
        let mut state = self.groups.state.write().expect("groups");
        state.overridden = true;
        self.groups.changed.store(true, Relaxed);
        if state.default.as_deref() != Some(name) {
            state.default = Some(name.to_owned());
            if state.interrupt
                && let Some(m) = self.monitor.get()
            {
                m.switched(None, None);
            }
        }
        Ok(())
    }
    pub fn select_outbound(&self, id: &str, member: &str) -> Result<()> {
        let mut state = self.groups.state.write().expect("groups");
        let group = state.groups.get_mut(id).context("unknown group")?;
        ensure!(group.spec.kind == GroupKind::Select, "group is not select");
        let index = group
            .spec
            .members
            .iter()
            .position(|n| n == member)
            .context("unknown group member")?;
        group.overridden = true;
        if index != group.manual {
            group.manual = index;
            state.rebuild(&self.groups.udp, self.monitor.get());
            self.groups.wake.notify_one();
        }
        Ok(())
    }
    pub fn inherit_choices(&self, old: &Router) {
        let old = old.groups.state.read().expect("groups");
        if old.interrupt_override {
            self.set_interrupt(old.interrupt);
        }
        if old.overridden
            && let Some(name) = &old.default
        {
            let _ = self.set_default_outbound(name);
        }
        for (id, g) in &old.groups {
            if g.overridden {
                let _ = self.select_outbound(id, &g.spec.members[g.manual]);
            }
        }
    }
    pub fn outbound_groups(&self) -> Vec<Snapshot> {
        let state = self.groups.state.read().expect("groups");
        state
            .groups
            .iter()
            .map(|(id, g)| Snapshot {
                id: id.clone(),
                name: g.spec.name.clone(),
                kind: g.spec.kind,
                members: g.spec.members.clone(),
                selected: g.selected(false).map(str::to_owned),
                udp_selected: g.selected(true).map(str::to_owned),
                resolved: state.leaf(id).map(str::to_owned),
                health: g
                    .check
                    .as_ref()
                    .map(|c| c.results.clone())
                    .unwrap_or_default(),
            })
            .collect()
    }
}
impl State {
    fn leaf<'a>(&'a self, mut name: &'a str) -> Option<&'a str> {
        while let Some(g) = self.groups.get(name) {
            name = g.selected(false)?;
        }
        Some(name)
    }
}
