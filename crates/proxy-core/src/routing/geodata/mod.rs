mod dat;
pub(super) mod domains;
mod ips;

use std::{
    collections::BTreeMap,
    fmt,
    net::IpAddr,
    sync::{Arc, Mutex, Weak},
};

use anyhow::{Context, Result, ensure};
use arc_swap::ArcSwap;

pub use dat::{Database, MAX_DATABASE_BYTES};
use domains::Domains;
use ips::Ips;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Site,
    Ip,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Site => "geosite",
            Self::Ip => "geoip",
        }
    }
}

#[derive(Debug)]
pub struct MissingCategory {
    pub kind: Kind,
    code: String,
}

impl fmt::Display for MissingCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: unknown Geo category {}",
            self.kind.name(),
            self.code
        )
    }
}

impl std::error::Error for MissingCategory {}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Category {
    kind: Kind,
    code: String,
    attributes: Vec<String>,
}

pub(super) fn category(value: &str) -> Result<String> {
    ensure!(
        !value.is_empty()
            && value.len() <= 255
            && value
                .bytes()
                .all(|b| b.is_ascii() && !b.is_ascii_control() && !b.is_ascii_whitespace()),
        "invalid Geo category or attribute name"
    );
    Ok(value.to_ascii_lowercase())
}

enum Matcher {
    Site(Domains),
    Ip(Ips),
}

#[derive(Default)]
pub(crate) struct Snapshot(BTreeMap<Category, Arc<Matcher>>);

impl Snapshot {
    pub(crate) fn domain(&self, key: &Category, domain: &str) -> bool {
        matches!(self.0.get(key).map(Arc::as_ref), Some(Matcher::Site(matcher)) if matcher.contains(domain))
    }

    pub(crate) fn ip(&self, key: &Category, ip: IpAddr) -> bool {
        matches!(self.0.get(key).map(Arc::as_ref), Some(Matcher::Ip(matcher)) if matcher.contains(ip))
    }
}

#[derive(Default)]
pub struct GeoData {
    databases: Mutex<State>,
    current: ArcSwap<Snapshot>,
}

#[derive(Default)]
struct State {
    files: BTreeMap<Kind, Database>,
    references: BTreeMap<Category, Weak<Category>>,
}

impl GeoData {
    pub fn configured(&self) -> bool {
        !self
            .databases
            .lock()
            .expect("geodata lock poisoned")
            .files
            .is_empty()
    }

    pub fn release_unused(&self) {
        if let Ok(mut state) = self.databases.try_lock()
            && state
                .references
                .values()
                .any(|handle| handle.strong_count() == 0)
        {
            let matchers = self.live_matchers(&mut state);
            self.current.store(Arc::new(Snapshot(matchers)));
        }
    }

    pub(crate) fn snapshot(&self) -> arc_swap::Guard<Arc<Snapshot>> {
        self.current.load()
    }

    pub(super) fn resolve(&self, kind: Kind, selector: &str) -> Result<Arc<Category>> {
        let (code, mut attributes) = match kind {
            Kind::Site => {
                let mut parts = selector.split('@');
                let code = category(parts.next().expect("split yields a first part"))?;
                (code, parts.map(category).collect::<Result<Vec<_>>>()?)
            }
            // Some databases use @ in the name of a GeoIP category, such as IN-CN@CMCC.
            Kind::Ip => (category(selector)?, Vec::new()),
        };
        attributes.sort_unstable();
        attributes.dedup();
        ensure!(attributes.len() <= 64, "too many GeoSite attributes");
        let key = Category {
            kind,
            code,
            attributes,
        };
        let mut state = self.databases.lock().expect("geodata lock poisoned");
        if let Some(existing) = state.references.get(&key).and_then(Weak::upgrade) {
            return Ok(existing);
        }
        let file = state
            .files
            .get_mut(&kind)
            .with_context(|| format!("geodata.{} is required", kind.name()))?;
        if !file.has_category(&key.code) {
            return Err(MissingCategory {
                kind,
                code: key.code,
            }
            .into());
        }
        let matcher = load(file, &key).with_context(|| format!("{} {selector}", kind.name()))?;
        let mut next = self.live_matchers(&mut state);
        next.insert(key.clone(), Arc::new(matcher));
        let reference = Arc::new(key.clone());
        state.references.insert(key, Arc::downgrade(&reference));
        self.current.store(Arc::new(Snapshot(next)));
        Ok(reference)
    }

    pub fn install(
        &self,
        kind: Kind,
        mut database: Database,
        persist: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let mut state = self.databases.lock().expect("geodata lock poisoned");
        let mut next = self.live_matchers(&mut state);
        for (key, matcher) in &mut next {
            if key.kind == kind {
                *matcher = Arc::new(
                    load(&mut database, key)
                        .with_context(|| format!("refresh {} {}", kind.name(), key.code))?,
                );
            }
        }
        persist()?;
        state.files.insert(kind, database);
        self.current.store(Arc::new(Snapshot(next)));
        Ok(())
    }

    fn live_matchers(&self, state: &mut State) -> BTreeMap<Category, Arc<Matcher>> {
        state
            .references
            .retain(|_, handle| handle.strong_count() > 0);
        self.current
            .load()
            .0
            .iter()
            .filter(|(key, _)| state.references.contains_key(*key))
            .map(|(key, matcher)| (key.clone(), Arc::clone(matcher)))
            .collect()
    }
}

fn load(file: &mut Database, key: &Category) -> Result<Matcher> {
    Ok(match key.kind {
        Kind::Site => Matcher::Site(Domains::load(file, &key.code, &key.attributes)?),
        Kind::Ip => Matcher::Ip(Ips::load(file, &key.code)?),
    })
}
