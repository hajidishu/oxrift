use anyhow::{Context, Result, ensure};
use proxy_config::Selector;
use regex::{RegexSet, RegexSetBuilder};
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

#[cfg(windows)]
#[path = "metadata/windows.rs"]
mod platform;
#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "metadata/linux.rs"]
mod platform;

#[derive(Default)]
pub(super) struct Facts {
    pub(super) path: Option<String>,
    uid: Option<u32>,
    package: Option<String>,
    link: Option<Arc<Link>>,
}
impl Facts {
    pub fn process_name(&self) -> Option<String> {
        self.path.clone().or_else(|| self.package.clone())
    }
}
struct Link {
    name: String,
    kind: &'static str,
    ssid: Option<String>,
}

#[derive(Default, Clone, Copy)]
pub(super) struct Needs {
    process: bool,
    link: bool,
    ssid: bool,
}
impl Needs {
    pub fn process(&mut self) {
        self.process = true;
    }

    fn merge(&mut self, rhs: Self) {
        self.process |= rhs.process;
        self.link |= rhs.link;
        self.ssid |= rhs.ssid;
    }
    pub fn enabled(self) -> bool {
        self.process || self.link
    }
}
type LinkCache = tokio::sync::Mutex<Option<(Instant, Option<Arc<Link>>)>>;
#[derive(Default)]
pub(super) struct Plan {
    providers: std::collections::BTreeSet<String>,
    process: bool,
    link: bool,
    ssid: bool,
    links: [LinkCache; 2],
}
impl Plan {
    pub fn include(&mut self, names: &[String]) {
        self.providers.extend(names.iter().cloned());
    }
    pub fn needs(&self, sets: Option<&super::rule_sets::Snapshot>) -> Needs {
        let mut flags = Needs {
            process: self.process,
            link: self.link,
            ssid: self.ssid,
        };
        if let Some(snapshot) = sets {
            for name in &self.providers {
                flags.merge(snapshot.needs(name));
            }
        }
        flags
    }
    pub async fn lookup(&self, source: SocketAddr, network: &str, needs: Needs) -> Facts {
        #[cfg(any(windows, target_os = "linux", target_os = "android"))]
        {
            let tcp = network == "tcp";
            let mut result = if needs.process {
                // Backpressure instead of unbounded scans of system socket tables.
                static LIMIT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
                let target = crate::network::platform::remote();
                let permit = LIMIT.acquire().await.expect("permanent process semaphore");
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    if let Some((uid, package)) =
                        crate::network::platform::owner(source, target, tcp)
                    {
                        return Facts {
                            uid: Some(uid),
                            package: (!package.is_empty()).then_some(package),
                            ..Default::default()
                        };
                    }
                    let ip = source.ip().to_canonical();
                    if ip.is_loopback()
                        || getifaddrs::getifaddrs()
                            .is_ok_and(|mut rows| rows.any(|row| row.address.ip_addr() == Some(ip)))
                    {
                        platform::process(source, tcp)
                    } else {
                        Facts::default()
                    }
                })
                .await
                .unwrap_or_default()
            } else {
                Facts::default()
            };
            if needs.link {
                let ipv4 = source.ip().to_canonical().is_ipv4();
                let mut slot = self.links[usize::from(ipv4)].lock().await;
                if slot
                    .as_ref()
                    .is_none_or(|(at, _)| at.elapsed() >= Duration::from_secs(2))
                {
                    let ssid = needs.ssid;
                    let link = tokio::task::spawn_blocking(move || platform::link(ipv4, ssid))
                        .await
                        .ok()
                        .flatten()
                        .map(Arc::new);
                    *slot = Some((Instant::now(), link));
                }
                result.link = slot.as_ref().and_then(|(_, link)| link.clone());
            }
            result
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
        {
            let _ = (source, network);
            Facts::default()
        }
    }
}
pub(super) struct Conditions {
    names: Vec<String>,
    paths: Vec<String>,
    name_patterns: Option<RegexSet>,
    path_patterns: Option<RegexSet>,
    uids: Vec<u32>,
    packages: Vec<String>,
    interfaces: Vec<String>,
    kinds: Vec<String>,
    ssids: Vec<String>,
}
fn patterns(values: &[String]) -> Result<Option<RegexSet>> {
    if values.is_empty() {
        return Ok(None);
    }
    Ok(Some(
        RegexSetBuilder::new(values)
            .case_insensitive(cfg!(windows))
            .size_limit(1024 * 1024)
            .build()?,
    ))
}
fn selected(values: &[String], value: Option<&str>, fold: bool) -> bool {
    values.is_empty()
        || value.is_some_and(|v| {
            values.iter().any(|s| {
                if fold {
                    s.eq_ignore_ascii_case(v)
                } else {
                    s == v
                }
            })
        })
}
impl Conditions {
    pub fn compile(s: &Selector) -> Result<Option<Box<Self>>> {
        let fields = [
            &s.process_names,
            &s.process_paths,
            &s.process_name_regexes,
            &s.process_path_regexes,
            &s.package_names,
            &s.interfaces,
            &s.network_types,
            &s.wifi_ssids,
        ];
        if fields.iter().all(|v| v.is_empty()) && s.uids.is_empty() {
            return Ok(None);
        }
        ensure!(
            fields.into_iter().flatten().all(|v| !v.is_empty()),
            "empty process or network condition"
        );
        ensure!(
            s.network_types
                .iter()
                .all(|v| matches!(v.as_str(), "wifi" | "ethernet" | "cellular" | "other")),
            "invalid network_types"
        );
        Ok(Some(Box::new(Self {
            names: s.process_names.clone(),
            paths: s.process_paths.clone(),
            name_patterns: patterns(&s.process_name_regexes).context("process_name_regexes")?,
            path_patterns: patterns(&s.process_path_regexes).context("process_path_regexes")?,
            packages: s.package_names.clone(),
            uids: s.uids.clone(),
            interfaces: s.interfaces.clone(),
            kinds: s.network_types.clone(),
            ssids: s.wifi_ssids.clone(),
        })))
    }
    pub fn register(&self, plan: &mut Plan) {
        plan.process |= !self.names.is_empty()
            || !self.paths.is_empty()
            || self.name_patterns.is_some()
            || self.path_patterns.is_some()
            || !self.uids.is_empty()
            || !self.packages.is_empty();
        plan.ssid |= !self.ssids.is_empty();
        plan.link |= plan.ssid || !self.kinds.is_empty() || !self.interfaces.is_empty();
    }
    pub fn matches(&self, f: &Facts) -> bool {
        let path = f.path.as_deref();
        let name = path.and_then(|p| std::path::Path::new(p).file_name()?.to_str());
        let link = f.link.as_deref();
        selected(&self.names, name, cfg!(windows))
            && selected(&self.paths, path, cfg!(windows))
            && self
                .name_patterns
                .as_ref()
                .is_none_or(|re| name.is_some_and(|v| re.is_match(v)))
            && self
                .path_patterns
                .as_ref()
                .is_none_or(|re| path.is_some_and(|v| re.is_match(v)))
            && (self.uids.is_empty() || f.uid.is_some_and(|id| self.uids.contains(&id)))
            && selected(&self.packages, f.package.as_deref(), false)
            && selected(
                &self.interfaces,
                link.map(|v| v.name.as_str()),
                cfg!(windows),
            )
            && selected(&self.kinds, link.map(|v| v.kind), false)
            && selected(&self.ssids, link.and_then(|v| v.ssid.as_deref()), false)
    }
}
