use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

use anyhow::{Context, Result, ensure};
use proxy_config::VlessFlow;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::relay::{Flow, RateLimit};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserSpec {
    pub uid: u64,
    pub uuid: Uuid,
    pub flow: Option<VlessFlow>,
    pub speed_limit: u32,
    pub device_limit: usize,
}

#[derive(Default)]
pub struct Users {
    entries: RwLock<UserIndex>,
}

#[derive(Default)]
struct UserIndex {
    active: HashMap<Uuid, Arc<User>>,
    retired: Vec<Arc<User>>,
}

pub struct User {
    pub spec: UserSpec,
    pub removed: CancellationToken,
    uploaded: AtomicU64,
    downloaded: AtomicU64,
    devices: Mutex<HashMap<IpAddr, usize>>,
    rate: Option<RateLimit>,
}

pub struct Session {
    user: Arc<User>,
    ip: IpAddr,
}

impl Users {
    pub fn replace(&self, specs: Vec<UserSpec>) -> Result<()> {
        let mut verified = HashSet::new();
        for user in &specs {
            ensure!(
                verified.insert(user_key(user.uuid)),
                "duplicate VLESS user ID"
            );
        }
        let mut index = self.entries.write().expect("user lock poisoned");
        let mut old = std::mem::take(&mut index.active);
        let mut next = HashMap::with_capacity(specs.len());
        for spec in specs {
            let key = user_key(spec.uuid);
            let user = match old.remove(&key) {
                Some(user) if user.spec == spec => user,
                Some(user) => {
                    user.removed.cancel();
                    index.retired.push(user);
                    Arc::new(User::new(spec))
                }
                None => Arc::new(User::new(spec)),
            };
            next.insert(key, user);
        }
        for removed in old.into_values() {
            removed.removed.cancel();
            index.retired.push(removed);
        }
        index.active = next;
        index
            .retired
            .retain(|user| Arc::strong_count(user) > 1 || user.has_traffic());
        Ok(())
    }

    pub fn connect(&self, uuid: Uuid, ip: IpAddr) -> Result<Session> {
        self.connect_with_key(uuid, ip, false)
    }

    pub fn connect_exact(&self, uuid: Uuid, ip: IpAddr) -> Result<Session> {
        self.connect_with_key(uuid, ip, true)
    }

    fn connect_with_key(&self, uuid: Uuid, ip: IpAddr, exact: bool) -> Result<Session> {
        let user = self
            .entries
            .read()
            .expect("user lock poisoned")
            .active
            .get(&user_key(uuid))
            .filter(|user| !exact || user.spec.uuid == uuid)
            .cloned()
            .context("unknown user")?;
        ensure!(!user.removed.is_cancelled(), "user removed");
        let mut devices = user.devices.lock().expect("device lock poisoned");
        let cap = user.spec.device_limit;
        ensure!(
            cap == 0 || devices.len() < cap || devices.contains_key(&ip),
            "device limit reached"
        );
        *devices.entry(ip).or_default() += 1;
        drop(devices);
        Ok(Session { user, ip })
    }

    pub fn active_specs(&self) -> Vec<UserSpec> {
        self.entries
            .read()
            .expect("user lock poisoned")
            .active
            .values()
            .map(|user| user.spec)
            .collect()
    }

    pub fn counters(&self) -> Vec<(Arc<User>, u64, u64)> {
        let mut index = self.entries.write().expect("user lock poisoned");
        index
            .retired
            .retain(|user| Arc::strong_count(user) > 1 || user.has_traffic());
        index
            .active
            .values()
            .chain(index.retired.iter())
            .filter_map(|user| {
                let up = user.uploaded.load(Ordering::Relaxed);
                let down = user.downloaded.load(Ordering::Relaxed);
                (up != 0 || down != 0).then(|| (Arc::clone(user), up, down))
            })
            .collect()
    }

    pub fn online(&self) -> HashMap<u64, Vec<IpAddr>> {
        self.entries
            .read()
            .expect("user lock poisoned")
            .active
            .values()
            .filter_map(|user| {
                let devices = user.devices.lock().expect("device lock poisoned");
                (!devices.is_empty()).then(|| (user.spec.uid, devices.keys().copied().collect()))
            })
            .collect()
    }
}

pub fn synthetic_uid(uid: u64) -> Uuid {
    Uuid::from_u128(u128::from(uid))
}

fn user_key(user: Uuid) -> Uuid {
    // VLESS reserves the middle two ID bytes for protocol extensions.
    let mut bytes = *user.as_bytes();
    bytes[6] = 0;
    bytes[7] = 0;
    Uuid::from_bytes(bytes)
}

impl User {
    fn new(spec: UserSpec) -> Self {
        Self {
            spec,
            removed: CancellationToken::new(),
            uploaded: AtomicU64::new(0),
            downloaded: AtomicU64::new(0),
            devices: Mutex::new(HashMap::new()),
            rate: RateLimit::new(spec.speed_limit),
        }
    }

    fn has_traffic(&self) -> bool {
        self.uploaded.load(Ordering::Relaxed) != 0 || self.downloaded.load(Ordering::Relaxed) != 0
    }

    pub fn acknowledge(&self, upload: u64, download: u64) {
        self.uploaded.fetch_sub(upload, Ordering::Relaxed);
        self.downloaded.fetch_sub(download, Ordering::Relaxed);
    }
}

impl Session {
    pub fn uuid(&self) -> Uuid {
        self.user.spec.uuid
    }

    pub fn vless_flow(&self) -> Option<VlessFlow> {
        self.user.spec.flow
    }

    pub fn cancel(&self) -> &CancellationToken {
        &self.user.removed
    }

    pub fn rate(&self) -> Option<&RateLimit> {
        self.user.rate.as_ref()
    }

    pub fn count(&self, flow: Flow, size: usize) {
        let counter = match flow {
            Flow::Upload => &self.user.uploaded,
            Flow::Download => &self.user.downloaded,
        };
        counter.fetch_add(size as u64, Ordering::Relaxed);
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let mut devices = self.user.devices.lock().expect("device lock poisoned");
        if let Some(count) = devices.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                devices.remove(&self.ip);
            }
        }
    }
}
