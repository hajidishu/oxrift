use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex, atomic::Ordering},
};

use super::User;

#[derive(Default)]
pub(super) struct Reports {
    pub periodic_devices: bool,
    pub minimum: std::sync::atomic::AtomicU64,
    // A replaced account can still have traffic awaiting acknowledgement.
    // Key by allocation so both versions of the account can be reported.
    traffic: Mutex<HashMap<usize, Arc<User>>>,
    connected: Mutex<HashMap<usize, Arc<User>>>,
}

fn identity(user: &Arc<User>) -> usize {
    Arc::as_ptr(user) as usize
}

impl Reports {
    pub(super) fn new(periodic_devices: bool) -> Self {
        Self {
            periodic_devices,
            ..Self::default()
        }
    }

    pub(super) fn record_traffic(&self, user: &Arc<User>) {
        self.traffic
            .lock()
            .expect("traffic lock poisoned")
            .entry(identity(user))
            .or_insert_with(|| Arc::clone(user));
    }

    pub(super) fn counters(&self) -> Vec<(Arc<User>, u64, u64)> {
        let mut counters = Vec::new();
        self.traffic
            .lock()
            .expect("traffic lock poisoned")
            .retain(|_, user| {
                let up = user.uploaded.load(Ordering::Relaxed);
                let down = user.downloaded.load(Ordering::Relaxed);
                if up == 0 && down == 0 {
                    // A concurrent increase from zero registers the account again.
                    return false;
                }
                counters.push((Arc::clone(user), up, down));
                true
            });
        counters
    }

    pub(super) fn connected(&self, user: &Arc<User>) {
        self.connected
            .lock()
            .expect("online users lock poisoned")
            .insert(identity(user), Arc::clone(user));
    }

    pub(super) fn disconnected(&self, user: &Arc<User>) {
        self.connected
            .lock()
            .expect("online users lock poisoned")
            .remove(&identity(user));
    }

    pub(super) fn online(&self) -> HashMap<u64, Vec<IpAddr>> {
        // Session creation and cleanup take the device lock before this index lock.
        let minimum = self.minimum.load(Ordering::Relaxed);
        let connected: Vec<_> = self
            .connected
            .lock()
            .expect("online users lock poisoned")
            .values()
            .cloned()
            .collect();
        connected
            .into_iter()
            .filter_map(|user| {
                let mut devices = user.devices.lock().expect("device lock poisoned");
                let ips = devices.report(minimum, user.spec.device_limit != 0);
                if devices.is_empty() {
                    self.disconnected(&user);
                }
                (!user.removed.is_cancelled() && !ips.is_empty()).then_some((user.spec.uid, ips))
            })
            .collect()
    }
}
