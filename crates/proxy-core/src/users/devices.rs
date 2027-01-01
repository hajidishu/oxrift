use super::UserSpec;
use anyhow::{Result, ensure};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

pub struct DeviceCounts {
    totals: HashMap<u64, usize>,
    updated: Instant,
    lifetime: Duration,
}

impl DeviceCounts {
    pub fn new(totals: HashMap<u64, usize>, lifetime: Duration) -> Self {
        Self {
            totals,
            updated: Instant::now(),
            lifetime,
        }
    }

    pub fn count(&self, uid: u64) -> Option<usize> {
        (self.updated.elapsed() < self.lifetime)
            .then(|| self.totals.get(&uid).copied())
            .flatten()
    }

    fn full(&self, spec: UserSpec) -> bool {
        self.count(spec.uid)
            .is_some_and(|n| n >= spec.device_limit)
    }
}

#[derive(Default)]
struct Device {
    connections: usize,
    bytes: Option<Arc<AtomicU64>>,
    recent: bool,
}

#[derive(Default)]
pub(super) struct Devices {
    entries: HashMap<IpAddr, Device>,
    active: usize,
}

impl Devices {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn active_connections(&self) -> usize {
        self.entries.values().map(|device| device.connections).sum()
    }

    pub fn open(
        &mut self,
        ip: IpAddr,
        spec: UserSpec,
        counts: Option<&DeviceCounts>,
        shared_existing: bool,
        shared_recent: bool,
    ) -> Result<()> {
        if spec.device_limit != 0 {
            let existing = self.entries.get(&ip);
            ensure!(
                self.active < spec.device_limit || existing.is_some_and(|d| d.connections > 0),
                "device limit reached"
            );
            // The panel total includes this node. Never add the local total to it.
            // A recently-active local IP may reconnect while the panel alivelist
            // still counts exactly the limit (total <= limit); a panel total that
            // exceeds the limit is never exempted, nor is any different IP.
            let recent_within_limit = shared_recent
                && counts.is_some_and(|c| c.count(spec.uid).is_some_and(|n| n <= spec.device_limit));
            ensure!(
                existing.is_some()
                    || shared_existing
                    || !counts.is_some_and(|c| c.full(spec))
                    || recent_within_limit,
                "global device limit reached"
            );
        }
        let device = self.entries.entry(ip).or_default();
        if device.connections == 0 {
            self.active += 1;
        }
        device.connections += 1;
        Ok(())
    }

    pub fn counter(&mut self, ip: IpAddr) -> Arc<AtomicU64> {
        self.entries
            .get_mut(&ip)
            .expect("active session has a device")
            .bytes
            .get_or_insert_with(Arc::default)
            .clone()
    }

    pub fn close(&mut self, ip: IpAddr, periodic: bool) {
        let Some(device) = self.entries.get_mut(&ip) else {
            return;
        };
        device.connections -= 1;
        if device.connections == 0 {
            self.active -= 1;
            // Bound idle entries retained for short connections and reconnects.
            device.recent = periodic;
            if !periodic || self.entries.len() - self.active > 4096 {
                self.entries.remove(&ip);
            }
        }
    }

    pub fn report(&mut self, minimum: u64, limited: bool) -> Vec<IpAddr> {
        let mut ips = Vec::new();
        self.entries.retain(|ip, device| {
            let bytes = device
                .bytes
                .as_ref()
                .map_or(0, |n| n.swap(0, Ordering::Relaxed));
            let active = device.connections > 0;
            let online = (active || device.recent || bytes > 0) && bytes >= minimum;
            if online {
                ips.push(*ip);
            }
            device.recent = false;
            active || (online && limited)
        });
        ips
    }
}
