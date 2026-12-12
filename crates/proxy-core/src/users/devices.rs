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

    fn full(&self, spec: UserSpec) -> bool {
        self.updated.elapsed() < self.lifetime
            && self
                .totals
                .get(&spec.uid)
                .is_some_and(|n| *n >= spec.device_limit)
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

    pub fn open(
        &mut self,
        ip: IpAddr,
        spec: UserSpec,
        counts: Option<&DeviceCounts>,
    ) -> Result<Option<Arc<AtomicU64>>> {
        if spec.device_limit != 0 {
            let existing = self.entries.get(&ip);
            ensure!(
                self.active < spec.device_limit || existing.is_some_and(|d| d.connections > 0),
                "device limit reached"
            );
            // The panel total includes this node. Never add the local total to it.
            ensure!(
                existing.is_some() || !counts.is_some_and(|c| c.full(spec)),
                "global device limit reached"
            );
        }
        let device = self.entries.entry(ip).or_default();
        if device.connections == 0 {
            self.active += 1;
        }
        device.connections += 1;
        if counts.is_some() {
            device.recent = true;
            device.bytes.get_or_insert_with(Arc::default);
        }
        Ok(device.bytes.clone())
    }

    pub fn close(&mut self, ip: IpAddr) {
        let Some(device) = self.entries.get_mut(&ip) else {
            return;
        };
        device.connections -= 1;
        if device.connections == 0 {
            self.active -= 1;
            // Bound idle entries retained for short connections and reconnects.
            if device.bytes.is_none() || self.entries.len() - self.active > 4096 {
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
            active || (online && limited && device.bytes.is_some())
        });
        ips
    }
}
