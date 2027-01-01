use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex},
};

use anyhow::{Result, ensure};
use proxy_core::users::{DeviceCounts, SharedDevices, UserSpec, Users};
use uuid::Uuid;

struct Tracker {
    users: Mutex<HashMap<u64, HashMap<IpAddr, usize>>>,
}

impl Tracker {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            users: Mutex::new(HashMap::new()),
        })
    }

    fn seed(&self, uid: u64, ip: IpAddr) {
        self.users
            .lock()
            .unwrap()
            .entry(uid)
            .or_default()
            .insert(ip, 1);
    }
}

impl SharedDevices for Tracker {
    fn open(&self, uid: u64, ip: IpAddr, limit: usize) -> Result<bool> {
        let mut users = self.users.lock().unwrap();
        let devices = users.entry(uid).or_default();
        if let Some(connections) = devices.get_mut(&ip) {
            *connections += 1;
            return Ok(true);
        }
        ensure!(devices.len() < limit, "shared device limit reached");
        devices.insert(ip, 1);
        Ok(false)
    }

    fn close(&self, uid: u64, ip: IpAddr) {
        let mut users = self.users.lock().unwrap();
        let Some(devices) = users.get_mut(&uid) else {
            return;
        };
        if let Some(connections) = devices.get_mut(&ip) {
            if *connections <= 1 {
                devices.remove(&ip);
            } else {
                *connections -= 1;
            }
        }
    }
}

fn spec(uid: u64, uuid: Uuid, speed_limit: u32, device_limit: usize) -> UserSpec {
    UserSpec {
        uid,
        uuid,
        flow: None,
        speed_limit,
        device_limit,
    }
}

fn ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))
}

#[test]
fn user_removal_revokes_sessions_and_speed_limit_is_applied() {
    let users = Users::managed(false);
    let uuid = Uuid::parse_str("11111111-2222-4333-8444-555555555555").unwrap();
    users
        .replace(vec![spec(7, uuid, 12, 2)])
        .unwrap();
    let session = users.connect(uuid, ip(1)).unwrap();
    assert!(session.rate().is_some(), "speed_limit should enable throttling");
    let unlimited = Uuid::parse_str("11111111-2222-4333-8444-666666666666").unwrap();
    users
        .replace(vec![
            spec(7, uuid, 12, 2),
            spec(8, unlimited, 0, 0),
        ])
        .unwrap();
    let second = users.connect(unlimited, ip(2)).unwrap();
    assert!(second.rate().is_none());

    // Expiry/ban/transfer exhaustion makes the panel omit the user; the next
    // snapshot revokes existing connections and rejects new logins.
    users.replace(vec![spec(8, unlimited, 0, 0)]).unwrap();
    assert!(session.cancel().is_cancelled());
    assert!(users.connect(uuid, ip(1)).is_err());
    assert!(users.connect(unlimited, ip(2)).is_ok());
    drop(second);
}

#[test]
fn local_device_limit_releases_on_disconnect() {
    let users = Users::managed(false);
    let uuid = Uuid::parse_str("11111111-2222-4333-8444-555555555555").unwrap();
    users.replace(vec![spec(7, uuid, 0, 2)]).unwrap();
    let first = users.connect(uuid, ip(1)).unwrap();
    let second = users.connect(uuid, ip(2)).unwrap();
    // Same IP consumes only one device slot.
    let repeat = users.connect(uuid, ip(2)).unwrap();
    assert!(users.connect(uuid, ip(3)).is_err());
    drop(first);
    drop(second);
    drop(repeat);
    let third = users.connect(uuid, ip(3)).unwrap();
    drop(third);
}

#[test]
fn shared_devices_deduplicate_and_enforce_limit_across_nodes() {
    let tracker = Tracker::new();
    let node_a = Users::managed(false).with_shared_devices(Some(tracker.clone()));
    let node_b = Users::managed(false).with_shared_devices(Some(tracker.clone()));
    let uuid = Uuid::parse_str("11111111-2222-4333-8444-555555555555").unwrap();
    let snapshot = vec![spec(7, uuid, 0, 2)];
    node_a.replace(snapshot.clone()).unwrap();
    node_b.replace(snapshot).unwrap();

    // The same client IP on two nodes is one device across the instance.
    let a1 = node_a.connect(uuid, ip(1)).unwrap();
    let b1 = node_b.connect(uuid, ip(1)).unwrap();
    let a2 = node_a.connect(uuid, ip(2)).unwrap();
    // Even though each node only sees <=2 local entries, the shared union is
    // already at the limit of 2 unique IPs.
    assert!(node_b.connect(uuid, ip(3)).is_err());
    assert!(node_a.connect(uuid, ip(4)).is_err());

    // Closing one node's session for ip(1) keeps the other node's device alive.
    drop(a1);
    assert!(node_b.connect(uuid, ip(3)).is_err());
    drop(b1);
    let b3 = node_b.connect(uuid, ip(3)).unwrap();
    drop(a2);
    drop(b3);
    let a4 = node_a.connect(uuid, ip(4)).unwrap();
    drop(a4);
}

#[test]
fn shared_device_open_reports_whether_ip_was_already_active() {
    let tracker = Tracker::new();
    assert!(!tracker.open(7, ip(1), 1).unwrap());
    assert!(tracker.open(7, ip(1), 1).unwrap());
    assert!(tracker.open(7, ip(2), 1).is_err());
    tracker.close(7, ip(1));
    tracker.close(7, ip(1));
    assert!(!tracker.open(7, ip(2), 1).unwrap());
}

#[test]
fn panel_full_counts_allows_same_ip_across_nodes() {
    let tracker = Tracker::new();
    let node_a = Users::managed(false).with_shared_devices(Some(tracker.clone()));
    let node_b = Users::managed(false).with_shared_devices(Some(tracker.clone()));
    let uuid = Uuid::parse_str("11111111-2222-4333-8444-555555555555").unwrap();
    let snapshot = vec![spec(7, uuid, 0, 1)];
    node_a.replace(snapshot.clone()).unwrap();
    node_b.replace(snapshot.clone()).unwrap();
    let counts = Arc::new(DeviceCounts::new(
        HashMap::from([(7, 1)]),
        std::time::Duration::from_secs(120),
    ));
    node_a.update_device_counts(counts.clone());
    node_b.update_device_counts(counts);
    // The shared registry already knows this IP (for example from the other
    // node's active session) while the panel's alivelist count is at the limit.
    tracker.seed(7, ip(1));
    let a = node_a
        .connect(uuid, ip(1))
        .expect("node_a same IP must bypass full global count");
    let b = node_b
        .connect(uuid, ip(1))
        .expect("node_b same IP must bypass full global count");
    assert!(
        node_b.connect(uuid, ip(2)).is_err(),
        "a new IP must still be rejected at the device limit"
    );
    drop(a);
    drop(b);

    // A brand-new shared registry with panel counts already full must still
    // reject a new IP even though the local node has capacity.
    let node_c = Users::managed(false).with_shared_devices(Some(Tracker::new()));
    node_c.replace(vec![spec(7, uuid, 0, 2)]).unwrap();
    node_c.update_device_counts(Arc::new(DeviceCounts::new(
        HashMap::from([(7, 2)]),
        std::time::Duration::from_secs(120),
    )));
    assert!(node_c.connect(uuid, ip(5)).is_err());
}
