use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Result, ensure};
use proxy_core::users::{DeviceCounts, SharedDeviceOpen, SharedDevices, UserSpec, Users};
use uuid::Uuid;

const RECENT_WINDOW: Duration = Duration::from_secs(300);

struct TrackerState {
    active: HashMap<u64, HashMap<IpAddr, usize>>,
    recent: HashMap<u64, HashMap<IpAddr, Instant>>,
}

impl TrackerState {
    fn prune_recent(&mut self, now: Instant) {
        self.recent.retain(|_, devices| {
            devices.retain(|_, at| now.duration_since(*at) < RECENT_WINDOW);
            !devices.is_empty()
        });
    }
}

struct Tracker {
    state: Mutex<TrackerState>,
}

impl Tracker {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(TrackerState {
                active: HashMap::new(),
                recent: HashMap::new(),
            }),
        })
    }
}

impl SharedDevices for Tracker {
    fn open(&self, uid: u64, ip: IpAddr, limit: usize) -> Result<SharedDeviceOpen> {
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        state.prune_recent(now);
        let was_recent = state
            .recent
            .get(&uid)
            .is_some_and(|devices| devices.contains_key(&ip));
        let active = state.active.entry(uid).or_default();
        if let Some(connections) = active.get_mut(&ip) {
            *connections += 1;
            return Ok(SharedDeviceOpen {
                existing: true,
                recent: true,
            });
        }
        ensure!(active.len() < limit, "shared device limit reached");
        active.insert(ip, 1);
        Ok(SharedDeviceOpen {
            existing: false,
            recent: was_recent,
        })
    }

    fn close(&self, uid: u64, ip: IpAddr) {
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        state.prune_recent(now);
        let mut empty = false;
        if let Some(active) = state.active.get_mut(&uid) {
            if let Some(connections) = active.get_mut(&ip) {
                if *connections <= 1 {
                    active.remove(&ip);
                } else {
                    *connections -= 1;
                }
            }
            empty = active.is_empty();
        }
        if empty {
            state.active.remove(&uid);
        }
        state.recent.entry(uid).or_default().insert(ip, now);
    }

    fn cancel_open(&self, uid: u64, ip: IpAddr) {
        let mut state = self.state.lock().unwrap();
        let mut empty = false;
        if let Some(active) = state.active.get_mut(&uid) {
            if let Some(connections) = active.get_mut(&ip) {
                if *connections <= 1 {
                    active.remove(&ip);
                } else {
                    *connections -= 1;
                }
            }
            empty = active.is_empty();
        }
        if empty {
            state.active.remove(&uid);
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

fn ip6(last: u16) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last))
}

fn counts(entries: &[(u64, usize)]) -> Arc<DeviceCounts> {
    Arc::new(DeviceCounts::new(
        entries.iter().copied().collect(),
        Duration::from_secs(300),
    ))
}

fn user_uuid() -> Uuid {
    Uuid::parse_str("11111111-2222-4333-8444-555555555555").unwrap()
}

#[test]
fn user_removal_revokes_sessions_and_speed_limit_is_applied() {
    let users = Users::managed(false);
    let uuid = user_uuid();
    users.replace(vec![spec(7, uuid, 12, 2)]).unwrap();
    let session = users.connect(uuid, ip(1)).unwrap();
    assert!(session.rate().is_some(), "speed_limit should enable throttling");
    let unlimited = Uuid::parse_str("11111111-2222-4333-8444-666666666666").unwrap();
    users
        .replace(vec![spec(7, uuid, 12, 2), spec(8, unlimited, 0, 0)])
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
    let uuid = user_uuid();
    users.replace(vec![spec(7, uuid, 0, 2)]).unwrap();
    let first = users.connect(uuid, ip(1)).unwrap();
    let second = users.connect(uuid, ip(2)).unwrap();
    let repeat = users.connect(uuid, ip(2)).unwrap();
    assert!(users.connect(uuid, ip(3)).is_err());
    drop(first);
    drop(second);
    drop(repeat);
    let third = users.connect(uuid, ip(3)).unwrap();
    drop(third);
}

#[test]
fn unlimited_users_are_never_blocked_and_counters_are_exact() {
    let users = Users::managed(false);
    let uid7 = user_uuid();
    let uid8 = Uuid::parse_str("11111111-2222-4333-8444-666666666666").unwrap();
    // device_limit = 0 represents unlimited (also what the panel decoder maps
    // null/omitted device_limit to).
    users
        .replace(vec![spec(7, uid7, 0, 0), spec(8, uid8, 0, 0)])
        .unwrap();
    assert_eq!(users.active_specs().len(), 2);
    assert_eq!(users.online().len(), 0);
    assert_eq!(users.active_connections(), 0);
    assert_eq!(users.total_connections(), 0);

    // Same UID + same IP + multiple connections = 1 device, 1 online user,
    // N active connections.
    let a1 = users.connect(uid7, ip(1)).unwrap();
    let a2 = users.connect(uid7, ip(1)).unwrap();
    assert_eq!(users.active_connections(), 2);
    assert_eq!(users.total_connections(), 2);
    let online = users.online();
    assert_eq!(online.len(), 1);
    assert_eq!(online.get(&7), Some(&vec![ip(1)]));

    // Same UID + second IPv6 IP = 2 devices, still 1 online user, 3 active
    // connections.
    let a3 = users.connect(uid7, ip6(2)).unwrap();
    assert_eq!(users.active_connections(), 3);
    assert_eq!(users.total_connections(), 3);
    let online = users.online();
    assert_eq!(online.len(), 1);
    assert_eq!(online.get(&7).map(Vec::len), Some(2));
    assert!(online.get(&7).unwrap().contains(&ip(1)));
    assert!(online.get(&7).unwrap().contains(&ip6(2)));

    // Closing only one connection of IP A keeps it; closing the last connection
    // of IP A removes it immediately (network switch leaves only IP B).
    drop(a1);
    assert_eq!(users.active_connections(), 2);
    assert_eq!(users.online().get(&7).map(Vec::len), Some(2));
    drop(a2);
    assert_eq!(users.active_connections(), 1);
    let online = users.online();
    assert_eq!(online.get(&7), Some(&vec![ip6(2)]));

    drop(a3);
    assert_eq!(users.online().len(), 0);
    assert_eq!(users.active_connections(), 0);

    // Two UIDs sharing one IP: each user counts one device and one online user.
    let b1 = users.connect(uid8, ip(3)).unwrap();
    let a4 = users.connect(uid7, ip(3)).unwrap();
    let online = users.online();
    assert_eq!(online.len(), 2);
    assert_eq!(online.get(&7), Some(&vec![ip(3)]));
    assert_eq!(online.get(&8), Some(&vec![ip(3)]));
    assert_eq!(users.active_connections(), 2);
    assert_eq!(users.total_connections(), 5);
    drop(b1);
    drop(a4);
    assert_eq!(users.online().len(), 0);
    assert_eq!(users.active_connections(), 0);
    assert_eq!(users.total_connections(), 5);
}

#[test]
fn revoked_user_connections_are_not_counted_as_active() {
    let users = Users::managed(false);
    let uuid = user_uuid();
    users.replace(vec![spec(7, uuid, 0, 0)]).unwrap();
    let session = users.connect(uuid, ip(1)).unwrap();
    assert_eq!(users.active_connections(), 1);
    assert_eq!(users.online().len(), 1);
    users.replace(vec![]).unwrap();
    assert!(session.cancel().is_cancelled());
    assert_eq!(users.online().len(), 0);
    assert_eq!(users.active_connections(), 0);
    assert_eq!(users.total_connections(), 1);
    drop(session);
}

#[test]
fn shared_devices_deduplicate_and_enforce_limit_across_nodes() {
    let tracker = Tracker::new();
    let node_a = Users::managed(false).with_shared_devices(Some(tracker.clone()));
    let node_b = Users::managed(false).with_shared_devices(Some(tracker.clone()));
    let uuid = user_uuid();
    let snapshot = vec![spec(7, uuid, 0, 2)];
    node_a.replace(snapshot.clone()).unwrap();
    node_b.replace(snapshot).unwrap();

    let a1 = node_a.connect(uuid, ip(1)).unwrap();
    let b1 = node_b.connect(uuid, ip(1)).unwrap();
    let a2 = node_a.connect(uuid, ip(2)).unwrap();
    assert!(node_b.connect(uuid, ip(3)).is_err());
    assert!(node_a.connect(uuid, ip(4)).is_err());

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
fn shared_device_open_reports_active_and_recent_state() {
    let tracker = Tracker::new();
    assert_eq!(
        tracker.open(7, ip(1), 1).unwrap(),
        SharedDeviceOpen {
            existing: false,
            recent: false
        }
    );
    assert_eq!(
        tracker.open(7, ip(1), 1).unwrap(),
        SharedDeviceOpen {
            existing: true,
            recent: true
        }
    );
    assert!(tracker.open(7, ip(2), 1).is_err());
    tracker.close(7, ip(1));
    tracker.close(7, ip(1));
    // After closing the active connection, the IP remains in the 300s recent
    // window so an idle reconnect reports recent=true without being active.
    assert_eq!(
        tracker.open(7, ip(1), 1).unwrap(),
        SharedDeviceOpen {
            existing: false,
            recent: true
        }
    );
    tracker.cancel_open(7, ip(1));
    assert!(tracker.open(7, ip(2), 1).unwrap().recent == false);
}

// H1 scenario 1: same IP idle disconnect reconnect (same node and second node
// in the same process) is allowed while panel alivelist still reports 1.
#[test]
fn h1_same_ip_idle_reconnect_allowed_on_same_and_second_node() {
    let tracker = Tracker::new();
    let node_a = Users::managed(false).with_shared_devices(Some(tracker.clone()));
    let node_b = Users::managed(false).with_shared_devices(Some(tracker.clone()));
    let uuid = user_uuid();
    let snapshot = vec![spec(7, uuid, 0, 1)];
    node_a.replace(snapshot.clone()).unwrap();
    node_b.replace(snapshot).unwrap();

    let first = node_a.connect(uuid, ip(1)).unwrap();
    drop(first);
    node_a.update_device_counts(counts(&[(7, 1)]));
    node_b.update_device_counts(counts(&[(7, 1)]));

    let reconnected_a = node_a
        .connect(uuid, ip(1))
        .expect("same node idle reconnect must be allowed with recent IP");
    drop(reconnected_a);
    let reconnected_b = node_b
        .connect(uuid, ip(1))
        .expect("second node idle reconnect must be allowed with recent IP");
    drop(reconnected_b);
}

// H1 scenario 2: a genuinely different device is rejected (active different IP
// or alivelist == 1 with a different IP not in recent).
#[test]
fn h1_true_second_device_rejected() {
    let tracker = Tracker::new();
    let node_a = Users::managed(false).with_shared_devices(Some(tracker.clone()));
    let node_b = Users::managed(false).with_shared_devices(Some(tracker.clone()));
    let uuid = user_uuid();
    let snapshot = vec![spec(7, uuid, 0, 1)];
    node_a.replace(snapshot.clone()).unwrap();
    node_b.replace(snapshot).unwrap();

    let active = node_a.connect(uuid, ip(1)).unwrap();
    node_a.update_device_counts(counts(&[(7, 1)]));
    node_b.update_device_counts(counts(&[(7, 1)]));
    assert!(
        node_a.connect(uuid, ip(2)).is_err(),
        "different IP while the same UID is active must be rejected"
    );
    assert!(
        node_b.connect(uuid, ip(2)).is_err(),
        "shared tracker active limit must reject a different IP on another node"
    );
    drop(active);
    // ip(3) was never active/recent; stale alivelist == 1 must still reject it.
    assert!(
        node_b.connect(uuid, ip(3)).is_err(),
        "a new IP not in recent must be rejected while panel counts are full"
    );
    // The recently active IP is still eligible.
    let reconnect = node_b.connect(uuid, ip(1)).unwrap();
    drop(reconnect);
}

// H1 scenario 3: original device offline + network/IP switch is rejected while
// stale alivelist == 1, then succeeds after offline clear lowers alivelist to 0.
#[test]
fn h1_offline_switch_ip_rejected_until_panel_clears() {
    let tracker = Tracker::new();
    let node = Users::managed(false).with_shared_devices(Some(tracker.clone()));
    let uuid = user_uuid();
    node.replace(vec![spec(7, uuid, 0, 1)]).unwrap();
    let first = node.connect(uuid, ip(1)).unwrap();
    drop(first);
    node.update_device_counts(counts(&[(7, 1)]));
    assert!(
        node.connect(uuid, ip(2)).is_err(),
        "new IP must be rejected while stale alivelist is still 1"
    );
    // Panel offline clear updates alivelist to 0.
    node.update_device_counts(counts(&[(7, 0)]));
    let switched = node
        .connect(uuid, ip(2))
        .expect("new IP must succeed after alivelist is cleared to 0");
    drop(switched);
}

// H1 scenario 4: a new process with a fresh shared tracker cannot reconnect a
// switched/new IP until the panel alivelist drops to 0.
#[test]
fn h1_cross_process_reconnect_rejected_until_alivelist_clears() {
    let tracker_a = Tracker::new();
    let node_a = Users::managed(false).with_shared_devices(Some(tracker_a));
    let uuid = user_uuid();
    node_a.replace(vec![spec(7, uuid, 0, 1)]).unwrap();
    let first = node_a.connect(uuid, ip(1)).unwrap();
    drop(first);

    // Fresh process: new Users + new SharedDeviceTracker, panel still says 1.
    let tracker_b = Tracker::new();
    let node_b = Users::managed(false).with_shared_devices(Some(tracker_b));
    node_b.replace(vec![spec(7, uuid, 0, 1)]).unwrap();
    node_b.update_device_counts(counts(&[(7, 1)]));
    assert!(
        node_b.connect(uuid, ip(1)).is_err(),
        "cross-process same IP must be rejected until alivelist clears"
    );
    assert!(
        node_b.connect(uuid, ip(2)).is_err(),
        "cross-process switched IP must be rejected until alivelist clears"
    );
    node_b.update_device_counts(counts(&[(7, 0)]));
    let allowed = node_b
        .connect(uuid, ip(1))
        .expect("after alivelist clears to 0 the same IP is allowed");
    drop(allowed);
}
