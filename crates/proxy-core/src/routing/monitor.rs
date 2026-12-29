//! GUI and interruptible routers register flows. Counters count payload at the outbound boundary.
use super::RouteTarget;
use crate::Stream;
use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct Counters {
    up: AtomicU64,
    down: AtomicU64,
}
#[derive(Default)]
pub struct Monitor {
    bytes: Counters,
    tcp: AtomicU64,
    udp: AtomicU64,
    next: AtomicU64,
    entries: Mutex<BTreeMap<u64, Arc<Entry>>>,
    pub(super) detailed: bool,
    history: Mutex<History>,
    // Lightweight mode shares one signal per route path, including across reloads.
    signals: Mutex<BTreeMap<Scope, Weak<CancellationToken>>>,
}
#[derive(PartialEq, Eq, Ord, PartialOrd)]
struct Scope {
    default: bool,
    network: &'static str,
    groups: Vec<Arc<str>>,
}
pub struct Totals {
    pub up: u64,
    pub down: u64,
    pub tcp: u64,
    pub udp: u64,
}
#[derive(Default)]
struct History {
    next: u64,
    closed: BTreeMap<u64, Closed>,
}
#[derive(Clone)]
pub struct Closed {
    pub sequence: u64,
    pub duration_ms: u64,
    pub entry: Arc<Entry>,
}
struct Sample {
    at: Instant,
    bytes: (u64, u64),
    rates: (u64, u64),
}
pub struct Entry {
    pub started_ms: u64,
    pub peer: Option<SocketAddr>,
    pub rule_label: String,
    pub inbound_protocol: Option<String>,
    pub host: String,
    pub port: u16,
    sample: Mutex<Sample>,
    pub id: u64,
    pub inbound: String,
    pub source: SocketAddr,
    pub target: String,
    pub original: String,
    pub sniffed: Option<String>,
    pub outbound: String,
    pub outbound_path: Vec<String>,
    pub network: &'static str,
    pub rule: Option<usize>,
    pub process: Option<String>,
    pub since: Instant,
    bytes: Counters,
    cancel: CancellationToken,
}
impl Entry {
    pub fn rates(&self) -> (u64, u64) {
        let mut sample = self.sample.lock().expect("speed sample");
        let now = Instant::now();
        let elapsed = now.duration_since(sample.at).as_secs_f64();
        if elapsed >= 0.2 {
            let bytes = self.bytes();
            let rate = |delta: u64| (delta as f64 / elapsed).round() as u64;
            sample.rates = (
                rate(bytes.0.saturating_sub(sample.bytes.0)),
                rate(bytes.1.saturating_sub(sample.bytes.1)),
            );
            sample.at = now;
            sample.bytes = bytes;
        }
        sample.rates
    }
    pub fn bytes(&self) -> (u64, u64) {
        (self.bytes.up.load(Relaxed), self.bytes.down.load(Relaxed))
    }
}
impl Monitor {
    pub fn new(detailed: bool) -> Self {
        Self {
            detailed,
            ..Default::default()
        }
    }
    pub fn totals(&self) -> Totals {
        Totals {
            up: self.bytes.up.load(Relaxed),
            down: self.bytes.down.load(Relaxed),
            tcp: self.tcp.load(Relaxed),
            udp: self.udp.load(Relaxed),
        }
    }
    pub fn list(&self, after: u64, limit: usize) -> Vec<Arc<Entry>> {
        use std::ops::Bound::*;
        if !self.detailed {
            return Vec::new();
        }
        self.entries
            .lock()
            .expect("flow registry")
            .range((Excluded(after), Unbounded))
            .take(limit.min(1024))
            .map(|(_, e)| e.clone())
            .collect()
    }
    pub fn history(&self, after: u64) -> Vec<Closed> {
        use std::ops::Bound::*;
        self.history
            .lock()
            .expect("flow history")
            .closed
            .range((Excluded(after), Unbounded))
            .take(256)
            .map(|(_, item)| item.clone())
            .collect()
    }
    pub fn history_len(&self) -> usize {
        self.history.lock().expect("flow history").closed.len()
    }
    pub fn clear_history(&self) {
        self.history.lock().expect("flow history").closed.clear();
    }
    pub fn close(&self, id: Option<u64>, outbound: Option<&str>) -> usize {
        if !self.detailed {
            return 0;
        }
        let entries = self.entries.lock().expect("flow registry");
        let mut count = 0;
        for entry in entries.values() {
            if id.is_none_or(|n| entry.id == n)
                && outbound.is_none_or(|name| entry.outbound == name)
                && !entry.cancel.is_cancelled()
            {
                entry.cancel.cancel();
                count += 1;
            }
        }
        count
    }
    pub(super) fn switched(&self, group: Option<&str>, network: Option<&str>) {
        if !self.detailed {
            self.signals
                .lock()
                .expect("switch signals")
                .retain(|scope, signal| {
                    let Some(token) = signal.upgrade() else {
                        return false;
                    };
                    let affected = group.map_or(scope.default, |id| {
                        scope.groups.iter().any(|name| name.as_ref() == id)
                    });
                    if affected && network.is_none_or(|n| n == scope.network) {
                        token.cancel();
                        return false;
                    }
                    true
                });
            return;
        }
        for entry in self.entries.lock().expect("flow registry").values() {
            let affected = match group {
                None => entry.rule.is_none(),
                Some(id) => entry.outbound_path.iter().any(|n| n == id),
            };
            if affected && network.is_none_or(|n| entry.network == n) {
                entry.cancel.cancel();
            }
        }
    }
    pub(super) fn describe(
        &self,
        router: &super::Router,
        inbound: &str,
        source: SocketAddr,
        target: RouteTarget<'_>,
        network: &'static str,
        choice: &mut super::Selection<'_>,
    ) -> Option<Info> {
        let path = std::mem::take(&mut choice.path);
        if !self.detailed {
            if choice.rule.is_some() && path.is_empty() {
                return None;
            }
            let key = Scope {
                default: choice.rule.is_none(),
                network,
                groups: path,
            };
            let mut signals = self.signals.lock().expect("switch signals");
            if let Some(token) = signals.get(&key).and_then(Weak::upgrade) {
                return Some(Info::Shared(token));
            }
            // Prune obsolete paths when a new scope is first used.
            signals.retain(|_, s| s.strong_count() != 0);
            let token = Arc::new(CancellationToken::new());
            signals.insert(key, Arc::downgrade(&token));
            return Some(Info::Shared(token));
        }
        let outbound = choice
            .name
            .map_or_else(|| "direct".to_owned(), |name| name.to_string());
        let mut outbound_path: Vec<_> = path.into_iter().map(|n| n.to_string()).collect();
        outbound_path.push(outbound.clone());
        Some(Info::Detailed(Arc::new(Entry {
            id: 0,
            rule_label: router.rule_label(choice.rule),
            inbound_protocol: router
                .inbound_protocols
                .get(inbound)
                .map(|p| format!("{p:?}").to_ascii_lowercase()),
            started_ms: 0,
            host: match &target.destination.host {
                crate::protocol::address::Host::Ip(ip) => ip.to_string(),
                crate::protocol::address::Host::Domain(name) => name.clone(),
            },
            port: target.destination.port,
            peer: None,
            sample: Mutex::new(Sample {
                at: Instant::now(),
                bytes: (0, 0),
                rates: (0, 0),
            }),
            inbound: inbound.into(),
            source,
            network,
            target: target.destination.to_string(),
            original: target.original.to_string(),
            sniffed: target.sniffed.and_then(|s| s.domain.clone()),
            outbound,
            outbound_path,
            rule: choice.rule,
            process: choice.process.take(),
            since: Instant::now(),
            bytes: Default::default(),
            cancel: CancellationToken::new(),
        })))
    }
    pub(super) fn open(self: &Arc<Self>, network: &'static str, mut info: Option<Info>) -> Flow {
        let active = if network == "tcp" {
            &self.tcp
        } else {
            &self.udp
        };
        active.fetch_add(1, Relaxed);
        if let Some(Info::Detailed(e)) = &mut info {
            let mut entries = self.entries.lock().expect("flow registry");
            // Publish IDs in opening order, even when handshakes finish out of order.
            let entry = Arc::get_mut(e).expect("unpublished entry");
            entry.id = self.next.fetch_add(1, Relaxed) + 1;
            entry.since = Instant::now();
            entry.sample.get_mut().expect("speed sample").at = entry.since;
            entry.started_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            entries.insert(e.id, e.clone());
        }
        Flow {
            monitor: self.clone(),
            info,
            network,
        }
    }
}
pub(super) enum Info {
    Shared(Arc<CancellationToken>),
    Detailed(Arc<Entry>),
}
impl Info {
    pub(super) fn peer(&mut self, address: SocketAddr) {
        if let Self::Detailed(entry) = self {
            Arc::get_mut(entry).expect("unpublished entry").peer = Some(address);
        }
    }
    fn token(&self) -> &CancellationToken {
        match self {
            Self::Shared(t) => t,
            Self::Detailed(e) => &e.cancel,
        }
    }
}
pub struct Flow {
    monitor: Arc<Monitor>,
    info: Option<Info>,
    network: &'static str,
}
impl Flow {
    pub(crate) fn count(&self, upload: bool, n: usize) {
        if n == 0 {
            return;
        }
        let count = |c: &Counters| {
            (if upload { &c.up } else { &c.down }).fetch_add(n as u64, Relaxed);
        };
        count(&self.monitor.bytes);
        if let Some(Info::Detailed(e)) = &self.info {
            count(&e.bytes);
        }
    }
    pub(crate) async fn cancelled(&self) {
        match &self.info {
            Some(e) => e.token().cancelled().await,
            None => std::future::pending().await,
        }
    }
    pub(super) fn wrap(self, stream: Stream) -> Stream {
        let wait = || {
            self.info
                .as_ref()
                .map(|e| Box::pin(e.token().clone().cancelled_owned()))
        };
        Box::new(Counted {
            stream,
            read: wait(),
            write: wait(),
            flow: self,
        })
    }
}
impl Drop for Flow {
    fn drop(&mut self) {
        let active = if self.network == "tcp" {
            &self.monitor.tcp
        } else {
            &self.monitor.udp
        };
        active.fetch_sub(1, Relaxed);
        if let Some(Info::Detailed(e)) = &self.info {
            self.monitor
                .entries
                .lock()
                .expect("flow registry")
                .remove(&e.id);
            let mut history = self.monitor.history.lock().expect("flow history");
            history.next += 1;
            let sequence = history.next;
            history.closed.insert(
                sequence,
                Closed {
                    sequence,
                    duration_ms: e.since.elapsed().as_millis() as u64,
                    entry: e.clone(),
                },
            );
            if history.closed.len() > 500 {
                history.closed.pop_first();
            }
        }
    }
}
type Wait = Option<Pin<Box<tokio_util::sync::WaitForCancellationFutureOwned>>>;
struct Counted {
    stream: Stream,
    flow: Flow,
    read: Wait,
    write: Wait,
}
fn check(wait: &mut Wait, cx: &mut Context<'_>) -> io::Result<()> {
    if wait
        .as_mut()
        .is_some_and(|f| f.as_mut().poll(cx).is_ready())
    {
        return Err(io::ErrorKind::ConnectionAborted.into());
    }
    Ok(())
}
impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        check(&mut self.read, cx)?;
        let used = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        self.flow.count(false, buf.filled().len() - used);
        result
    }
}
impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        check(&mut self.write, cx)?;
        let result = Pin::new(&mut self.stream).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = result {
            self.flow.count(true, n);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        check(&mut self.write, cx)?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
