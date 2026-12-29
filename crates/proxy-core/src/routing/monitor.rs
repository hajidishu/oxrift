//! GUI and interruptible routers register flows. Counters count payload at the outbound boundary.
use super::RouteTarget;
use crate::Stream;
use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::Instant,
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
    detailed: bool,
}
pub struct Totals {
    pub up: u64,
    pub down: u64,
    pub tcp: u64,
    pub udp: u64,
}
pub struct Entry {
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
        inbound: &str,
        source: SocketAddr,
        target: RouteTarget<'_>,
        choice: &mut super::Selection<'_>,
    ) -> Option<Info> {
        if !self.detailed && choice.rule.is_some() && choice.path.len() <= 1 {
            return None;
        }
        Some(Info {
            path: std::mem::take(&mut choice.path),
            inbound: if self.detailed {
                inbound.into()
            } else {
                String::new()
            },
            source,
            target: if self.detailed {
                target.destination.to_string()
            } else {
                String::new()
            },
            original: if self.detailed {
                target.original.to_string()
            } else {
                String::new()
            },
            sniffed: target.sniffed.and_then(|s| s.domain.clone()),
            outbound: choice
                .name
                .map_or_else(|| "direct".into(), |s| s.to_string()),
            rule: choice.rule,
            process: choice.process.clone(),
        })
    }
    pub(super) fn open(self: &Arc<Self>, network: &'static str, info: Option<Info>) -> Flow {
        let active = if network == "tcp" {
            &self.tcp
        } else {
            &self.udp
        };
        active.fetch_add(1, Relaxed);
        let entry = info.map(|i| {
            let id = self.next.fetch_add(1, Relaxed) + 1;
            let e = Arc::new(Entry {
                id,
                inbound: i.inbound,
                source: i.source,
                original: i.original,
                target: i.target,
                sniffed: i.sniffed,
                outbound: i.outbound,
                outbound_path: i.path,
                network,
                rule: i.rule,
                process: i.process,
                since: Instant::now(),
                bytes: Default::default(),
                cancel: CancellationToken::new(),
            });
            self.entries
                .lock()
                .expect("flow registry")
                .insert(id, e.clone());
            e
        });
        Flow {
            monitor: self.clone(),
            entry,
            network,
        }
    }
}
pub(super) struct Info {
    inbound: String,
    source: SocketAddr,
    target: String,
    original: String,
    sniffed: Option<String>,
    outbound: String,
    path: Vec<String>,
    rule: Option<usize>,
    process: Option<String>,
}
pub struct Flow {
    monitor: Arc<Monitor>,
    entry: Option<Arc<Entry>>,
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
        if let Some(e) = &self.entry {
            count(&e.bytes);
        }
    }
    pub(crate) async fn cancelled(&self) {
        match &self.entry {
            Some(e) => e.cancel.cancelled().await,
            None => std::future::pending().await,
        }
    }
    pub(super) fn wrap(self, stream: Stream) -> Stream {
        let wait = || {
            self.entry
                .as_ref()
                .map(|e| Box::pin(e.cancel.clone().cancelled_owned()))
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
        if let Some(e) = &self.entry {
            self.monitor
                .entries
                .lock()
                .expect("flow registry")
                .remove(&e.id);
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
