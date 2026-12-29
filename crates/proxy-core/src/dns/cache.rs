use std::{
    collections::HashMap,
    future::Future,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, ensure};
use hickory_proto::{
    op::Message,
    rr::{Name, RecordType},
};
use lru::LruCache;
use tokio::sync::watch;

#[derive(Clone, Eq, Hash, PartialEq)]
pub(super) struct Key {
    pub group: Group,
    pub name: Name,
    pub kind: RecordType,
    pub query: Query,
}

#[derive(Clone, Eq, Hash, PartialEq)]
pub(super) enum Group {
    Configured(Arc<[usize]>),
    Bootstrap,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(super) enum Query {
    Address,
    Wire {
        dnssec: bool,
        checking_disabled: bool,
    },
}

#[derive(Clone)]
pub(super) enum Reply {
    Addresses(Arc<[IpAddr]>),
    Wire(Arc<Message>, Instant),
}

pub(super) struct Answer {
    pub addresses: Arc<[IpAddr]>,
    pub ttl: u32,
}

#[derive(Clone, Copy)]
pub(super) enum Work {
    Target,
    Node,
    Bootstrap,
}

impl Work {
    fn limit(self) -> usize {
        // Target queries can require a proxy node lookup, and both can need bootstrap.
        match self {
            Self::Target => 256,
            Self::Node => 320,
            Self::Bootstrap => 384,
        }
    }
}

type Outcome = Result<Reply, Arc<str>>;
type Pending = watch::Receiver<Option<Outcome>>;

pub(super) struct Cache {
    state: Mutex<State>,
}

struct Entry {
    expires: Instant,
    reply: Reply,
}

struct State {
    capacity: usize,
    answers: LruCache<Key, Entry>,
    pending: HashMap<Key, Pending>,
    active_requests: usize,
}

impl Cache {
    pub(super) fn len(&self) -> usize {
        self.state
            .lock()
            .expect("DNS cache lock poisoned")
            .answers
            .len()
    }
    pub(super) fn clear(&self) {
        self.state
            .lock()
            .expect("DNS cache lock poisoned")
            .answers
            .clear();
    }
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(State {
                capacity,
                answers: LruCache::unbounded(),
                pending: HashMap::new(),
                active_requests: 0,
            }),
        }
    }

    pub(super) async fn lookup<F>(
        self: &Arc<Self>,
        key: Key,
        work: Work,
        requests: usize,
        fetch: impl FnOnce() -> F + Send + 'static,
    ) -> Result<Reply>
    where
        F: Future<Output = Result<(Reply, u32)>> + Send + 'static,
    {
        let mut pending = {
            let mut state = self.state.lock().expect("DNS cache lock poisoned");
            if let Some(entry) = state.answers.get(&key) {
                if entry.expires > Instant::now() {
                    return Ok(entry.reply.clone());
                }
                state.answers.pop(&key);
            }
            if let Some(pending) = state.pending.get(&key) {
                pending.clone()
            } else {
                ensure!(
                    state.active_requests + requests <= work.limit(),
                    "DNS query capacity reached"
                );
                let (publish, pending) = watch::channel(None);
                state.pending.insert(key.clone(), pending.clone());
                state.active_requests += requests;
                let cache = self.clone();
                tokio::spawn(async move {
                    // Construct the upstream future in its task. Callers only hold a factory.
                    let result = fetch().await;
                    let mut state = cache.state.lock().expect("DNS cache lock poisoned");
                    state.pending.remove(&key);
                    state.active_requests -= requests;
                    let outcome = match result {
                        Ok((reply, ttl)) => {
                            if ttl != 0 && state.capacity != 0 {
                                if state.answers.len() == state.capacity {
                                    state.answers.pop_lru();
                                }
                                let expires =
                                    Instant::now() + Duration::from_secs(u64::from(ttl.min(86400)));
                                state.answers.put(
                                    key,
                                    Entry {
                                        expires,
                                        reply: reply.clone(),
                                    },
                                );
                            }
                            Ok(reply)
                        }
                        Err(error) => Err(Arc::from(format!("{error:#}"))),
                    };
                    publish.send_replace(Some(outcome));
                });
                pending
            }
        };
        pending
            .wait_for(Option::is_some)
            .await
            .context("DNS query stopped")?
            .as_ref()
            .expect("published DNS result")
            .clone()
            .map_err(|message| anyhow!("{message}"))
    }
}
