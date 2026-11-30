use std::{
    collections::HashMap,
    future::Future,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, ensure};
use hickory_proto::rr::{Name, RecordType};
use lru::LruCache;
use tokio::{sync::watch, time::timeout};

#[derive(Clone, Eq, Hash, PartialEq)]
pub(super) struct Key {
    pub upstream: usize,
    pub name: Name,
    pub kind: RecordType,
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

type Outcome = Result<Arc<[IpAddr]>, Arc<str>>;
type Pending = watch::Receiver<Option<Outcome>>;

pub(super) struct Cache {
    state: Mutex<State>,
}

struct Entry {
    expires: Instant,
    addresses: Arc<[IpAddr]>,
}

struct State {
    capacity: usize,
    answers: LruCache<Key, Entry>,
    pending: HashMap<Key, Pending>,
}

impl Cache {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(State {
                capacity,
                answers: LruCache::unbounded(),
                pending: HashMap::new(),
            }),
        }
    }

    pub(super) async fn lookup<F>(
        self: &Arc<Self>,
        key: Key,
        work: Work,
        deadline: Duration,
        fetch: impl FnOnce() -> F + Send + 'static,
    ) -> Result<Arc<[IpAddr]>>
    where
        F: Future<Output = Result<Answer>> + Send + 'static,
    {
        let mut pending = {
            let mut state = self.state.lock().expect("DNS cache lock poisoned");
            if let Some(entry) = state.answers.get(&key) {
                if entry.expires > Instant::now() {
                    return Ok(entry.addresses.clone());
                }
                state.answers.pop(&key);
            }
            if let Some(pending) = state.pending.get(&key) {
                pending.clone()
            } else {
                ensure!(
                    state.pending.len() < work.limit(),
                    "DNS query capacity reached"
                );
                let (publish, pending) = watch::channel(None);
                state.pending.insert(key.clone(), pending.clone());
                let cache = self.clone();
                tokio::spawn(async move {
                    // Construct the upstream future in its task. Callers only hold a factory.
                    let result = timeout(deadline, fetch())
                        .await
                        .context("DNS query timed out")
                        .and_then(|result| result);
                    let mut state = cache.state.lock().expect("DNS cache lock poisoned");
                    state.pending.remove(&key);
                    let outcome = match result {
                        Ok(answer) => {
                            if answer.ttl != 0 && state.capacity != 0 {
                                if state.answers.len() == state.capacity {
                                    state.answers.pop_lru();
                                }
                                let expires = Instant::now()
                                    + Duration::from_secs(u64::from(answer.ttl.min(86400)));
                                state.answers.put(
                                    key,
                                    Entry {
                                        expires,
                                        addresses: answer.addresses.clone(),
                                    },
                                );
                            }
                            Ok(answer.addresses)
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
