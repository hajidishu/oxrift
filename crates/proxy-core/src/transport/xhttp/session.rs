use std::{
    collections::{BTreeMap, HashMap},
    io,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use bytes::Bytes;
use futures_util::task::AtomicWaker;
use http_body::Body as _;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio_util::sync::CancellationToken;

use super::body::{self, Body};

const WAITING_LIFETIME: Duration = Duration::from_secs(30);
const MAX_SESSIONS: usize = 8192;
const MAX_WAITING: usize = 1024;
const MAX_AHEAD: u64 = 30;
const MAX_UPLOAD_CARRIERS: usize = 32;

pub(super) struct Sessions {
    entries: Mutex<HashMap<String, Arc<Session>>>,
    waiting: Arc<Semaphore>,
}

impl Sessions {
    pub(super) fn new() -> Arc<Self> {
        let registry = Arc::new(Self {
            entries: Mutex::new(HashMap::new()),
            waiting: Arc::new(Semaphore::new(MAX_WAITING)),
        });
        let weak = Arc::downgrade(&registry);
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval(Duration::from_secs(5));
            loop {
                ticks.tick().await;
                let Some(registry) = weak.upgrade() else {
                    break;
                };
                registry
                    .entries
                    .lock()
                    .expect("XHTTP session registry")
                    .retain(|_, session| {
                        let state = session.state.lock().expect("XHTTP session lock");
                        state.claimed || session.created.elapsed() < WAITING_LIFETIME
                    });
            }
        });
        registry
    }

    pub(super) fn get(&self, id: &str, download: bool) -> Option<Arc<Session>> {
        let mut entries = self.entries.lock().expect("XHTTP session registry");
        if let Some(session) = entries.get(id) {
            return Some(session.clone());
        }
        if entries.len() >= MAX_SESSIONS {
            return None;
        }
        let waiting = if download {
            None
        } else {
            Some(self.waiting.clone().try_acquire_owned().ok()?)
        };
        let session = Arc::new(Session::new(waiting));
        entries.insert(id.to_owned(), session.clone());
        Some(session)
    }

    pub(super) fn download(self: &Arc<Self>, id: &str, session: Arc<Session>) -> Option<Body> {
        let mut state = session.state.lock().expect("XHTTP session lock");
        if state.claimed {
            return None;
        }
        state.claimed = true;
        state.waiting.take();
        drop(state);
        let mut owner = Download {
            registry: Arc::downgrade(self),
            id: id.to_owned(),
            session,
        };
        Some(body::frames(move |cx| owner.poll(cx)))
    }
}

struct Download {
    registry: Weak<Sessions>,
    id: String,
    session: Arc<Session>,
}

impl Download {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Bytes>>> {
        self.session.waker.register(cx.waker());
        let mut state = self.session.state.lock().expect("XHTTP session lock");
        match &mut state.upload {
            Upload::Waiting => Poll::Pending,
            Upload::Packets { next, pending } => {
                if let Some(bytes) = pending.remove(next) {
                    *next += 1;
                    Poll::Ready(Ok(Some(bytes)))
                } else {
                    Poll::Pending
                }
            }
            Upload::Stream { body, finished } => loop {
                let Some(frame) = ready!(Pin::new(&mut *body).poll_frame(cx)) else {
                    finished.take();
                    return Poll::Ready(Ok(None));
                };
                match frame {
                    Ok(frame) => {
                        if let Ok(data) = frame.into_data() {
                            return Poll::Ready(Ok(Some(data)));
                        }
                    }
                    Err(error) => {
                        finished.take();
                        return Poll::Ready(Err(error));
                    }
                }
            },
        }
    }
}

impl Drop for Download {
    fn drop(&mut self) {
        if let Some(registry) = self.registry.upgrade() {
            let mut entries = registry.entries.lock().expect("XHTTP session registry");
            if entries
                .get(&self.id)
                .is_some_and(|entry| Arc::ptr_eq(entry, &self.session))
            {
                entries.remove(&self.id);
            }
        }
    }
}

pub(super) struct Session {
    created: Instant,
    state: Mutex<State>,
    waker: AtomicWaker,
}

impl Session {
    fn new(waiting: Option<OwnedSemaphorePermit>) -> Self {
        Self {
            created: Instant::now(),
            state: Mutex::new(State {
                waiting,
                ..State::default()
            }),
            waker: AtomicWaker::new(),
        }
    }
}

#[derive(Default)]
struct State {
    claimed: bool,
    waiting: Option<OwnedSemaphorePermit>,
    upload: Upload,
    authenticated: bool,
    upload_carriers: Vec<Weak<CancellationToken>>,
}

#[derive(Default)]
enum Upload {
    #[default]
    Waiting,
    Packets {
        next: u64,
        pending: BTreeMap<u64, Bytes>,
    },
    Stream {
        body: Body,
        finished: Option<oneshot::Sender<()>>,
    },
}

impl Session {
    pub(super) fn authenticate(&self) {
        let carriers = {
            let mut state = self.state.lock().expect("XHTTP session lock");
            state.authenticated = true;
            std::mem::take(&mut state.upload_carriers)
        };
        for carrier in carriers.into_iter().filter_map(|carrier| carrier.upgrade()) {
            carrier.cancel();
        }
    }

    pub(super) fn track_upload_carrier(&self, carrier: &Arc<CancellationToken>) {
        if carrier.is_cancelled() {
            return;
        }
        let mut state = self.state.lock().expect("XHTTP session lock");
        if state.authenticated {
            drop(state);
            carrier.cancel();
            return;
        }
        let carrier = Arc::downgrade(carrier);
        state
            .upload_carriers
            .retain(|entry| entry.strong_count() != 0);
        if state.upload_carriers.len() < MAX_UPLOAD_CARRIERS
            && !state
                .upload_carriers
                .iter()
                .any(|entry| entry.ptr_eq(&carrier))
        {
            state.upload_carriers.push(carrier);
        }
    }

    pub(super) fn stream(&self, body: Body) -> Option<oneshot::Receiver<()>> {
        let mut state = self.state.lock().expect("XHTTP session lock");
        if !matches!(state.upload, Upload::Waiting) {
            return None;
        }
        let (finished, done) = oneshot::channel();
        state.upload = Upload::Stream {
            body,
            finished: Some(finished),
        };
        drop(state);
        self.waker.wake();
        Some(done)
    }

    pub(super) fn packet(&self, sequence: u64, bytes: Bytes) -> bool {
        let mut state = self.state.lock().expect("XHTTP session lock");
        if matches!(state.upload, Upload::Waiting) {
            state.upload = Upload::Packets {
                next: 0,
                pending: BTreeMap::new(),
            };
        }
        let Upload::Packets { next, pending } = &mut state.upload else {
            return false;
        };
        if sequence > next.saturating_add(MAX_AHEAD) {
            return false;
        }
        if sequence >= *next {
            pending.entry(sequence).or_insert(bytes);
        }
        drop(state);
        self.waker.wake();
        true
    }
}
