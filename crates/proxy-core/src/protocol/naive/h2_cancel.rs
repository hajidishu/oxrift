use std::{
    collections::HashMap,
    future::poll_fn,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use h2::{Reason, SendStream};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::{
    runtime::Handle,
    sync::{OwnedSemaphorePermit, Semaphore, oneshot},
    time::timeout,
};

const MAX_PENDING: usize = 16;
const CANCEL_DELAY: Duration = Duration::from_millis(120);
// A 9-byte frame header and 39–63 bytes of padded DATA.
const MIN_PAYLOAD: usize = 39;
const PAYLOAD_RANGE: usize = 25;

#[derive(Clone)]
pub(super) struct ResetPadding {
    state: Arc<State>,
}

struct State {
    limit: Arc<Semaphore>,
    pending: Mutex<HashMap<u32, Padding>>,
}

struct Padding {
    sent: Option<oneshot::Sender<()>>,
    _permit: OwnedSemaphorePermit,
}

impl ResetPadding {
    pub fn new() -> Self {
        Self {
            state: Arc::new(State {
                limit: Arc::new(Semaphore::new(MAX_PENDING)),
                pending: Mutex::new(HashMap::new()),
            }),
        }
    }

    pub fn marked(&self, stream: u32) -> bool {
        self.state.limit.available_permits() < MAX_PENDING
            && self
                .state
                .pending
                .lock()
                .expect("Naive reset padding lock")
                .contains_key(&stream)
    }

    pub fn end_sent(&self, stream: u32) {
        if let Some(padding) = self
            .state
            .pending
            .lock()
            .expect("Naive reset padding lock")
            .get_mut(&stream)
            && let Some(sent) = padding.sent.take()
        {
            let _ = sent.send(());
        }
    }

    pub fn remove(&self, stream: u32) {
        if self.state.limit.available_permits() < MAX_PENDING {
            self.state
                .pending
                .lock()
                .expect("Naive reset padding lock")
                .remove(&stream);
        }
    }

    pub fn cancel(&self, mut writer: SendStream<Bytes>) {
        let Ok(permit) = self.state.limit.clone().try_acquire_owned() else {
            writer.send_reset(Reason::CANCEL);
            return;
        };
        let Ok(runtime) = Handle::try_current() else {
            writer.send_reset(Reason::CANCEL);
            return;
        };
        let state = self.clone();
        runtime.spawn(async move {
            let id = writer.stream_id().as_u32();
            let confirmed = timeout(CANCEL_DELAY, state.send(&mut writer, id, permit))
                .await
                .is_ok_and(|sent| sent);
            writer.send_reset(Reason::CANCEL);
            if confirmed {
                state.remove(id);
            }
        });
    }

    async fn send(
        &self,
        writer: &mut SendStream<Bytes>,
        id: u32,
        permit: OwnedSemaphorePermit,
    ) -> bool {
        let mut random = [0];
        if SystemRandom::new().fill(&mut random).is_err() {
            return false;
        }
        let length = MIN_PAYLOAD + usize::from(random[0]) % PAYLOAD_RANGE;
        writer.reserve_capacity(length);
        while writer.capacity() < length {
            if !matches!(poll_fn(|cx| writer.poll_capacity(cx)).await, Some(Ok(_))) {
                return false;
            }
        }
        let (sent, confirmed) = oneshot::channel();
        self.state
            .pending
            .lock()
            .expect("Naive reset padding lock")
            .insert(
                id,
                Padding {
                    sent: Some(sent),
                    _permit: permit,
                },
            );

        // h2 debits both windows for these octets. The wire encoder replaces
        // them with padding of the same length, even if h2 splits the DATA.
        if writer
            .send_data(Bytes::from_static(&[0; 63]).slice(..length), true)
            .is_err()
        {
            self.remove(id);
            return false;
        }
        confirmed.await.is_ok()
    }
}
