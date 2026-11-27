use std::{
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, Sleep, sleep, sleep_until},
};
use tokio_util::sync::PollSemaphore;

const CHUNK: usize = 8 * 1024;

#[derive(Clone)]
pub struct BufferBudget(Arc<Semaphore>);

impl BufferBudget {
    pub fn new(bytes: usize) -> Self {
        Self(Arc::new(Semaphore::new((bytes / CHUNK).max(2))))
    }

    pub fn try_packet(
        &self,
        bytes: usize,
    ) -> Result<OwnedSemaphorePermit, tokio::sync::TryAcquireError> {
        self.0
            .clone()
            .try_acquire_many_owned(bytes.div_ceil(CHUNK).max(1) as u32)
    }
}

#[derive(Clone, Copy)]
pub enum Flow {
    Upload,
    Download,
}

pub struct RateLimit {
    mbps: u32,
    next: Mutex<Instant>,
}

impl RateLimit {
    pub fn new(mbps: u32) -> Option<Self> {
        (mbps != 0).then(|| Self {
            mbps,
            next: Mutex::new(Instant::now()),
        })
    }

    fn until(&self, bytes: usize) -> Instant {
        let mut next = self.next.lock().expect("rate limit lock poisoned");
        let now = Instant::now();
        let time = (*next).max(now);
        *next = time + Duration::from_nanos(bytes as u64 * 8_000 / u64::from(self.mbps));
        *next
    }

    pub async fn wait(&self, bytes: usize) {
        sleep_until(self.until(bytes)).await;
    }
}

pub async fn relay<A, B>(
    inbound: &mut A,
    outbound: &mut B,
    budget: &BufferBudget,
    idle: Duration,
    rate: Option<&RateLimit>,
    mut count: impl FnMut(Flow, usize),
) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut upload = Direction::new(budget);
    let mut download = Direction::new(budget);
    let mut idle_timer = Box::pin(sleep(idle));
    poll_fn(|cx| {
        for (flow, result) in [
            (
                Flow::Upload,
                upload.poll(cx, &mut *inbound, &mut *outbound, rate),
            ),
            (
                Flow::Download,
                download.poll(cx, &mut *outbound, &mut *inbound, rate),
            ),
        ] {
            if let Poll::Ready(result) = result {
                let size = result?;
                if size > 0 {
                    count(flow, size);
                    idle_timer.as_mut().reset(Instant::now() + idle);
                    cx.waker().wake_by_ref();
                }
            }
        }
        if upload.closed && download.closed {
            return Poll::Ready(Ok(()));
        }
        if idle_timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "relay idle")));
        }
        Poll::Pending
    })
    .await
}

struct Direction {
    permits: PollSemaphore,
    queued: Option<Queued>,
    needs_flush: bool,
    eof: bool,
    closed: bool,
}

struct Queued {
    data: Box<[u8]>,
    offset: usize,
    _permit: OwnedSemaphorePermit,
    delay: Option<Pin<Box<Sleep>>>,
}

impl Direction {
    fn new(budget: &BufferBudget) -> Self {
        Self {
            permits: PollSemaphore::new(Arc::clone(&budget.0)),
            queued: None,
            needs_flush: false,
            eof: false,
            closed: false,
        }
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut (impl AsyncRead + Unpin + ?Sized),
        writer: &mut (impl AsyncWrite + Unpin + ?Sized),
        rate: Option<&RateLimit>,
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Ok(0));
        }
        if let Some(queued) = &mut self.queued {
            if let Some(delay) = &mut queued.delay {
                ready!(delay.as_mut().poll(cx));
                queued.delay = None;
            }
            let count =
                ready!(Pin::new(&mut *writer).poll_write(cx, &queued.data[queued.offset..]))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            queued.offset += count;
            if queued.offset == queued.data.len() {
                self.queued = None;
            }
            self.needs_flush = true;
            return Poll::Ready(Ok(count));
        }
        if self.needs_flush {
            ready!(Pin::new(&mut *writer).poll_flush(cx))?;
            self.needs_flush = false;
        }
        if !self.eof {
            let permit = ready!(self.permits.poll_acquire(cx)).ok_or(io::ErrorKind::BrokenPipe)?;
            let mut scratch = [std::mem::MaybeUninit::uninit(); CHUNK];
            let mut buffer = ReadBuf::uninit(&mut scratch);
            ready!(Pin::new(reader).poll_read(cx, &mut buffer))?;
            let bytes = buffer.filled();
            if !bytes.is_empty() {
                if let Some(rate) = rate {
                    self.queued = Some(Queued {
                        data: bytes.into(),
                        offset: 0,
                        _permit: permit,
                        delay: Some(Box::pin(sleep_until(rate.until(bytes.len())))),
                    });
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let count = match Pin::new(&mut *writer).poll_write(cx, bytes) {
                    Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Poll::Ready(result) => result?,
                    Poll::Pending => 0,
                };
                if count < bytes.len() {
                    self.queued = Some(Queued {
                        data: bytes[count..].into(),
                        offset: 0,
                        _permit: permit,
                        delay: None,
                    });
                }
                if count == 0 {
                    return Poll::Pending;
                }
                self.needs_flush = true;
                return Poll::Ready(Ok(count));
            }
            self.eof = true;
        }
        ready!(Pin::new(writer).poll_shutdown(cx))?;
        self.closed = true;
        Poll::Ready(Ok(0))
    }
}
