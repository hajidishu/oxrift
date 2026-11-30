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
    time::{Instant, Sleep, sleep_until},
};
use tokio_util::sync::PollSemaphore;

const CHUNK: usize = 8 * 1024;
const POLLS_PER_DIRECTION: usize = 8;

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
    let mut deadline = Instant::now() + idle;
    let mut idle_timer = Box::pin(sleep_until(deadline));
    poll_fn(|cx| {
        let mut runnable = [!upload.closed, !download.closed];
        let mut transferred = [0; 2];
        let mut error = None;
        // Alternate directions and yield after at most 64 KiB per direction.
        for _ in 0..POLLS_PER_DIRECTION {
            let results = [
                if runnable[0] {
                    upload.poll(cx, &mut *inbound, &mut *outbound, rate)
                } else {
                    Poll::Pending
                },
                if runnable[1] {
                    download.poll(cx, &mut *outbound, &mut *inbound, rate)
                } else {
                    Poll::Pending
                },
            ];
            for (direction, result) in results.into_iter().enumerate() {
                match result {
                    Poll::Ready(Ok(size)) if size > 0 => transferred[direction] += size,
                    Poll::Ready(Err(failed)) => {
                        error.get_or_insert(failed);
                        runnable[direction] = false;
                    }
                    _ => runnable[direction] = false,
                }
            }
            if error.is_some() || runnable == [false; 2] {
                break;
            }
        }
        for (flow, size) in [Flow::Upload, Flow::Download].into_iter().zip(transferred) {
            if size != 0 {
                count(flow, size);
            }
        }
        if let Some(error) = error {
            return Poll::Ready(Err(error));
        }
        if upload.closed && download.closed {
            return Poll::Ready(Ok(()));
        }
        if transferred != [0; 2] {
            deadline = Instant::now() + idle;
        }
        if idle_timer.as_mut().poll(cx).is_ready() {
            // A timer can fire while the activity deadline is still in the future.
            if deadline <= Instant::now() {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "relay idle")));
            }
            idle_timer.as_mut().reset(deadline);
            if idle_timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "relay idle")));
            }
        }
        if runnable != [false; 2] {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    })
    .await
}

struct Direction {
    permits: PollSemaphore,
    queued: Option<Queued>,
    rate_timer: Option<Pin<Box<Sleep>>>,
    needs_flush: bool,
    eof: bool,
    closed: bool,
}

struct Queued {
    data: Box<[u8]>,
    offset: usize,
    _permit: OwnedSemaphorePermit,
    delayed: bool,
}

impl Direction {
    fn new(budget: &BufferBudget) -> Self {
        Self {
            permits: PollSemaphore::new(Arc::clone(&budget.0)),
            queued: None,
            rate_timer: None,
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
        if self.queued.is_some() {
            return self.poll_queued(cx, writer);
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
                    let deadline = rate.until(bytes.len());
                    match &mut self.rate_timer {
                        Some(timer) => timer.as_mut().reset(deadline),
                        None => self.rate_timer = Some(Box::pin(sleep_until(deadline))),
                    }
                    self.queued = Some(Queued {
                        data: bytes.into(),
                        offset: 0,
                        _permit: permit,
                        delayed: true,
                    });
                    return self.poll_queued(cx, writer);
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
                        delayed: false,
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

    fn poll_queued(
        &mut self,
        cx: &mut Context<'_>,
        writer: &mut (impl AsyncWrite + Unpin + ?Sized),
    ) -> Poll<io::Result<usize>> {
        let queued = self.queued.as_mut().expect("queued relay data");
        if queued.delayed {
            let timer = self.rate_timer.as_mut().expect("relay rate timer");
            ready!(timer.as_mut().poll(cx));
            queued.delayed = false;
        }
        let count = ready!(Pin::new(writer).poll_write(cx, &queued.data[queued.offset..]))?;
        if count == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        queued.offset += count;
        if queued.offset == queued.data.len() {
            self.queued = None;
        }
        self.needs_flush = true;
        Poll::Ready(Ok(count))
    }
}
