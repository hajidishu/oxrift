use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::{Buf, Bytes};
use futures_util::stream::poll_fn;
use http_body::{Body as HttpBody, Frame};
use http_body_util::{BodyExt, Empty, Full, StreamBody, combinators::UnsyncBoxBody};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc, oneshot},
    task::JoinHandle,
};
use tokio_util::sync::PollSender;

pub(super) type Body = UnsyncBoxBody<Bytes, io::Error>;
const MAX_FRAME: usize = 16 * 1024;
const QUEUE_CAPACITY: usize = 4;

pub(super) fn empty() -> Body {
    Empty::new().map_err(|error| match error {}).boxed_unsync()
}

pub(super) fn full(data: Bytes) -> Body {
    Full::new(data)
        .map_err(|error| match error {})
        .boxed_unsync()
}

pub(super) fn frames(
    mut poll: impl FnMut(&mut Context<'_>) -> Poll<io::Result<Option<Bytes>>> + Send + 'static,
) -> Body {
    StreamBody::new(poll_fn(move |cx| {
        Poll::Ready(
            ready!(poll(cx))
                .map(|data| data.map(Frame::data))
                .transpose(),
        )
    }))
    .boxed_unsync()
}

pub(super) fn queue() -> (mpsc::Sender<Bytes>, mpsc::Receiver<Bytes>) {
    mpsc::channel(QUEUE_CAPACITY)
}

pub(super) fn queued(mut receiver: mpsc::Receiver<Bytes>) -> Body {
    frames(move |cx| receiver.poll_recv(cx).map(Ok))
}

pub(super) fn deferred(mut result: oneshot::Receiver<io::Result<Body>>) -> Body {
    let mut body = None;
    let mut done = false;
    StreamBody::new(poll_fn(move |cx| {
        if done {
            return Poll::Ready(None);
        }
        if body.is_none() {
            match ready!(Pin::new(&mut result).poll(cx)) {
                Ok(Ok(ready_body)) => body = Some(ready_body),
                Ok(Err(error)) => {
                    done = true;
                    return Poll::Ready(Some(Err(error)));
                }
                Err(error) => {
                    done = true;
                    return Poll::Ready(Some(Err(io::Error::other(error))));
                }
            }
        }
        Pin::new(body.as_mut().expect("HTTP response body available")).poll_frame(cx)
    }))
    .boxed_unsync()
}

pub(super) struct Task(JoinHandle<()>);

impl Task {
    pub(super) fn spawn(task: impl Future<Output = ()> + Send + 'static) -> Self {
        Self(tokio::spawn(task))
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) struct Pipe {
    read: Body,
    pending: Bytes,
    write: PollSender<Bytes>,
    upload_done: Option<oneshot::Receiver<io::Result<()>>>,
    upload_error: Option<oneshot::Receiver<io::Error>>,
    tasks: Vec<Task>,
}

impl Pipe {
    pub(super) fn new(read: Body, write: mpsc::Sender<Bytes>) -> Self {
        Self {
            read,
            pending: Bytes::new(),
            write: PollSender::new(write),
            upload_done: None,
            upload_error: None,
            tasks: Vec::new(),
        }
    }

    pub(super) fn own(&mut self, task: Task) {
        self.tasks.push(task);
    }

    pub(super) fn upload_error(&mut self, error: oneshot::Receiver<io::Error>) {
        self.upload_error = Some(error);
    }

    pub(super) fn wait_upload(&mut self, done: oneshot::Receiver<io::Result<()>>) {
        self.upload_done = Some(done);
    }
}

impl AsyncRead for Pipe {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        read: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if read.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = self.upload_error.as_mut()
            && let Poll::Ready(result) = Pin::new(error).poll(cx)
        {
            self.upload_error = None;
            if let Ok(error) = result {
                return Poll::Ready(Err(error));
            }
        }
        while self.pending.is_empty() {
            let Some(frame) = ready!(Pin::new(&mut self.read).poll_frame(cx)) else {
                return Poll::Ready(Ok(()));
            };
            if let Ok(data) = frame?.into_data() {
                self.pending = data;
            }
        }
        let length = read.remaining().min(self.pending.len());
        read.put_slice(&self.pending[..length]);
        self.pending.advance(length);
        if self.pending.is_empty() {
            self.pending = Bytes::new();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Pipe {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.write.poll_reserve(cx)).map_err(io::Error::other)?;
        let length = input.len().min(MAX_FRAME);
        self.write
            .send_item(Bytes::copy_from_slice(&input[..length]))
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(length))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write.close();
        if let Some(done) = self.upload_done.as_mut() {
            let result = ready!(Pin::new(done).poll(cx)).map_err(io::Error::other)?;
            self.upload_done = None;
            result?;
        }
        Poll::Ready(Ok(()))
    }
}
