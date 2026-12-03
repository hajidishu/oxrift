use std::{
    future::Future,
    pin::{Pin, pin},
    sync::Arc,
    task::{Context, Poll, ready},
};

use bytes::{Buf, Bytes};
use futures_util::future::BoxFuture;
use qpack_h3::{
    error::Code,
    quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf},
};

type Operation<T> = Option<
    Pin<
        Box<
            dyn Future<Output = Result<T, quinn::ConnectionError>>
                + std::marker::Send
                + Sync
                + 'static,
        >,
    >,
>;
type RawBi = (quinn::SendStream, quinn::RecvStream);
type Stopped = BoxFuture<'static, Result<Option<quinn::VarInt>, quinn::StoppedError>>;

// The HTTP/3 library is generic over QUIC. Keep its connection and stream
// bookkeeping on the same Quinn sockets as the other Oxrift protocols.
pub(crate) struct Connection {
    open: Open,
    accept_bi: Operation<RawBi>,
    accept_uni: Operation<quinn::RecvStream>,
}

impl Connection {
    pub fn new(connection: quinn::Connection) -> Self {
        Self {
            open: Open::new(connection),
            accept_bi: None,
            accept_uni: None,
        }
    }
}

impl quic::Connection<Bytes> for Connection {
    type RecvStream = Recv;
    type OpenStreams = Open;

    fn opener(&self) -> Open {
        self.open.clone()
    }

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Recv, ConnectionErrorIncoming>> {
        poll_operation(
            &mut self.accept_uni,
            &self.open.connection,
            cx,
            |conn| async move { conn.accept_uni().await },
        )
        .map(|result| result.map(Recv).map_err(connection_error))
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Bi, ConnectionErrorIncoming>> {
        poll_operation(
            &mut self.accept_bi,
            &self.open.connection,
            cx,
            |conn| async move { conn.accept_bi().await },
        )
        .map(|result| result.map(Bi::from).map_err(connection_error))
    }
}

impl quic::OpenStreams<Bytes> for Connection {
    type BidiStream = Bi;
    type SendStream = Send;

    fn poll_open_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bi, StreamErrorIncoming>> {
        self.open.poll_open_bidi(cx)
    }

    fn poll_open_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<Send, StreamErrorIncoming>> {
        self.open.poll_open_send(cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.open.close(code, reason);
    }
}

pub(crate) struct Open {
    connection: quinn::Connection,
    bi: Operation<RawBi>,
    uni: Operation<quinn::SendStream>,
}

impl Open {
    fn new(connection: quinn::Connection) -> Self {
        Self {
            connection,
            bi: None,
            uni: None,
        }
    }
}

impl Clone for Open {
    fn clone(&self) -> Self {
        Self::new(self.connection.clone())
    }
}

impl quic::OpenStreams<Bytes> for Open {
    type BidiStream = Bi;
    type SendStream = Send;

    fn poll_open_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bi, StreamErrorIncoming>> {
        poll_operation(&mut self.bi, &self.connection, cx, |conn| async move {
            conn.open_bi().await
        })
        .map(|result| result.map(Bi::from).map_err(lost))
    }

    fn poll_open_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<Send, StreamErrorIncoming>> {
        poll_operation(&mut self.uni, &self.connection, cx, |conn| async move {
            conn.open_uni().await
        })
        .map(|result| result.map(Send::new).map_err(lost))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.connection.close(varint(code.value()), reason);
    }
}

fn poll_operation<T, F>(
    pending: &mut Operation<T>,
    conn: &quinn::Connection,
    cx: &mut Context<'_>,
    start: impl FnOnce(quinn::Connection) -> F,
) -> Poll<Result<T, quinn::ConnectionError>>
where
    F: Future<Output = Result<T, quinn::ConnectionError>> + std::marker::Send + Sync + 'static,
{
    let result = ready!(
        pending
            .get_or_insert_with(|| Box::pin(start(conn.clone())))
            .as_mut()
            .poll(cx)
    );
    *pending = None;
    Poll::Ready(result)
}

pub(crate) struct Send {
    stream: quinn::SendStream,
    pending: Option<WriteBuf<Bytes>>,
    stopped: Option<Stopped>,
}

impl Send {
    fn new(stream: quinn::SendStream) -> Self {
        Self {
            stream,
            pending: None,
            stopped: None,
        }
    }
}

impl quic::SendStream<Bytes> for Send {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(pending) = &mut self.pending {
            while pending.has_remaining() {
                ready!(send(&mut self.stream, cx, pending))?;
            }
        }
        self.pending = None;
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        if self.pending.is_some() {
            return Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "HTTP/3 write already pending".into(),
                ),
            });
        }
        self.pending = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        ready!(quic::SendStream::poll_ready(self, cx))?;
        Poll::Ready(self.stream.finish().map_err(unknown))
    }

    fn reset(&mut self, error_code: u64) {
        self.pending = None;
        let _ = self.stream.reset(varint(error_code));
    }

    fn send_id(&self) -> StreamId {
        stream_id(self.stream.id())
    }
}

impl quic::SendStreamUnframed<Bytes> for Send {
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut Context<'_>,
        data: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        ready!(quic::SendStream::poll_ready(self, cx))?;
        send(&mut self.stream, cx, data)
    }

    fn poll_stopped(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<u64>, StreamErrorIncoming>> {
        let future = self
            .stopped
            .get_or_insert_with(|| Box::pin(self.stream.stopped()));
        let result = ready!(future.as_mut().poll(cx));
        self.stopped = None;
        Poll::Ready(
            result
                .map(|reason| reason.map(quinn::VarInt::into_inner))
                .map_err(|err| match err {
                    quinn::StoppedError::ConnectionLost(err) => lost(err),
                    err => unknown(err),
                }),
        )
    }
}

fn send(
    stream: &mut quinn::SendStream,
    cx: &mut Context<'_>,
    data: &mut impl Buf,
) -> Poll<Result<usize, StreamErrorIncoming>> {
    if !data.has_remaining() {
        return Poll::Ready(Ok(0));
    }
    let written =
        ready!(Pin::new(stream).poll_write(cx, data.chunk())).map_err(|err| match err {
            quinn::WriteError::Stopped(code) => terminated(code),
            quinn::WriteError::ConnectionLost(err) => lost(err),
            err => unknown(err),
        })?;
    if written == 0 {
        return Poll::Ready(Err(unknown(std::io::Error::from(
            std::io::ErrorKind::WriteZero,
        ))));
    }
    data.advance(written);
    Poll::Ready(Ok(written))
}

pub(crate) struct Recv(quinn::RecvStream);

impl quic::RecvStream for Recv {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        Poll::Ready(
            ready!(pin!(self.0.read_chunk(16 * 1024, true)).poll(cx))
                .map(|chunk| chunk.map(|chunk| chunk.bytes))
                .map_err(|err| match err {
                    quinn::ReadError::Reset(code) => terminated(code),
                    quinn::ReadError::ConnectionLost(err) => lost(err),
                    err => unknown(err),
                }),
        )
    }

    fn stop_sending(&mut self, error_code: u64) {
        let _ = self.0.stop(varint(error_code));
    }

    fn recv_id(&self) -> StreamId {
        stream_id(self.0.id())
    }
}

pub(crate) struct Bi(Send, Recv);

impl From<RawBi> for Bi {
    fn from((send, recv): RawBi) -> Self {
        Self(Send::new(send), Recv(recv))
    }
}

impl quic::BidiStream<Bytes> for Bi {
    type SendStream = Send;
    type RecvStream = Recv;

    fn split(self) -> (Send, Recv) {
        (self.0, self.1)
    }
}

impl quic::RecvStream for Bi {
    type Buf = Bytes;
    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        self.1.poll_data(cx)
    }
    fn stop_sending(&mut self, error_code: u64) {
        self.1.stop_sending(error_code);
    }
    fn recv_id(&self) -> StreamId {
        self.1.recv_id()
    }
}

impl quic::SendStream<Bytes> for Bi {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.0.poll_ready(cx)
    }
    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        self.0.send_data(data)
    }
    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.0.poll_finish(cx)
    }
    fn reset(&mut self, error_code: u64) {
        self.0.reset(error_code);
    }
    fn send_id(&self) -> StreamId {
        self.0.send_id()
    }
}

fn stream_id(id: quinn::StreamId) -> StreamId {
    StreamId::try_from(u64::from(id)).expect("QUIC stream ID is a valid varint")
}

fn varint(code: u64) -> quinn::VarInt {
    quinn::VarInt::from_u64(code).expect("HTTP/3 error code is a valid varint")
}

fn connection_error(err: quinn::ConnectionError) -> ConnectionErrorIncoming {
    match err {
        quinn::ConnectionError::ApplicationClosed(close) => {
            ConnectionErrorIncoming::ApplicationClose {
                error_code: close.error_code.into_inner(),
            }
        }
        quinn::ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        err => ConnectionErrorIncoming::Undefined(Arc::new(err)),
    }
}

fn lost(err: quinn::ConnectionError) -> StreamErrorIncoming {
    StreamErrorIncoming::ConnectionErrorIncoming {
        connection_error: connection_error(err),
    }
}

fn terminated(code: quinn::VarInt) -> StreamErrorIncoming {
    StreamErrorIncoming::StreamTerminated {
        error_code: code.into_inner(),
    }
}

fn unknown(
    err: impl std::error::Error + std::marker::Send + Sync + 'static,
) -> StreamErrorIncoming {
    StreamErrorIncoming::Unknown(Box::new(err))
}
