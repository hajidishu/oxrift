use super::{Server, lc};
use crate::security::switchable::{RecordSocket, Switchable, TlsIo};
use std::{
    future::poll_fn,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
};

struct Session {
    ssl: *mut lc::SSL,
    _server: Arc<Server>,
}
// One task at a time may enter an SSL object. SSL owns both memory BIOs.
unsafe impl Send for Session {}
impl Drop for Session {
    fn drop(&mut self) {
        unsafe { lc::SSL_free(self.ssl) }
    }
}

struct Stream<S> {
    session: Session,
    socket: S,
    offset: usize,
    closed: bool,
}
fn failure() -> io::Error {
    io::Error::other("ECH TLS operation failed")
}

impl Server {
    pub(crate) async fn accept(
        self: &Arc<Self>,
        socket: TcpStream,
        vision: bool,
    ) -> io::Result<crate::Stream> {
        if vision {
            Ok(Switchable::wrap(
                self.handshake(RecordSocket::new(socket)).await?,
            ))
        } else {
            Ok(Box::new(self.handshake(socket).await?))
        }
    }

    pub(crate) async fn accept_stream(
        self: &Arc<Self>,
        stream: crate::Stream,
    ) -> io::Result<crate::Stream> {
        Ok(Box::new(self.handshake(stream).await?))
    }

    async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
        self: &Arc<Self>,
        socket: S,
    ) -> io::Result<Stream<S>> {
        let session = unsafe {
            let ssl = lc::SSL_new(self.context);
            if ssl.is_null() {
                return Err(failure());
            }
            let session = Session {
                ssl,
                _server: self.clone(),
            };
            let read = lc::BIO_new(lc::BIO_s_mem());
            let write = lc::BIO_new(lc::BIO_s_mem());
            if read.is_null() || write.is_null() {
                lc::BIO_free(read);
                lc::BIO_free(write);
                return Err(failure());
            }
            lc::SSL_set_bio(ssl, read, write);
            lc::SSL_set_accept_state(ssl);
            session
        };
        let mut stream = Stream {
            session,
            socket,
            offset: 0,
            closed: false,
        };
        poll_fn(|cx| {
            loop {
                ready!(stream.drain(cx))?;
                let ssl = stream.session.ssl;
                let ret = unsafe { lc::SSL_do_handshake(ssl) };
                if ret == 1 {
                    return Poll::Ready(Ok(()));
                }
                if unsafe { lc::SSL_get_error(ssl, ret) } != lc::SSL_ERROR_WANT_READ {
                    return Poll::Ready(Err(failure()));
                }
                ready!(stream.drain(cx))?;
                ready!(stream.receive(cx))?;
            }
        })
        .await?;
        stream.flush().await?;
        Ok(stream)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Stream<S> {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            // Borrow only for this poll. SSL_read can append alerts between polls,
            // so retain the offset, never the pointer, across backpressure.
            let bio = unsafe { lc::SSL_get_wbio(self.session.ssl) };
            let mut data = std::ptr::null();
            let mut len = 0;
            if unsafe { lc::BIO_mem_contents(bio, &mut data, &mut len) } != 1 || len < self.offset {
                return Poll::Ready(Err(failure()));
            }
            if len == 0 {
                return Poll::Ready(Ok(()));
            }
            let pending = unsafe { std::slice::from_raw_parts(data, len) };
            let n = ready!(Pin::new(&mut self.socket).poll_write(cx, &pending[self.offset..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.offset += n;
            if self.offset == len {
                if unsafe { lc::BIO_reset(bio) } != 1 {
                    return Poll::Ready(Err(failure()));
                }
                self.offset = 0;
                return Poll::Ready(Ok(()));
            }
        }
    }

    fn receive(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut buf = [0; 16384];
        let mut input = ReadBuf::new(&mut buf);
        ready!(Pin::new(&mut self.socket).poll_read(cx, &mut input))?;
        let data = input.filled();
        if data.is_empty() {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        let len = data.len() as i32;
        if unsafe {
            lc::BIO_write(
                lc::SSL_get_rbio(self.session.ssl),
                data.as_ptr().cast(),
                len,
            )
        } != len
        {
            return Poll::Ready(Err(failure()));
        }
        Poll::Ready(Ok(()))
    }

    fn read_plain(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        unsafe {
            let ssl = self.session.ssl;
            let n = lc::SSL_read(ssl, buf.as_mut_ptr().cast(), buf.len().min(16384) as i32);
            if n > 0 {
                return Ok(n as usize);
            }
            match lc::SSL_get_error(ssl, n) {
                lc::SSL_ERROR_WANT_READ => Err(io::ErrorKind::WouldBlock.into()),
                lc::SSL_ERROR_ZERO_RETURN => Ok(0),
                _ => Err(failure()),
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Stream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match self.read_plain(out.initialize_unfilled_to(out.remaining().min(16384))) {
                Ok(n) => {
                    out.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    // A stalled upload must not block reads on the opposite half.
                    if let Poll::Ready(result) = self.drain(cx) {
                        result?
                    }
                    ready!(self.receive(cx))?;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Stream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.drain(cx))?;
        if self.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = unsafe {
            lc::SSL_write(
                self.session.ssl,
                data.as_ptr().cast(),
                data.len().min(16384) as i32,
            )
        };
        if n <= 0 {
            return Poll::Ready(Err(failure()));
        }
        if let Poll::Ready(result) = self.drain(cx) {
            result?
        }
        Poll::Ready(Ok(n as usize))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closed {
            self.closed = true;
            unsafe {
                lc::SSL_shutdown(self.session.ssl);
            }
        }
        ready!(self.drain(cx))?;
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

impl TlsIo for Stream<RecordSocket> {
    fn socket(&mut self) -> &mut RecordSocket {
        &mut self.socket
    }
    fn plaintext(&mut self, data: &mut [u8]) -> io::Result<usize> {
        self.read_plain(data)
    }
    fn tls13(&self) -> bool {
        unsafe { lc::SSL_version(self.session.ssl) == 0x0304 }
    }
}
