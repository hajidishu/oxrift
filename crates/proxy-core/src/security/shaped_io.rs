use std::{
    future::poll_fn,
    io::{self, Read, Write},
    pin::Pin,
    task::{Context, Poll, ready},
};

use shaped_tls::ClientConnection;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::transport::ProxyIo;

pub(super) struct TlsStream<T> {
    socket: T,
    connection: ClientConnection,
    closing: bool,
}

impl<T: ProxyIo> TlsStream<T> {
    pub fn new(socket: T, mut connection: ClientConnection) -> Self {
        connection.set_buffer_limit(Some(32 * 1024));
        Self {
            socket,
            connection,
            closing: false,
        }
    }

    pub fn get_mut(&mut self) -> (&mut T, &mut ClientConnection) {
        (&mut self.socket, &mut self.connection)
    }

    pub fn connection(&self) -> &ClientConnection {
        &self.connection
    }

    pub async fn handshake(&mut self) -> io::Result<()> {
        poll_fn(|cx| {
            loop {
                ready!(self.flush_records(cx))?;
                if !self.connection.is_handshaking() {
                    return Poll::Ready(Ok(()));
                }
                if ready!(self.read_record(cx))? == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
            }
        })
        .await
    }

    fn read_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut socket = AsyncSocket {
            socket: &mut self.socket,
            cx,
        };
        match self.connection.read_tls(&mut socket) {
            Ok(amount) => {
                self.connection
                    .process_new_packets()
                    .map_err(io::Error::other)?;
                Poll::Ready(Ok(amount))
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    fn flush_records(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut socket = AsyncSocket {
            socket: &mut self.socket,
            cx,
        };
        while self.connection.wants_write() {
            match self.connection.write_tls(&mut socket) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
        Pin::new(&mut *socket.socket).poll_flush(socket.cx)
    }
}

impl<T: ProxyIo> AsyncRead for TlsStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match self.connection.reader().read(output.initialize_unfilled()) {
                Ok(amount) => {
                    output.advance(amount);
                    return Poll::Ready(Ok(()));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
            ready!(self.flush_records(cx))?;
            if ready!(self.read_record(cx))? == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
        }
    }
}

impl<T: ProxyIo> AsyncWrite for TlsStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.flush_records(cx))?;
        Poll::Ready(self.connection.writer().write(bytes))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flush_records(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closing {
            self.connection.send_close_notify();
            self.closing = true;
        }
        ready!(self.flush_records(cx))?;
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

struct AsyncSocket<'a, 'b, T> {
    socket: &'a mut T,
    cx: &'a mut Context<'b>,
}

impl<T: AsyncRead + Unpin> Read for AsyncSocket<'_, '_, T> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let mut buffer = ReadBuf::new(output);
        match Pin::new(&mut *self.socket).poll_read(self.cx, &mut buffer) {
            Poll::Ready(result) => Ok(result.map(|_| buffer.filled().len())?),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

impl<T: AsyncWrite + Unpin> Write for AsyncSocket<'_, '_, T> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        match Pin::new(&mut *self.socket).poll_write(self.cx, input) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match Pin::new(&mut *self.socket).poll_flush(self.cx) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}
