use std::{
    any::Any,
    io::{self, Read},
    pin::Pin,
    task::{Context, Poll, ready},
};

use anyhow::{Result, ensure};
use bytes::{Buf, Bytes};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

use super::shaped_io;
use crate::{Stream, transport::ProxyIo};

const HEADER_LEN: usize = 5;
const MAX_RECORD: usize = (1 << 14) + 2048;

pub(crate) struct RecordSocket {
    socket: TcpStream,
    prefix: Bytes,
    header: [u8; HEADER_LEN],
    collected: usize,
    emitted: usize,
    remaining: usize,
}

impl RecordSocket {
    pub fn new(socket: TcpStream) -> Self {
        Self::with_prefix(socket, Vec::new())
    }

    pub fn with_prefix(socket: TcpStream, prefix: Vec<u8>) -> Self {
        Self {
            socket,
            prefix: prefix.into(),
            header: [0; HEADER_LEN],
            collected: 0,
            emitted: 0,
            remaining: 0,
        }
    }

    fn at_boundary(&self) -> bool {
        self.collected == 0 && self.remaining == 0 && self.prefix.is_empty()
    }

    fn poll_wire(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let count = output.remaining().min(self.prefix.len());
            output.put_slice(&self.prefix[..count]);
            self.prefix.advance(count);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.socket).poll_read(cx, output)
    }
}

impl AsyncRead for RecordSocket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let start = output.filled().len();
        if this.emitted < HEADER_LEN {
            while this.collected < HEADER_LEN {
                let mut scratch = [0; HEADER_LEN];
                let mut header = ReadBuf::new(&mut scratch[..HEADER_LEN - this.collected]);
                ready!(this.poll_wire(cx, &mut header))?;
                let count = header.filled().len();
                if count == 0 {
                    return if this.collected == 0 {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
                    };
                }
                this.header[this.collected..this.collected + count]
                    .copy_from_slice(header.filled());
                this.collected += count;
            }
            if this.emitted == 0 {
                this.remaining = usize::from(u16::from_be_bytes([this.header[3], this.header[4]]));
                if this.remaining > MAX_RECORD {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "oversized TLS record",
                    )));
                }
            }
            let count = output.remaining().min(HEADER_LEN - this.emitted);
            output.put_slice(&this.header[this.emitted..this.emitted + count]);
            this.emitted += count;
        }
        // Return at a record boundary. Reading the next record here could pull
        // Vision's first raw bytes into the outer TLS parser.
        if this.emitted == HEADER_LEN && this.remaining != 0 && output.remaining() != 0 {
            let sent_header = output.filled().len() != start;
            let count = this.remaining.min(output.remaining());
            let mut body = ReadBuf::new(output.initialize_unfilled_to(count));
            match this.poll_wire(cx, &mut body) {
                Poll::Pending if sent_header => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => result?,
            }
            let count = body.filled().len();
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            output.advance(count);
            this.remaining -= count;
        }
        if this.emitted == HEADER_LEN && this.remaining == 0 {
            this.collected = 0;
            this.emitted = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for RecordSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

pub(crate) trait TlsIo: ProxyIo {
    fn socket(&mut self) -> &mut RecordSocket;
    fn plaintext(&mut self, data: &mut [u8]) -> io::Result<usize>;
    fn tls13(&self) -> bool;
}

macro_rules! native_tls {
    ($role:ident) => {
        impl TlsIo for tokio_rustls::$role::TlsStream<RecordSocket> {
            fn socket(&mut self) -> &mut RecordSocket {
                self.get_mut().0
            }

            fn plaintext(&mut self, data: &mut [u8]) -> io::Result<usize> {
                self.get_mut().1.reader().read(data)
            }

            fn tls13(&self) -> bool {
                self.get_ref().1.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3)
            }
        }
    };
}

native_tls!(client);
native_tls!(server);

impl TlsIo for shaped_io::TlsStream<RecordSocket> {
    fn socket(&mut self) -> &mut RecordSocket {
        self.get_mut().0
    }

    fn plaintext(&mut self, data: &mut [u8]) -> io::Result<usize> {
        self.get_mut().1.reader().read(data)
    }

    fn tls13(&self) -> bool {
        self.connection().protocol_version() == Some(shaped_tls::ProtocolVersion::TLSv1_3)
    }
}

pub(crate) struct Switchable {
    tls: Box<dyn TlsIo>,
    read_direct: bool,
}

pub(crate) trait DirectIo: ProxyIo {
    fn poll_raw_read(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>>;
    fn poll_raw_write(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>>;
    fn poll_raw_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    fn poll_raw_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    fn at_record_boundary(&mut self) -> bool;

    #[cfg(target_os = "linux")]
    fn splice_socket(&mut self, _reading: bool) -> Option<&mut TcpStream> {
        None
    }
}

impl Switchable {
    pub fn wrap(tls: impl TlsIo) -> Stream {
        Box::new(Self {
            tls: Box::new(tls),
            read_direct: false,
        })
    }

    pub fn take(stream: Stream) -> Result<Box<Self>> {
        let stream = (stream as Box<dyn Any>)
            .downcast::<Self>()
            .map_err(|_| anyhow::anyhow!("Vision requires a switchable TLS or REALITY stream"))?;
        ensure!(stream.tls.tls13(), "Vision requires outer TLS 1.3");
        Ok(stream)
    }
}

impl DirectIo for Switchable {
    fn poll_raw_read(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_direct {
            match self.tls.plaintext(output.initialize_unfilled()) {
                Ok(count) if count != 0 => {
                    output.advance(count);
                    return Poll::Ready(Ok(()));
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
            if !self.tls.socket().at_boundary() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Vision cutover within an outer TLS record",
                )));
            }
            self.read_direct = true;
        }
        self.tls.socket().poll_wire(cx, output)
    }

    fn at_record_boundary(&mut self) -> bool {
        self.tls.socket().at_boundary()
    }

    #[cfg(target_os = "linux")]
    fn splice_socket(&mut self, reading: bool) -> Option<&mut TcpStream> {
        if reading && !self.read_direct {
            return None;
        }
        Some(&mut self.tls.socket().socket)
    }

    fn poll_raw_write(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(self.tls.socket()).poll_write(cx, data)
    }

    fn poll_raw_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.tls.socket()).poll_flush(cx)
    }

    fn poll_raw_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.tls.socket()).poll_shutdown(cx)
    }
}

impl AsyncRead for Switchable {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.tls).poll_read(cx, output)
    }
}

impl AsyncWrite for Switchable {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.tls).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.tls).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.tls).poll_shutdown(cx)
    }
}
