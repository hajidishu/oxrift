use super::{http, tls};
use crate::{Stream, transport::http_head::Head};
use bytes::{Buf, Bytes};
use std::{
    io::{self, IoSlice},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(super) enum Reader {
    Http(Head),
    TlsResponse(Box<[u8; tls::RESPONSE]>, usize),
    Records,
    Plain,
}

pub(super) enum FirstWrite {
    HttpRequest(Arc<str>),
    HttpResponse(Bytes),
    TlsRequest(Arc<str>),
    TlsResponse([u8; 32]),
}

pub(super) struct ObfsStream {
    inner: Stream,
    reader: Reader,
    prefix: Bytes,
    initial: Option<Vec<u8>>,
    header: [u8; 5],
    filled: usize,
    remaining: usize,
    first: Option<FirstWrite>,
    pending: Bytes,
}

impl ObfsStream {
    pub(super) fn wrap(
        inner: Stream,
        reader: Reader,
        first: FirstWrite,
        prefix: Bytes,
        aead2022: bool,
    ) -> Stream {
        Box::new(Self {
            inner,
            reader,
            prefix,
            initial: aead2022.then(Vec::new),
            header: [0; 5],
            filled: 0,
            remaining: 0,
            first: Some(first),
            pending: Bytes::new(),
        })
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending.is_empty() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pending.advance(n);
        }
        self.pending = Bytes::new();
        Poll::Ready(Ok(()))
    }
}

fn read_header(
    inner: &mut Stream,
    cx: &mut Context<'_>,
    header: &mut [u8],
    filled: &mut usize,
) -> Poll<io::Result<bool>> {
    while *filled < header.len() {
        let mut dest = ReadBuf::new(&mut header[*filled..]);
        ready!(Pin::new(&mut *inner).poll_read(cx, &mut dest))?;
        if dest.filled().is_empty() {
            if *filled == 0 {
                return Poll::Ready(Ok(false));
            }
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        *filled += dest.filled().len();
    }
    Poll::Ready(Ok(true))
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid simple-obfs TLS record")
}

impl AsyncRead for ObfsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // shadowsocks-rust requests the exact AEAD-2022 header in one read.
        // A split HTTP head or TLS record must not expose a partial header.
        if let Some(mut initial) = s.initial.take() {
            // At most two 32-byte salts plus the 27-byte authenticated header.
            let mut bytes = [0; 91];
            let size = dst.remaining();
            if size > bytes.len() || initial.len() > size {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unexpected SS2022 header size",
                )));
            }
            bytes[..initial.len()].copy_from_slice(&initial);
            let mut header = ReadBuf::new(&mut bytes[..size]);
            header.advance(initial.len());
            while header.remaining() > 0 {
                let before = header.filled().len();
                match s.read_payload(cx, &mut header) {
                    Poll::Pending => {
                        initial.extend_from_slice(&header.filled()[initial.len()..]);
                        s.initial = Some(initial);
                        return Poll::Pending;
                    }
                    Poll::Ready(result) => result?,
                }
                if header.filled().len() == before {
                    if before == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
            }
            dst.put_slice(header.filled());
            return Poll::Ready(Ok(()));
        }
        s.read_payload(cx, dst)
    }
}

impl ObfsStream {
    fn read_payload(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self;
        match &mut s.reader {
            Reader::Http(head) => {
                s.prefix = ready!(http::response(head, &mut s.inner, cx))?;
                s.reader = Reader::Plain;
            }
            Reader::TlsResponse(buf, used) => {
                if !ready!(read_header(&mut s.inner, cx, &mut buf[..], used))? {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                if buf[0] != 22 || buf[5] != 2 || buf[96] != 20 || buf[102] != 22 {
                    return Poll::Ready(Err(invalid()));
                }
                s.remaining = u16::from_be_bytes([buf[105], buf[106]]) as usize;
                if s.remaining > tls::LIMIT {
                    return Poll::Ready(Err(invalid()));
                }
                s.reader = Reader::Records;
            }
            _ => {}
        }
        if !s.prefix.is_empty() {
            let n = s.prefix.len().min(dst.remaining());
            dst.put_slice(&s.prefix[..n]);
            s.prefix.advance(n);
            if s.prefix.is_empty() {
                s.prefix = Bytes::new();
            }
            return Poll::Ready(Ok(()));
        }
        if matches!(s.reader, Reader::Plain) {
            return Pin::new(&mut s.inner).poll_read(cx, dst);
        }
        if s.remaining == 0 {
            if !ready!(read_header(&mut s.inner, cx, &mut s.header, &mut s.filled))? {
                return Poll::Ready(Ok(()));
            }
            s.filled = 0;
            s.remaining = u16::from_be_bytes([s.header[3], s.header[4]]) as usize;
            if s.header[..3] != [23, 3, 3] || !(1..=tls::LIMIT).contains(&s.remaining) {
                return Poll::Ready(Err(invalid()));
            }
        }
        let n = s.remaining.min(dst.remaining());
        let mut chunk = ReadBuf::new(dst.initialize_unfilled_to(n));
        ready!(Pin::new(&mut s.inner).poll_read(cx, &mut chunk))?;
        let read = chunk.filled().len();
        if read == 0 {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        dst.advance(read);
        s.remaining -= read;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ObfsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        ready!(s.drain(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = data.len().min(tls::LIMIT);
        let header;
        let record;
        let (prefix, payload): (&[u8], &[u8]) = match &s.first {
            Some(FirstWrite::HttpRequest(host)) => {
                header = http::request(host, n)?;
                (&header, &data[..n])
            }
            Some(FirstWrite::HttpResponse(bytes)) => (bytes, &data[..n]),
            Some(FirstWrite::TlsRequest(host)) => {
                header = tls::request(host, &data[..n])?;
                (&header, &[])
            }
            Some(FirstWrite::TlsResponse(session)) => {
                header = tls::response(session, n)?;
                (&header, &data[..n])
            }
            None if matches!(s.reader, Reader::Http(_) | Reader::Plain) => {
                return Pin::new(&mut s.inner).poll_write(cx, data);
            }
            None => {
                let [hi, lo] = (n as u16).to_be_bytes();
                record = [23, 3, 3, hi, lo];
                (&record, &data[..n])
            }
        };
        // One vectored write on the fast path. Own only the unaccepted suffix
        // on backpressure, so callers may immediately reuse their data.
        let parts = [IoSlice::new(prefix), IoSlice::new(payload)];
        let written = ready!(Pin::new(&mut s.inner).poll_write_vectored(cx, &parts))?;
        if written == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        if written < prefix.len() {
            s.pending = [&prefix[written..], payload].concat().into();
        } else if written < prefix.len() + payload.len() {
            s.pending = Bytes::copy_from_slice(&payload[written - prefix.len()..]);
        }
        s.first = None;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
