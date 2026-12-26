//! shadowsocks-rust expects the authenticated AEAD-2022 header in one read.
//! Coalesce it above *all* framing layers, including an optional inner TLS.
use crate::Stream;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(super) fn wrap(inner: Stream) -> Stream {
    Box::new(Initial {
        inner,
        prefix: Some(Vec::new()),
    })
}

struct Initial {
    inner: Stream,
    prefix: Option<Vec<u8>>,
}

impl AsyncRead for Initial {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        let Some(prefix) = &mut s.prefix else {
            return Pin::new(&mut s.inner).poll_read(cx, dst);
        };
        let size = dst.remaining();
        if size == 0 {
            return Poll::Ready(Ok(()));
        }
        // Two 32-byte salts and the 27-byte authenticated header at most.
        let mut bytes = [0; 91];
        if size > bytes.len() || prefix.len() > size {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        }
        bytes[..prefix.len()].copy_from_slice(prefix);
        let mut header = ReadBuf::new(&mut bytes[..size]);
        header.advance(prefix.len());
        while header.remaining() > 0 {
            let before = header.filled().len();
            match Pin::new(&mut s.inner).poll_read(cx, &mut header) {
                Poll::Pending => {
                    prefix.extend_from_slice(&header.filled()[prefix.len()..]);
                    return Poll::Pending;
                }
                Poll::Ready(result) => result?,
            }
            if header.filled().len() == before {
                return if before == 0 {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
                };
            }
        }
        dst.put_slice(header.filled());
        s.prefix = None;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Initial {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
