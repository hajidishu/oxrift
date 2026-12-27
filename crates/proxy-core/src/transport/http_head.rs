use bytes::{Bytes, BytesMut};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::ReadBuf;

pub(crate) const MAX_HEAD: usize = 12 * 1024;

#[derive(Default)]
pub(crate) struct Head {
    pub(crate) bytes: BytesMut,
    scan: usize,
}

impl Head {
    pub(crate) fn poll(
        &mut self,
        stream: &mut (impl tokio::io::AsyncRead + Unpin + ?Sized),
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<usize>> {
        let mut chunk = [0; 4096];
        loop {
            let available = (MAX_HEAD - self.bytes.len()).min(chunk.len());
            if available == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP headers are too large",
                )));
            }
            let mut read = ReadBuf::new(&mut chunk[..available]);
            ready!(Pin::new(&mut *stream).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete HTTP headers",
                )));
            }
            self.bytes.extend_from_slice(read.filled());
            if let Some(offset) = self.bytes[self.scan..]
                .windows(4)
                .position(|bytes| bytes == b"\r\n\r\n")
            {
                return Poll::Ready(Ok(self.scan + offset + 4));
            }
            self.scan = self.bytes.len().saturating_sub(3);
        }
    }

    pub(crate) fn remainder(&mut self, end: usize) -> Bytes {
        if end == self.bytes.len() {
            return Bytes::new();
        }
        Bytes::copy_from_slice(&self.bytes[end..])
    }
}
