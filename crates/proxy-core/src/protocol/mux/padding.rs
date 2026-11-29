use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use crate::Stream;

const COVERED_WRITES: u8 = 16;
const MAX_BLOCK: usize = 16 * 1024;

pub(super) fn length() -> io::Result<u16> {
    let mut bytes = [0; 2];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("sing-mux padding RNG"))?;
    Ok(256 + (u16::from_ne_bytes(bytes) & 511))
}

pub(super) async fn discard(stream: &mut Stream, size: u16) -> io::Result<()> {
    let mut remaining = usize::from(size);
    let mut scratch = [0; 1024];
    while remaining > 0 {
        let take = remaining.min(scratch.len());
        stream.read_exact(&mut scratch[..take]).await?;
        remaining -= take;
    }
    Ok(())
}

pub(super) struct Padding {
    stream: Stream,
    read_blocks: u8,
    write_blocks: u8,
    header: [u8; 4],
    header_used: usize,
    body: usize,
    skip: usize,
    pending: Vec<u8>,
    written: usize,
}

impl Padding {
    pub(super) fn new(stream: Stream) -> Self {
        Self {
            stream,
            read_blocks: 0,
            write_blocks: 0,
            header: [0; 4],
            header_used: 0,
            body: 0,
            skip: 0,
            pending: Vec::new(),
            written: 0,
        }
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.pending.len() {
            let size =
                ready!(Pin::new(&mut self.stream).poll_write(cx, &self.pending[self.written..]))?;
            if size == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += size;
        }
        self.pending.clear();
        self.written = 0;
        if self.write_blocks == COVERED_WRITES {
            self.pending = Vec::new();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Padding {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        loop {
            if this.body > 0 {
                let size = this.body.min(output.remaining());
                let n = ready!(fill(
                    &mut this.stream,
                    cx,
                    output.initialize_unfilled_to(size)
                ))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                output.advance(n);
                this.body -= n;
                return Poll::Ready(Ok(()));
            }
            if this.skip > 0 {
                let mut scratch = [0; 1024];
                let size = this.skip.min(scratch.len());
                let n = ready!(fill(&mut this.stream, cx, &mut scratch[..size]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                this.skip -= n;
                continue;
            }
            if this.read_blocks == COVERED_WRITES {
                return Pin::new(&mut this.stream).poll_read(cx, output);
            }
            let n = ready!(fill(
                &mut this.stream,
                cx,
                &mut this.header[this.header_used..]
            ))?;
            if n == 0 {
                return if this.header_used == 0 {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
                };
            }
            this.header_used += n;
            if this.header_used == 4 {
                let [a, b, c, d] = this.header;
                this.body = usize::from(u16::from_be_bytes([a, b]));
                this.skip = usize::from(u16::from_be_bytes([c, d]));
                this.read_blocks += 1;
                this.header_used = 0;
            }
        }
    }
}

fn fill(stream: &mut Stream, cx: &mut Context<'_>, bytes: &mut [u8]) -> Poll<io::Result<usize>> {
    let mut output = ReadBuf::new(bytes);
    ready!(Pin::new(stream).poll_read(cx, &mut output))?;
    Poll::Ready(Ok(output.filled().len()))
}

impl AsyncWrite for Padding {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.drain(cx))?;
        if self.write_blocks == COVERED_WRITES {
            return Pin::new(&mut self.stream).poll_write(cx, input);
        }
        let size = input.len().min(MAX_BLOCK);
        let padding = length()?;
        self.pending.extend((size as u16).to_be_bytes());
        self.pending.extend(padding.to_be_bytes());
        self.pending.extend(&input[..size]);
        self.pending.resize(4 + size + usize::from(padding), 0);
        self.write_blocks += 1;
        if let Poll::Ready(result) = self.drain(cx) {
            result?;
        }
        Poll::Ready(Ok(size))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
