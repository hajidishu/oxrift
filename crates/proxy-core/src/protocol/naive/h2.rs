use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use anyhow::Result;
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, BufWriter, ReadBuf};

use crate::Stream;

const CONNECTION_WINDOW: u32 = 15 * 1024 * 1024;
const STREAM_WINDOW: u32 = 6 * 1024 * 1024;
const HEADER_TABLE: u32 = 64 * 1024;
const HEADER_LIMIT: u32 = 256 * 1024;
const MIN_FRAME_LIMIT: usize = 16_384;
const FRAME_HEADER: usize = 9;
const PRIORITY_SIZE: usize = 5;
const HEADERS: u8 = 1;
const PADDED_OR_PRIORITY: u8 = 0x08 | 0x20;
const CONNECT_PRIORITY: [u8; PRIORITY_SIZE] = [0x80, 0, 0, 0, 0x92];

pub(super) async fn start(
    stream: Stream,
) -> Result<(
    h2::client::SendRequest<Bytes>,
    h2::client::Connection<impl AsyncRead + AsyncWrite + Unpin, Bytes>,
)> {
    Ok(h2::client::Builder::new()
        .header_table_size(HEADER_TABLE)
        .enable_push(false)
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .max_header_list_size(HEADER_LIMIT)
        .handshake::<_, Bytes>(ClientFrames::new(stream))
        .await?)
}

// h2 encodes HPACK and manages flow control. Attach the request priority at the
// frame boundary, streaming the unmodified payload directly to TLS.
struct ClientFrames {
    stream: BufWriter<Stream>,
    preface: usize,
    buffered: [u8; FRAME_HEADER + PRIORITY_SIZE],
    header_len: usize,
    sent: usize,
    pending: usize,
    payload: usize,
    last_request: u32,
}

impl ClientFrames {
    fn new(stream: Stream) -> Self {
        Self {
            stream: BufWriter::with_capacity(32 * 1024, stream),
            preface: b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".len(),
            buffered: [0; FRAME_HEADER + PRIORITY_SIZE],
            header_len: 0,
            sent: 0,
            pending: 0,
            payload: 0,
            last_request: 0,
        }
    }

    fn prepare_header(&mut self) {
        let bytes = &mut self.buffered;
        self.payload = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]) as usize;
        self.pending = FRAME_HEADER;
        self.header_len = 0;

        if bytes[3] != HEADERS {
            return;
        }
        let id = u32::from_be_bytes([bytes[5] & 0x7f, bytes[6], bytes[7], bytes[8]]);
        if id <= self.last_request {
            return;
        }
        self.last_request = id;
        if bytes[4] & PADDED_OR_PRIORITY != 0 || self.payload + PRIORITY_SIZE > MIN_FRAME_LIMIT {
            return;
        }

        let size = (self.payload + PRIORITY_SIZE) as u32;
        bytes[..3].copy_from_slice(&size.to_be_bytes()[1..]);
        bytes[4] |= 0x20;
        bytes[FRAME_HEADER..].copy_from_slice(&CONNECT_PRIORITY);
        self.pending += PRIORITY_SIZE;
    }

    fn flush_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.pending {
            let written = ready!(
                Pin::new(&mut self.stream).poll_write(cx, &self.buffered[self.sent..self.pending])
            )?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += written;
        }
        self.sent = 0;
        self.pending = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for ClientFrames {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, output)
    }
}

impl AsyncWrite for ClientFrames {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.flush_header(cx))?;
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.preface != 0 {
            let len = input.len().min(self.preface);
            let written = ready!(Pin::new(&mut self.stream).poll_write(cx, &input[..len]))?;
            self.preface -= written;
            return Poll::Ready(Ok(written));
        }
        if self.payload != 0 {
            let len = input.len().min(self.payload);
            let written = ready!(Pin::new(&mut self.stream).poll_write(cx, &input[..len]))?;
            self.payload -= written;
            return Poll::Ready(Ok(written));
        }

        let start = self.header_len;
        let len = input.len().min(FRAME_HEADER - start);
        self.buffered[start..start + len].copy_from_slice(&input[..len]);
        self.header_len += len;
        if self.header_len == FRAME_HEADER {
            self.prepare_header();
        }
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.flush_header(cx))?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.flush_header(cx))?;
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
