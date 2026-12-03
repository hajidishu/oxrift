use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use anyhow::Result;
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, BufWriter, ReadBuf};

use crate::{Stream, transport::http2};

use super::h2_cancel::ResetPadding;

const CONNECTION_WINDOW: u32 = 15 * 1024 * 1024;
const STREAM_WINDOW: u32 = 6 * 1024 * 1024;
const HEADER_TABLE: u32 = 64 * 1024;
const HEADER_LIMIT: u32 = 256 * 1024;
const MIN_FRAME_LIMIT: usize = 16_384;
const FRAME_HEADER: usize = 9;
const PRIORITY_SIZE: usize = 5;
const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const END_STREAM: u8 = 1;
const MAX_PADDED_PAYLOAD: usize = 256;
const PADDED_OR_PRIORITY: u8 = 0x08 | 0x20;
const CONNECT_PRIORITY: [u8; PRIORITY_SIZE] = [0x80, 0, 0, 0, 0x92];

#[derive(Clone)]
pub(super) struct Session {
    pub sender: h2::client::SendRequest<Bytes>,
    resets: ResetPadding,
}

impl Session {
    pub fn tunnel(&self, input: h2::RecvStream, output: h2::SendStream<Bytes>) -> Stream {
        let resets = self.resets.clone();
        http2::cancellable_stream(input, output, move |writer| resets.cancel(writer))
    }
}

pub(super) async fn start(
    stream: Stream,
) -> Result<(
    Session,
    h2::client::Connection<impl AsyncRead + AsyncWrite + Unpin, Bytes>,
)> {
    let resets = ResetPadding::new();
    let (sender, driver) = h2::client::Builder::new()
        .header_table_size(HEADER_TABLE)
        .enable_push(false)
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .max_header_list_size(HEADER_LIMIT)
        .handshake::<_, Bytes>(ClientFrames::new(stream, resets.clone()))
        .await?;
    Ok((Session { sender, resets }, driver))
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
    resets: ResetPadding,
    padding: Option<PaddingFrame>,
}

struct PaddingFrame {
    length: usize,
    stream: u32,
    end: bool,
}

impl ClientFrames {
    fn new(stream: Stream, resets: ResetPadding) -> Self {
        Self {
            stream: BufWriter::with_capacity(32 * 1024, stream),
            preface: b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".len(),
            buffered: [0; FRAME_HEADER + PRIORITY_SIZE],
            header_len: 0,
            sent: 0,
            pending: 0,
            payload: 0,
            last_request: 0,
            resets,
            padding: None,
        }
    }

    fn prepare_header(&mut self) {
        let bytes = &mut self.buffered;
        self.payload = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]) as usize;
        self.pending = FRAME_HEADER;
        self.header_len = 0;

        let id = u32::from_be_bytes([bytes[5] & 0x7f, bytes[6], bytes[7], bytes[8]]);
        match bytes[3] {
            RST_STREAM => {
                self.resets.remove(id);
                return;
            }
            DATA if (1..=MAX_PADDED_PAYLOAD).contains(&self.payload) && self.resets.marked(id) => {
                self.padding = Some(PaddingFrame {
                    length: self.payload,
                    stream: id,
                    end: bytes[4] & END_STREAM != 0,
                });
                bytes[4] |= 0x08;
                return;
            }
            HEADERS => {}
            _ => return,
        }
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
            let written = if let Some(frame) = &self.padding {
                let mut padded = [0; MAX_PADDED_PAYLOAD];
                padded[0] = (frame.length - 1) as u8;
                let offset = frame.length - self.payload;
                ready!(Pin::new(&mut self.stream).poll_write(cx, &padded[offset..offset + len]))?
            } else {
                ready!(Pin::new(&mut self.stream).poll_write(cx, &input[..len]))?
            };
            self.payload -= written;
            if self.payload == 0
                && let Some(frame) = self.padding.take()
                && frame.end
            {
                self.resets.end_sent(frame.stream);
            }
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
