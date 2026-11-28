use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use quinn::RecvStream;
use tokio::io::{AsyncRead, ReadBuf};

pub(crate) struct ResponseReader {
    input: RecvStream,
    state: State,
    varint: u64,
    remaining: usize,
}

#[derive(Clone, Copy)]
enum State {
    Status,
    Length { padding: bool },
    Skip { padding: bool },
    Ready,
}

impl ResponseReader {
    pub fn new(input: RecvStream) -> Self {
        Self {
            input,
            state: State::Status,
            varint: 0,
            remaining: 0,
        }
    }
}

impl AsyncRead for ResponseReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // A peer can defer its response until the first bytes arrive in either direction.
        // Strip the response on the read half so the caller can send that payload first.
        let reader = self.as_mut().get_mut();
        loop {
            match reader.state {
                State::Status => {
                    if ready!(poll_byte(&mut reader.input, cx))? != 0 {
                        return Poll::Ready(Err(io::Error::other(
                            "Hysteria2 server refused the TCP connection",
                        )));
                    }
                    reader.state = State::Length { padding: false };
                }
                State::Length { padding } => {
                    if reader.remaining == 0 {
                        let first = ready!(poll_byte(&mut reader.input, cx))?;
                        reader.varint = u64::from(first & 0x3f);
                        reader.remaining = (1 << (first >> 6)) - 1;
                    }
                    while reader.remaining > 0 {
                        let byte = ready!(poll_byte(&mut reader.input, cx))?;
                        reader.varint = (reader.varint << 8) | u64::from(byte);
                        reader.remaining -= 1;
                    }
                    if reader.varint > 4096 {
                        return Poll::Ready(Err(io::Error::other(
                            "oversized Hysteria2 TCP response",
                        )));
                    }
                    reader.remaining = reader.varint as usize;
                    reader.state = State::Skip { padding };
                }
                State::Skip { padding } => {
                    while reader.remaining > 0 {
                        let mut scratch = [0; 128];
                        let length = reader.remaining.min(scratch.len());
                        let mut buffer = ReadBuf::new(&mut scratch[..length]);
                        ready!(Pin::new(&mut reader.input).poll_read(cx, &mut buffer))?;
                        if buffer.filled().is_empty() {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        reader.remaining -= buffer.filled().len();
                    }
                    reader.state = if padding {
                        State::Ready
                    } else {
                        State::Length { padding: true }
                    };
                }
                State::Ready => return Pin::new(&mut reader.input).poll_read(cx, output),
            }
        }
    }
}

fn poll_byte(input: &mut RecvStream, cx: &mut Context<'_>) -> Poll<io::Result<u8>> {
    let mut byte = [0];
    let mut buffer = ReadBuf::new(&mut byte);
    ready!(Pin::new(input).poll_read(cx, &mut buffer))?;
    if buffer.filled().is_empty() {
        Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
    } else {
        Poll::Ready(Ok(byte[0]))
    }
}
