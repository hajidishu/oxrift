use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use http::HeaderValue;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::Stream;

const RECORDS: u8 = 8;
const CHUNK: usize = 8 * 1024;

// Each symbol uses at least one byte in the HPACK Huffman code.
const HEADER_SYMBOLS: &[u8] = b"!#$&*+,;<>?@[]^~";

pub(super) fn header(response: bool) -> HeaderValue {
    let (min, max) = if response { (30, 62) } else { (16, 32) };
    let mut random = [0; 63];
    SystemRandom::new().fill(&mut random).expect("system RNG");
    let len = min + usize::from(random[max]) % (max - min + 1);
    for byte in &mut random[..len] {
        *byte = HEADER_SYMBOLS[usize::from(*byte) % HEADER_SYMBOLS.len()];
    }
    let mut value = HeaderValue::from_bytes(&random[..len]).expect("ASCII padding");
    value.set_sensitive(true);
    value
}

pub(super) fn wrap(stream: Stream, enabled: bool) -> Stream {
    if !enabled {
        return stream;
    }
    Box::new(Padded {
        stream,
        read: ReadState {
            header: [0; 3],
            header_len: 0,
            payload: 0,
            padding: 0,
            records: RECORDS,
        },
        output: Vec::new(),
        offset: 0,
        writes: RECORDS,
    })
}

struct Padded {
    stream: Stream,
    read: ReadState,
    output: Vec<u8>,
    offset: usize,
    writes: u8,
}

struct ReadState {
    header: [u8; 3],
    header_len: usize,
    payload: usize,
    padding: usize,
    records: u8,
}

impl AsyncRead for Padded {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let Self { stream, read, .. } = &mut *self;
        let mut stream = Pin::new(&mut **stream);
        while read.records != 0 {
            if read.header_len < 3 {
                let mut header = ReadBuf::new(&mut read.header[read.header_len..]);
                ready!(stream.as_mut().poll_read(cx, &mut header))?;
                if header.filled().is_empty() && read.header_len == 0 {
                    return Poll::Ready(Ok(()));
                }
                read.header_len += nonempty(header.filled().len())?;
                if read.header_len < 3 {
                    continue;
                }
                read.payload = u16::from_be_bytes([read.header[0], read.header[1]]) as usize;
                read.padding = read.header[2] as usize;
            }
            if read.payload > 0 {
                let len = read.payload.min(output.remaining());
                let mut chunk = ReadBuf::new(output.initialize_unfilled_to(len));
                ready!(stream.as_mut().poll_read(cx, &mut chunk))?;
                let len = nonempty(chunk.filled().len())?;
                output.advance(len);
                read.payload -= len;
                return Poll::Ready(Ok(()));
            }
            while read.padding > 0 {
                let mut padding = [0; 255];
                let mut chunk = ReadBuf::new(&mut padding[..read.padding]);
                ready!(stream.as_mut().poll_read(cx, &mut chunk))?;
                read.padding -= nonempty(chunk.filled().len())?;
            }
            read.records -= 1;
            read.header_len = 0;
        }
        stream.poll_read(cx, output)
    }
}

fn nonempty(len: usize) -> io::Result<usize> {
    if len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated Naive padding record",
        ));
    }
    Ok(len)
}

impl Padded {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.offset < self.output.len() {
            let n =
                ready!(Pin::new(&mut *self.stream).poll_write(cx, &self.output[self.offset..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.offset += n;
        }
        if self.writes == 0 {
            self.output = Vec::new();
        } else {
            self.output.clear();
        }
        self.offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Padded {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.drain(cx))?;
        if self.writes == 0 || input.is_empty() {
            return Pin::new(&mut *self.stream).poll_write(cx, input);
        }
        let len = input.len().min(CHUNK);
        let mut padding = [0];
        SystemRandom::new()
            .fill(&mut padding)
            .map_err(|_| io::Error::other("system RNG"))?;
        self.output.extend_from_slice(&(len as u16).to_be_bytes());
        self.output.push(padding[0]);
        self.output.extend_from_slice(&input[..len]);
        self.output.resize(3 + len + usize::from(padding[0]), 0);
        self.writes -= 1;
        if let Poll::Ready(result) = self.drain(cx) {
            result?;
        }
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut *self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut *self.stream).poll_shutdown(cx)
    }
}
