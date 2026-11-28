use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::Stream;

use super::{
    chunks::{Chunks, MAX_DATA},
    crypto::{TAG, invalid},
    header::{self, CHUNK, Header, Keys},
};

pub(super) struct Body {
    stream: Stream,
    reader: Chunks,
    writer: Chunks,
    response: Option<Response>,
    raw: bool,
    datagrams: bool,
    read: Input,
    length: [u8; 2 + TAG],
    length_read: usize,
    size: Option<(usize, usize)>,
    clear_size: usize,
    clear_offset: usize,
    eof: bool,
    write: Vec<u8>,
    write_offset: usize,
    packet: Vec<u8>,
    finished: bool,
}

#[derive(Default)]
struct Input {
    bytes: Vec<u8>,
    position: usize,
}

struct Response {
    auth: u8,
    keys: Keys,
    body_size: Option<usize>,
    input: Input,
}

impl Input {
    fn fill(
        &mut self,
        stream: &mut Stream,
        cx: &mut Context<'_>,
        length: usize,
        offset: usize,
    ) -> Poll<io::Result<bool>> {
        self.bytes.resize(length + offset, 0);
        read_exact(stream, cx, &mut self.bytes[offset..], &mut self.position)
    }

    fn clear(&mut self) {
        self.bytes.clear();
        self.position = 0;
    }
}

fn read_exact(
    stream: &mut Stream,
    cx: &mut Context<'_>,
    buffer: &mut [u8],
    position: &mut usize,
) -> Poll<io::Result<bool>> {
    while *position < buffer.len() {
        let mut output = ReadBuf::new(&mut buffer[*position..]);
        ready!(Pin::new(&mut **stream).poll_read(cx, &mut output))?;
        if output.filled().is_empty() {
            return Poll::Ready(if *position == 0 {
                Ok(false)
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            });
        }
        *position += output.filled().len();
    }
    Poll::Ready(Ok(true))
}

impl Response {
    fn poll(&mut self, stream: &mut Stream, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.body_size.is_none() {
            if !ready!(self.input.fill(stream, cx, 2 + TAG, 0))? {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            let bytes = &mut self.input.bytes;
            header::read_response_part(self.keys, bytes, true)?;
            let size = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
            if !(4..=259).contains(&size) {
                return Poll::Ready(Err(invalid("invalid VMess response header length")));
            }
            self.body_size = Some(size);
            self.input.clear();
        }
        let size = self.body_size.expect("VMess response length");
        if !ready!(self.input.fill(stream, cx, size + TAG, 0))? {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        header::read_response_part(self.keys, &mut self.input.bytes, false)?;
        if self.input.bytes[0] != self.auth {
            return Poll::Ready(Err(invalid("invalid VMess response authentication")));
        }
        Poll::Ready(Ok(()))
    }
}

impl Body {
    pub fn wrap(stream: Stream, header: &Header, client: bool) -> Stream {
        let response_keys = header.keys.response();
        let (read, write) = if client {
            (response_keys, header.keys)
        } else {
            (header.keys, response_keys)
        };
        Box::new(Self {
            stream,
            reader: Chunks::new(header, read),
            writer: Chunks::new(header, write),
            response: client.then(|| Response {
                auth: header.response,
                keys: response_keys,
                body_size: None,
                input: Input::default(),
            }),
            raw: header.options & CHUNK == 0,
            datagrams: header.udp,
            read: Input::default(),
            length: [0; 2 + TAG],
            length_read: 0,
            size: None,
            clear_size: 0,
            clear_offset: 0,
            eof: false,
            write: Vec::new(),
            write_offset: 0,
            packet: Vec::new(),
            finished: false,
        })
    }

    fn next_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.size.is_none() {
            let count = self.reader.header_size();
            if !ready!(read_exact(
                &mut self.stream,
                cx,
                &mut self.length[..count],
                &mut self.length_read
            ))? {
                self.eof = true;
                return Poll::Ready(Ok(()));
            }
            self.size = Some(self.reader.read_size(&mut self.length[..count])?);
        }
        let (length, padding) = self.size.expect("VMess chunk length");
        // Present datagrams through the same length-prefixed stream API as VLESS UDP.
        let offset = if self.datagrams { 2 } else { 0 };
        if !ready!(self.read.fill(&mut self.stream, cx, length, offset))? {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        let size = self
            .reader
            .read_payload(&mut self.read.bytes[offset..], padding)?;
        if size == 0 {
            self.eof = true;
            return Poll::Ready(Ok(()));
        }
        if self.datagrams {
            self.read.bytes[..2].copy_from_slice(&(size as u16).to_be_bytes());
        }
        self.clear_size = size + offset;
        self.clear_offset = 0;
        Poll::Ready(Ok(()))
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_offset < self.write.len() {
            let size = ready!(
                Pin::new(&mut *self.stream).poll_write(cx, &self.write[self.write_offset..])
            )?;
            if size == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.write_offset += size;
        }
        self.write.clear();
        self.write_offset = 0;
        Poll::Ready(Ok(()))
    }

    fn queue_packet(&mut self, mut input: &[u8]) -> io::Result<usize> {
        let before = input.len();
        if self.packet.len() < 2 {
            let size = (2 - self.packet.len()).min(input.len());
            self.packet.extend_from_slice(&input[..size]);
            input = &input[size..];
        }
        if self.packet.len() < 2 {
            return Ok(before);
        }
        let size = usize::from(u16::from_be_bytes([self.packet[0], self.packet[1]]));
        if !(1..=MAX_DATA).contains(&size) {
            return Err(invalid(
                "VMess datagram length is outside the supported range",
            ));
        }
        let count = (2 + size - self.packet.len()).min(input.len());
        self.packet.extend_from_slice(&input[..count]);
        if self.packet.len() == 2 + size {
            self.writer.write(&mut self.write, &self.packet[2..])?;
            self.packet.clear();
        }
        Ok(before - input.len() + count)
    }
}

impl AsyncRead for Body {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        if let Some(response) = &mut this.response {
            ready!(response.poll(&mut this.stream, cx))?;
            this.response = None;
        }
        if this.raw {
            return Pin::new(&mut *this.stream).poll_read(cx, output);
        }
        if !this.eof && this.clear_size == 0 {
            ready!(this.next_chunk(cx))?;
        }
        if this.eof {
            return Poll::Ready(Ok(()));
        }
        let count = output.remaining().min(this.clear_size - this.clear_offset);
        output.put_slice(&this.read.bytes[this.clear_offset..this.clear_offset + count]);
        this.clear_offset += count;
        if this.clear_offset == this.clear_size {
            this.read.clear();
            this.length_read = 0;
            this.size = None;
            this.clear_size = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Body {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.finished {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if this.raw {
            return Pin::new(&mut *this.stream).poll_write(cx, input);
        }
        ready!(this.drain(cx))?;
        if this.datagrams {
            return Poll::Ready(this.queue_packet(input));
        }
        let size = input.len().min(MAX_DATA);
        this.writer.write(&mut this.write, &input[..size])?;
        Poll::Ready(Ok(size))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut *self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.drain(cx))?;
        if !this.raw && !this.finished {
            this.writer.write(&mut this.write, &[])?;
            this.finished = true;
            ready!(this.drain(cx))?;
        }
        Pin::new(&mut *this.stream).poll_shutdown(cx)
    }
}
