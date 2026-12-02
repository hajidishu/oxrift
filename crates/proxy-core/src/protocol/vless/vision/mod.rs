mod probe;

use std::{
    any::Any,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use anyhow::Result;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use uuid::Uuid;

use super::{ResponseHeader, encryption::Records};
use crate::{
    Stream,
    security::switchable::{DirectIo, Switchable},
};

const MAX_BLOCK: usize = 8192;
const BLOCK_HEADER: usize = 5;
const INITIAL_HEADER: usize = 16 + BLOCK_HEADER;
const MAX_PADDED_FRAMES: u8 = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Signal {
    Continue = 0,
    End = 1,
    Direct = 2,
}

struct PaddingReader {
    header: [u8; INITIAL_HEADER],
    header_len: usize,
    first: bool,
    content: usize,
    padding: usize,
    signal: Signal,
}

impl Default for PaddingReader {
    fn default() -> Self {
        Self {
            header: [0; INITIAL_HEADER],
            header_len: 0,
            first: true,
            content: 0,
            padding: 0,
            signal: Signal::Continue,
        }
    }
}

enum ReadMode {
    Padding(PaddingReader),
    Wrapped,
    Direct,
}

struct PaddingWriter {
    frame: Vec<u8>,
    offset: usize,
    sent: u8,
}

impl PaddingWriter {
    fn drain(&mut self, stream: &mut dyn DirectIo, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.offset < self.frame.len() {
            let count = ready!(Pin::new(&mut *stream).poll_write(cx, &self.frame[self.offset..]))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.offset += count;
        }
        self.frame.clear();
        self.offset = 0;
        Poll::Ready(Ok(()))
    }
}

enum WriteMode {
    Padding,
    Finish(Signal),
    Wrapped,
    Direct,
}

struct Vision {
    stream: Box<dyn DirectIo>,
    uuid: Uuid,
    response: Option<ResponseHeader>,
    reading: ReadMode,
    writing: WriteMode,
    padded: PaddingWriter,
    read_probe: probe::Records,
    write_probe: probe::Records,
    handshake: probe::Handshake,
    client: bool,
    tcp: bool,
}

pub fn wrap(stream: Stream, uuid: Uuid, client: bool, tcp: bool) -> Result<Stream> {
    let stream: Box<dyn DirectIo> = if (&*stream as &dyn Any).is::<Records>() {
        (stream as Box<dyn Any>)
            .downcast::<Records>()
            .expect("VLESS Encryption stream")
    } else {
        Switchable::take(stream)?
    };
    Ok(Box::new(Vision {
        stream,
        uuid,
        response: client.then(ResponseHeader::default),
        reading: ReadMode::Padding(PaddingReader::default()),
        writing: WriteMode::Padding,
        padded: PaddingWriter {
            frame: Vec::new(),
            offset: 0,
            sent: 0,
        },
        read_probe: probe::Records::default(),
        write_probe: probe::Records::default(),
        handshake: probe::Handshake::default(),
        client,
        tcp,
    }))
}

#[cfg(target_os = "linux")]
pub(crate) fn supports_splice(stream: &dyn Any) -> bool {
    stream
        .downcast_ref::<Vision>()
        .is_some_and(|vision| vision.tcp && (&*vision.stream as &dyn Any).is::<Switchable>())
}

#[cfg(target_os = "linux")]
pub(crate) fn splice_socket(
    stream: &mut dyn Any,
    reading: bool,
) -> Option<&mut tokio::net::TcpStream> {
    let vision = stream.downcast_mut::<Vision>()?;
    let direct = if reading {
        vision.response.is_none() && matches!(vision.reading, ReadMode::Direct)
    } else {
        matches!(vision.writing, WriteMode::Direct)
    };
    if direct {
        vision.stream.splice_socket(reading)
    } else {
        None
    }
}

impl AsyncRead for Vision {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if let Some(response) = &mut this.response {
            ready!(response.poll(&mut *this.stream, cx))?;
            this.response = None;
        }
        for _ in 0..32 {
            match &mut this.reading {
                ReadMode::Wrapped => {
                    let start = output.filled().len();
                    let result = ready!(Pin::new(&mut *this.stream).poll_read(cx, output));
                    if let Err(error) = &result
                        && error.kind() == io::ErrorKind::UnexpectedEof
                        && matches!(this.writing, WriteMode::Direct)
                        && this.stream.at_record_boundary()
                    {
                        return Poll::Ready(Ok(()));
                    }
                    if result.is_ok() && this.tcp && !this.handshake.can_switch() {
                        this.read_probe.observe(
                            &output.filled()[start..],
                            !this.client,
                            &mut this.handshake,
                            false,
                        );
                    }
                    return Poll::Ready(result);
                }
                ReadMode::Direct => return this.stream.poll_raw_read(cx, output),
                ReadMode::Padding(frame) => {
                    let start = output.filled().len();
                    let Some(signal) =
                        ready!(frame.poll(&mut *this.stream, this.uuid, cx, output,))?
                    else {
                        if this.tcp {
                            this.read_probe.observe(
                                &output.filled()[start..],
                                !this.client,
                                &mut this.handshake,
                                false,
                            );
                        }
                        return Poll::Ready(Ok(()));
                    };
                    match signal {
                        Signal::Continue => {}
                        Signal::End => this.reading = ReadMode::Wrapped,
                        Signal::Direct if this.tcp && this.handshake.can_switch() => {
                            this.reading = ReadMode::Direct;
                        }
                        Signal::Direct => {
                            return Poll::Ready(Err(invalid(
                                "Vision direct switch without inner TLS 1.3",
                            )));
                        }
                    }
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl PaddingReader {
    fn poll(
        &mut self,
        stream: &mut dyn DirectIo,
        uuid: Uuid,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<Option<Signal>>> {
        let header_size = if self.first {
            INITIAL_HEADER
        } else {
            BLOCK_HEADER
        };
        while self.header_len < header_size {
            let mut header = ReadBuf::new(&mut self.header[self.header_len..header_size]);
            ready!(Pin::new(&mut *stream).poll_read(cx, &mut header))?;
            let count = header.filled().len();
            if count == 0 {
                return if self.header_len == 0 {
                    Poll::Ready(Ok(None))
                } else {
                    Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
                };
            }
            self.header_len += count;
            if self.header_len == header_size {
                if self.first && &self.header[..16] != uuid.as_bytes() {
                    return Poll::Ready(Err(invalid("invalid Vision UUID marker")));
                }
                let fields = &self.header[header_size - BLOCK_HEADER..header_size];
                self.signal = match fields[0] {
                    0 => Signal::Continue,
                    1 => Signal::End,
                    2 => Signal::Direct,
                    _ => return Poll::Ready(Err(invalid("unknown Vision padding command"))),
                };
                self.content = usize::from(u16::from_be_bytes([fields[1], fields[2]]));
                self.padding = usize::from(u16::from_be_bytes([fields[3], fields[4]]));
            }
        }
        if self.content != 0 {
            let count = self.content.min(output.remaining());
            let mut content = ReadBuf::new(output.initialize_unfilled_to(count));
            ready!(Pin::new(&mut *stream).poll_read(cx, &mut content))?;
            let count = content.filled().len();
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            output.advance(count);
            self.content -= count;
            return Poll::Ready(Ok(None));
        }
        while self.padding != 0 {
            let mut scratch = [0; 256];
            let count = self.padding.min(scratch.len());
            let mut padding = ReadBuf::new(&mut scratch[..count]);
            ready!(Pin::new(&mut *stream).poll_read(cx, &mut padding))?;
            let count = padding.filled().len();
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.padding -= count;
        }
        self.first = false;
        self.header_len = 0;
        Poll::Ready(Ok(Some(self.signal)))
    }
}

impl Vision {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.padded.drain(&mut *self.stream, cx))?;
        if let WriteMode::Finish(signal) = self.writing {
            ready!(Pin::new(&mut *self.stream).poll_flush(cx))?;
            self.padded.frame = Vec::new();
            self.writing = match signal {
                Signal::Direct => WriteMode::Direct,
                _ => WriteMode::Wrapped,
            };
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Vision {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match this.writing {
            WriteMode::Wrapped => {
                let count = ready!(Pin::new(&mut *this.stream).poll_write(cx, data))?;
                if this.tcp && !this.handshake.can_switch() {
                    this.write_probe.observe(
                        &data[..count],
                        this.client,
                        &mut this.handshake,
                        false,
                    );
                }
                Poll::Ready(Ok(count))
            }
            WriteMode::Direct => this.stream.poll_raw_write(cx, data),
            WriteMode::Padding => {
                let data = &data[..data.len().min(MAX_BLOCK - INITIAL_HEADER)];
                let cutover = this
                    .tcp
                    .then(|| {
                        this.write_probe
                            .observe(data, this.client, &mut this.handshake, true)
                    })
                    .flatten();
                let signal = if cutover.is_some() {
                    Signal::Direct
                } else if !this.tcp
                    || this.write_probe.invalid()
                    || this.padded.sent + 1 >= MAX_PADDED_FRAMES
                {
                    Signal::End
                } else {
                    Signal::Continue
                };
                let data = &data[..cutover.unwrap_or(data.len())];
                let first = this.padded.sent == 0;
                let mut random = [0; 2];
                SystemRandom::new()
                    .fill(&mut random)
                    .map_err(|_| io::Error::other("Vision padding RNG failed"))?;
                let sample = usize::from(u16::from_be_bytes(random));
                let wanted = if this.handshake.is_tls() && data.len() < 900 {
                    900 + sample % 500 - data.len()
                } else {
                    sample % 256
                };
                let padding = wanted.min(MAX_BLOCK - INITIAL_HEADER - data.len());
                let frame = &mut this.padded.frame;
                if first {
                    frame.extend_from_slice(this.uuid.as_bytes());
                }
                frame.push(signal as u8);
                frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
                frame.extend_from_slice(&(padding as u16).to_be_bytes());
                frame.extend_from_slice(data);
                frame.resize(frame.len() + padding, 0);
                this.padded.sent += 1;
                if signal != Signal::Continue {
                    this.writing = WriteMode::Finish(signal);
                }
                Poll::Ready(Ok(data.len()))
            }
            WriteMode::Finish(_) => unreachable!("finish drained"),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        if matches!(this.writing, WriteMode::Direct) {
            return this.stream.poll_raw_flush(cx);
        }
        Pin::new(&mut *this.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        if matches!(this.writing, WriteMode::Direct) || matches!(this.reading, ReadMode::Direct) {
            if !matches!(this.writing, WriteMode::Direct) {
                ready!(Pin::new(&mut *this.stream).poll_flush(cx))?;
            }
            return this.stream.poll_raw_shutdown(cx);
        }
        Pin::new(&mut *this.stream).poll_shutdown(cx)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
