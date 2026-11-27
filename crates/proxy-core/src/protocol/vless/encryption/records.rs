use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use crate::Stream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zeroize::Zeroizing;

use super::{
    cipher::{Cipher, Suite, TAG},
    tickets::{ClientCache, TicketId},
};

pub const HEADER: usize = 5;
const WRITE_CHUNK: usize = 8192;
const MAX_RECORD: usize = 16_640;

pub struct Records {
    io: Stream,
    read_cipher: Option<Cipher>,
    resume: Option<Box<ResumeInput>>,
    write_cipher: Cipher,
    read_header: [u8; HEADER],
    header_read: usize,
    read_record: Vec<u8>,
    record_read: usize,
    plaintext_length: usize,
    plaintext_offset: usize,
    write_record: Vec<u8>,
    write_offset: usize,
    prefix: Vec<u8>,
}

pub struct ResumeInput {
    material: Zeroizing<[u8; 96]>,
    suite: Suite,
    cache: ClientCache,
    ticket: TicketId,
    context: [u8; 16],
    context_read: usize,
    mask_headers: bool,
}

impl ResumeInput {
    pub fn new(
        material: Zeroizing<[u8; 96]>,
        suite: Suite,
        cache: ClientCache,
        ticket: TicketId,
        mask_headers: bool,
    ) -> Self {
        Self {
            material,
            suite,
            cache,
            ticket,
            context: [0; 16],
            context_read: 0,
            mask_headers,
        }
    }
}

impl Records {
    pub fn stream(io: Stream, read_cipher: Cipher, write_cipher: Cipher) -> Stream {
        Self::with_prefix(io, read_cipher, write_cipher, Vec::new())
    }

    pub fn with_prefix(
        io: Stream,
        read_cipher: Cipher,
        write_cipher: Cipher,
        prefix: Vec<u8>,
    ) -> Stream {
        Box::new(Self::new(io, Some(read_cipher), write_cipher, prefix))
    }

    pub fn resume(io: Stream, write_cipher: Cipher, prefix: Vec<u8>, state: ResumeInput) -> Stream {
        let mut stream = Self::new(io, None, write_cipher, prefix);
        stream.resume = Some(Box::new(state));
        Box::new(stream)
    }

    fn new(io: Stream, read_cipher: Option<Cipher>, write_cipher: Cipher, prefix: Vec<u8>) -> Self {
        Self {
            io,
            read_cipher,
            resume: None,
            write_cipher,
            read_header: [0; HEADER],
            header_read: 0,
            read_record: Vec::new(),
            record_read: 0,
            plaintext_length: 0,
            plaintext_offset: 0,
            write_record: Vec::new(),
            write_offset: 0,
            prefix,
        }
    }

    fn reject_resume(&self) {
        if let Some(resume) = &self.resume {
            resume.cache.discard(resume.ticket);
        }
    }

    fn read_context(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(resume) = self.resume.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        while resume.context_read < resume.context.len() {
            let mut buffer = ReadBuf::new(&mut resume.context[resume.context_read..]);
            if let Err(error) = ready!(Pin::new(&mut self.io).poll_read(cx, &mut buffer)) {
                resume.cache.discard(resume.ticket);
                return Poll::Ready(Err(error));
            }
            if buffer.filled().is_empty() {
                resume.cache.discard(resume.ticket);
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            resume.context_read += buffer.filled().len();
        }
        let mut cipher = Cipher::new(&resume.context, &*resume.material, resume.suite);
        if resume.mask_headers {
            cipher.set_header_mask(&*resume.material, &resume.context);
        }
        self.read_cipher = Some(cipher);
        resume.material = Zeroizing::new([0; 96]);
        Poll::Ready(Ok(()))
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_offset < self.write_record.len() {
            let count = match ready!(
                Pin::new(&mut self.io).poll_write(cx, &self.write_record[self.write_offset..])
            ) {
                Ok(count) => count,
                Err(error) => {
                    self.reject_resume();
                    return Poll::Ready(Err(error));
                }
            };
            if count == 0 {
                self.reject_resume();
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.write_offset += count;
        }
        self.write_record = Vec::new();
        self.write_offset = 0;
        Poll::Ready(Ok(()))
    }

    fn reset_reader(&mut self) {
        self.header_read = 0;
        self.read_record = Vec::new();
        self.record_read = 0;
        self.plaintext_length = 0;
        self.plaintext_offset = 0;
    }
}

impl AsyncRead for Records {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if this.plaintext_length == 0 {
            if this.read_cipher.is_none() {
                ready!(this.read_context(cx))?;
            }
            while this.header_read < HEADER {
                let mut buffer = ReadBuf::new(&mut this.read_header[this.header_read..]);
                if let Err(error) = ready!(Pin::new(&mut this.io).poll_read(cx, &mut buffer)) {
                    this.reject_resume();
                    return Poll::Ready(Err(error));
                }
                let len = buffer.filled().len();
                if len == 0 {
                    this.reject_resume();
                    return Poll::Ready(if this.header_read == 0 && this.resume.is_none() {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    });
                }
                this.header_read += len;
            }
            if this.read_record.is_empty() {
                this.read_cipher
                    .as_mut()
                    .expect("read cipher initialized")
                    .mask_header(&mut this.read_header);
                let size = u16::from_be_bytes([this.read_header[3], this.read_header[4]]) as usize;
                if this.read_header[..3] != [23, 3, 3] || !(TAG + 1..=MAX_RECORD).contains(&size) {
                    this.reject_resume();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid VLESS Encryption record header",
                    )));
                }
                this.read_record.resize(size, 0);
            }
            while this.record_read < this.read_record.len() {
                let mut buffer = ReadBuf::new(&mut this.read_record[this.record_read..]);
                if let Err(error) = ready!(Pin::new(&mut this.io).poll_read(cx, &mut buffer)) {
                    this.reject_resume();
                    return Poll::Ready(Err(error));
                }
                let len = buffer.filled().len();
                if len == 0 {
                    this.reject_resume();
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                this.record_read += len;
            }
            match this
                .read_cipher
                .as_mut()
                .expect("read cipher initialized")
                .open(&mut this.read_record, &this.read_header)
            {
                Ok(data) => this.plaintext_length = data.len(),
                Err(error) => {
                    this.reject_resume();
                    return Poll::Ready(Err(error));
                }
            }
            this.resume = None;
        }
        let len = output
            .remaining()
            .min(this.plaintext_length - this.plaintext_offset);
        output.put_slice(&this.read_record[this.plaintext_offset..this.plaintext_offset + len]);
        this.plaintext_offset += len;
        if this.plaintext_offset == this.plaintext_length {
            this.reset_reader();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Records {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        let len = input.len().min(WRITE_CHUNK);
        let size = ((len + TAG) as u16).to_be_bytes();
        let header = [23, 3, 3, size[0], size[1]];
        let mut record = std::mem::take(&mut this.prefix);
        let offset = record.len();
        record.reserve(HEADER + len + TAG);
        record.extend_from_slice(&header);
        record.extend_from_slice(&input[..len]);
        this.write_cipher
            .seal(&mut record, offset + HEADER, &header)?;
        this.write_cipher
            .mask_header(&mut record[offset..offset + HEADER]);
        this.write_record = record;
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        let result = Pin::new(&mut self.io).poll_flush(cx);
        if matches!(result, Poll::Ready(Err(_))) {
            self.reject_resume();
        }
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
