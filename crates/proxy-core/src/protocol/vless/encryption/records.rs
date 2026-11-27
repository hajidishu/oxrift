use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use crate::Stream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::cipher::{Cipher, TAG};

pub const HEADER: usize = 5;
const WRITE_CHUNK: usize = 8192;
const MAX_RECORD: usize = 16_640;

pub struct Records {
    io: Stream,
    read_cipher: Cipher,
    write_cipher: Cipher,
    read_header: [u8; HEADER],
    header_read: usize,
    read_record: Vec<u8>,
    record_read: usize,
    plaintext_length: usize,
    plaintext_offset: usize,
    write_record: Vec<u8>,
    write_offset: usize,
}

impl Records {
    pub fn stream(io: Stream, read_cipher: Cipher, write_cipher: Cipher) -> Stream {
        Box::new(Self {
            io,
            read_cipher,
            write_cipher,
            read_header: [0; HEADER],
            header_read: 0,
            read_record: Vec::new(),
            record_read: 0,
            plaintext_length: 0,
            plaintext_offset: 0,
            write_record: Vec::new(),
            write_offset: 0,
        })
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_offset < self.write_record.len() {
            let count = ready!(
                Pin::new(&mut self.io).poll_write(cx, &self.write_record[self.write_offset..])
            )?;
            if count == 0 {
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
            while this.header_read < HEADER {
                let mut buffer = ReadBuf::new(&mut this.read_header[this.header_read..]);
                ready!(Pin::new(&mut this.io).poll_read(cx, &mut buffer))?;
                let len = buffer.filled().len();
                if len == 0 {
                    return Poll::Ready(if this.header_read == 0 {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    });
                }
                this.header_read += len;
            }
            if this.read_record.is_empty() {
                let size = u16::from_be_bytes([this.read_header[3], this.read_header[4]]) as usize;
                if this.read_header[..3] != [23, 3, 3] || !(TAG + 1..=MAX_RECORD).contains(&size) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid VLESS Encryption record header",
                    )));
                }
                this.read_record.resize(size, 0);
            }
            while this.record_read < this.read_record.len() {
                let mut buffer = ReadBuf::new(&mut this.read_record[this.record_read..]);
                ready!(Pin::new(&mut this.io).poll_read(cx, &mut buffer))?;
                let len = buffer.filled().len();
                if len == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                this.record_read += len;
            }
            this.plaintext_length = this
                .read_cipher
                .open(&mut this.read_record, &this.read_header)?
                .len();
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
        let mut record = Vec::with_capacity(HEADER + len + TAG);
        record.extend_from_slice(&header);
        record.extend_from_slice(&input[..len]);
        this.write_cipher.seal(&mut record, HEADER, &header)?;
        this.write_record = record;
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
