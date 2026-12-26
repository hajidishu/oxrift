use super::{HANDSHAKE, TAG};
use std::{
    future::poll_fn,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, ReadBuf},
    net::TcpStream,
};

pub(super) const HEADER: usize = 5;
pub(super) const LIMIT: usize = 16384 + 2048 + TAG;

#[derive(Default)]
pub(super) struct Record {
    pub bytes: Vec<u8>,
    filled: usize,
}

impl Record {
    // Retain partially read records when the other side wins a select.
    pub fn poll(&mut self, socket: &mut TcpStream, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        if self.filled == 0 {
            self.bytes.resize(HEADER, 0);
        }
        loop {
            if self.filled == self.bytes.len() {
                if self.filled > HEADER {
                    self.filled = 0;
                    return Poll::Ready(Ok(true));
                }
                let len = u16::from_be_bytes([self.bytes[3], self.bytes[4]]) as usize;
                if !(1..=LIMIT).contains(&len) || self.bytes[1] != 3 {
                    return Poll::Ready(Err(invalid()));
                }
                self.bytes.resize(HEADER + len, 0);
            }
            let mut buf = ReadBuf::new(&mut self.bytes[self.filled..]);
            ready!(Pin::new(&mut *socket).poll_read(cx, &mut buf))?;
            if buf.filled().is_empty() {
                if self.filled == 0 {
                    return Poll::Ready(Ok(false));
                }
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.filled += buf.filled().len();
        }
    }

    pub async fn read(&mut self, socket: &mut TcpStream) -> io::Result<()> {
        if poll_fn(|cx| self.poll(socket, cx)).await? {
            Ok(())
        } else {
            Err(io::ErrorKind::UnexpectedEof.into())
        }
    }

    pub fn server_random(&self) -> io::Result<&[u8]> {
        if self.bytes.first() != Some(&HANDSHAKE) || self.bytes.get(HEADER) != Some(&2) {
            return Err(invalid());
        }
        self.bytes.get(11..43).ok_or_else(invalid)
    }

    pub fn tls13(&self) -> bool {
        let Some(&sid) = self.bytes.get(43) else {
            return false;
        };
        let Some(mut extensions) = self.bytes.get(49 + usize::from(sid)..) else {
            return false;
        };
        while let [kind1, kind2, hi, lo, rest @ ..] = extensions {
            let Some((data, next)) = rest.split_at_checked(u16::from_be_bytes([*hi, *lo]) as usize)
            else {
                return false;
            };
            if (*kind1, *kind2) == (0, 43) {
                return data == [3, 4];
            }
            extensions = next;
        }
        false
    }
}

pub(super) fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid ShadowTLS record")
}

pub(super) fn header(size: usize) -> [u8; HEADER] {
    let [hi, lo] = (size as u16).to_be_bytes();
    [23, 3, 3, hi, lo]
}
