use super::{
    APPLICATION, Mac, Session, TAG,
    record::{HEADER, Record, header, invalid},
};
use crate::Stream;
use std::{
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

const PREFIX: usize = HEADER + TAG;
const CHUNK: usize = 16384 - TAG;

pub(crate) struct Tunnel {
    socket: TcpStream,
    rx: Mac,
    tx: Mac,
    residual: Option<Box<Mac>>,
    incoming: Record,
    offset: usize,
    pending: Vec<u8>,
    initial: Option<Vec<u8>>,
    written: usize,
}

impl Tunnel {
    pub(super) fn server(socket: TcpStream, session: Session, first: Record) -> Stream {
        Box::new(Self {
            socket,
            rx: session.client,
            tx: session.server,
            residual: None,
            incoming: first,
            offset: PREFIX,
            pending: Vec::new(),
            initial: None,
            written: 0,
        })
    }

    pub(super) fn client(socket: TcpStream, session: Session) -> Stream {
        Box::new(Self {
            socket,
            rx: session.server,
            tx: session.client,
            residual: Some(Box::new(session.handshake)),
            incoming: Record::default(),
            offset: 0,
            pending: Vec::new(),
            initial: None,
            written: 0,
        })
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.pending.len() {
            let n =
                ready!(Pin::new(&mut self.socket).poll_write(cx, &self.pending[self.written..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += n;
        }
        self.pending = Vec::new();
        self.written = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Tunnel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if s.initial.is_some() && dst.remaining() > 0 {
            let mut first = s.initial.take();
            let result = crate::relay::read_initial(&mut first, dst, |buf| s.read_payload(cx, buf));
            s.initial = first;
            return result;
        }
        s.read_payload(cx, dst)
    }
}

impl Tunnel {
    pub(crate) fn coalesce_first_read(&mut self) {
        self.initial = Some(Vec::new());
    }

    fn read_payload(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self;
        while dst.remaining() > 0 {
            if s.offset != 0 && s.offset < s.incoming.bytes.len() {
                let n = (s.incoming.bytes.len() - s.offset).min(dst.remaining());
                dst.put_slice(&s.incoming.bytes[s.offset..s.offset + n]);
                s.offset += n;
                break;
            }
            s.offset = 0;
            if !ready!(s.incoming.poll(&mut s.socket, cx))? {
                break;
            }
            let frame = &s.incoming.bytes;
            if frame[0] != APPLICATION || frame.len() < PREFIX {
                return Poll::Ready(Err(invalid()));
            }
            let payload = &frame[HEADER..];
            if s.rx.verify(payload, true) {
                s.residual = None;
                s.offset = PREFIX;
            } else if !s
                .residual
                .as_mut()
                .is_some_and(|mac| mac.verify(payload, false))
            {
                return Poll::Ready(Err(invalid()));
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        ready!(s.drain(cx))?;
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = src.len().min(CHUNK);
        let data = &src[..n];
        let mut mac = Mac(s.tx.0.clone());
        // Commit the running MAC only when the socket accepts this record.
        let mut prefix = [0u8; PREFIX];
        prefix[..HEADER].copy_from_slice(&header(n + TAG));
        prefix[HEADER..].copy_from_slice(&mac.sign(data, true));
        let parts = [IoSlice::new(&prefix), IoSlice::new(data)];
        let written = ready!(Pin::new(&mut s.socket).poll_write_vectored(cx, &parts))?;
        if written == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        s.tx = mac;
        if written < PREFIX {
            s.pending.extend_from_slice(&prefix[written..]);
            s.pending.extend_from_slice(data);
        } else if written < PREFIX + n {
            s.pending.extend_from_slice(&data[written - PREFIX..]);
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(s.drain(cx))?;
        Pin::new(&mut s.socket).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(s.drain(cx))?;
        Pin::new(&mut s.socket).poll_shutdown(cx)
    }
}
