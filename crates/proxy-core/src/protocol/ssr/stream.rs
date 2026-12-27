use super::{Client, Destination, Settings, Stream, aead::Layer, auth::Frames, fill, http, ticket};
use crate::transport::http_head::Head;
use anyhow::{Result, ensure};
use bytes::{Buf, Bytes, BytesMut};
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

struct Connection {
    wire: Stream,
    settings: Arc<Settings>,
    frames: Frames,
    tx: Layer,
    rx: Option<Layer>,
    send_iv: Vec<u8>,
    recv_iv: Vec<u8>,
    pending: Bytes,
    response: Option<Head>,
    records: BytesMut,
    input: BytesMut,
    decoded: Bytes,
}

pub(super) async fn open(
    client: &Client,
    mut socket: Stream,
    target: &Destination,
) -> Result<Stream> {
    let s = &client.settings;
    let ticket = s.obfs.ticket();
    let mut initial = if ticket {
        let host = s
            .host
            .split(',')
            .next()
            .filter(|h| !h.is_empty())
            .unwrap_or(&client.server);
        ticket::start(&mut socket, s, host).await?
    } else {
        Vec::new()
    };
    let mut conn = Connection::new(socket, s.clone())?;
    let mut dest = Vec::new();
    target.write_socks(&mut dest);
    let packet = conn.frames.request(s, &conn.send_iv, &dest)?;
    let encrypted = conn.encrypt(packet)?;
    if s.obfs.http() {
        initial = http::request(client, &encrypted, s.cipher.iv_len + dest.len())?;
        conn.response = Some(Head::default());
    } else {
        initial.extend(encrypted);
    }
    conn.wire.write_all(&initial).await?;
    conn.wire.flush().await?;
    Ok(Box::new(conn))
}

pub(super) async fn accept(s: Arc<Settings>, mut socket: Stream) -> Result<(Stream, Destination)> {
    if s.obfs.ticket() {
        ticket::accept(&mut socket, &s).await?;
    }
    let prefix = if s.obfs.http() {
        http::accept(&mut socket, &s).await?
    } else {
        Bytes::new()
    };
    let mut conn = Connection::new(socket, s.clone())?;
    conn.feed(&prefix)?;
    let target = Destination::read_socks(&mut conn).await?;
    if s.obfs.http() {
        conn.wire
            .write_all(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n\r\n")
            .await?;
    }
    Ok((Box::new(conn), target))
}

impl Connection {
    fn new(wire: Stream, settings: Arc<Settings>) -> Result<Self> {
        let mut send_iv = vec![0; settings.cipher.iv_len];
        fill(&mut send_iv)?;
        let tx = Layer::new(&settings.cipher, &send_iv, true)?;
        Ok(Self {
            wire,
            settings,
            frames: Frames::default(),
            tx,
            rx: None,
            send_iv,
            recv_iv: Vec::new(),
            pending: Bytes::new(),
            response: None,
            records: BytesMut::new(),
            input: BytesMut::new(),
            decoded: Bytes::new(),
        })
    }
    fn encrypt(&mut self, mut body: Vec<u8>) -> Result<Vec<u8>> {
        body = self.tx.seal(body)?;
        if !self.send_iv.is_empty() {
            let mut packet = std::mem::take(&mut self.send_iv);
            packet.extend(body);
            body = packet;
        }
        Ok(if self.settings.obfs.ticket() {
            ticket::record(23, &body)
        } else {
            body
        })
    }
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending.is_empty() {
            let n = ready!(Pin::new(&mut self.wire).poll_write(cx, &self.pending))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pending.advance(n);
        }
        self.pending = Bytes::new();
        Poll::Ready(Ok(()))
    }
    fn feed(&mut self, wire: &[u8]) -> Result<()> {
        if !self.settings.obfs.ticket() {
            return self.decrypt(wire);
        }
        self.records.extend_from_slice(wire);
        while self.records.len() >= 5 {
            ensure!(
                self.records[..3] == [23, 3, 3],
                "invalid SSR application record"
            );
            let len = u16::from_be_bytes([self.records[3], self.records[4]]) as usize;
            // SSR ticket records use a 16-bit length. Peers may batch more
            // than the TLS plaintext limit before completing the handshake.
            ensure!(len > 0, "invalid SSR record length");
            if self.records.len() < len + 5 {
                break;
            }
            let record = self.records.split_to(len + 5);
            self.decrypt(&record[5..])?;
        }
        Ok(())
    }
    fn decrypt(&mut self, mut body: &[u8]) -> Result<()> {
        if self.rx.is_none() {
            let need = self.settings.cipher.iv_len - self.recv_iv.len();
            let (part, rest) = body.split_at(need.min(body.len()));
            self.recv_iv.extend_from_slice(part);
            if part.len() < need {
                return Ok(());
            }
            self.rx = Some(Layer::new(&self.settings.cipher, &self.recv_iv, false)?);
            body = rest;
        }
        if let Some(rx) = self.rx.as_mut() {
            rx.feed(body, &mut self.input)?;
        }
        Ok(())
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(head) = &mut s.response {
            let end = ready!(head.poll(&mut s.wire, cx))?;
            let tail = head.remainder(end);
            s.response = None;
            s.feed(&tail).map_err(io::Error::other)?;
        }
        while s.decoded.is_empty() {
            if let Some(msg) = s
                .frames
                .decode(&s.settings, &s.recv_iv, &mut s.input)
                .map_err(io::Error::other)?
            {
                s.decoded = msg.into();
                continue;
            }
            let mut bytes = [0; 8192];
            let mut chunk = ReadBuf::new(&mut bytes);
            ready!(Pin::new(&mut s.wire).poll_read(cx, &mut chunk))?;
            if chunk.filled().is_empty() {
                if !s.records.is_empty()
                    || s.rx.as_ref().is_some_and(Layer::incomplete)
                    || !s.input.is_empty()
                    || (s.rx.is_none() && !s.recv_iv.is_empty())
                {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                return Poll::Ready(Ok(()));
            }
            s.feed(chunk.filled()).map_err(io::Error::other)?;
        }
        let len = dst.remaining().min(s.decoded.len());
        dst.put_slice(&s.decoded.split_to(len));
        if s.decoded.is_empty() {
            s.decoded = Bytes::new();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Connection {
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
        let n = src
            .len()
            .min(if matches!(s.settings.kind, super::Kind::Chain(_)) {
                1400
            } else {
                4096
            });
        let message = s
            .frames
            .encode(&s.settings, &src[..n])
            .map_err(io::Error::other)?;
        s.pending = s.encrypt(message).map_err(io::Error::other)?.into();
        if let Poll::Ready(Err(e)) = s.drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.wire).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.wire).poll_shutdown(cx)
    }
}
