use anyhow::{Result, ensure};
use bytes::{Buf, Bytes};
use ssr_client_rs::{
    crypto::cipher_env::{CipherEnv, DecryptContext, EncryptContext},
    obfs::{Obfs, create_obfs},
    protocol::Protocol,
};
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
};

use super::{Client, Destination, Stream};

pub(super) async fn open(
    client: &Client,
    mut socket: TcpStream,
    target: &Destination,
) -> Result<Stream> {
    let mut obfs = create_obfs(client.obfs, &client.server, client.port, &client.obfs_param);
    obfs.set_key(client.cipher.key().to_vec());
    if obfs.needs_handshake() {
        socket.write_all(&obfs.client_encode(&[])?).await?;
        let mut data = [0; 4096];
        let mut total = 0;
        loop {
            let n = socket.read(&mut data).await?;
            total += n;
            ensure!(n > 0 && total <= 65536, "invalid SSR handshake");
            let (body, ready) = obfs.client_decode(&data[..n])?;
            ensure!(body.is_empty(), "early SSR application data");
            if ready {
                break;
            }
        }
    }
    let mut address = Vec::new();
    target.write_socks(&mut address);
    let (mut tx, mut prefix) = client.cipher.create_encrypt_ctx()?;
    let mut codec = client.codec(prefix.clone(), address.len());
    let request = codec.client_pre_encrypt(&address)?;
    prefix.extend(client.cipher.encrypt_ctx(&mut tx, &request, true)?);
    socket.write_all(&obfs.client_encode(&prefix)?).await?;
    Ok(Box::new(Connection {
        socket,
        cipher: client.cipher.clone(),
        codec,
        obfs,
        tx,
        rx: None,
        iv: Vec::new(),
        pending: Bytes::new(),
        decoded: Bytes::new(),
    }))
}

struct Connection {
    socket: TcpStream,
    cipher: Arc<CipherEnv>,
    codec: Box<dyn Protocol>,
    obfs: Box<dyn Obfs>,
    tx: EncryptContext,
    rx: Option<DecryptContext>,
    iv: Vec<u8>,
    pending: Bytes,
    decoded: Bytes,
}

impl Connection {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending.is_empty() {
            let n = ready!(Pin::new(&mut self.socket).poll_write(cx, &self.pending))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pending.advance(n);
        }
        self.pending = Bytes::new();
        Poll::Ready(Ok(()))
    }

    fn decode(&mut self, wire: &[u8]) -> ssr_client_rs::SsrResult<()> {
        let (mut body, feedback) = self.obfs.client_decode(wire)?;
        if feedback {
            self.pending = self.obfs.client_encode(&[])?.into();
        }
        if body.is_empty() {
            return Ok(());
        }
        if self.rx.is_none() {
            self.iv.extend_from_slice(&body);
            if self.iv.len() < self.cipher.iv_len() {
                return Ok(());
            }
            let (ctx, tail) = self.cipher.create_decrypt_ctx_from_ciphertext(&self.iv)?;
            self.rx = Some(ctx);
            body = tail;
            self.iv = Vec::new();
        }
        if let Some(rx) = self.rx.as_mut() {
            let plain = self.cipher.decrypt_ctx(rx, &body)?;
            if !plain.is_empty() {
                self.decoded = self.codec.client_post_decrypt(&plain)?.into();
            }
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
        while s.decoded.is_empty() {
            ready!(s.drain(cx))?;
            let mut buf = [0; 8192];
            let mut chunk = ReadBuf::new(&mut buf);
            ready!(Pin::new(&mut s.socket).poll_read(cx, &mut chunk))?;
            if chunk.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }
            s.decode(chunk.filled()).map_err(io::Error::other)?;
        }
        let n = dst.remaining().min(s.decoded.len());
        dst.put_slice(&s.decoded.split_to(n));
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
        let n = src.len().min(8192);
        if n == 0 {
            return Poll::Ready(Ok(0));
        }
        let packet = s
            .codec
            .client_pre_encrypt(&src[..n])
            .map_err(io::Error::other)?;
        let encrypted = s
            .cipher
            .encrypt_ctx(&mut s.tx, &packet, false)
            .map_err(io::Error::other)?;
        s.pending = s
            .obfs
            .client_encode(&encrypted)
            .map_err(io::Error::other)?
            .into();
        if let Poll::Ready(Err(err)) = s.drain(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}
