use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use anyhow::{Context as _, Result, ensure};
use bytes::{Buf, Bytes};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    net::TcpStream,
};

use super::{HYBRID, KEM_PUBLIC_LEN, X25519};

const MAX_HELLO: usize = 16 * 1024;

pub(super) struct ClientHello {
    pub server_name: String,
    pub x25519: [u8; 32],
}

pub(super) async fn read(socket: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut wire = Vec::new();
    let mut handshake = Vec::new();
    loop {
        let mut header = [0; 5];
        socket.read_exact(&mut header).await?;
        let span = u16::from_be_bytes([header[3], header[4]]) as usize;
        ensure!(
            header[0] == 22 && span != 0 && wire.len() + 5 + span <= MAX_HELLO,
            "invalid TLS ClientHello record"
        );
        wire.extend(header);
        let start = wire.len();
        wire.resize(start + span, 0);
        socket.read_exact(&mut wire[start..]).await?;
        handshake.extend_from_slice(&wire[start..]);
        if handshake.len() >= 4 {
            ensure!(handshake[0] == 1, "expected TLS ClientHello");
            let length = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
            ensure!(length + 4 <= MAX_HELLO, "TLS ClientHello is too large");
            if handshake.len() >= length + 4 {
                handshake.truncate(length + 4);
                return Ok((wire, handshake));
            }
        }
    }
}

pub(super) fn parse(handshake: &[u8]) -> Result<ClientHello> {
    let mut body = handshake.get(4..).context("truncated ClientHello")?;
    take(&mut body, 34).context("missing ClientHello random")?;
    take_u8_bytes(&mut body).context("missing session identifier")?;
    take_u16_bytes(&mut body).context("missing cipher suites")?;
    take_u8_bytes(&mut body).context("missing compression methods")?;
    let mut extensions = take_u16_bytes(&mut body).context("missing TLS extensions")?;
    let mut server_name = None;
    let mut public = None;
    let mut hybrid = None;
    while !extensions.is_empty() {
        let kind = u16_value(&mut extensions).context("malformed TLS extension")?;
        let mut value = take_u16_bytes(&mut extensions).context("truncated TLS extension")?;
        match kind {
            0 => {
                let mut names = take_u16_bytes(&mut value).context("invalid SNI list")?;
                ensure!(take(&mut names, 1) == Some(&[0]), "expected SNI DNS name");
                server_name = Some(
                    std::str::from_utf8(
                        take_u16_bytes(&mut names).context("missing SNI hostname")?,
                    )?
                    .to_ascii_lowercase(),
                );
            }
            51 => {
                let mut shares = take_u16_bytes(&mut value).context("invalid TLS key shares")?;
                while !shares.is_empty() {
                    let group = u16_value(&mut shares).context("missing TLS group")?;
                    let key = take_u16_bytes(&mut shares).context("missing TLS key share")?;
                    match group {
                        X25519 => public = key.try_into().ok(),
                        HYBRID if key.len() == KEM_PUBLIC_LEN + 32 => {
                            hybrid = key[KEM_PUBLIC_LEN..].try_into().ok()
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Ok(ClientHello {
        server_name: server_name.context("SNI required")?,
        x25519: public.or(hybrid).context("X25519 key share required")?,
    })
}

fn take<'a>(input: &mut &'a [u8], length: usize) -> Option<&'a [u8]> {
    let (output, rest) = input.split_at_checked(length)?;
    *input = rest;
    Some(output)
}

fn take_u8_bytes<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = usize::from(take(input, 1)?[0]);
    take(input, length)
}

fn take_u16_bytes<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = usize::from(u16_value(input)?);
    take(input, length)
}

fn u16_value(input: &mut &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(take(input, 2)?.try_into().ok()?))
}

pub(super) struct Prefixed {
    socket: TcpStream,
    prefix: Bytes,
}

impl Prefixed {
    pub fn new(socket: TcpStream, prefix: Vec<u8>) -> Self {
        Self {
            socket,
            prefix: prefix.into(),
        }
    }
}

impl AsyncRead for Prefixed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let length = self.prefix.len().min(output.remaining());
            output.put_slice(&self.prefix[..length]);
            self.prefix.advance(length);
            if self.prefix.is_empty() {
                self.prefix = Bytes::new();
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.socket).poll_read(cx, output)
    }
}

impl AsyncWrite for Prefixed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, input)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}
