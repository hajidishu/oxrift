use crate::{Stream, transport::http_head::Head};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use std::{
    io,
    task::{Context, Poll, ready},
};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

pub(super) fn request(host: &str, len: usize) -> io::Result<Bytes> {
    let key = STANDARD.encode(super::random::<16>()?);
    Ok(Bytes::from(format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nContent-Length: {len}\r\n\r\n"
    )))
}

pub(super) async fn accept(stream: &mut Stream) -> anyhow::Result<(Bytes, Bytes)> {
    let mut head = Head::default();
    let end = std::future::poll_fn(|cx| head.poll(stream, cx)).await?;
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    anyhow::ensure!(
        req.parse(&head.bytes[..end])?.is_complete()
            && req.version == Some(1)
            && req.method.is_some(),
        "invalid obfs request"
    );
    let key = req
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("sec-websocket-key"))
        .map(|h| h.value)
        .unwrap_or_default();
    let accept = derive_accept_key(key);
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    Ok((response.into(), head.remainder(end)))
}

pub(super) fn response(
    head: &mut Head,
    stream: &mut Stream,
    cx: &mut Context<'_>,
) -> Poll<io::Result<Bytes>> {
    let end = ready!(head.poll(stream, cx))?;
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut headers);
    if !response
        .parse(&head.bytes[..end])
        .map_err(io::Error::other)?
        .is_complete()
        || response.code != Some(101)
    {
        return Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid obfs response",
        )));
    }
    Poll::Ready(Ok(head.remainder(end)))
}
