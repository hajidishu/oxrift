use std::fmt::Write as _;

use anyhow::{Context, Result, ensure};
use http::{Request, header};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::Stream;

use super::{HEADER_LIMIT, PADDING, padding, preamble::USER_AGENT};

pub(super) async fn open(stream: Stream, request: Request<()>) -> Result<Stream> {
    let target = request
        .uri()
        .authority()
        .context("missing Naive CONNECT authority")?;
    let mut head =
        format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: {USER_AGENT}\r\n");
    for name in [
        header::PROXY_AUTHORIZATION,
        header::HeaderName::from_static(PADDING),
    ] {
        let value = request
            .headers()
            .get(&name)
            .context("missing Naive CONNECT header")?;
        write!(head, "{name}: {}\r\n", value.to_str()?)?;
    }
    head.push_str("\r\n");
    let mut stream = BufReader::new(stream);
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await?;

    // An HTTP/1.1 CONNECT consumes this TLS connection. BufReader preserves
    // target bytes that arrived in the same read as the response headers.
    let mut remaining = HEADER_LIMIT;
    loop {
        let mut head = Vec::new();
        read_head(&mut stream, &mut head, &mut remaining).await?;
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut response = httparse::Response::new(&mut headers);
        ensure!(
            response.parse(&head)?.is_complete(),
            "incomplete Naive HTTP/1.1 response"
        );
        let code = response.code.context("missing Naive CONNECT status")?;
        if (100..200).contains(&code) && code != 101 {
            continue;
        }
        ensure!(
            (200..300).contains(&code),
            "Naive peer rejected CONNECT with {code}"
        );
        let enabled = response
            .headers
            .iter()
            .any(|field| field.name.eq_ignore_ascii_case(PADDING) && !field.value.is_empty());
        return Ok(padding::wrap(Box::new(stream), enabled));
    }
}

async fn read_head(
    stream: &mut BufReader<Stream>,
    head: &mut Vec<u8>,
    remaining: &mut usize,
) -> Result<()> {
    while *remaining > 0 {
        let chunk = stream.fill_buf().await?;
        ensure!(
            !chunk.is_empty(),
            "Naive peer closed before sending CONNECT response"
        );
        let available = chunk.len().min(*remaining);
        let previous = head.len();
        head.extend_from_slice(&chunk[..available]);
        let start = previous.saturating_sub(3);
        if let Some(offset) = head[start..]
            .windows(4)
            .position(|bytes| bytes == b"\r\n\r\n")
        {
            let end = start + offset + 4;
            let consumed = end - previous;
            head.truncate(end);
            stream.consume(consumed);
            *remaining -= consumed;
            return Ok(());
        }
        stream.consume(available);
        *remaining -= available;
    }
    anyhow::bail!("Naive HTTP/1.1 response headers exceed {HEADER_LIMIT} bytes")
}
