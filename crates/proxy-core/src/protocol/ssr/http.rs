use super::Client;
use super::Obfs;
use anyhow::{Result, ensure};
use ring::rand::{SecureRandom, SystemRandom};
use std::fmt::Write;

// Some SSR servers require at least four bytes in the URI and at least
// thirteen decoded bytes before accepting the first request.
pub(super) fn request(client: &Client, first: &[u8], header: usize) -> Result<Vec<u8>> {
    ensure!(
        first.len() >= 13,
        "SSR HTTP requires a longer initial packet"
    );
    let mut seed = [0u8; 3];
    SystemRandom::new()
        .fill(&mut seed)
        .map_err(|_| anyhow::anyhow!("SSR random unavailable"))?;
    let post = client.settings.obfs == Obfs::Post
        || (client.settings.obfs == Obfs::Mix && seed[0] & 1 == 1);
    let method = if post { "POST" } else { "GET" };
    let mut hosts = client
        .settings
        .host
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let count = hosts.clone().count();
    let host = hosts
        .nth(usize::from(seed[1]) % count.max(1))
        .unwrap_or(&client.server);
    ensure!(
        host.len() <= 253
            && host.is_ascii()
            && !host
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace()),
        "invalid SSR HTTP host"
    );
    let size = first.len().min(header.max(13) + usize::from(seed[2] % 64));
    let mut head = format!("{method} /");
    for b in &first[..size] {
        write!(head, "%{b:02X}")?;
    }
    write!(head, " HTTP/1.1\r\nHost: {host}")?;
    if client.port != 80 {
        write!(head, ":{}", client.port)?;
    }
    let mut wire = head.into_bytes();
    wire.extend_from_slice(b"\r\nConnection: keep-alive\r\n\r\n");
    wire.extend_from_slice(&first[size..]);
    Ok(wire)
}

pub(super) async fn accept(
    socket: &mut crate::Stream,
    settings: &super::Settings,
) -> Result<bytes::Bytes> {
    let mut head = crate::transport::http_head::Head::default();
    let end = std::future::poll_fn(|cx| head.poll(socket, cx)).await?;
    let raw = &head.bytes[..end];
    let text = std::str::from_utf8(raw)?;
    let mut lines = text.lines();
    let mut request = lines.next().unwrap_or_default().split_ascii_whitespace();
    ensure!(
        matches!(request.next(), Some("GET" | "POST")),
        "invalid SSR HTTP method"
    );
    let path = request.next().unwrap_or_default();
    if !settings.host.is_empty() {
        let host = lines
            .filter_map(|s| s.split_once(':'))
            .find(|(key, _)| key.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.trim().split(':').next().unwrap_or(""))
            .unwrap_or("");
        ensure!(
            settings
                .host
                .split(',')
                .any(|v| v.trim().eq_ignore_ascii_case(host)),
            "SSR HTTP host mismatch"
        );
    }
    let mut bytes = Vec::new();
    for part in path.split('%').skip(1) {
        let hex = part
            .get(..2)
            .ok_or_else(|| anyhow::anyhow!("invalid SSR HTTP path"))?;
        bytes.push(u8::from_str_radix(hex, 16)?);
        if part.len() != 2 {
            break;
        }
    }
    ensure!(bytes.len() >= 4, "short SSR HTTP path");
    bytes.extend_from_slice(&head.bytes[end..]);
    Ok(bytes.into())
}
