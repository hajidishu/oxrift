use super::Client;
use anyhow::{Result, ensure};
use ring::rand::{SecureRandom, SystemRandom};
use ssr_client_rs::ObfsType;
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
    let post =
        client.obfs == ObfsType::HTTPPost || (client.obfs == ObfsType::HTTPMix && seed[0] & 1 == 1);
    let method = if post { "POST" } else { "GET" };
    let mut hosts = client
        .obfs_param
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
