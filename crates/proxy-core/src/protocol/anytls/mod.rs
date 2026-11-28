mod client;
mod padding;
mod session;
pub mod udp;

use std::collections::HashMap;

use anyhow::{Result, ensure};
use ring::digest::{SHA256, digest};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use crate::{Stream, protocol::Destination};

pub use client::Client;
pub use padding::PaddingScheme;
pub use session::{Acknowledgment, Incoming, serve};

pub type Passwords = HashMap<[u8; 32], Uuid>;

pub fn password_key(password: &str) -> [u8; 32] {
    digest(&SHA256, password.as_bytes())
        .as_ref()
        .try_into()
        .expect("SHA-256 length")
}

pub async fn authenticate(stream: &mut Stream, passwords: &Passwords) -> Result<Uuid> {
    let mut key = [0; 32];
    stream.read_exact(&mut key).await?;
    let user = passwords
        .get(&key)
        .copied()
        .ok_or_else(|| anyhow::anyhow!("invalid AnyTLS password"))?;
    let length = u64::from(stream.read_u16().await?);
    let discarded =
        tokio::io::copy(&mut (&mut *stream).take(length), &mut tokio::io::sink()).await?;
    ensure!(discarded == length, "truncated AnyTLS authentication");
    Ok(user)
}

async fn send_authentication(
    stream: &mut Stream,
    key: &[u8; 32],
    padding: &PaddingScheme,
) -> Result<()> {
    let length = padding.authentication_size();
    let mut request = Vec::with_capacity(34 + usize::from(length));
    request.extend_from_slice(key);
    request.extend_from_slice(&length.to_be_bytes());
    request.resize(34 + usize::from(length), 0);
    stream.write_all(&request).await?;
    stream.flush().await?;
    Ok(())
}

pub async fn read_target(stream: &mut Stream) -> Result<Destination> {
    use crate::protocol::address::Host;
    let target = Destination::read_socks_endpoint(&mut **stream).await?;
    ensure!(
        target.port > 0 || matches!(&target.host, Host::Domain(name) if name == udp::MAGIC_HOST),
        "AnyTLS target port is zero"
    );
    Ok(target)
}

fn encode_target(target: &Destination) -> Vec<u8> {
    let mut bytes = Vec::new();
    target.write_socks(&mut bytes);
    bytes
}
