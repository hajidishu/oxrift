mod client;
mod hello;
mod server;
mod shaped_io;

pub(super) use client::RealityClient;
pub(super) use server::{Accepted, RealityServer};

use anyhow::{Context, Result, ensure};
use base64::{
    Engine,
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
};
use ring::{aead, hkdf};

const X25519: u16 = 0x001d;
const HYBRID: u16 = 0x11ec;
const KEM_PUBLIC_LEN: usize = 1184;
const KEM_CIPHER_LEN: usize = 1088;
const RANDOM_START: usize = 6;
const SESSION_START: usize = 39;

pub(super) fn parse_key(text: &str) -> Result<[u8; 32]> {
    let bytes = URL_SAFE_NO_PAD
        .decode(text)
        .or_else(|_| URL_SAFE.decode(text))
        .context("invalid REALITY key encoding")?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("REALITY key must be 32 bytes"))
}

pub(super) fn parse_id(text: &str) -> Result<[u8; 8]> {
    ensure!(
        text.len() <= 16
            && text.len().is_multiple_of(2)
            && text.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid REALITY short ID"
    );
    let mut output = [0u8; 8];
    for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        let hex = std::str::from_utf8(pair)?;
        output[index] = u8::from_str_radix(hex, 16)?;
    }
    Ok(output)
}

fn session_key(shared: [u8; 32], random: &[u8]) -> Result<[u8; 32]> {
    ensure!(shared != [0; 32], "invalid X25519 agreement");
    struct KeyLength;
    impl hkdf::KeyType for KeyLength {
        fn len(&self) -> usize {
            32
        }
    }
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &random[..20]);
    let master = salt.extract(&shared);
    let mut key = [0u8; 32];
    master
        .expand(&[b"REALITY"], KeyLength)
        .and_then(|result| result.fill(&mut key))
        .map_err(|_| anyhow::anyhow!("REALITY key derivation failed"))?;
    Ok(key)
}

fn aead_key(key: &[u8; 32]) -> aead::LessSafeKey {
    aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, key).expect("AES key size is fixed"),
    )
}

fn nonce(random: &[u8]) -> aead::Nonce {
    aead::Nonce::assume_unique_for_key(
        random[20..]
            .try_into()
            .expect("ClientHello random is 32 bytes"),
    )
}

fn unix_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
