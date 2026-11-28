use std::io;

use md5::{Digest, Md5};
use ring::{aead, digest};
use uuid::Uuid;

pub(super) const TAG: usize = 16;

pub(super) fn command_key(uuid: Uuid) -> [u8; 16] {
    let mut md5 = Md5::new();
    md5.update(uuid.as_bytes());
    md5.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    md5.finalize().into()
}

pub(super) fn derive<const N: usize>(key: &[u8], path: &[&[u8]]) -> [u8; N] {
    let hash = nested_hash(path, &[key]);
    hash[..N].try_into().expect("VMess KDF output length")
}

// Each path component defines a new HMAC whose hash is the preceding HMAC.
fn nested_hash(path: &[&[u8]], message: &[&[u8]]) -> [u8; 32] {
    fn hmac_pads(key: &[u8]) -> ([u8; 64], [u8; 64]) {
        let (mut inner, mut outer) = ([0x36; 64], [0x5c; 64]);
        for (index, byte) in key.iter().enumerate() {
            inner[index] ^= byte;
            outer[index] ^= byte;
        }
        (inner, outer)
    }
    if let Some((key, rest)) = path.split_last() {
        let (inner, outer) = hmac_pads(key);
        // There are at most three path components in the wire protocol.
        let mut input: [&[u8]; 8] = [&[]; 8];
        input[0] = &inner;
        input[1..=message.len()].copy_from_slice(message);
        let hash = nested_hash(rest, &input[..=message.len()]);
        nested_hash(rest, &[&outer, &hash])
    } else {
        let (inner, outer) = hmac_pads(b"VMess AEAD KDF");
        let mut hash = digest::Context::new(&digest::SHA256);
        hash.update(&inner);
        for part in message {
            hash.update(part);
        }
        let inner_hash = hash.finish();
        let mut hash = digest::Context::new(&digest::SHA256);
        hash.update(&outer);
        hash.update(inner_hash.as_ref());
        hash.finish().as_ref().try_into().expect("SHA-256 length")
    }
}

pub(super) fn aes_gcm(key: &[u8; 16]) -> aead::LessSafeKey {
    aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_128_GCM, key).expect("AES-128 key length"),
    )
}

pub(super) fn chacha20(key: &[u8; 16]) -> aead::LessSafeKey {
    let first = Md5::digest(key);
    let second = Md5::digest(first);
    let mut key = [0; 32];
    key[..16].copy_from_slice(&first);
    key[16..].copy_from_slice(&second);
    aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &key).expect("ChaCha20 key length"),
    )
}

pub(super) fn seal(
    key: &aead::LessSafeKey,
    iv: [u8; 12],
    aad: &[u8],
    bytes: &mut Vec<u8>,
) -> io::Result<()> {
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(iv),
        aead::Aad::from(aad),
        bytes,
    )
    .map_err(|_| invalid("VMess sealing failed"))
}

pub(super) fn open(
    key: &aead::LessSafeKey,
    iv: [u8; 12],
    aad: &[u8],
    bytes: &mut [u8],
) -> io::Result<usize> {
    key.open_in_place(
        aead::Nonce::assume_unique_for_key(iv),
        aead::Aad::from(aad),
        bytes,
    )
    .map(|clear| clear.len())
    .map_err(|_| invalid("invalid VMess authentication tag"))
}

pub(super) fn random(bytes: &mut [u8]) -> io::Result<()> {
    use ring::rand::{SecureRandom, SystemRandom};
    SystemRandom::new()
        .fill(bytes)
        .map_err(|_| io::Error::other("system randomness unavailable"))
}

pub(super) fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

pub(super) fn fnv1a(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811c_9dc5, |sum, &byte| {
        (sum ^ u32::from(byte)).wrapping_mul(0x0100_0193)
    })
}

pub(super) fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
