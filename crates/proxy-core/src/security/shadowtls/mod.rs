mod client;
mod record;
mod server;
mod stream;

pub(crate) use client::Client;
pub(crate) use server::Server;
pub(crate) use stream::Tunnel;

use anyhow::{Result, ensure};
use aws_lc_rs::constant_time::verify_slices_are_equal;
use ring::hmac;
use sha2::{Digest, Sha256};
use std::path::Path;
use zeroize::Zeroizing;

const TAG: usize = 4;
const SID_END: usize = 71;
const APPLICATION: u8 = 23;
const HANDSHAKE: u8 = 22;

struct Secret {
    key: hmac::Key,
    mask: Sha256,
}

impl Secret {
    fn new(value: &proxy_config::SecretValue, base: &Path) -> Result<Self> {
        let bytes = Zeroizing::new(value.read(base)?);
        ensure!(!bytes.is_empty(), "empty ShadowTLS password");
        Ok(Self {
            key: hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, bytes.as_bytes()),
            mask: Sha256::new().chain_update(bytes.as_bytes()),
        })
    }

    fn signature(&self, hello: &[u8]) -> [u8; TAG] {
        let mut mac = hmac::Context::with_key(&self.key);
        mac.update(&hello[..SID_END - TAG]);
        mac.update(&[0; TAG]);
        mac.update(&hello[SID_END..]);
        tag(&mac)
    }

    fn session(&self, random: &[u8]) -> Session {
        let mut mac = hmac::Context::with_key(&self.key);
        mac.update(random);
        let mut client = mac.clone();
        client.update(b"C");
        let mut server = mac.clone();
        server.update(b"S");
        Session {
            mask: self.mask.clone().chain_update(random).finalize().into(),
            handshake: Mac(mac),
            client: Mac(client),
            server: Mac(server),
        }
    }
}

fn tag(mac: &hmac::Context) -> [u8; TAG] {
    mac.clone().sign().as_ref()[..TAG].try_into().unwrap()
}

struct Mac(hmac::Context);

impl Mac {
    fn sign(&mut self, data: &[u8], chained: bool) -> [u8; TAG] {
        self.0.update(data);
        let value = tag(&self.0);
        if chained {
            self.0.update(&value);
        }
        value
    }

    fn verify(&mut self, payload: &[u8], chained: bool) -> bool {
        let Some((expected, data)) = payload.split_at_checked(TAG) else {
            return false;
        };
        let mut next = Self(self.0.clone());
        let value = next.sign(data, chained);
        if verify_slices_are_equal(expected, &value).is_err() {
            return false;
        }
        *self = next;
        true
    }
}

struct Session {
    mask: [u8; 32],
    handshake: Mac,
    client: Mac,
    server: Mac,
}

impl Session {
    fn transform(&self, data: &mut [u8]) {
        for (i, byte) in data.iter_mut().enumerate() {
            *byte ^= self.mask[i % 32];
        }
    }
}
