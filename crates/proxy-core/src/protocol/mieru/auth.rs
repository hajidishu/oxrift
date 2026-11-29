use std::{
    collections::{HashSet, VecDeque},
    num::NonZeroU32,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{AeadInOut, KeyInit},
};
use ring::{
    digest::{self, SHA256},
    pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use uuid::Uuid;

pub(super) const NONCE_SIZE: usize = 24;
pub(super) const TAG_SIZE: usize = 16;
const PERIOD: u64 = 120;

pub struct Account {
    name: String,
    password_hash: [u8; 32],
    keys: Mutex<Option<(u64, [[u8; 32]; 3])>>,
}

impl Account {
    pub fn new(name: String, password: &str) -> Result<Self> {
        ensure!(
            !name.is_empty() && !password.is_empty(),
            "Mieru credentials must be nonempty"
        );
        let mut hash = digest::Context::new(&SHA256);
        hash.update(password.as_bytes());
        hash.update(&[0]);
        hash.update(name.as_bytes());
        Ok(Self {
            name,
            password_hash: hash.finish().as_ref().try_into().expect("SHA-256 length"),
            keys: Mutex::new(None),
        })
    }

    pub(super) fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&derive(&self.password_hash, epoch()).into())
    }

    fn ciphers(&self, time: u64) -> [[u8; 32]; 3] {
        let mut keys = self.keys.lock().expect("Mieru key lock poisoned");
        match *keys {
            Some((period, entries)) if period == time => entries,
            _ => {
                let entries = [
                    time,
                    time.saturating_sub(PERIOD),
                    time.saturating_add(PERIOD),
                ]
                .map(|stamp| derive(&self.password_hash, stamp));
                *keys = Some((time, entries));
                entries
            }
        }
    }

    fn hint(&self, nonce: &[u8; NONCE_SIZE]) -> [u8; 4] {
        let mut hash = digest::Context::new(&SHA256);
        hash.update(self.name.as_bytes());
        hash.update(&nonce[..16]);
        hash.finish().as_ref()[..4]
            .try_into()
            .expect("four-byte Mieru hint")
    }

    pub(super) fn nonce(&self) -> Result<[u8; NONCE_SIZE]> {
        fresh_nonce(Some(self))
    }
}

fn derive(password: &[u8; 32], time: u64) -> [u8; 32] {
    let salt = digest::digest(&SHA256, &time.to_be_bytes());
    let mut key = [0; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(64).expect("nonzero iterations"),
        salt.as_ref(),
        password,
        &mut key,
    );
    key
}

fn epoch() -> u64 {
    (unix_seconds() + PERIOD / 2) / PERIOD * PERIOD
}

pub(super) fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(super) fn fresh_nonce(account: Option<&Account>) -> Result<[u8; NONCE_SIZE]> {
    let mut nonce = [0; NONCE_SIZE];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| anyhow::anyhow!("system randomness unavailable"))?;
    if let Some(account) = account {
        let hint = account.hint(&nonce);
        nonce[NONCE_SIZE - 4..].copy_from_slice(&hint);
    }
    Ok(nonce)
}

#[derive(Default)]
struct Replay {
    live: HashSet<[u8; NONCE_SIZE]>,
    order: VecDeque<(Instant, [u8; NONCE_SIZE])>,
}

pub struct Accounts {
    users: Vec<(Uuid, Account)>,
    require_hint: bool,
    replay: Arc<Mutex<Replay>>,
}

impl Accounts {
    pub fn new(users: Vec<(Uuid, Account)>, require_hint: bool, previous: Option<&Self>) -> Self {
        Self {
            users,
            require_hint,
            replay: previous
                .map(|accounts| accounts.replay.clone())
                .unwrap_or_default(),
        }
    }

    pub(super) fn identify(
        &self,
        nonce: &[u8; NONCE_SIZE],
        metadata: &[u8; 32],
        tag: &[u8; TAG_SIZE],
    ) -> Result<(Uuid, XChaCha20Poly1305, [u8; 32])> {
        let time = epoch();
        let matches_hint = |account: &Account| account.hint(nonce) == nonce[NONCE_SIZE - 4..];
        let open = |uuid, account: &Account| {
            for key in account.ciphers(time) {
                let cipher = XChaCha20Poly1305::new(&key.into());
                let mut plaintext = *metadata;
                if decrypt(&cipher, nonce, &mut plaintext, tag).is_ok() {
                    return Some((uuid, cipher, plaintext));
                }
            }
            None
        };
        for (uuid, account) in &self.users {
            if matches_hint(account)
                && let Some(result) = open(*uuid, account)
            {
                return Ok(result);
            }
        }
        if !self.require_hint {
            for (uuid, account) in &self.users {
                if !matches_hint(account)
                    && let Some(result) = open(*uuid, account)
                {
                    return Ok(result);
                }
            }
        }
        bail!("invalid Mieru credentials")
    }

    pub(super) fn remember(&self, nonce: [u8; NONCE_SIZE]) -> Result<()> {
        let now = Instant::now();
        let mut replay = self.replay.lock().expect("Mieru replay lock poisoned");
        while replay.order.front().is_some_and(|(when, _)| *when <= now) {
            let (_, nonce) = replay
                .order
                .pop_front()
                .context("Mieru replay queue empty")?;
            replay.live.remove(&nonce);
        }
        ensure!(
            replay.live.len() < 262_144 && replay.live.insert(nonce),
            "replayed Mieru handshake or replay cache at capacity"
        );
        replay
            .order
            .push_back((now + Duration::from_secs(PERIOD * 3), nonce));
        Ok(())
    }
}

pub(super) fn decrypt(
    cipher: &XChaCha20Poly1305,
    nonce: &[u8; NONCE_SIZE],
    payload: &mut [u8],
    tag: &[u8; TAG_SIZE],
) -> Result<()> {
    cipher
        .decrypt_inout_detached(nonce.into(), &[], payload.into(), tag.into())
        .map_err(|_| anyhow::anyhow!("invalid Mieru authentication tag"))
}

pub(super) fn encrypt(
    cipher: &XChaCha20Poly1305,
    nonce: &[u8; NONCE_SIZE],
    payload: &mut [u8],
) -> Result<[u8; TAG_SIZE]> {
    let tag = cipher
        .encrypt_inout_detached(nonce.into(), &[], payload.into())
        .map_err(|_| anyhow::anyhow!("Mieru encryption failed"))?;
    Ok(tag.into())
}
