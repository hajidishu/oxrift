use std::{
    collections::{HashSet, VecDeque},
    io::{self, Cursor},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use aes::{
    Aes128,
    cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit},
};
use anyhow::{Context, Result, bail, ensure};
use ring::digest::{SHA256, digest};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use super::{
    Command, OutboundCommand,
    crypto::{self, TAG},
};
use crate::{Stream, protocol::Destination};

const WINDOW: u64 = 120;
const REPLAY_CAPACITY: usize = 1_048_576;

pub(super) const CHUNK: u8 = 1;
pub(super) const MASK: u8 = 4;
pub(super) const PADDING: u8 = 8;
const AUTH_LENGTH: u8 = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Cipher {
    Aes128Gcm = 3,
    Chacha20 = 4,
    None = 5,
    Zero = 6,
}

impl Cipher {
    pub fn named(name: &str) -> Result<Self> {
        match name {
            "auto" | "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "chacha20-poly1305" => Ok(Self::Chacha20),
            "none" => Ok(Self::None),
            "zero" => Ok(Self::Zero),
            _ => bail!("unsupported VMess body cipher"),
        }
    }

    fn decode(value: u8) -> Result<Self> {
        match value {
            3 => Ok(Self::Aes128Gcm),
            4 => Ok(Self::Chacha20),
            5 => Ok(Self::None),
            6 => Ok(Self::Zero),
            _ => bail!("unsupported VMess body cipher"),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Keys {
    pub key: [u8; 16],
    pub iv: [u8; 16],
}

impl Keys {
    pub fn response(self) -> Self {
        Self {
            key: digest(&SHA256, &self.key).as_ref()[..16]
                .try_into()
                .expect("SHA-256 length"),
            iv: digest(&SHA256, &self.iv).as_ref()[..16]
                .try_into()
                .expect("SHA-256 length"),
        }
    }
}

pub(super) struct Header {
    pub keys: Keys,
    pub response: u8,
    pub cipher: Cipher,
    pub options: u8,
    pub udp: bool,
}

fn unix_time() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

struct User {
    uuid: Uuid,
    key: [u8; 16],
    authentication: Aes128,
}

impl User {
    fn new(uuid: Uuid) -> Self {
        let key = crypto::command_key(uuid);
        let auth_key = crypto::derive::<16>(&key, &[b"AES Auth ID Encryption"]);
        Self {
            uuid,
            key,
            authentication: Aes128::new(&auth_key.into()),
        }
    }
}

#[derive(Default)]
struct Replay {
    ids: HashSet<[u8; 16]>,
    expiry: VecDeque<(Instant, [u8; 16])>,
}

pub struct Server {
    users: Vec<User>,
    replay: Arc<Mutex<Replay>>,
}

impl Server {
    pub fn new(users: impl IntoIterator<Item = Uuid>, previous: Option<&Self>) -> Self {
        Self {
            users: users.into_iter().map(User::new).collect(),
            replay: previous
                .map(|server| server.replay.clone())
                .unwrap_or_default(),
        }
    }

    fn authenticate(&self, auth_id: &[u8; 16]) -> Result<&User> {
        let now = unix_time()?;
        self.users
            .iter()
            .find(|user| {
                let mut bytes = (*auth_id).into();
                user.authentication.decrypt_block(&mut bytes);
                let time = u64::from_be_bytes(bytes[..8].try_into().expect("VMess timestamp"));
                time.abs_diff(now) <= WINDOW
                    && crypto::crc32(&bytes[..12]).to_be_bytes() == bytes[12..]
            })
            .context("unknown or expired VMess authentication")
    }

    fn prevent_replay(&self, id: [u8; 16]) -> Result<()> {
        let mut replay = self.replay.lock().expect("VMess replay lock poisoned");
        let now = Instant::now();
        while replay
            .expiry
            .front()
            .is_some_and(|(expiry, _)| *expiry <= now)
        {
            let (_, expired) = replay.expiry.pop_front().expect("expired replay record");
            replay.ids.remove(&expired);
        }
        ensure!(
            replay.ids.len() < REPLAY_CAPACITY,
            "VMess replay cache is full"
        );
        ensure!(replay.ids.insert(id), "replayed VMess authentication");
        replay
            .expiry
            .push_back((now + Duration::from_secs(WINDOW * 2 + 1), id));
        Ok(())
    }

    pub(super) async fn read(&self, stream: &mut Stream) -> Result<(Uuid, Header, Command)> {
        let mut bytes = [0; 42];
        stream.read_exact(&mut bytes).await?;
        let auth: [u8; 16] = bytes[..16].try_into().expect("VMess auth ID");
        let user = self.authenticate(&auth)?;
        let (length, nonce) = bytes[16..].split_at_mut(18);
        request_decrypt(&user.key, &auth, nonce, length, true)?;
        let size = usize::from(u16::from_be_bytes([length[0], length[1]]));
        ensure!(
            (42..=320).contains(&size),
            "invalid VMess request header length"
        );
        let mut header = vec![0; size + TAG];
        stream.read_exact(&mut header).await?;
        request_decrypt(&user.key, &auth, nonce, &mut header, false)?;
        self.prevent_replay(auth)?;
        let (header, command) = decode(&header[..size]).await?;
        Ok((user.uuid, header, command))
    }
}

async fn decode(bytes: &[u8]) -> Result<(Header, Command)> {
    let end = bytes.len() - 4;
    ensure!(
        crypto::fnv1a(&bytes[..end]).to_be_bytes() == bytes[end..],
        "invalid VMess header checksum"
    );
    ensure!(bytes[0] == 1, "invalid VMess version");
    let keys = Keys {
        iv: bytes[1..17].try_into()?,
        key: bytes[17..33].try_into()?,
    };
    let cipher = Cipher::decode(bytes[35] & 15)?;
    let mut options = bytes[34];
    // The experiment reuses an AEAD key and nonce sequence in both directions.
    ensure!(
        options & AUTH_LENGTH == 0,
        "VMess AuthenticatedLength is unsupported"
    );
    let udp = bytes[37] == 2;
    if cipher == Cipher::Zero {
        options = 0;
    }
    ensure!(
        options & PADDING == 0 || options & MASK != 0,
        "VMess padding requires masking"
    );
    ensure!(
        options & CHUNK != 0 || !udp && matches!(cipher, Cipher::None | Cipher::Zero),
        "VMess request requires chunked body"
    );
    let padding = usize::from(bytes[35] >> 4);
    ensure!(end >= 38 + padding, "invalid VMess padding length");
    let mut cursor = Cursor::new(&bytes[38..end - padding]);
    let command = match bytes[37] {
        1 => {
            let target = Destination::read_vless_endpoint(&mut cursor).await?;
            crate::protocol::uot::validate_stream_target(&target)?;
            Command::Tcp(target)
        }
        2 => Command::Udp(Destination::read_vless(&mut cursor).await?),
        3 => Command::Xudp,
        _ => bail!("unsupported VMess command"),
    };
    ensure!(
        cursor.position() as usize == cursor.get_ref().len(),
        "invalid VMess address length"
    );
    Ok((
        Header {
            keys,
            response: bytes[33],
            cipher,
            options,
            udp,
        },
        command,
    ))
}

pub(super) async fn write(
    stream: &mut Stream,
    uuid: Uuid,
    cipher: Cipher,
    command: OutboundCommand<'_>,
) -> Result<Header> {
    let mut seed = [0; 46];
    crypto::random(&mut seed)?;
    let keys = Keys {
        iv: seed[..16].try_into()?,
        key: seed[16..32].try_into()?,
    };
    let response = seed[32];
    let (kind, destination) = match command {
        OutboundCommand::Tcp(target) => (1, Some(target)),
        OutboundCommand::Udp(target) => (2, Some(target)),
        OutboundCommand::Xudp => (3, None),
    };
    let udp = kind == 2;
    let options = match cipher {
        Cipher::Zero if kind != 1 => bail!("VMess zero cipher requires TCP"),
        Cipher::None if kind != 1 => CHUNK,
        Cipher::None | Cipher::Zero => 0,
        _ => CHUNK | MASK | PADDING,
    };
    let wire_cipher = if cipher == Cipher::Zero {
        Cipher::None
    } else {
        cipher
    };
    let padding = usize::from(seed[33] & 15);
    let mut header = Vec::with_capacity(86);
    header.push(1);
    header.extend_from_slice(&keys.iv);
    header.extend_from_slice(&keys.key);
    header.extend([
        response,
        options,
        (padding as u8) << 4 | wire_cipher as u8,
        0,
        kind,
    ]);
    if let Some(destination) = destination {
        destination.write_vless(&mut header);
    }
    let start = header.len();
    header.resize(start + padding, 0);
    crypto::random(&mut header[start..])?;
    let checksum = crypto::fnv1a(&header);
    header.extend_from_slice(&checksum.to_be_bytes());
    let user = User::new(uuid);
    let mut auth = [0; 16];
    auth[..8].copy_from_slice(&unix_time()?.to_be_bytes());
    auth[8..12].copy_from_slice(&seed[34..38]);
    let check = crypto::crc32(&auth[..12]);
    auth[12..].copy_from_slice(&check.to_be_bytes());
    let mut block = auth.into();
    user.authentication.encrypt_block(&mut block);
    let auth: [u8; 16] = block.into();
    let nonce = &seed[38..46];
    let mut length = (header.len() as u16).to_be_bytes().to_vec();
    request_encrypt(&user.key, &auth, nonce, &mut length, true)?;
    request_encrypt(&user.key, &auth, nonce, &mut header, false)?;
    let mut wire = Vec::with_capacity(auth.len() + length.len() + nonce.len() + header.len());
    wire.extend(auth);
    wire.extend(length);
    wire.extend(nonce);
    wire.extend(header);
    stream.write_all(&wire).await?;
    stream.flush().await?;
    Ok(Header {
        keys,
        response,
        cipher,
        options,
        udp,
    })
}

fn request_keys(
    key: &[u8; 16],
    auth: &[u8],
    nonce: &[u8],
    length: bool,
) -> (ring::aead::LessSafeKey, [u8; 12]) {
    let (key_label, iv_label): (&[u8], &[u8]) = if length {
        (
            b"VMess Header AEAD Key_Length",
            b"VMess Header AEAD Nonce_Length",
        )
    } else {
        (b"VMess Header AEAD Key", b"VMess Header AEAD Nonce")
    };
    (
        crypto::aes_gcm(&crypto::derive(key, &[key_label, auth, nonce])),
        crypto::derive(key, &[iv_label, auth, nonce]),
    )
}

fn request_encrypt(
    key: &[u8; 16],
    auth: &[u8],
    nonce: &[u8],
    data: &mut Vec<u8>,
    length: bool,
) -> io::Result<()> {
    let (key, iv) = request_keys(key, auth, nonce, length);
    crypto::seal(&key, iv, auth, data)
}

fn request_decrypt(
    key: &[u8; 16],
    auth: &[u8],
    nonce: &[u8],
    data: &mut [u8],
    length: bool,
) -> io::Result<()> {
    let (key, iv) = request_keys(key, auth, nonce, length);
    crypto::open(&key, iv, auth, data)?;
    Ok(())
}

fn response_keys(keys: Keys, length: bool) -> (ring::aead::LessSafeKey, [u8; 12]) {
    let (key_label, iv_label): (&[u8], &[u8]) = if length {
        (b"AEAD Resp Header Len Key", b"AEAD Resp Header Len IV")
    } else {
        (b"AEAD Resp Header Key", b"AEAD Resp Header IV")
    };
    (
        crypto::aes_gcm(&crypto::derive(&keys.key, &[key_label])),
        crypto::derive(&keys.iv, &[iv_label]),
    )
}

pub(super) async fn write_response(
    stream: &mut Stream,
    keys: Keys,
    response: u8,
) -> io::Result<()> {
    let (key, iv) = response_keys(keys, true);
    let mut size = vec![0, 4];
    crypto::seal(&key, iv, &[], &mut size)?;
    let (key, iv) = response_keys(keys, false);
    let mut header = vec![response, 0, 0, 0];
    crypto::seal(&key, iv, &[], &mut header)?;
    size.extend(header);
    stream.write_all(&size).await?;
    stream.flush().await
}

pub(super) fn read_response_part(keys: Keys, bytes: &mut [u8], length: bool) -> io::Result<()> {
    let (key, iv) = response_keys(keys, length);
    crypto::open(&key, iv, &[], bytes)?;
    Ok(())
}
