use std::{
    io,
    num::NonZeroUsize,
    pin::Pin,
    sync::Mutex,
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use argon2::{Algorithm, Argon2, Params, Version};
use lru::LruCache;
use ring::{
    aead::{AES_128_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zeroize::Zeroizing;

use super::Profile;

pub(super) const MAX_RECORD: usize = 0x3fff;
const SALT_LENGTH: usize = 16;
const TAG_LENGTH: usize = 16;

pub(super) struct Replay(Mutex<LruCache<[u8; SALT_LENGTH], Instant>>);

impl Default for Replay {
    fn default() -> Self {
        Self(Mutex::new(LruCache::new(
            NonZeroUsize::new(32_768).unwrap(),
        )))
    }
}

impl Replay {
    fn check(&self, salt: [u8; SALT_LENGTH]) -> io::Result<()> {
        let now = Instant::now();
        let mut salts = self.0.lock().expect("Snell replay lock poisoned");
        if salts
            .peek(&salt)
            .is_some_and(|time| now.duration_since(*time) < Duration::from_secs(600))
        {
            return Err(invalid("replayed Snell request"));
        }
        salts.put(salt, now);
        Ok(())
    }
}

struct Cipher {
    key: LessSafeKey,
    nonce: [u8; 12],
}

impl Cipher {
    fn new(profile: &Profile, salt: &[u8]) -> io::Result<Self> {
        let params =
            Params::new(8, 3, 1, Some(32)).map_err(|_| invalid("invalid Snell KDF parameters"))?;
        let mut derived = Zeroizing::new([0; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(&profile.psk, salt, &mut *derived)
            .map_err(|_| invalid("Snell key derivation failed"))?;
        let algorithm = if profile.version == 1 {
            &CHACHA20_POLY1305
        } else {
            &AES_128_GCM
        };
        let key = UnboundKey::new(algorithm, &derived[..algorithm.key_len()])
            .map_err(|_| invalid("invalid Snell cipher key"))?;
        Ok(Self {
            key: LessSafeKey::new(key),
            nonce: [0; 12],
        })
    }

    fn next(&mut self) -> io::Result<Nonce> {
        let nonce = Nonce::assume_unique_for_key(self.nonce);
        for byte in &mut self.nonce {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                return Ok(nonce);
            }
        }
        Err(invalid("Snell nonce exhausted"))
    }

    fn open(&mut self, data: &mut [u8]) -> io::Result<()> {
        let nonce = self.next()?;
        self.key
            .open_in_place(nonce, Aad::empty(), data)
            .map_err(|_| invalid("invalid Snell record authentication"))?;
        Ok(())
    }

    fn append(&mut self, wire: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
        let start = wire.len();
        wire.extend_from_slice(data);
        let nonce = self.next()?;
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::empty(), &mut wire[start..])
            .map_err(|_| invalid("could not encrypt Snell record"))?;
        wire.extend_from_slice(tag.as_ref());
        Ok(())
    }
}

pub struct RecordStream<T> {
    socket: T,
    profile: Profile,
    reader: Reader,
    writer: Writer,
    expect_reply: bool,
    reuse: bool,
}

#[derive(Default)]
struct Reader {
    cipher: Option<Cipher>,
    salt: Option<[u8; SALT_LENGTH]>,
    input: Vec<u8>,
    filled: usize,
    body: Option<(usize, usize)>,
    plaintext: Vec<u8>,
    offset: usize,
    eof: bool,
    logical_eof: bool,
}

#[derive(Default)]
struct Writer {
    cipher: Option<Cipher>,
    pending: Vec<u8>,
    offset: usize,
    logical_eof: bool,
}

impl<T> RecordStream<T> {
    pub(super) fn new(socket: T, profile: Profile) -> Self {
        Self {
            socket,
            profile,
            reader: Reader::default(),
            writer: Writer::default(),
            expect_reply: false,
            reuse: false,
        }
    }
    pub fn version(&self) -> u8 {
        self.profile.version
    }

    pub(super) fn set_reuse(&mut self, reuse: bool) {
        self.reuse = reuse;
    }

    pub fn restart(&mut self) -> bool {
        if !self.reuse || !self.reader.logical_eof || !self.writer.logical_eof {
            return false;
        }
        self.reader.eof = false;
        self.reader.logical_eof = false;
        self.writer.logical_eof = false;
        true
    }

    pub(super) fn expect_reply(&mut self) {
        self.expect_reply = true;
    }
}

impl<T: AsyncRead + Unpin> RecordStream<T> {
    fn poll_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let state = &mut self.reader;
        if state.eof {
            return Poll::Ready(Ok(()));
        }
        if state.cipher.is_none() {
            if !ready!(state.fill(&mut self.socket, cx, SALT_LENGTH))? {
                state.eof = true;
                return Poll::Ready(Ok(()));
            }
            let salt: [u8; SALT_LENGTH] = state.input[..].try_into().unwrap();
            state.cipher = Some(Cipher::new(&self.profile, &salt)?);
            state.salt = Some(salt);
        }
        if state.body.is_none() {
            let shaped = self.profile.version >= 4;
            let length = if shaped { 7 } else { 2 };
            if !ready!(state.fill(&mut self.socket, cx, length + TAG_LENGTH))? {
                state.eof = true;
                return Poll::Ready(Ok(()));
            }
            state.cipher.as_mut().unwrap().open(&mut state.input)?;
            let (padding, payload) = if shaped {
                if state.input[0] != 4 {
                    return Poll::Ready(Err(invalid("invalid Snell record version")));
                }
                if self.profile.version == 6 && state.input[1..5] != [0; 4] {
                    return Poll::Ready(Err(invalid(
                        "unexpected padding or reserved bytes in Snell v6",
                    )));
                }
                (word(&state.input[3..5]), word(&state.input[5..7]))
            } else {
                (0, word(&state.input[..2]))
            };
            if padding > MAX_RECORD
                || payload > super::max_payload(self.profile.version)
                || (payload == 0 && padding != 0)
            {
                return Poll::Ready(Err(invalid("invalid Snell record length")));
            }
            if payload == 0 {
                state.logical_eof = true;
                state.eof = true;
                return Poll::Ready(Ok(()));
            }
            state.body = Some((padding, payload));
        }
        let (padding, payload) = state.body.unwrap();
        if !ready!(state.fill(&mut self.socket, cx, padding + payload + TAG_LENGTH))? {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        let (padding, encrypted) = state.input.split_at_mut(padding);
        exchange_padding(padding, encrypted);
        state.cipher.as_mut().unwrap().open(encrypted)?;
        if let (Some(salt), Some(replay)) = (state.salt.take(), self.profile.replay.as_ref()) {
            replay.check(salt)?;
        }
        state.plaintext.clear();
        state.plaintext.extend_from_slice(&encrypted[..payload]);
        state.offset = 0;
        state.body = None;
        Poll::Ready(Ok(()))
    }
}

impl Reader {
    fn fill(
        &mut self,
        socket: &mut (impl AsyncRead + Unpin),
        cx: &mut Context<'_>,
        size: usize,
    ) -> Poll<io::Result<bool>> {
        self.input.resize(size, 0);
        while self.filled < size {
            let mut buf = ReadBuf::new(&mut self.input[self.filled..]);
            ready!(Pin::new(&mut *socket).poll_read(cx, &mut buf))?;
            if buf.filled().is_empty() {
                return Poll::Ready(if self.filled == 0 {
                    Ok(false)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            self.filled += buf.filled().len();
        }
        self.filled = 0;
        Poll::Ready(Ok(true))
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for RecordStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let state = &mut *self;
        if state.reader.offset == state.reader.plaintext.len() {
            ready!(state.poll_record(cx))?;
        }
        if state.expect_reply {
            if state.reader.plaintext.first() != Some(&0) {
                return Poll::Ready(Err(invalid("Snell server rejected the request")));
            }
            state.expect_reply = false;
            state.reader.offset = 1;
            if state.reader.plaintext.len() == 1 {
                ready!(state.poll_record(cx))?;
            }
        }
        let reader = &mut state.reader;
        let size = buf.remaining().min(reader.plaintext.len() - reader.offset);
        buf.put_slice(&reader.plaintext[reader.offset..reader.offset + size]);
        reader.offset += size;
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> RecordStream<T> {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let writer = &mut self.writer;
        while writer.offset < writer.pending.len() {
            let size = ready!(
                Pin::new(&mut self.socket).poll_write(cx, &writer.pending[writer.offset..])
            )?;
            if size == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            writer.offset += size;
        }
        writer.offset = 0;
        writer.pending.clear();
        Poll::Ready(Ok(()))
    }

    fn frame(&mut self, data: &[u8]) -> io::Result<()> {
        let writer = &mut self.writer;
        let rng = SystemRandom::new();
        let first = writer.cipher.is_none();
        if first {
            let mut salt = [0; SALT_LENGTH];
            rng.fill(&mut salt)
                .map_err(|_| invalid("Snell randomness unavailable"))?;
            writer.cipher = Some(Cipher::new(&self.profile, &salt)?);
            writer.pending.extend_from_slice(&salt);
        }
        let cipher = writer.cipher.as_mut().unwrap();
        if self.profile.version >= 4 {
            let mut header = [4, 0, 0, 0, 0, 0, 0];
            let mut sample = [0];
            let padded = first && self.profile.version < 6 && !data.is_empty();
            if padded {
                rng.fill(&mut sample)
                    .map_err(|_| invalid("Snell randomness unavailable"))?;
            }
            let padding = if padded {
                256 + usize::from(sample[0])
            } else {
                0
            };
            header[3..5].copy_from_slice(&(padding as u16).to_be_bytes());
            header[5..].copy_from_slice(&(data.len() as u16).to_be_bytes());
            cipher.append(&mut writer.pending, &header)?;
            let start = writer.pending.len();
            writer.pending.resize(start + padding, 0);
            if padding != 0 {
                rng.fill(&mut writer.pending[start..])
                    .map_err(|_| invalid("Snell randomness unavailable"))?;
            }
            if !data.is_empty() {
                cipher.append(&mut writer.pending, data)?;
            }
            let (padding, encrypted) = writer.pending[start..].split_at_mut(padding);
            exchange_padding(padding, encrypted);
        } else {
            cipher.append(&mut writer.pending, &(data.len() as u16).to_be_bytes())?;
            if !data.is_empty() {
                cipher.append(&mut writer.pending, data)?;
            }
        }
        Ok(())
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for RecordStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.writer.logical_eof {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.drain(cx))?;
        let size = data.len().min(super::max_payload(self.profile.version));
        if size != 0 {
            self.frame(&data[..size])?;
        }
        Poll::Ready(Ok(size))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        if self.reuse {
            if !self.writer.logical_eof {
                self.frame(&[])?;
                self.writer.logical_eof = true;
            }
            ready!(self.drain(cx))?;
            Pin::new(&mut self.socket).poll_flush(cx)
        } else {
            Pin::new(&mut self.socket).poll_shutdown(cx)
        }
    }
}

fn exchange_padding(padding: &mut [u8], encrypted: &mut [u8]) {
    for (left, right) in padding.iter_mut().zip(encrypted).step_by(2) {
        std::mem::swap(left, right);
    }
}

fn word(bytes: &[u8]) -> usize {
    u16::from_be_bytes(bytes.try_into().unwrap()).into()
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
