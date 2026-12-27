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

    fn open(&mut self, data: &mut [u8], aad: &[u8]) -> io::Result<()> {
        let nonce = self.next()?;
        self.key
            .open_in_place(nonce, Aad::from(aad), data)
            .map_err(|_| invalid("invalid Snell record authentication"))?;
        Ok(())
    }

    fn append(&mut self, wire: &mut Vec<u8>, data: &[u8], aad_len: usize) -> io::Result<()> {
        let start = wire.len();
        wire.extend_from_slice(data);
        let nonce = self.next()?;
        let (prior, body) = wire.split_at_mut(start);
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(&prior[start - aad_len..]), body)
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
    seq: u32,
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
    seq: u32,
    window: usize,
    last: Option<Instant>,
    packet: bool,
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

    pub(super) fn set_packet_mode(&mut self, packet: bool) {
        self.writer.packet = packet;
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
        let shape = self.profile.shape.as_deref();
        let raw = self.profile.raw;
        let tag = if raw { 0 } else { TAG_LENGTH };
        if !raw && state.cipher.is_none() {
            let size = shape.map_or(SALT_LENGTH, |p| p.salt_len);
            if !ready!(state.fill(&mut self.socket, cx, size))? {
                state.eof = true;
                return Poll::Ready(Ok(()));
            }
            let salt = match shape {
                Some(p) => p.unpack(&state.input),
                None => state.input[..].try_into().unwrap(),
            };
            state.cipher = Some(Cipher::new(&self.profile, &salt)?);
            state.salt = Some(salt);
        }
        if state.body.is_none() {
            let prefix = shape.map_or(0, |p| p.prefix_len(state.seq));
            let length = if self.profile.version >= 4 { 7 } else { 2 };
            if !ready!(state.fill(&mut self.socket, cx, prefix + length + tag))? {
                state.eof = true;
                return Poll::Ready(Ok(()));
            }
            let (aad, head) = state.input.split_at_mut(prefix);
            if let Some(cipher) = state.cipher.as_mut() {
                cipher.open(head, aad)?;
            }
            let (padding, payload) = if length == 7 {
                if head[0] != 4
                    || (self.profile.version == 6 && shape.is_none() && head[1..5] != [0; 4])
                {
                    return Poll::Ready(Err(invalid("invalid Snell record header")));
                }
                (word(&head[3..5]), word(&head[5..7]))
            } else {
                (0, word(&head[..2]))
            };
            if (shape.is_none() && (padding > MAX_RECORD || (payload == 0 && padding != 0)))
                || payload > super::max_payload(self.profile.version)
            {
                return Poll::Ready(Err(invalid("invalid Snell record length")));
            }
            state.body = Some((padding, payload));
        }
        let (padding, payload) = state.body.unwrap();
        let total = padding + payload + if payload > 0 { tag } else { 0 };
        if !ready!(state.fill(&mut self.socket, cx, total))? {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        let id = state.seq;
        state.seq = state.seq.wrapping_add(1);
        state.body = None;
        if payload == 0 {
            state.logical_eof = true;
            state.eof = true;
            return Poll::Ready(Ok(()));
        }
        let (padding, encrypted) = state.input.split_at_mut(padding);
        if let Some(cipher) = state.cipher.as_mut() {
            if let Some(p) = shape {
                p.interleave(id, padding, encrypted);
                cipher.open(encrypted, padding)?;
            } else {
                exchange_padding(padding, encrypted);
                cipher.open(encrypted, &[])?;
            }
        }
        if let (Some(salt), Some(replay)) = (state.salt.take(), self.profile.replay.as_ref()) {
            replay.check(salt)?;
        }
        state.plaintext.clear();
        state.plaintext.extend_from_slice(&encrypted[..payload]);
        state.offset = 0;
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
        if self.profile.raw {
            writer.pending.extend_from_slice(&[4, 0, 0, 0, 0]);
            writer
                .pending
                .extend_from_slice(&(data.len() as u16).to_be_bytes());
            writer.pending.extend_from_slice(data);
            return Ok(());
        }
        let shape = self.profile.shape.as_deref();
        let rng = SystemRandom::new();
        let first = writer.cipher.is_none();
        if first {
            let mut salt = [0; SALT_LENGTH];
            rng.fill(&mut salt)
                .map_err(|_| invalid("Snell randomness unavailable"))?;
            writer.cipher = Some(Cipher::new(&self.profile, &salt)?);
            if let Some(p) = shape {
                p.pack(&mut writer.pending, salt);
            } else {
                writer.pending.extend_from_slice(&salt);
            }
        }
        let cipher = writer.cipher.as_mut().unwrap();
        if let Some(p) = shape {
            let id = writer.seq;
            writer.seq = writer.seq.wrapping_add(1);
            let prefix = p.prefix_len(id);
            let pad = p.padding_len(id, data.len(), prefix, first);
            let mut header = [4, 0, 0, 0, 0, 0, 0];
            header[3..5].copy_from_slice(&(pad as u16).to_be_bytes());
            header[5..].copy_from_slice(&(data.len() as u16).to_be_bytes());
            let wire = &mut writer.pending;
            p.fill(wire, id, prefix);
            cipher.append(wire, &header, prefix)?;
            let start = wire.len();
            p.fill(wire, id, pad);
            if !data.is_empty() {
                cipher.append(wire, data, pad)?;
                let (padding, body) = wire[start..].split_at_mut(pad);
                p.interleave(id, padding, body);
            }
        } else if self.profile.version >= 4 {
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
            cipher.append(&mut writer.pending, &header, 0)?;
            let start = writer.pending.len();
            writer.pending.resize(start + padding, 0);
            if padding != 0 {
                rng.fill(&mut writer.pending[start..])
                    .map_err(|_| invalid("Snell randomness unavailable"))?;
            }
            if !data.is_empty() {
                cipher.append(&mut writer.pending, data, 0)?;
            }
            let (padding, encrypted) = writer.pending[start..].split_at_mut(padding);
            exchange_padding(padding, encrypted);
        } else {
            cipher.append(&mut writer.pending, &(data.len() as u16).to_be_bytes(), 0)?;
            if !data.is_empty() {
                cipher.append(&mut writer.pending, data, 0)?;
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
        let stream = self.as_mut().get_mut();
        let mut size = data.len().min(super::max_payload(stream.profile.version));
        if size != 0 {
            if let Some(shape) = stream.profile.shape.as_ref() {
                let w = &mut stream.writer;
                let limit = shape.payload_limit(w.seq, &mut w.window, &mut w.last);
                if !w.packet {
                    size = size.min(limit);
                }
            }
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
