//! RFC 9001 v1 traffic protection for the secrets delivered by AWS-LC.
use bytes::BytesMut;
use quinn_proto::crypto::{CryptoError, HeaderKey, KeyPair, Keys, PacketKey};
use ring::{
    aead::{self, quic},
    hkdf,
};

pub(super) struct Secret {
    prk: hkdf::Prk,
    hash: hkdf::Algorithm,
    packet: &'static aead::Algorithm,
    header: &'static quic::Algorithm,
}

impl Secret {
    pub(super) fn new(cipher: u16, secret: &[u8]) -> Option<Self> {
        let (hash, packet, header) = match cipher {
            0x1301 => (hkdf::HKDF_SHA256, &aead::AES_128_GCM, &quic::AES_128),
            0x1302 => (hkdf::HKDF_SHA384, &aead::AES_256_GCM, &quic::AES_256),
            0x1303 => (hkdf::HKDF_SHA256, &aead::CHACHA20_POLY1305, &quic::CHACHA20),
            _ => return None,
        };
        Some(Self {
            prk: hkdf::Prk::new_less_safe(hash, secret),
            hash,
            packet,
            header,
        })
    }

    fn derive<T: hkdf::KeyType, R>(&self, label: &[u8], kind: T) -> R
    where
        for<'a> R: From<hkdf::Okm<'a, T>>,
    {
        let prefix = [0, kind.len() as u8, label.len() as u8];
        self.prk
            .expand(&[&prefix, label, &[0]], kind)
            .expect("fixed QUIC HKDF length")
            .into()
    }

    fn header(&self) -> Box<dyn HeaderKey> {
        Box::new(Header(self.derive(b"tls13 quic hp", self.header)))
    }

    fn packet(&self) -> Box<dyn PacketKey> {
        let key: aead::UnboundKey = self.derive(b"tls13 quic key", self.packet);
        let prefix = [0, 12, 13];
        struct Iv;
        impl hkdf::KeyType for Iv {
            fn len(&self) -> usize {
                12
            }
        }
        let mut iv = [0; 12];
        self.prk
            .expand(&[&prefix, b"tls13 quic iv", &[0]], Iv)
            .unwrap()
            .fill(&mut iv)
            .unwrap();
        Box::new(Packet(aead::LessSafeKey::new(key), iv))
    }

    fn update(&mut self) -> Box<dyn PacketKey> {
        self.prk = self.derive(b"tls13 quic ku", self.hash);
        self.packet()
    }
}

#[derive(Default)]
pub(super) struct Pair {
    pub read: Option<Secret>,
    pub write: Option<Secret>,
}

impl Pair {
    pub fn keys(&self) -> Option<Keys> {
        let (local, remote) = (self.write.as_ref()?, self.read.as_ref()?);
        Some(Keys {
            header: KeyPair {
                local: local.header(),
                remote: remote.header(),
            },
            packet: KeyPair {
                local: local.packet(),
                remote: remote.packet(),
            },
        })
    }
    pub fn next(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let (local, remote) = (self.write.as_mut()?, self.read.as_mut()?);
        Some(KeyPair {
            local: local.update(),
            remote: remote.update(),
        })
    }
}

struct Header(quic::HeaderProtectionKey);
impl Header {
    fn apply(&self, offset: usize, buf: &mut [u8], decrypt: bool) {
        let (head, data) = buf.split_at_mut(offset + 4);
        let mask = self.0.new_mask(&data[..16]).expect("QUIC sample size");
        let bits = if head[0] & 0x80 == 0 { 0x1f } else { 0x0f };
        let unmasked = if decrypt {
            head[0] ^ (mask[0] & bits)
        } else {
            head[0]
        };
        head[0] ^= mask[0] & bits;
        for (byte, m) in head[offset..]
            .iter_mut()
            .take(1 + (unmasked & 3) as usize)
            .zip(&mask[1..])
        {
            *byte ^= m;
        }
    }
}
impl HeaderKey for Header {
    fn encrypt(&self, offset: usize, buf: &mut [u8]) {
        self.apply(offset, buf, false)
    }
    fn decrypt(&self, offset: usize, buf: &mut [u8]) {
        self.apply(offset, buf, true)
    }
    fn sample_size(&self) -> usize {
        16
    }
}

struct Packet(aead::LessSafeKey, [u8; 12]);
impl Packet {
    fn nonce(&self, number: u64) -> aead::Nonce {
        let mut iv = self.1;
        for (b, n) in iv[4..].iter_mut().zip(number.to_be_bytes()) {
            *b ^= n;
        }
        aead::Nonce::assume_unique_for_key(iv)
    }
}
impl PacketKey for Packet {
    fn encrypt(&self, number: u64, buf: &mut [u8], header_len: usize) {
        let (header, payload) = buf.split_at_mut(header_len);
        let (body, tag) = payload.split_at_mut(payload.len() - 16);
        let auth = self
            .0
            .seal_in_place_separate_tag(self.nonce(number), aead::Aad::from(header), body)
            .expect("QUIC payload size");
        tag.copy_from_slice(auth.as_ref());
    }
    fn decrypt(
        &self,
        number: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let size = self
            .0
            .open_in_place(self.nonce(number), aead::Aad::from(header), payload)
            .map_err(|_| CryptoError)?
            .len();
        payload.truncate(size);
        Ok(())
    }
    fn tag_len(&self) -> usize {
        16
    }
    fn confidentiality_limit(&self) -> u64 {
        1 << 23
    }
    fn integrity_limit(&self) -> u64 {
        1 << 36
    }
}
