use std::io;

use ring::aead::LessSafeKey;
use shake::{
    Shake128, Shake128Reader,
    digest::{ExtendableOutput, Update, XofReader},
};

use super::{
    crypto::{self, TAG, invalid},
    header::{AUTH_LENGTH, Cipher, Header, Keys, MASK, PADDING},
};

pub(super) const MAX_CHUNK: usize = 16 * 1024;
pub(super) const MAX_DATA: usize = MAX_CHUNK - TAG - 63;

pub(super) struct Chunks {
    key: Option<LessSafeKey>,
    length: Option<LessSafeKey>,
    mask: Option<Shake128Reader>,
    padding: bool,
    nonce: [u8; 12],
    length_nonce: [u8; 12],
    sequence: u32,
}

impl Chunks {
    pub fn new(header: &Header, keys: Keys) -> Self {
        let cipher = |key: &[u8; 16]| match header.cipher {
            Cipher::Aes128Gcm => Some(crypto::aes_gcm(key)),
            Cipher::Chacha20 => Some(crypto::chacha20(key)),
            Cipher::None | Cipher::Zero => None,
        };
        let mask = (header.options & MASK != 0).then(|| {
            let mut shake = Shake128::default();
            shake.update(&keys.iv);
            shake.finalize_xof()
        });
        Self {
            key: cipher(&keys.key),
            length: if header.options & AUTH_LENGTH != 0 {
                cipher(&crypto::derive(&header.keys.key, &[b"auth_len"]))
            } else {
                None
            },
            mask,
            padding: header.options & PADDING != 0,
            nonce: keys.iv[..12].try_into().expect("VMess chunk nonce"),
            length_nonce: header.keys.iv[..12].try_into().expect("VMess length nonce"),
            sequence: 0,
        }
    }

    pub fn header_size(&self) -> usize {
        if self.length.is_some() { 2 + TAG } else { 2 }
    }

    fn next_mask(&mut self) -> u16 {
        let mut bytes = [0; 2];
        if let Some(mask) = &mut self.mask {
            mask.read(&mut bytes);
        }
        u16::from_be_bytes(bytes)
    }

    fn padding(&mut self) -> usize {
        if self.padding {
            usize::from(self.next_mask() % 64)
        } else {
            0
        }
    }

    fn nonce(&self, mut iv: [u8; 12]) -> io::Result<[u8; 12]> {
        let sequence =
            u16::try_from(self.sequence).map_err(|_| invalid("VMess nonce limit reached"))?;
        iv[..2].copy_from_slice(&sequence.to_be_bytes());
        Ok(iv)
    }

    pub fn read_size(&mut self, bytes: &mut [u8]) -> io::Result<(usize, usize)> {
        let padding = self.padding();
        let size = if let Some(key) = &self.length {
            crypto::open(key, self.nonce(self.length_nonce)?, &[], bytes)?;
            usize::from(u16::from_be_bytes([bytes[0], bytes[1]])) + TAG
        } else {
            usize::from(u16::from_be_bytes([bytes[0], bytes[1]]) ^ self.next_mask())
        };
        let overhead = padding + if self.key.is_some() { TAG } else { 0 };
        if !(overhead..=MAX_CHUNK).contains(&size) {
            return Err(invalid("invalid VMess chunk length"));
        }
        Ok((size, padding))
    }

    pub fn read_payload(&mut self, bytes: &mut [u8], padding: usize) -> io::Result<usize> {
        let length = bytes.len() - padding;
        if let Some(key) = &self.key {
            let size = crypto::open(key, self.nonce(self.nonce)?, &[], &mut bytes[..length])?;
            self.sequence += 1;
            Ok(size)
        } else {
            Ok(length)
        }
    }

    pub fn write(&mut self, output: &mut Vec<u8>, input: &[u8]) -> io::Result<()> {
        let padding = self.padding();
        let tag = if self.key.is_some() { TAG } else { 0 };
        let length = u16::try_from(input.len() + padding + tag).expect("bounded VMess chunk");
        if let Some(key) = &self.length {
            output.extend_from_slice(&(length - TAG as u16).to_be_bytes());
            crypto::seal(key, self.nonce(self.length_nonce)?, &[], output)?;
        } else {
            output.extend_from_slice(&(length ^ self.next_mask()).to_be_bytes());
        }
        let offset = output.len();
        output.extend_from_slice(input);
        if let Some(key) = &self.key {
            let tag = key
                .seal_in_place_separate_tag(
                    ring::aead::Nonce::assume_unique_for_key(self.nonce(self.nonce)?),
                    ring::aead::Aad::empty(),
                    &mut output[offset..],
                )
                .map_err(|_| invalid("VMess sealing failed"))?;
            output.extend_from_slice(tag.as_ref());
            self.sequence += 1;
        }
        let end = output.len();
        output.resize(end + padding, 0);
        crypto::random(&mut output[end..])?;
        Ok(())
    }
}
