use std::io;

use ring::aead::LessSafeKey;
use shake::{
    Shake128, Shake128Reader,
    digest::{ExtendableOutput, Update, XofReader},
};

use super::{
    crypto::{self, TAG, invalid},
    header::{Cipher, Header, Keys, MASK, PADDING},
};

pub(super) const MAX_CHUNK: usize = 16 * 1024;
pub(super) const MAX_DATA: usize = MAX_CHUNK - TAG - 63;

pub(super) struct Chunks {
    key: Option<LessSafeKey>,
    mask: Option<Shake128Reader>,
    padding: bool,
    nonce: [u8; 12],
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
            mask,
            padding: header.options & PADDING != 0,
            nonce: keys.iv[..12].try_into().expect("VMess chunk nonce"),
            sequence: 0,
        }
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

    pub fn read_size(&mut self, bytes: [u8; 2]) -> io::Result<(usize, usize)> {
        let padding = self.padding();
        let size = usize::from(u16::from_be_bytes(bytes) ^ self.next_mask());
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
        output.extend_from_slice(&(length ^ self.next_mask()).to_be_bytes());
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
