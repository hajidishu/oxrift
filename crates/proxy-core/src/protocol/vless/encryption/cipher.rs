use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use std::io;

use super::{derive, mask::Mask};

pub const TAG: usize = 16;
pub const FINAL_NONCE: [u8; 12] = [255; 12];

#[derive(Clone, Copy)]
pub enum Suite {
    Aes,
    ChaCha,
}

impl Suite {
    pub fn preferred() -> Self {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if std::is_x86_feature_detected!("aes") && std::is_x86_feature_detected!("pclmulqdq") {
            return Self::Aes;
        }
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
        {
            return Self::Aes;
        }
        Self::ChaCha
    }

    pub fn other(self) -> Self {
        match self {
            Self::Aes => Self::ChaCha,
            Self::ChaCha => Self::Aes,
        }
    }
}

pub struct Cipher {
    key: aead::LessSafeKey,
    nonce: [u8; 12],
    header_mask: Option<Box<Mask>>,
}

impl Cipher {
    pub fn new(context: &[u8], material: &[u8], suite: Suite) -> Self {
        let key = zeroize::Zeroizing::new(derive::key(context, material));
        let algorithm = match suite {
            Suite::Aes => &aead::AES_256_GCM,
            Suite::ChaCha => &aead::CHACHA20_POLY1305,
        };
        Self {
            key: aead::LessSafeKey::new(
                aead::UnboundKey::new(algorithm, &*key).expect("fixed key length"),
            ),
            nonce: [0; 12],
            header_mask: None,
        }
    }

    pub fn set_header_mask(&mut self, material: &[u8], iv: &[u8; 16]) {
        self.header_mask = Some(Box::new(Mask::new(material, iv)));
    }

    pub fn mask_header(&mut self, header: &mut [u8]) {
        if let Some(mask) = &mut self.header_mask {
            mask.apply(header);
        }
    }

    pub fn has_header_mask(&self) -> bool {
        self.header_mask.is_some()
    }

    fn advance(&mut self) -> io::Result<[u8; 12]> {
        if self.nonce == FINAL_NONCE {
            return Err(io::Error::other("VLESS Encryption nonce exhausted"));
        }
        for octet in self.nonce.iter_mut().rev() {
            *octet = octet.wrapping_add(1);
            if *octet != 0 {
                if self.nonce != FINAL_NONCE {
                    return Ok(self.nonce);
                }
                break;
            }
        }
        Err(io::Error::other("VLESS Encryption nonce exhausted"))
    }

    pub fn seal(&mut self, bytes: &mut Vec<u8>, start: usize, aad: &[u8]) -> io::Result<()> {
        let nonce = self.advance()?;
        self.seal_at(nonce, bytes, start, aad)
    }

    pub fn seal_at(
        &self,
        nonce: [u8; 12],
        bytes: &mut Vec<u8>,
        start: usize,
        aad: &[u8],
    ) -> io::Result<()> {
        let tag = self
            .key
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad),
                &mut bytes[start..],
            )
            .map_err(|_| io::Error::other("VLESS Encryption sealing failed"))?;
        bytes.extend_from_slice(tag.as_ref());
        Ok(())
    }

    pub fn open<'a>(&mut self, bytes: &'a mut [u8], aad: &[u8]) -> io::Result<&'a mut [u8]> {
        let nonce = self.advance()?;
        self.open_at(nonce, bytes, aad)
    }

    pub fn open_at<'a>(
        &self,
        nonce: [u8; 12],
        bytes: &'a mut [u8],
        aad: &[u8],
    ) -> io::Result<&'a mut [u8]> {
        self.key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad),
                bytes,
            )
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "VLESS Encryption authentication failed",
                )
            })
    }
}

pub fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    fill(&mut bytes)?;
    Ok(bytes)
}

pub fn fill(bytes: &mut [u8]) -> io::Result<()> {
    SystemRandom::new()
        .fill(bytes)
        .map_err(|_| io::Error::other("system randomness unavailable"))
}

pub fn between(min: u32, max: u32) -> io::Result<u32> {
    if min == max {
        return Ok(min);
    }
    let width = max - min + 1;
    let cutoff = u32::MAX - u32::MAX % width;
    loop {
        let value = u32::from_ne_bytes(random()?);
        if value < cutoff {
            return Ok(min + value % width);
        }
    }
}
