//! Legacy SSR cipher formats. The protocol layer owns authentication.
use aes::{
    Aes128, Aes192, Aes256,
    cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit, KeyIvInit, StreamCipher},
};
use anyhow::{Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use sha1::Sha1;
use zeroize::Zeroizing;

pub(super) type Transform = Box<dyn FnMut(&mut [u8]) -> Result<()> + Send>;

#[derive(Clone, Copy)]
pub(super) enum Hash {
    Md5,
    Sha1,
}
impl Hash {
    pub fn digest(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Md5 => Md5::digest(bytes).to_vec(),
            Self::Sha1 => Sha1::digest(bytes).to_vec(),
        }
    }
    pub fn mac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::Md5 => Hmac::<Md5>::new_from_slice(key)
                .unwrap()
                .chain_update(data)
                .finalize()
                .into_bytes()
                .to_vec(),
            Self::Sha1 => Hmac::<Sha1>::new_from_slice(key)
                .unwrap()
                .chain_update(data)
                .finalize()
                .into_bytes()
                .to_vec(),
        }
    }
}

pub(super) fn verify(tag: &[u8], expected: &[u8]) -> Result<()> {
    ensure!(
        expected.len() >= tag.len()
            && !tag.is_empty()
            && aws_lc_rs::constant_time::verify_slices_are_equal(tag, &expected[..tag.len()])
                .is_ok(),
        "SSR authentication failed"
    );
    Ok(())
}

pub(super) fn block(key: &[u8], salt: &str, input: &[u8], encrypt: bool) -> [u8; 16] {
    let secret = Md5::digest(format!("{}{salt}", STANDARD.encode(key)));
    let aes = Aes128::new(&secret);
    let mut data = aes::Block::default();
    data.copy_from_slice(input);
    // The header occupies a single CBC block with a zero IV.
    if encrypt {
        aes.encrypt_block(&mut data);
    } else {
        aes.decrypt_block(&mut data);
    }
    data.into()
}

pub(super) fn chain_cipher(key: &[u8], seed: &[u8]) -> rc4::Rc4 {
    let digest = Md5::new()
        .chain_update(STANDARD.encode(key))
        .chain_update(STANDARD.encode(seed))
        .finalize();
    rc4::Rc4::new_from_slice(&digest).unwrap()
}

pub(super) struct Cipher {
    pub name: String,
    pub key: Zeroizing<Vec<u8>>,
    pub iv_len: usize,
}

impl Cipher {
    pub fn new(name: &str, password: &str) -> Result<Self> {
        ensure!(!password.is_empty(), "SSR requires a password");
        let (len, iv_len) = match name {
            "aes-128-cfb" | "aes-128-ctr" | "rc4-md5" => (16, 16),
            "aes-192-cfb" | "aes-192-ctr" => (24, 16),
            "aes-256-cfb" | "aes-256-ctr" => (32, 16),
            "chacha20-ietf" => (32, 12),
            "chacha20" | "salsa20" => (32, 8),
            "rc4-md5-6" => (16, 6),
            "aes-128-gcm" => (16, 16),
            "aes-192-gcm" => (24, 24),
            "aes-256-gcm" | "chacha20-ietf-poly1305" | "xchacha20-ietf-poly1305" => (32, 32),
            "bf-cfb" => (16, 8),
            "none" => (16, 0),
            _ => bail!("unsupported SSR cipher {name}"),
        };
        let mut key = Zeroizing::new(Vec::with_capacity(32));
        while key.len() < len {
            let start = key.len().saturating_sub(16);
            let digest = Md5::new()
                .chain_update(&key[start..])
                .chain_update(password.as_bytes())
                .finalize();
            let take = (len - key.len()).min(16);
            key.extend_from_slice(&digest[..take]);
        }
        Ok(Self {
            name: name.into(),
            key,
            iv_len,
        })
    }
    pub fn aead(&self) -> bool {
        self.name.ends_with("-gcm") || self.name.ends_with("-poly1305")
    }

    pub fn protocol_iv<'a>(&self, iv: &'a [u8]) -> &'a [u8] {
        if self.aead() { &[] } else { iv }
    }

    pub fn stream(&self, iv: &[u8], encrypt: bool) -> Result<Transform> {
        ensure!(iv.len() == self.iv_len, "SSR IV length mismatch");
        let key = &self.key[..];
        macro_rules! cfb {
            ($aes:ty) => {
                if encrypt {
                    let mut c = cfb_mode::BufEncryptor::<$aes>::new_from_slices(key, iv)?;
                    Box::new(move |buf: &mut [u8]| {
                        c.encrypt(buf);
                        Ok(())
                    }) as Transform
                } else {
                    let mut c = cfb_mode::BufDecryptor::<$aes>::new_from_slices(key, iv)?;
                    Box::new(move |buf: &mut [u8]| {
                        c.decrypt(buf);
                        Ok(())
                    }) as Transform
                }
            };
        }
        fn xor(mut engine: impl StreamCipher + Send + 'static) -> Transform {
            Box::new(move |data| {
                engine
                    .try_apply_keystream(data)
                    .map_err(|_| anyhow::anyhow!("SSR stream exhausted"))
            })
        }
        Ok(match self.name.as_str() {
            "bf-cfb" => cfb!(blowfish::Blowfish),
            "aes-128-cfb" => cfb!(Aes128),
            "aes-192-cfb" => cfb!(Aes192),
            "aes-256-cfb" => cfb!(Aes256),
            "aes-128-ctr" => xor(ctr::Ctr128BE::<Aes128>::new_from_slices(key, iv)?),
            "aes-192-ctr" => xor(ctr::Ctr128BE::<Aes192>::new_from_slices(key, iv)?),
            "aes-256-ctr" => xor(ctr::Ctr128BE::<Aes256>::new_from_slices(key, iv)?),
            "chacha20-ietf" => xor(chacha20::ChaCha20::new_from_slices(key, iv)?),
            "chacha20" => xor(chacha20::ChaCha20Legacy::new_from_slices(key, iv)?),
            "salsa20" => xor(salsa20::Salsa20::new_from_slices(key, iv)?),
            "rc4-md5" | "rc4-md5-6" => xor(rc4::Rc4::new_from_slice(
                &Md5::new().chain_update(key).chain_update(iv).finalize(),
            )?),
            "none" => Box::new(|_| Ok(())),
            _ => unreachable!(),
        })
    }
}
