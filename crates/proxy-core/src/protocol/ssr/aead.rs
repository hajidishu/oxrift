//! SIP004: one subkey per stream direction or datagram. Stream length
//! and payload records each consume a separate little-endian nonce.
use super::crypto::{Cipher, Transform};
use aes_gcm::{
    Aes128Gcm, Aes256Gcm, AesGcm, KeyInit,
    aead::{Aead, Nonce, consts::U12},
};
use anyhow::{Result, anyhow, ensure};
use bytes::BytesMut;
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use zeroize::Zeroizing;

type Process = Box<dyn FnMut(&[u8]) -> Result<Vec<u8>> + Send>;
fn direction<C: Aead + KeyInit + Send + 'static>(key: &[u8], encrypt: bool) -> Result<Process> {
    let cipher = C::new_from_slice(key)?;
    let mut nonce = Nonce::<C>::default();
    Ok(Box::new(move |data| {
        let result = if encrypt {
            cipher.encrypt(&nonce, data)
        } else {
            cipher.decrypt(&nonce, data)
        }
        .map_err(|_| anyhow!("SSR AEAD authentication failed"))?;
        for byte in nonce.iter_mut() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                return Ok(result);
            }
        }
        anyhow::bail!("SSR AEAD counter exhausted")
    }))
}

pub(super) enum Layer {
    Stream(Transform),
    Aead {
        process: Process,
        buffer: BytesMut,
        pending: Option<usize>,
    },
}
impl Layer {
    pub fn new(c: &Cipher, iv: &[u8], encrypt: bool) -> Result<Self> {
        if !c.aead() {
            return Ok(Self::Stream(c.stream(iv, encrypt)?));
        }
        let mut key = Zeroizing::new(vec![0; c.key.len()]);
        hkdf::Hkdf::<sha1::Sha1>::new(Some(iv), &c.key).expand(b"ss-subkey", &mut key)?;
        let process = match c.name.as_str() {
            "aes-128-gcm" => direction::<Aes128Gcm>(&key, encrypt)?,
            "aes-192-gcm" => direction::<AesGcm<aes::Aes192, U12>>(&key, encrypt)?,
            "aes-256-gcm" => direction::<Aes256Gcm>(&key, encrypt)?,
            "chacha20-ietf-poly1305" => direction::<ChaCha20Poly1305>(&key, encrypt)?,
            "xchacha20-ietf-poly1305" => direction::<XChaCha20Poly1305>(&key, encrypt)?,
            _ => anyhow::bail!("invalid SSR AEAD"),
        };
        Ok(Self::Aead {
            process,
            buffer: BytesMut::new(),
            pending: None,
        })
    }

    pub fn packet(&mut self, data: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Stream(f) => f(data)?,
            Self::Aead { process, .. } => *data = process(data)?,
        }
        Ok(())
    }

    pub fn seal(&mut self, mut input: Vec<u8>) -> Result<Vec<u8>> {
        match self {
            Self::Stream(f) => {
                f(&mut input)?;
                Ok(input)
            }
            Self::Aead { process, .. } => {
                ensure!((1..=16383).contains(&input.len()), "invalid SSR AEAD size");
                let mut out = process(&(input.len() as u16).to_be_bytes())?;
                out.extend(process(&input)?);
                Ok(out)
            }
        }
    }

    pub fn feed(&mut self, input: &[u8], plain: &mut BytesMut) -> Result<()> {
        match self {
            Self::Stream(f) => {
                let start = plain.len();
                plain.extend_from_slice(input);
                f(&mut plain[start..])?;
            }
            Self::Aead {
                process,
                buffer,
                pending,
            } => {
                buffer.extend_from_slice(input);
                loop {
                    let n = pending.unwrap_or(2) + 16;
                    if buffer.len() < n {
                        break;
                    }
                    let body = process(&buffer.split_to(n))?;
                    if pending.take().is_some() {
                        plain.extend_from_slice(&body);
                    } else {
                        let len = usize::from(u16::from_be_bytes([body[0], body[1]]));
                        ensure!((1..=16383).contains(&len), "invalid SSR AEAD frame length");
                        *pending = Some(len);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn incomplete(&self) -> bool {
        matches!(self,Self::Aead{buffer,pending,..} if !buffer.is_empty() || pending.is_some())
    }
}
