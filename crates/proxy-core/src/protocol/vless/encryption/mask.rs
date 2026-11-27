use ctr::cipher::{KeyIvInit, StreamCipher};
use zeroize::Zeroizing;

pub struct Mask(ctr::Ctr128BE<aes::Aes256>);

impl Mask {
    pub fn new(material: &[u8], iv: &[u8; 16]) -> Self {
        let key = Zeroizing::new(blake3::derive_key("VLESS", material));
        Self(ctr::Ctr128BE::new((&*key).into(), iv.into()))
    }

    pub fn apply(&mut self, bytes: &mut [u8]) {
        self.0.apply_keystream(bytes);
    }
}
