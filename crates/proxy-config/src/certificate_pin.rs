use serde::{Deserialize, Deserializer, de};

#[derive(Clone, Copy, Debug)]
pub struct CertificatePin(pub [u8; 32]);

impl<'de> Deserialize<'de> for CertificatePin {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        let invalid = || {
            de::Error::custom("pinned_peer_cert_sha256 requires a SHA-256 certificate fingerprint")
        };
        let hex = value.replace(':', "");
        if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let mut pin = [0; 32];
        for (index, byte) in pin.iter_mut().enumerate() {
            *byte =
                u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).map_err(|_| invalid())?;
        }
        Ok(Self(pin))
    }
}
