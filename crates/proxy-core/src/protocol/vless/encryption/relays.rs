use anyhow::{Result, ensure};
use aws_lc_rs::kem::{DecapsulationKey, EncapsulationKey, ML_KEM_768};
use ml_kem::KeyExport;
use tokio::io::AsyncReadExt;
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};
use zeroize::{Zeroize, Zeroizing};

use super::{
    cipher::random,
    hello::{agreement, crypto_error},
    mask::Mask,
};
use crate::Stream;

const CURVE: usize = 32;
const KEM_CIPHERTEXT: usize = 1088;
const LINK: usize = 32;

type Secret = Zeroizing<[u8; 32]>;

struct Relay<Key> {
    key: Key,
    public: Vec<u8>,
    digest: [u8; 32],
    exchange_length: usize,
}

enum PublicKey {
    Curve([u8; CURVE]),
    Kem(EncapsulationKey),
}

enum PrivateKey {
    Curve(Secret),
    Kem(DecapsulationKey),
}

pub struct ClientRelays(Vec<Relay<PublicKey>>);
pub struct ServerRelays(Vec<Relay<PrivateKey>>);

impl ClientRelays {
    pub fn new(keys: Vec<Zeroizing<Vec<u8>>>) -> Result<Self> {
        let relays = keys
            .into_iter()
            .map(|bytes| {
                let public = bytes.to_vec();
                let (key, exchange_length) = if bytes.len() == CURVE {
                    (PublicKey::Curve(bytes.as_slice().try_into()?), CURVE)
                } else {
                    (
                        PublicKey::Kem(
                            EncapsulationKey::new(&ML_KEM_768, &bytes)
                                .map_err(|_| crypto_error())?,
                        ),
                        KEM_CIPHERTEXT,
                    )
                };
                let digest = *blake3::hash(&public).as_bytes();
                Ok(Relay {
                    key,
                    public,
                    digest,
                    exchange_length,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self(relays))
    }

    pub fn start(&self, iv: &[u8; 16], mask_public_key: bool) -> Result<(Vec<u8>, Secret)> {
        let mut output = Vec::new();
        let mut link: Option<Mask> = None;
        let mut final_secret = None;
        for (index, relay) in self.0.iter().enumerate() {
            let offset = output.len();
            let secret = match &relay.key {
                PublicKey::Curve(public) => {
                    let ephemeral = Zeroizing::new(random::<CURVE>()?);
                    output.extend(x25519(*ephemeral, X25519_BASEPOINT_BYTES));
                    agreement(&ephemeral, public)?
                }
                PublicKey::Kem(key) => {
                    let (ciphertext, secret) = key.encapsulate().map_err(|_| crypto_error())?;
                    output.extend_from_slice(ciphertext.as_ref());
                    Zeroizing::new(secret.as_ref().try_into()?)
                }
            };
            if mask_public_key {
                Mask::new(&relay.public, iv).apply(&mut output[offset..]);
            }
            if let Some(link) = &mut link {
                link.apply(&mut output[offset..offset + LINK]);
            }
            if let Some(next) = self.0.get(index + 1) {
                let mut next_link = Mask::new(&*secret, iv);
                let mut digest = next.digest;
                next_link.apply(&mut digest);
                output.extend(digest);
                link = Some(next_link);
            } else {
                final_secret = Some(secret);
            }
        }
        Ok((output, final_secret.ok_or_else(crypto_error)?))
    }
}

impl ServerRelays {
    pub fn new(keys: Vec<Zeroizing<Vec<u8>>>) -> Result<Self> {
        let relays = keys
            .into_iter()
            .map(|bytes| {
                let (key, public, exchange_length) = if bytes.len() == CURVE {
                    let secret = Zeroizing::new(bytes.as_slice().try_into()?);
                    let public = x25519(*secret, X25519_BASEPOINT_BYTES).to_vec();
                    (PrivateKey::Curve(secret), public, CURVE)
                } else {
                    let (secret, public) = import_mlkem_seed(&bytes)?;
                    (PrivateKey::Kem(secret), public, KEM_CIPHERTEXT)
                };
                let digest = *blake3::hash(&public).as_bytes();
                Ok(Relay {
                    key,
                    public,
                    digest,
                    exchange_length,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self(relays))
    }

    pub async fn accept(
        &self,
        stream: &mut Stream,
        iv: &[u8; 16],
        mask_public_key: bool,
    ) -> Result<Secret> {
        let length = self
            .0
            .iter()
            .map(|relay| relay.exchange_length)
            .sum::<usize>()
            + self.0.len().saturating_sub(1) * LINK;
        let mut packet = vec![0; length];
        stream.read_exact(&mut packet).await?;
        let mut rest = packet.as_mut_slice();
        let mut link: Option<Mask> = None;
        for (index, relay) in self.0.iter().enumerate() {
            let (exchange, next) = rest.split_at_mut(relay.exchange_length);
            if let Some(link) = &mut link {
                link.apply(&mut exchange[..LINK]);
            }
            if mask_public_key {
                Mask::new(&relay.public, iv).apply(exchange);
            }
            let secret = match &relay.key {
                PrivateKey::Curve(key) => {
                    ensure!(
                        exchange[31] & 128 == 0,
                        "invalid VLESS Encryption X25519 share"
                    );
                    agreement(key, (&*exchange).try_into()?)?
                }
                PrivateKey::Kem(key) => {
                    let shared = key
                        .decapsulate((&*exchange).into())
                        .map_err(|_| crypto_error())?;
                    Zeroizing::new(shared.as_ref().try_into()?)
                }
            };
            let Some(next_relay) = self.0.get(index + 1) else {
                return Ok(secret);
            };
            let (digest, remaining) = next.split_at_mut(LINK);
            let mut next_link = Mask::new(&*secret, iv);
            next_link.apply(digest);
            ensure!(
                digest == next_relay.digest,
                "VLESS Encryption relay chain authentication failed"
            );
            link = Some(next_link);
            rest = remaining;
        }
        Err(crypto_error().into())
    }
}

// Xray distributes FIPS 203 seeds. AWS-LC currently imports the expanded
// private-key form, so expand the seed once when loading a listener profile.
#[allow(deprecated)]
fn import_mlkem_seed(seed: &[u8]) -> Result<(DecapsulationKey, Vec<u8>)> {
    use ml_kem::ExpandedKeyEncoding;
    let seed: [u8; 64] = seed.try_into()?;
    let decoded = ml_kem::DecapsulationKey768::from_seed(seed.into());
    let public = decoded.encapsulation_key().to_bytes().to_vec();
    let mut expanded = decoded.to_expanded_bytes();
    let key = DecapsulationKey::new(&ML_KEM_768, expanded.as_slice());
    expanded.as_mut_slice().zeroize();
    Ok((key.map_err(|_| crypto_error())?, public))
}
