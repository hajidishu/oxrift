use std::{io, time::Duration};

use anyhow::{Result, ensure};
use aws_lc_rs::kem::{DecapsulationKey, EncapsulationKey, ML_KEM_768};
use proxy_config::vless_encryption::{Appearance, EncryptionProfile, PaddingRange, Resumption};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};
use zeroize::Zeroizing;

use super::{
    cipher::{Cipher, FINAL_NONCE, Suite, TAG, between, fill, random},
    records::Records,
};
use crate::Stream;

const PUBLIC_KEM: usize = 1184;
const KEM_RESPONSE: usize = 1088;
const CURVE: usize = 32;

pub struct Client {
    key: [u8; CURVE],
    padding: Vec<PaddingRange>,
}

pub struct Server {
    key: Zeroizing<[u8; CURVE]>,
    padding: Vec<PaddingRange>,
}

impl Client {
    pub fn from_profile(profile: EncryptionProfile) -> Result<Self> {
        let key = check_profile(&profile)?;
        Ok(Self {
            key,
            padding: profile.padding,
        })
    }

    pub async fn connect(&self, stream: Stream) -> Result<Stream> {
        let suite = Suite::preferred();
        let nonce = random::<16>()?;
        let route_secret = Zeroizing::new(random::<CURVE>()?);
        let shared = agreement(&route_secret, &self.key)?;
        let mut initial = Cipher::new(&nonce, &*shared, suite);
        let kem = DecapsulationKey::generate(&ML_KEM_768).map_err(|_| crypto_error())?;
        let kem_key = kem
            .encapsulation_key()
            .and_then(|key| key.key_bytes())
            .map_err(|_| crypto_error())?;
        let curve = Zeroizing::new(random::<CURVE>()?);
        let mut public = Vec::with_capacity(PUBLIC_KEM + CURVE);
        public.extend_from_slice(kem_key.as_ref());
        public.extend(x25519(*curve, X25519_BASEPOINT_BYTES));

        let mut hello = Vec::new();
        hello.extend(nonce);
        hello.extend(x25519(*route_secret, X25519_BASEPOINT_BYTES));
        write_length(&mut initial, &mut hello, public.len() + TAG)?;
        let payload_offset = hello.len();
        hello.extend_from_slice(&public);
        initial.seal(&mut hello, payload_offset, &[])?;
        let padding = PadPlan::append(&self.padding, &mut initial, &mut hello)?;
        let (mut reader, mut writer) = tokio::io::split(stream);
        let exchange = async {
            let mut reply = vec![0; KEM_RESPONSE + CURVE + TAG];
            reader.read_exact(&mut reply).await?;
            let reply = initial.open_at(FINAL_NONCE, &mut reply, &[])?;
            let post_quantum = kem
                .decapsulate(reply[..KEM_RESPONSE].into())
                .map_err(|_| crypto_error())?;
            let curve = agreement(&curve, reply[KEM_RESPONSE..].try_into()?)?;
            let material = combined(post_quantum.as_ref(), &curve, &shared);
            let mut incoming = Cipher::new(reply, &*material, suite);
            let mut ticket = [0; 32];
            reader.read_exact(&mut ticket).await?;
            incoming.open(&mut ticket, &[])?;
            discard_padding(&mut reader, &mut incoming).await?;
            Ok::<_, anyhow::Error>((incoming, Cipher::new(&public, &*material, suite)))
        };
        let ((), (incoming, outgoing)) =
            tokio::try_join!(padding.send(&mut writer, &hello), exchange)?;
        Ok(Records::stream(reader.unsplit(writer), incoming, outgoing))
    }
}

impl Server {
    pub fn from_profile(profile: EncryptionProfile) -> Result<Self> {
        let key = Zeroizing::new(check_profile(&profile)?);
        Ok(Self {
            key,
            padding: profile.padding,
        })
    }

    pub async fn accept(&self, mut stream: Stream) -> Result<Stream> {
        let mut nonce = [0; 16];
        stream.read_exact(&mut nonce).await?;
        let mut public = [0; CURVE];
        stream.read_exact(&mut public).await?;
        let shared = agreement(&self.key, &public)?;
        let (suite, mut initial, length) = receive_first(&mut stream, &nonce, &*shared).await?;
        ensure!(
            length == PUBLIC_KEM + CURVE + TAG,
            "unsupported VLESS Encryption hello length"
        );
        let mut bytes = vec![0; length];
        stream.read_exact(&mut bytes).await?;
        let public = initial.open(&mut bytes, &[])?;
        let kem = EncapsulationKey::new(&ML_KEM_768, &public[..PUBLIC_KEM])
            .map_err(|_| crypto_error())?;
        let (ciphertext, post_quantum) = kem.encapsulate().map_err(|_| crypto_error())?;
        let curve_secret = Zeroizing::new(random::<CURVE>()?);
        let curve = agreement(&curve_secret, public[PUBLIC_KEM..].try_into()?)?;
        let material = combined(post_quantum.as_ref(), &curve, &shared);

        let mut hello = Vec::new();
        hello.extend_from_slice(ciphertext.as_ref());
        hello.extend(x25519(*curve_secret, X25519_BASEPOINT_BYTES));
        let mut outgoing = Cipher::new(&hello, &*material, suite);
        let incoming = Cipher::new(public, &*material, suite);
        initial.seal_at(FINAL_NONCE, &mut hello, 0, &[])?;
        let ticket_start = hello.len();
        let mut ticket = random::<16>()?;
        ticket[..2].fill(0);
        hello.extend(ticket);
        outgoing.seal(&mut hello, ticket_start, &[])?;
        let padding = PadPlan::append(&self.padding, &mut outgoing, &mut hello)?;

        let (mut reader, mut writer) = tokio::io::split(stream);
        tokio::try_join!(
            discard_padding(&mut reader, &mut initial),
            padding.send(&mut writer, &hello)
        )?;
        Ok(Records::stream(reader.unsplit(writer), incoming, outgoing))
    }
}

fn check_profile(profile: &EncryptionProfile) -> Result<[u8; CURVE]> {
    ensure!(
        profile.appearance == Appearance::Native && profile.resumption == Resumption::Disabled,
        "VLESS Encryption currently supports native 1-RTT"
    );
    ensure!(
        profile.keys.len() == 1 && profile.keys[0].len() == CURVE,
        "VLESS Encryption currently requires one X25519 relay key"
    );
    Ok(profile.keys[0].as_slice().try_into()?)
}

fn crypto_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "VLESS Encryption key agreement failed",
    )
}

fn agreement(secret: &[u8; CURVE], public: &[u8; CURVE]) -> io::Result<Zeroizing<[u8; CURVE]>> {
    let key = Zeroizing::new(x25519(*secret, *public));
    if *key == [0; CURVE] {
        return Err(crypto_error());
    }
    Ok(key)
}

fn combined(quantum: &[u8], curve: &[u8; CURVE], shared: &[u8; CURVE]) -> Zeroizing<[u8; 96]> {
    let mut material = Zeroizing::new([0; 96]);
    material[..32].copy_from_slice(quantum);
    material[32..64].copy_from_slice(curve);
    material[64..].copy_from_slice(shared);
    material
}

async fn receive_first(
    stream: &mut Stream,
    context: &[u8],
    material: &[u8],
) -> Result<(Suite, Cipher, usize)> {
    let mut bytes = [0; 18];
    stream.read_exact(&mut bytes).await?;
    let preferred = Suite::preferred();
    let mut selected = preferred;
    let mut cipher = Cipher::new(context, material, preferred);
    let mut copy = bytes;
    if cipher.open(&mut copy, &[]).is_err() {
        selected = preferred.other();
        cipher = Cipher::new(context, material, selected);
        copy = bytes;
        cipher.open(&mut copy, &[])?;
    }
    Ok((
        selected,
        cipher,
        u16::from_be_bytes([copy[0], copy[1]]) as usize,
    ))
}

fn write_length(cipher: &mut Cipher, bytes: &mut Vec<u8>, length: usize) -> Result<()> {
    let begin = bytes.len();
    bytes.extend(u16::try_from(length)?.to_be_bytes());
    cipher.seal(bytes, begin, &[])?;
    Ok(())
}

async fn discard_padding(reader: &mut (impl AsyncRead + Unpin), cipher: &mut Cipher) -> Result<()> {
    let mut size = [0; 18];
    reader.read_exact(&mut size).await?;
    cipher.open(&mut size, &[])?;
    let length = u16::from_be_bytes([size[0], size[1]]) as usize;
    ensure!(length > TAG, "invalid VLESS Encryption padding size");
    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes).await?;
    cipher.open(&mut bytes, &[])?;
    Ok(())
}

struct PadPlan {
    prefix: usize,
    parts: Vec<u32>,
}

impl PadPlan {
    fn append(ranges: &[PaddingRange], cipher: &mut Cipher, hello: &mut Vec<u8>) -> Result<Self> {
        let defaults = [
            PaddingRange {
                chance: 100,
                min: 111,
                max: 1111,
            },
            PaddingRange {
                chance: 75,
                min: 0,
                max: 111,
            },
            PaddingRange {
                chance: 50,
                min: 0,
                max: 3333,
            },
        ];
        let ranges = if ranges.is_empty() {
            defaults.as_slice()
        } else {
            ranges
        };
        let parts = ranges
            .iter()
            .map(|range| {
                if range.chance == 0
                    || range.chance < 100 && between(1, 100)? > u32::from(range.chance)
                {
                    Ok(0)
                } else {
                    between(range.min, range.max)
                }
            })
            .collect::<io::Result<Vec<_>>>()?;
        let size = parts.iter().step_by(2).copied().sum::<u32>() as usize;
        let prefix = hello.len();
        write_length(cipher, hello, size - 18)?;
        let start = hello.len();
        hello.resize(start + size - 18 - TAG, 0);
        fill(&mut hello[start..])?;
        cipher.seal(hello, start, &[])?;
        Ok(Self { prefix, parts })
    }

    async fn send(&self, stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> Result<()> {
        let mut offset = 0;
        for (index, &part) in self.parts.iter().enumerate() {
            if index % 2 == 1 {
                if part != 0 {
                    tokio::time::sleep(Duration::from_millis(u64::from(part))).await;
                }
                continue;
            }
            let end = offset + part as usize + if index == 0 { self.prefix } else { 0 };
            if end > offset {
                stream.write_all(&bytes[offset..end]).await?;
                stream.flush().await?;
                offset = end;
            }
        }
        Ok(())
    }
}
