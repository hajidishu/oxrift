use std::{io, time::Duration};

use anyhow::{Result, ensure};
use aws_lc_rs::kem::{DecapsulationKey, EncapsulationKey, ML_KEM_768};
use proxy_config::vless_encryption::{Appearance, EncryptionProfile, PaddingRange, Resumption};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};
use zeroize::Zeroizing;

use super::{
    cipher::{Cipher, FINAL_NONCE, Suite, TAG, between, fill, random},
    records::{Records, ResumeInput},
    relays::{ClientRelays, ServerRelays},
    tickets::{ClientCache, ForwardSecret, Resume, ServerCache},
};
use crate::Stream;

const PUBLIC_KEM: usize = 1184;
const KEM_RESPONSE: usize = 1088;
const CURVE: usize = 32;

pub struct Client {
    relays: ClientRelays,
    appearance: Appearance,
    padding: Vec<PaddingRange>,
    tickets: Option<ClientCache>,
}

pub struct Server {
    relays: ServerRelays,
    appearance: Appearance,
    padding: Vec<PaddingRange>,
    tickets: Option<(u16, u16, ServerCache)>,
}

impl Client {
    pub fn from_profile(profile: EncryptionProfile) -> Result<Self> {
        Ok(Self {
            relays: ClientRelays::new(profile.keys)?,
            appearance: profile.appearance,
            padding: profile.padding,
            tickets: (profile.resumption == Resumption::Client).then(ClientCache::default),
        })
    }

    pub async fn connect(&self, stream: Stream) -> Result<Stream> {
        let suite = Suite::preferred();
        let nonce = random::<16>()?;
        let (relays, shared) = self
            .relays
            .start(&nonce, self.appearance != Appearance::Native)?;
        let mask_headers = self.appearance == Appearance::Random;
        let mut initial = Cipher::new(&nonce, &*shared, suite);
        let mut hello = Vec::new();
        hello.extend(nonce);
        hello.extend(relays);
        if let Some(cache) = &self.tickets
            && let Some(ticket) = cache.get()
        {
            write_length(&mut initial, &mut hello, 32)?;
            let ticket_offset = hello.len();
            hello.extend(ticket.id);
            initial.seal(&mut hello, ticket_offset, &[])?;
            let material = united(&ticket.secret, &shared);
            let mut outgoing = Cipher::new(&hello[ticket_offset..], &*material, suite);
            if mask_headers {
                outgoing.set_header_mask(&*material, &nonce);
            }
            let state = ResumeInput::new(material, suite, cache.clone(), ticket.id, mask_headers);
            return Ok(Records::resume(stream, outgoing, hello, state));
        }
        let kem = DecapsulationKey::generate(&ML_KEM_768).map_err(|_| crypto_error())?;
        let kem_key = kem
            .encapsulation_key()
            .and_then(|key| key.key_bytes())
            .map_err(|_| crypto_error())?;
        let curve = Zeroizing::new(random::<CURVE>()?);
        let mut public = Vec::with_capacity(PUBLIC_KEM + CURVE);
        public.extend_from_slice(kem_key.as_ref());
        public.extend(x25519(*curve, X25519_BASEPOINT_BYTES));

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
            let forward = forward_secret(post_quantum.as_ref(), &curve);
            let material = united(&forward, &shared);
            let mut incoming = Cipher::new(reply, &*material, suite);
            let mut ticket = [0; 32];
            reader.read_exact(&mut ticket).await?;
            let ticket: [u8; 16] = incoming.open(&mut ticket, &[])?.try_into()?;
            discard_padding(&mut reader, &mut incoming).await?;
            if let Some(cache) = &self.tickets {
                cache.remember(ticket, forward);
            }
            let mut outgoing = Cipher::new(&public, &*material, suite);
            if mask_headers {
                incoming.set_header_mask(&*material, &ticket);
                outgoing.set_header_mask(&*material, &nonce);
            }
            Ok::<_, anyhow::Error>((incoming, outgoing))
        };
        let ((), (incoming, outgoing)) =
            tokio::try_join!(padding.send(&mut writer, &hello), exchange)?;
        Ok(Records::stream(reader.unsplit(writer), incoming, outgoing))
    }
}

impl Server {
    pub fn from_profile(profile: EncryptionProfile) -> Result<Self> {
        Ok(Self {
            relays: ServerRelays::new(profile.keys)?,
            appearance: profile.appearance,
            padding: profile.padding,
            tickets: match profile.resumption {
                Resumption::Server { min, max } => Some((min, max, ServerCache::default())),
                _ => None,
            },
        })
    }

    pub async fn accept(&self, mut stream: Stream) -> Result<Stream> {
        let mut nonce = [0; 16];
        stream.read_exact(&mut nonce).await?;
        let shared = self
            .relays
            .accept(&mut stream, &nonce, self.appearance != Appearance::Native)
            .await?;
        let (suite, mut initial, length) = receive_first(&mut stream, &nonce, &*shared).await?;
        if length == 32 {
            return self
                .resume(stream, &mut initial, &shared, suite, &nonce)
                .await;
        }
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
        let forward = forward_secret(post_quantum.as_ref(), &curve);
        let material = united(&forward, &shared);

        let mut hello = Vec::new();
        hello.extend_from_slice(ciphertext.as_ref());
        hello.extend(x25519(*curve_secret, X25519_BASEPOINT_BYTES));
        let mut outgoing = Cipher::new(&hello, &*material, suite);
        let mut incoming = Cipher::new(public, &*material, suite);
        initial.seal_at(FINAL_NONCE, &mut hello, 0, &[])?;
        let ticket_start = hello.len();
        let ticket = if let Some((min, max, cache)) = &self.tickets {
            let seconds = between(u32::from(*min), u32::from(*max))? as u16;
            cache.issue(seconds, forward)?
        } else {
            let mut ticket = random::<16>()?;
            ticket[..2].fill(0);
            ticket
        };
        hello.extend(ticket);
        outgoing.seal(&mut hello, ticket_start, &[])?;
        let padding = PadPlan::append(&self.padding, &mut outgoing, &mut hello)?;

        let (mut reader, mut writer) = tokio::io::split(stream);
        tokio::try_join!(
            discard_padding(&mut reader, &mut initial),
            padding.send(&mut writer, &hello)
        )?;
        if self.appearance == Appearance::Random {
            incoming.set_header_mask(&*material, &nonce);
            outgoing.set_header_mask(&*material, &ticket);
        }
        Ok(Records::stream(reader.unsplit(writer), incoming, outgoing))
    }

    async fn resume(
        &self,
        mut stream: Stream,
        initial: &mut Cipher,
        shared: &[u8; 32],
        suite: Suite,
        nonce: &[u8; 16],
    ) -> Result<Stream> {
        let Some((_, _, cache)) = &self.tickets else {
            anyhow::bail!("VLESS Encryption 0-RTT is disabled");
        };
        let mut context = [0; 32];
        stream.read_exact(&mut context).await?;
        let mut encoded = context;
        let ticket = initial.open(&mut encoded, &[])?;
        let forward = match cache.claim(ticket.try_into()?, shared) {
            Resume::Accepted(secret) => secret,
            Resume::Duplicate => anyhow::bail!("VLESS Encryption replay rejected"),
            Resume::Stale => {
                // The client treats an invalid first record as a request for a fresh handshake.
                let mut response = random::<1280>()?;
                response[16] = 0;
                stream.write_all(&response).await?;
                stream.flush().await?;
                anyhow::bail!("VLESS Encryption ticket expired or exhausted");
            }
        };
        let material = united(&forward, shared);
        let prefix = random::<16>()?;
        let mut outgoing = Cipher::new(&prefix, &*material, suite);
        let mut incoming = Cipher::new(&context, &*material, suite);
        if self.appearance == Appearance::Random {
            incoming.set_header_mask(&*material, nonce);
            outgoing.set_header_mask(&*material, &prefix);
        }
        Ok(Records::with_prefix(
            stream,
            incoming,
            outgoing,
            prefix.to_vec(),
        ))
    }
}

pub(super) fn crypto_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "VLESS Encryption key agreement failed",
    )
}

pub(super) fn agreement(
    secret: &[u8; CURVE],
    public: &[u8; CURVE],
) -> io::Result<Zeroizing<[u8; CURVE]>> {
    let key = Zeroizing::new(x25519(*secret, *public));
    if *key == [0; CURVE] {
        return Err(crypto_error());
    }
    Ok(key)
}

fn forward_secret(quantum: &[u8], curve: &[u8; CURVE]) -> ForwardSecret {
    let mut material = Zeroizing::new([0; 64]);
    material[..32].copy_from_slice(quantum);
    material[32..].copy_from_slice(curve);
    material
}

fn united(forward: &ForwardSecret, shared: &[u8; CURVE]) -> Zeroizing<[u8; 96]> {
    let mut material = Zeroizing::new([0; 96]);
    material[..64].copy_from_slice(&**forward);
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
