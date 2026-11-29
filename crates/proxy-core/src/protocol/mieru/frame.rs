use anyhow::{Result, bail, ensure};
use chacha20poly1305::XChaCha20Poly1305;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

use super::auth::{self, Account, Accounts, NONCE_SIZE, TAG_SIZE};

pub(super) const OPEN: u8 = 2;
pub(super) const OPENED: u8 = 3;
pub(super) const CLOSE: u8 = 4;
pub(super) const CLOSED: u8 = 5;
pub(super) const FROM_CLIENT: u8 = 6;
pub(super) const FROM_SERVER: u8 = 7;
pub(super) const ACK_CLIENT: u8 = 8;
pub(super) const ACK_SERVER: u8 = 9;
pub(super) const LOW_CLIENT: u8 = 10;
pub(super) const LOW_SERVER: u8 = 11;

#[derive(Clone)]
pub(super) struct Frame {
    pub command: u8,
    pub session: u32,
    pub sequence: u32,
    pub status: u8,
    pub ack: u32,
    pub window: u16,
    pub data: Vec<u8>,
}

impl Frame {
    pub fn new(command: u8, session: u32, sequence: u32, data: Vec<u8>) -> Self {
        Self {
            command,
            session,
            sequence,
            status: 0,
            ack: 0,
            window: 64,
            data,
        }
    }

    fn metadata(&self) -> Result<[u8; 32]> {
        let mut meta = [0; 32];
        meta[0] = self.command;
        meta[2..6].copy_from_slice(&((auth::unix_seconds() / 60) as u32).to_be_bytes());
        meta[6..10].copy_from_slice(&self.session.to_be_bytes());
        meta[10..14].copy_from_slice(&self.sequence.to_be_bytes());
        let size = u16::try_from(self.data.len())?.to_be_bytes();
        if self.command <= CLOSED {
            meta[14] = self.status;
            meta[15..17].copy_from_slice(&size);
        } else {
            meta[14..18].copy_from_slice(&self.ack.to_be_bytes());
            meta[18..20].copy_from_slice(&self.window.to_be_bytes());
            meta[22..24].copy_from_slice(&size);
        }
        Ok(meta)
    }
}

struct Metadata {
    command: u8,
    session: u32,
    sequence: u32,
    status: u8,
    ack: u32,
    window: u16,
    prefix: u8,
    length: usize,
    suffix: u8,
    entropy: Option<Entropy>,
}

struct Entropy {
    source_bytes: usize,
    length: usize,
    mask: u64,
    rotation: u8,
}

impl Metadata {
    fn decode(bytes: [u8; 32]) -> Result<Self> {
        let command = bytes[0];
        let session = u32::from_be_bytes(bytes[6..10].try_into()?);
        let sequence = u32::from_be_bytes(bytes[10..14].try_into()?);
        let (status, prefix, length, suffix) = match command {
            OPEN..=CLOSED => (
                bytes[14],
                0,
                usize::from(u16::from_be_bytes([bytes[15], bytes[16]])),
                bytes[17],
            ),
            FROM_CLIENT..=LOW_SERVER => (
                0,
                bytes[21],
                usize::from(u16::from_be_bytes([bytes[22], bytes[23]])),
                bytes[24],
            ),
            _ => bail!("unknown Mieru frame type"),
        };
        let entropy = if matches!(command, LOW_CLIENT | LOW_SERVER) {
            let mode = usize::from(bytes[1]);
            ensure!((1..=4).contains(&mode), "invalid Mieru entropy mode");
            let source_bytes = mode + 3;
            let extracted = usize::from(u16::from_be_bytes([bytes[29], bytes[30]]));
            let half = u32::from_be_bytes(bytes[25..29].try_into()?);
            let rotation = bytes[31];
            ensure!(
                extracted <= 32_768
                    && extracted.div_ceil(source_bytes) * 8 == length
                    && half.count_ones() as usize == source_bytes * 4
                    && (rotation < 16 || rotation & 15 == 0),
                "invalid Mieru entropy metadata"
            );
            Some(Entropy {
                source_bytes,
                length: extracted,
                mask: (u64::from(half) << 32) | u64::from(half),
                rotation,
            })
        } else {
            let capacity = if command <= CLOSED {
                1024
            } else if matches!(command, ACK_CLIENT | ACK_SERVER) {
                0
            } else {
                32_768
            };
            ensure!(length <= capacity, "oversize Mieru frame");
            None
        };
        Ok(Self {
            command,
            session,
            sequence,
            status,
            ack: if command > CLOSED {
                u32::from_be_bytes(bytes[14..18].try_into()?)
            } else {
                0
            },
            window: if command > CLOSED {
                u16::from_be_bytes(bytes[18..20].try_into()?)
            } else {
                64
            },
            prefix,
            length,
            suffix,
            entropy,
        })
    }
}

impl Entropy {
    fn decode(&self, payload: &[u8]) -> Result<Vec<u8>> {
        let mut mask = self.mask;
        let mut result = Vec::with_capacity(self.length);
        let mut padding = None;
        for wire in payload.chunks_exact(8) {
            let word = u64::from_be_bytes(wire.try_into()?);
            let count = (self.length - result.len()).min(self.source_bytes);
            let mut source_bits = count * 8;
            let mut gathered = 0u64;
            for bit in 0..64 {
                let value = (word >> bit) & 1;
                if mask & (1 << bit) != 0 && source_bits != 0 {
                    gathered |= value << (count * 8 - source_bits);
                    source_bits -= 1;
                } else {
                    let expected = *padding.get_or_insert(value);
                    ensure!(expected == value, "invalid Mieru entropy padding");
                }
            }
            result.extend_from_slice(&gathered.to_be_bytes()[8 - count..]);
            mask = if self.rotation < 16 {
                mask.rotate_right(u32::from(self.rotation))
            } else {
                mask.rotate_left(u32::from(self.rotation >> 4))
            };
        }
        Ok(result)
    }
}

pub(super) struct Crypto {
    cipher: XChaCha20Poly1305,
    nonce: Option<[u8; NONCE_SIZE]>,
}

impl Crypto {
    pub fn new(cipher: XChaCha20Poly1305) -> Self {
        Self {
            cipher,
            nonce: None,
        }
    }

    fn next(&mut self) -> Result<&[u8; NONCE_SIZE]> {
        let nonce = self
            .nonce
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("missing Mieru nonce"))?;
        for byte in nonce.iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                return Ok(self.nonce.as_ref().expect("Mieru nonce initialized"));
            }
        }
        bail!("Mieru nonce exhausted")
    }

    pub async fn authenticate(
        reader: &mut (impl AsyncRead + Unpin + ?Sized),
        accounts: &Accounts,
    ) -> Result<(Uuid, Self, XChaCha20Poly1305, Frame)> {
        let mut nonce = [0; NONCE_SIZE];
        let mut data = [0; 32];
        let mut tag = [0; TAG_SIZE];
        reader.read_exact(&mut nonce).await?;
        reader.read_exact(&mut data).await?;
        reader.read_exact(&mut tag).await?;
        let (uuid, cipher, plain) = accounts.identify(&nonce, &data, &tag)?;
        let metadata = Metadata::decode(plain)?;
        ensure!(
            metadata.command == OPEN && metadata.sequence == 0,
            "Mieru carrier must start with an open request"
        );
        let output = cipher.clone();
        let mut state = Self {
            cipher,
            nonce: Some(nonce),
        };
        let frame = state.read_body(reader, metadata).await?;
        accounts.remember(nonce)?;
        Ok((uuid, state, output, frame))
    }

    pub async fn read(&mut self, reader: &mut (impl AsyncRead + Unpin)) -> Result<Frame> {
        let nonce = if self.nonce.is_none() {
            let mut nonce = [0; NONCE_SIZE];
            reader.read_exact(&mut nonce).await?;
            self.nonce = Some(nonce);
            nonce
        } else {
            *self.next()?
        };
        let mut metadata = [0; 32];
        let mut tag = [0; TAG_SIZE];
        reader.read_exact(&mut metadata).await?;
        reader.read_exact(&mut tag).await?;
        auth::decrypt(&self.cipher, &nonce, &mut metadata, &tag)?;
        self.read_body(reader, Metadata::decode(metadata)?).await
    }

    async fn read_body(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin + ?Sized),
        metadata: Metadata,
    ) -> Result<Frame> {
        let mut padding = [0; 255];
        reader
            .read_exact(&mut padding[..usize::from(metadata.prefix)])
            .await?;
        let mut data = vec![0; metadata.length];
        if metadata.length != 0 {
            let mut tag = [0; TAG_SIZE];
            reader.read_exact(&mut data).await?;
            reader.read_exact(&mut tag).await?;
            if let Some(entropy) = metadata.entropy {
                data = entropy.decode(&data)?;
            }
            let nonce = *self.next()?;
            auth::decrypt(&self.cipher, &nonce, &mut data, &tag)?;
        }
        reader
            .read_exact(&mut padding[..usize::from(metadata.suffix)])
            .await?;
        Ok(Frame {
            command: metadata.command,
            session: metadata.session,
            sequence: metadata.sequence,
            status: metadata.status,
            ack: metadata.ack,
            window: metadata.window,
            data,
        })
    }

    pub async fn write(
        &mut self,
        writer: &mut (impl AsyncWrite + Unpin),
        frame: Frame,
        account: Option<&Account>,
    ) -> Result<()> {
        let mut bytes = Vec::with_capacity(24 + 32 + 2 * TAG_SIZE + frame.data.len());
        let nonce = if self.nonce.is_none() {
            let nonce = match account {
                Some(account) => account.nonce()?,
                None => auth::fresh_nonce(None)?,
            };
            self.nonce = Some(nonce);
            bytes.extend(nonce);
            nonce
        } else {
            *self.next()?
        };
        let mut meta = frame.metadata()?;
        let tag = auth::encrypt(&self.cipher, &nonce, &mut meta)?;
        bytes.extend(meta);
        bytes.extend(tag);
        if !frame.data.is_empty() {
            let start = bytes.len();
            bytes.extend(frame.data);
            let nonce = *self.next()?;
            let tag = auth::encrypt(&self.cipher, &nonce, &mut bytes[start..])?;
            bytes.extend(tag);
        }
        writer.write_all(&bytes).await?;
        writer.flush().await?;
        Ok(())
    }
}

const PACKET_HEADER: usize = NONCE_SIZE + 32 + TAG_SIZE;

pub(super) fn authenticate_packet(
    packet: &[u8],
    accounts: &Accounts,
) -> Result<(Uuid, XChaCha20Poly1305, Frame)> {
    ensure!(packet.len() >= PACKET_HEADER, "short Mieru packet");
    let nonce = packet[..NONCE_SIZE].try_into()?;
    let tag = packet[NONCE_SIZE + 32..PACKET_HEADER].try_into()?;
    let (user, cipher, metadata) =
        accounts.identify(&nonce, packet[NONCE_SIZE..NONCE_SIZE + 32].try_into()?, tag)?;
    let frame = packet_body(packet, &cipher, &nonce, Metadata::decode(metadata)?)?;
    ensure!(
        frame.command == OPEN && frame.sequence == 0,
        "Mieru UDP session must start with an open request"
    );
    accounts.remember(nonce)?;
    Ok((user, cipher, frame))
}

pub(super) fn read_packet(packet: &[u8], cipher: &XChaCha20Poly1305) -> Result<Frame> {
    ensure!(packet.len() >= PACKET_HEADER, "short Mieru packet");
    let nonce = packet[..NONCE_SIZE].try_into()?;
    let mut metadata: [u8; 32] = packet[NONCE_SIZE..NONCE_SIZE + 32].try_into()?;
    let tag = packet[NONCE_SIZE + 32..PACKET_HEADER].try_into()?;
    auth::decrypt(cipher, nonce, &mut metadata, tag)?;
    packet_body(packet, cipher, nonce, Metadata::decode(metadata)?)
}

fn packet_body(
    packet: &[u8],
    cipher: &XChaCha20Poly1305,
    nonce: &[u8; NONCE_SIZE],
    metadata: Metadata,
) -> Result<Frame> {
    let start = PACKET_HEADER + usize::from(metadata.prefix);
    let end = start + metadata.length;
    let tag = if metadata.length > 0 { TAG_SIZE } else { 0 };
    ensure!(
        packet.len() == end + tag + usize::from(metadata.suffix),
        "invalid Mieru packet length"
    );
    let data = if metadata.length == 0 {
        Vec::new()
    } else {
        let mut data = match metadata.entropy {
            Some(entropy) => entropy.decode(&packet[start..end])?,
            None => packet[start..end].to_vec(),
        };
        auth::decrypt(
            cipher,
            nonce,
            &mut data,
            packet[end..end + TAG_SIZE].try_into()?,
        )?;
        data
    };
    Ok(Frame {
        command: metadata.command,
        session: metadata.session,
        sequence: metadata.sequence,
        status: metadata.status,
        ack: metadata.ack,
        window: metadata.window,
        data,
    })
}

pub(super) fn write_packet(
    cipher: &XChaCha20Poly1305,
    frame: &Frame,
    account: Option<&Account>,
) -> Result<Vec<u8>> {
    let nonce = auth::fresh_nonce(account)?;
    let mut metadata = frame.metadata()?;
    let tag = auth::encrypt(cipher, &nonce, &mut metadata)?;
    let mut output = Vec::with_capacity(PACKET_HEADER + frame.data.len() + TAG_SIZE);
    output.extend(nonce);
    output.extend(metadata);
    output.extend(tag);
    if !frame.data.is_empty() {
        output.extend_from_slice(&frame.data);
        let tag = auth::encrypt(cipher, &nonce, &mut output[PACKET_HEADER..])?;
        output.extend(tag);
    }
    Ok(output)
}
