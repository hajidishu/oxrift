use std::{io, path::Path};

use anyhow::{Result, ensure};
use proxy_config::{Mkcp, MkcpHeader, MkcpMode};
use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};

pub(super) struct PacketFormat {
    security: PacketSecurity,
    header: MkcpHeader,
}

enum PacketSecurity {
    Plain,
    Checksum,
    Seeded(Box<LessSafeKey>),
}

impl PacketFormat {
    pub(super) fn new(settings: &Mkcp, base: &Path) -> Result<Self> {
        let security = match (settings.mode, &settings.seed) {
            (MkcpMode::Modern, _) => PacketSecurity::Plain,
            (MkcpMode::Legacy, None) => PacketSecurity::Checksum,
            (MkcpMode::Legacy, Some(seed)) => {
                let seed = seed.read(base)?;
                ensure!(!seed.is_empty(), "empty mKCP seed");
                let hash = digest(&SHA256, seed.as_bytes());
                let key = UnboundKey::new(&aead::AES_128_GCM, &hash.as_ref()[..16])
                    .expect("AES key size");
                PacketSecurity::Seeded(Box::new(LessSafeKey::new(key)))
            }
        };
        Ok(Self {
            security,
            header: settings.header,
        })
    }

    pub(super) fn overhead(&self) -> usize {
        self.header_size()
            + match self.security {
                PacketSecurity::Plain => 0,
                PacketSecurity::Checksum => 6,
                PacketSecurity::Seeded(_) => 12 + 16,
            }
    }

    pub(super) fn open<'a>(&self, input: &'a mut [u8]) -> Option<&'a [u8]> {
        let input = input.get_mut(self.header_size()..)?;
        match &self.security {
            PacketSecurity::Plain => Some(input),
            PacketSecurity::Checksum => {
                if input.len() < 6 {
                    return None;
                }
                for index in (4..input.len()).rev() {
                    input[index] ^= input[index - 4];
                }
                let read_hash = u32::from_be_bytes(input[..4].try_into().ok()?);
                let len = usize::from(u16::from_be_bytes(input[4..6].try_into().ok()?));
                (len == input.len() - 6 && read_hash == checksum(&input[4..]))
                    .then_some(&input[6..])
            }
            PacketSecurity::Seeded(key) => {
                let (nonce, body) = input.split_at_mut_checked(12)?;
                key.open_in_place(
                    Nonce::try_assume_unique_for_key(nonce).ok()?,
                    Aad::empty(),
                    body,
                )
                .ok()
                .map(|data| &*data)
            }
        }
    }

    pub(super) fn seal<'a>(
        &self,
        data: &'a [u8],
        output: &'a mut Vec<u8>,
        counter: u32,
        id: u16,
    ) -> io::Result<&'a [u8]> {
        if matches!(self.security, PacketSecurity::Plain) {
            return Ok(data);
        }
        output.clear();
        self.write_header(output, counter, id);
        let offset = output.len();
        match &self.security {
            PacketSecurity::Plain => unreachable!(),
            PacketSecurity::Checksum => {
                output.extend_from_slice(&[0; 4]);
                output.extend_from_slice(&(data.len() as u16).to_be_bytes());
                output.extend_from_slice(data);
                let packet = &mut output[offset..];
                let hash = checksum(&packet[4..]);
                packet[..4].copy_from_slice(&hash.to_be_bytes());
                for index in 4..packet.len() {
                    packet[index] ^= packet[index - 4];
                }
            }
            PacketSecurity::Seeded(key) => {
                let mut nonce = [0; 12];
                SystemRandom::new()
                    .fill(&mut nonce)
                    .map_err(|_| io::Error::other("generate mKCP nonce"))?;
                output.extend_from_slice(&nonce);
                output.extend_from_slice(data);
                let tag = key
                    .seal_in_place_separate_tag(
                        Nonce::assume_unique_for_key(nonce),
                        Aad::empty(),
                        &mut output[offset + 12..],
                    )
                    .map_err(|_| io::Error::other("seal mKCP packet"))?;
                output.extend_from_slice(tag.as_ref());
            }
        }
        Ok(output)
    }

    fn header_size(&self) -> usize {
        match self.header {
            MkcpHeader::None => 0,
            MkcpHeader::Srtp | MkcpHeader::Utp | MkcpHeader::Wireguard => 4,
            MkcpHeader::WechatVideo | MkcpHeader::Dtls => 13,
        }
    }

    fn write_header(&self, output: &mut Vec<u8>, counter: u32, id: u16) {
        match self.header {
            MkcpHeader::None => {}
            MkcpHeader::Srtp => {
                output.extend_from_slice(&[0xb5, 0xe8]);
                output.extend_from_slice(&id.wrapping_add(counter as u16).to_be_bytes());
            }
            MkcpHeader::Utp => {
                output.extend_from_slice(&id.to_be_bytes());
                output.extend_from_slice(&[1, 0]);
            }
            MkcpHeader::WechatVideo => {
                output.extend_from_slice(&[0xa1, 0x08]);
                output.extend_from_slice(&counter.wrapping_add(u32::from(id)).to_be_bytes());
                output.extend_from_slice(&[0, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
            }
            MkcpHeader::Dtls => {
                output.extend_from_slice(&[23, 254, 253]);
                output.extend_from_slice(&id.to_be_bytes());
                output.extend_from_slice(&[0, 0]);
                output.extend_from_slice(&counter.to_be_bytes());
                output.extend_from_slice(&17u16.to_be_bytes());
            }
            MkcpHeader::Wireguard => output.extend_from_slice(&[4, 0, 0, 0]),
        }
    }
}

fn checksum(data: &[u8]) -> u32 {
    data.iter().fold(0x811c9dc5, |state, byte| {
        (state ^ u32::from(*byte)).wrapping_mul(0x01000193)
    })
}
