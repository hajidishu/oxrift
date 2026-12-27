use super::{
    Kind, Settings,
    crypto::{Hash, chain_cipher, verify},
    fill, random,
};
use aes::cipher::StreamCipher;
use anyhow::{Result, ensure};
use bytes::{Buf, BytesMut};

struct Random(u64, u64);
impl Random {
    fn seed(bytes: &[u8]) -> Self {
        let mut data = [0; 16];
        let len = bytes.len().min(16);
        data[..len].copy_from_slice(&bytes[..len]);
        Self(
            u64::from_le_bytes(data[..8].try_into().unwrap()),
            u64::from_le_bytes(data[8..].try_into().unwrap()),
        )
    }
    fn draw(&mut self, modulus: u64) -> usize {
        let z = self.0 ^ (self.0 << 23);
        self.0 = self.1;
        self.1 ^= z ^ (z >> 17) ^ (self.0 >> 26);
        (self.0.wrapping_add(self.1) % modulus) as usize
    }
    fn sizes(&mut self, base: usize) -> Vec<usize> {
        let count = base + self.draw((2 * base) as u64);
        let mut list: Vec<_> = (0..count).map(|_| self.draw(2340) % 2040 % 1440).collect();
        list.sort_unstable();
        list
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Variant {
    A,
    B,
    C,
    D,
    E,
    F,
}

struct Tables {
    variant: Variant,
    sizes: [Vec<usize>; 2],
    overhead: usize,
}
impl Tables {
    fn padding(&self, len: usize, rng: &mut Random) -> Option<usize> {
        if len >= 1440 {
            return Some(0);
        }
        let size = len + self.overhead;
        if self.variant != Variant::B {
            let candidates = &self.sizes[0];
            if size >= *candidates.last()? {
                return (self.variant != Variant::C).then_some(0);
            }
            let start = candidates.partition_point(|&v| v < size);
            let eligible = &candidates[start..];
            let index = match self.variant {
                Variant::C | Variant::D => rng.draw(eligible.len() as u64),
                _ => 0,
            };
            return Some(eligible[index] - size);
        }
        let mut last = false;
        for table in &self.sizes {
            let offset = rng.draw(table.len() as u64);
            let pos = table.partition_point(|&n| n < size);
            if let Some(n) = table.get(pos + offset) {
                return Some(n - size);
            }
            last = offset + 1 == table.len();
        }
        (!last).then_some(0)
    }
}

pub(super) struct Chain {
    tx: Direction,
    rx: Direction,
    tables: Option<Tables>,
    server: bool,
}
struct Direction {
    seq: u32,
    mac: Vec<u8>,
    cipher: rc4::Rc4,
}
impl Direction {
    fn len(&self, n: usize) -> usize {
        n ^ usize::from(u16::from_le_bytes([self.mac[14], self.mac[15]]))
    }
    fn layout(&self, tables: Option<&Tables>, size: usize) -> (usize, usize) {
        if size > 1440 {
            return (0, 0);
        }
        let mut seed = [0; 16];
        seed.copy_from_slice(&self.mac);
        seed[..2].copy_from_slice(&(size as u16).to_le_bytes());
        let mut rng = Random::seed(&seed);
        for _ in 0..4 {
            rng.draw(1);
        }
        let pad = tables
            .and_then(|t| t.padding(size, &mut rng))
            .unwrap_or_else(|| {
                rng.draw(match size {
                    0..=400 => 1021,
                    401..=900 => 521,
                    901..=1300 => 127,
                    _ => 31,
                })
            });
        let start = if pad == 0 || size == 0 {
            0
        } else {
            rng.draw(8589934609) % pad
        };
        (start, pad)
    }
    fn sign(&mut self, user: &[u8], packet: &[u8]) {
        self.mac = Hash::Md5.mac(&[user, &self.seq.to_le_bytes()].concat(), packet);
        self.seq = self.seq.wrapping_add(1);
    }
}
impl Chain {
    pub fn new(
        s: &Settings,
        server: bool,
        client_mac: Vec<u8>,
        server_mac: Vec<u8>,
        overhead: usize,
    ) -> Self {
        let cipher = chain_cipher(&s.user, &client_mac);
        let mut tx = Direction {
            cipher: chain_cipher(&s.user, &client_mac),
            seq: 1,
            mac: client_mac,
        };
        let mut rx = Direction {
            cipher,
            seq: 1,
            mac: server_mac,
        };
        if server {
            std::mem::swap(&mut tx, &mut rx);
        }
        let tables = match s.kind {
            Kind::Chain(Variant::A) => None,
            Kind::Chain(variant) => {
                let mut r = Random::seed(&s.cipher.key);
                if variant == Variant::F {
                    let day = u64::from(super::now().unwrap_or_default()) / 86400;
                    r.0 ^= day.swap_bytes();
                }
                let sizes = if variant == Variant::B {
                    [r.sizes(4), r.sizes(8)]
                } else {
                    let mut items = r.sizes(12);
                    if variant != Variant::C {
                        while items.len() < 64 && items.last().is_some_and(|n| *n < 1300) {
                            items.push(r.draw(2340) % 2040 % 1440);
                        }
                        items.sort_unstable();
                    }
                    [items, Vec::new()]
                };
                Some(Tables {
                    sizes,
                    variant,
                    overhead,
                })
            }
            _ => unreachable!(),
        };
        Self {
            tx,
            rx,
            tables,
            server,
        }
    }
    pub fn encode(&mut self, user: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        let extra = if self.server && self.tx.seq == 1 {
            2
        } else {
            0
        };
        let n = data.len() + extra;
        let (skip, pad) = self.tx.layout(self.tables.as_ref(), n);
        let mut packet = vec![0; 2 + n + pad];
        packet[..2].copy_from_slice(&(self.tx.len(n) as u16).to_le_bytes());
        let at = 2 + skip;
        fill(&mut packet[2..at])?;
        fill(&mut packet[at + n..])?;
        if extra != 0 {
            packet[at..at + 2].copy_from_slice(&1460u16.to_le_bytes());
        }
        packet[at + extra..at + n].copy_from_slice(data);
        self.tx.cipher.apply_keystream(&mut packet[at..at + n]);
        self.tx.sign(user, &packet);
        packet.extend_from_slice(&self.tx.mac[..2]);
        Ok(packet)
    }
    pub fn decode(&mut self, user: &[u8], buf: &mut BytesMut) -> Result<Option<Vec<u8>>> {
        if buf.len() < 2 {
            return Ok(None);
        }
        let n = self
            .rx
            .len(usize::from(u16::from_le_bytes([buf[0], buf[1]])));
        let (skip, pad) = self.rx.layout(self.tables.as_ref(), n);
        ensure!(n + pad < 4096, "oversize SSR chain record");
        let end = 2 + n + pad;
        if buf.len() < end + 2 {
            return Ok(None);
        }
        let first = !self.server && self.rx.seq == 1;
        self.rx.sign(user, &buf[..end]);
        verify(&buf[end..end + 2], &self.rx.mac)?;
        let mut out = buf[2 + skip..2 + skip + n].to_vec();
        self.rx.cipher.apply_keystream(&mut out);
        if first {
            ensure!(n >= 2, "missing SSR MSS");
            out.drain(..2);
        }
        buf.advance(end + 2);
        Ok(Some(out))
    }
}

pub(super) fn udp(s: &Settings, server: bool, packet: &mut Vec<u8>, encode: bool) -> Result<()> {
    let response = server == encode;
    let nonce = if encode {
        random::<7>()?
    } else {
        ensure!(packet.len() >= 8, "short SSR chain UDP");
        let end = packet.len() - 1;
        verify(&packet[end..], &Hash::Md5.mac(&s.user, &packet[..end]))?;
        packet[end - 7..end].try_into().unwrap()
    };
    let digest = Hash::Md5.mac(&s.cipher.key, &nonce[..if response { 7 } else { 3 }]);
    let mask = u32::from_le_bytes(digest[..4].try_into().unwrap());
    let skip = Random::seed(&digest).draw(127);
    if !encode {
        if !response {
            s.check_uid(u32::from_le_bytes(nonce[3..].try_into().unwrap()) ^ mask)?;
        }
        ensure!(packet.len() >= 8 + skip, "truncated SSR chain UDP");
        packet.truncate(packet.len() - 8 - skip);
    }
    chain_cipher(&s.user, &digest).apply_keystream(packet);
    if encode {
        let end = packet.len();
        packet.resize(end + skip, 0);
        fill(&mut packet[end..])?;
        packet.extend(nonce);
        if !response {
            packet[end + skip + 3..].copy_from_slice(&(s.uid()? ^ mask).to_le_bytes());
        }
        packet.push(Hash::Md5.mac(&s.user, packet)[0]);
    }
    Ok(())
}
