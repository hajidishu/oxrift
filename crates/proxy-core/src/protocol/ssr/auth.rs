use super::{
    Kind, Settings,
    chain::Chain,
    check_time,
    crypto::{Hash, block, verify},
    fill, now, random,
};
use anyhow::{Context, Result, ensure};
use bytes::{Buf, BytesMut};

#[derive(Default)]
pub(super) struct Frames {
    chain: Option<Box<Chain>>,
    sent: u32,
    received: u32,
    authenticated: bool,
}

pub(super) fn adler(data: &[u8]) -> [u8; 4] {
    let (mut a, mut b) = (1u32, 0u32);
    for &v in data {
        a = (a + u32::from(v)) % 65521;
        b = (b + a) % 65521;
    }
    (a | (b << 16)).to_le_bytes()
}
fn short(data: &[u8], le: bool) -> usize {
    let n = [data[0], data[1]];
    usize::from(if le {
        u16::from_le_bytes(n)
    } else {
        u16::from_be_bytes(n)
    })
}
fn padding(data: &[u8], le: bool) -> Result<usize> {
    ensure!(!data.is_empty(), "missing SSR padding");
    let n = if data[0] == 255 {
        ensure!(data.len() >= 3, "truncated SSR padding length");
        short(&data[1..], le)
    } else {
        usize::from(data[0])
    };
    ensure!(n > 0 && n <= data.len(), "invalid SSR padding");
    Ok(n)
}
fn auth_key(s: &Settings, iv: &[u8]) -> Vec<u8> {
    [s.cipher.protocol_iv(iv), &s.cipher.key].concat()
}
fn crc(s: &Settings, len: &[u8]) -> [u8; 4] {
    crc32fast::hash(&[len, s.salt.as_bytes(), &s.cipher.key].concat()).to_le_bytes()
}
fn tagged(out: &mut Vec<u8>, hash: Hash, key: &[u8], start: usize, n: usize) {
    let tag = hash.mac(key, &out[start..]);
    out.extend_from_slice(&tag[..n]);
}
fn pad(out: &mut Vec<u8>, len: usize) -> Result<()> {
    let start = out.len();
    out.resize(start + len, 0);
    fill(&mut out[start..])
}

impl Frames {
    pub fn request(&mut self, s: &Settings, iv: &[u8], address: &[u8]) -> Result<Vec<u8>> {
        self.authenticated = true;
        let mut meta = random::<16>()?;
        meta[..4].copy_from_slice(&now()?.to_le_bytes());
        let key = auth_key(s, iv);
        let n = usize::from(meta[12] % 64);
        match s.kind {
            Kind::Legacy(format) => format.encode(s, Some((iv, &meta[..12])), address),
            Kind::Origin => Ok(address.to_vec()),
            Kind::Sha1V4 => {
                let len = (29 + n + address.len()) as u16;
                let mut data = len.to_be_bytes().to_vec();
                data.extend(crc(s, &len.to_be_bytes()));
                data.push((n + 1) as u8);
                pad(&mut data, n)?;
                data.extend_from_slice(&meta[..12]);
                data.extend_from_slice(address);
                tagged(&mut data, Hash::Sha1, &key, 0, 10);
                Ok(data)
            }
            Kind::Aes(hash) => {
                let mut msg = random::<1>()?.to_vec();
                tagged(&mut msg, hash, &key, 0, 6);
                msg.extend(s.uid()?.to_le_bytes());
                meta[12..14].copy_from_slice(&((35 + n + address.len()) as u16).to_le_bytes());
                meta[14..].copy_from_slice(&(n as u16).to_le_bytes());
                msg.extend(block(&s.user, &s.salt, &meta, true));
                tagged(&mut msg, hash, &key, 7, 4);
                pad(&mut msg, n)?;
                msg.extend_from_slice(address);
                tagged(&mut msg, hash, &s.user, 0, 4);
                Ok(msg)
            }
            Kind::Chain(_) => {
                let mut msg = random::<4>()?.to_vec();
                let first = Hash::Md5.mac(&key, &msg);
                msg.extend_from_slice(&first[..8]);
                let uid = s.uid()? ^ u32::from_le_bytes(first[8..12].try_into().unwrap());
                msg.extend(uid.to_le_bytes());
                meta[12..].copy_from_slice(&4u32.to_le_bytes());
                msg.extend(block(&s.user, &s.salt, &meta, true));
                let second = Hash::Md5.mac(&s.user, &msg[12..]);
                msg.extend_from_slice(&second[..4]);
                self.chain = Some(Box::new(Chain::new(s, false, first, second, 4)));
                msg.extend(self.encode(s, address)?);
                Ok(msg)
            }
        }
    }

    fn accept(&mut self, s: &Settings, iv: &[u8], buf: &mut BytesMut) -> Result<Option<Vec<u8>>> {
        let key = auth_key(s, iv);
        let (end, meta, range) = match s.kind {
            Kind::Legacy(format) => {
                let data = format.decode(s, Some(iv), buf)?;
                self.authenticated = data.is_some();
                return Ok(data);
            }
            Kind::Origin => {
                if buf.is_empty() {
                    return Ok(None);
                }
                s.remember(iv)?;
                self.authenticated = true;
                return Ok(Some(buf.split().to_vec()));
            }
            Kind::Sha1V4 => {
                if buf.len() < 6 {
                    return Ok(None);
                }
                verify(&buf[2..6], &crc(s, &buf[..2]))?;
                let len = short(buf, false);
                ensure!((29..8192).contains(&len), "invalid SSR header size");
                if buf.len() < len {
                    return Ok(None);
                }
                let end = len - 10;
                verify(&buf[end..len], &Hash::Sha1.mac(&key, &buf[..end]))?;
                let start = 6 + padding(&buf[6..end], false)?;
                ensure!(start + 12 <= end, "truncated SSR identity");
                (len, buf[start..start + 12].to_vec(), start + 12..end)
            }
            Kind::Aes(hash) => {
                if buf.len() < 31 {
                    return Ok(None);
                }
                verify(&buf[1..7], &hash.mac(&key, &buf[..1]))?;
                verify(&buf[27..31], &hash.mac(&key, &buf[7..27]))?;
                s.check_uid(u32::from_le_bytes(buf[7..11].try_into().unwrap()))?;
                let raw = block(&s.user, &s.salt, &buf[11..27], false);
                let len = short(&raw[12..], true);
                let start = 31 + short(&raw[14..], true);
                ensure!(len >= start + 4 && len < 8192, "invalid SSR auth size");
                if buf.len() < len {
                    return Ok(None);
                }
                verify(&buf[len - 4..len], &hash.mac(&s.user, &buf[..len - 4]))?;
                (len, raw[..12].to_vec(), start..len - 4)
            }
            Kind::Chain(_) => {
                if buf.len() < 36 {
                    return Ok(None);
                }
                let first = Hash::Md5.mac(&key, &buf[..4]);
                verify(&buf[4..12], &first)?;
                let second = Hash::Md5.mac(&s.user, &buf[12..32]);
                verify(&buf[32..36], &second)?;
                let uid = u32::from_le_bytes(buf[12..16].try_into().unwrap())
                    ^ u32::from_le_bytes(first[8..12].try_into().unwrap());
                s.check_uid(uid)?;
                let raw = block(&s.user, &s.salt, &buf[16..32], false);
                self.chain = Some(Box::new(Chain::new(
                    s,
                    true,
                    first,
                    second,
                    short(&raw[12..], true),
                )));
                (36, raw[..12].to_vec(), 36..36)
            }
        };
        check_time(u32::from_le_bytes(meta[..4].try_into().unwrap()))?;
        s.remember(&meta)?;
        self.authenticated = true;
        let data = buf[range].to_vec();
        buf.advance(end);
        Ok(Some(data))
    }

    pub fn encode(&mut self, s: &Settings, data: &[u8]) -> Result<Vec<u8>> {
        if let Kind::Legacy(format) = s.kind {
            return format.encode(s, None, data);
        }
        if let Some(chain) = self.chain.as_mut() {
            return chain.encode(&s.user, data);
        }
        if matches!(s.kind, Kind::Origin) {
            return Ok(data.to_vec());
        }
        self.sent = self.sent.wrapping_add(1);
        let mut packet = vec![0; 4];
        let n = usize::from(random::<1>()?[0] % 32);
        packet.push((n + 1) as u8);
        pad(&mut packet, n)?;
        packet.extend_from_slice(data);
        let len = (packet.len() + 4) as u16;
        if let Kind::Aes(hash) = s.kind {
            let key = [&s.user[..], &self.sent.to_le_bytes()].concat();
            packet[..2].copy_from_slice(&len.to_le_bytes());
            packet[2..4].copy_from_slice(&hash.mac(&key, &len.to_le_bytes())[..2]);
            tagged(&mut packet, hash, &key, 0, 4);
        } else {
            packet[..2].copy_from_slice(&len.to_be_bytes());
            packet[2..4].copy_from_slice(&crc32fast::hash(&len.to_be_bytes()).to_le_bytes()[..2]);
            packet.extend(adler(&packet));
        }
        Ok(packet)
    }

    pub fn decode(
        &mut self,
        s: &Settings,
        iv: &[u8],
        buf: &mut BytesMut,
    ) -> Result<Option<Vec<u8>>> {
        if !self.authenticated {
            return self.accept(s, iv, buf);
        }
        if let Kind::Legacy(format) = s.kind {
            return format.decode(s, None, buf);
        }
        if let Some(chain) = self.chain.as_mut() {
            return chain.decode(&s.user, buf);
        }
        if matches!(s.kind, Kind::Origin) {
            return Ok((!buf.is_empty()).then(|| buf.split().to_vec()));
        }
        if buf.len() < 4 {
            return Ok(None);
        }
        let le = matches!(s.kind, Kind::Aes(_));
        let len = short(buf, le);
        ensure!((9..8192).contains(&len), "invalid SSR frame length");
        if buf.len() < len {
            return Ok(None);
        }
        let end = len - 4;
        self.received = self.received.wrapping_add(1);
        if let Kind::Aes(hash) = s.kind {
            let key = [&s.user[..], &self.received.to_le_bytes()].concat();
            verify(&buf[2..4], &hash.mac(&key, &buf[..2]))?;
            verify(&buf[end..len], &hash.mac(&key, &buf[..end]))?;
        } else {
            verify(&buf[2..4], &crc32fast::hash(&buf[..2]).to_le_bytes())?;
            verify(&buf[end..len], &adler(&buf[..end]))?;
        }
        let start = 4 + padding(&buf[4..end], le)?;
        let data = buf
            .get(start..end)
            .context("invalid SSR data range")?
            .to_vec();
        buf.advance(len);
        Ok(Some(data))
    }
}
