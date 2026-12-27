//! Pre-v4 compatibility records. They use checksums rather than a MAC on data.
use super::{
    Settings,
    auth::adler,
    check_time,
    crypto::{Hash, verify},
    random,
};
use anyhow::{Result, ensure};
use bytes::{Buf, BytesMut};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Format {
    Verify,
    Simple,
    Sha1,
    Sha1V2,
}

impl Format {
    fn signed(self) -> bool {
        matches!(self, Self::Sha1 | Self::Sha1V2)
    }
    fn marker(self, s: &Settings) -> [u8; 4] {
        let mut crc = crc32fast::Hasher::new();
        if self == Self::Sha1V2 {
            crc.update(s.salt.as_bytes());
        }
        crc.update(&s.cipher.key);
        crc.finalize().to_le_bytes()
    }
    fn checksum(self, packet: &[u8]) -> [u8; 4] {
        if self.signed() {
            adler(packet)
        } else {
            (!crc32fast::hash(packet)).to_le_bytes()
        }
    }
    pub fn encode(
        self,
        s: &Settings,
        hello: Option<(&[u8], &[u8])>,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let signed = self.signed() && hello.is_some();
        let mut out = Vec::new();
        if signed {
            out.extend(self.marker(s));
        }
        let at = out.len();
        out.extend([0, 0]);
        let mut pad = random::<16>()?;
        let n = 1 + usize::from(pad[0] % 16);
        pad[0] = n as u8;
        out.extend_from_slice(&pad[..n]);
        if let Some((_, id)) = hello
            && self != Self::Verify
        {
            out.extend_from_slice(id);
        }
        out.extend_from_slice(data);
        let len = out.len() + if signed { 10 } else { 4 };
        out[at..at + 2].copy_from_slice(&(len as u16).to_be_bytes());
        if let Some((iv, _)) = hello
            && signed
        {
            let key = [iv, &s.cipher.key].concat();
            out.extend_from_slice(&Hash::Sha1.mac(&key, &out)[..10]);
        } else {
            out.extend(self.checksum(&out));
        }
        Ok(out)
    }
    pub fn decode(
        self,
        s: &Settings,
        first: Option<&[u8]>,
        buf: &mut BytesMut,
    ) -> Result<Option<Vec<u8>>> {
        let signed = self.signed() && first.is_some();
        let base = if signed { 6 } else { 2 };
        let tail = if signed { 10 } else { 4 };
        if buf.len() < base {
            return Ok(None);
        }
        let len = u16::from_be_bytes([buf[base - 2], buf[base - 1]]) as usize;
        ensure!(len > base + tail && len < 8192, "invalid legacy SSR length");
        if buf.len() < len {
            return Ok(None);
        }
        let end = len - tail;
        if let Some(iv) = first
            && signed
        {
            verify(&buf[..4], &self.marker(s))?;
            verify(
                &buf[end..len],
                &Hash::Sha1.mac(&[iv, &s.cipher.key].concat(), &buf[..end]),
            )?;
        } else {
            verify(&buf[end..len], &self.checksum(&buf[..end]))?;
        }
        let skip = if buf[base] == 255 && self == Self::Sha1V2 {
            ensure!(end >= base + 3, "short legacy padding");
            u16::from_be_bytes([buf[base + 1], buf[base + 2]]) as usize
        } else {
            usize::from(buf[base])
        };
        let mut start = base + skip;
        ensure!(skip != 0 && start <= end, "invalid legacy padding");
        if let Some(iv) = first {
            if self == Self::Verify {
                s.remember(iv)?;
            } else {
                ensure!(start + 12 <= end, "short SSR identity");
                if self != Self::Sha1V2 {
                    check_time(u32::from_le_bytes(
                        buf[start..start + 4].try_into().unwrap(),
                    ))?;
                }
                s.remember(&buf[start..start + 12])?;
                start += 12;
            }
        }
        let payload = buf[start..end].to_vec();
        buf.advance(len);
        Ok(Some(payload))
    }
}
