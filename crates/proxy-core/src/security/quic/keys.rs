use bytes::BytesMut;
use quinn_proto::{
    ConnectionId, Side,
    crypto::{CryptoError, HeaderKey, KeyPair, Keys, PacketKey},
};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, Tag, UnboundKey};
use shaped_tls::{
    crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    quic::{self, HeaderProtectionKey, PacketKeySet, Version},
};

pub(super) fn initial(cid: &ConnectionId, side: Side) -> Keys {
    let side = match side {
        Side::Client => shaped_tls::Side::Client,
        Side::Server => shaped_tls::Side::Server,
    };
    let suite = TLS13_AES_128_GCM_SHA256
        .tls13()
        .and_then(|suite| suite.quic_suite())
        .expect("AES-128-GCM is the QUIC v1 initial suite");
    traffic(suite.keys(cid, side, Version::V1))
}

pub(super) fn traffic(keys: quic::Keys) -> Keys {
    Keys {
        header: KeyPair {
            local: Box::new(Header(keys.local.header)),
            remote: Box::new(Header(keys.remote.header)),
        },
        packet: packets(PacketKeySet {
            local: keys.local.packet,
            remote: keys.remote.packet,
        }),
    }
}

pub(super) fn packets(keys: PacketKeySet) -> KeyPair<Box<dyn PacketKey>> {
    KeyPair {
        local: Box::new(Packet(keys.local)),
        remote: Box::new(Packet(keys.remote)),
    }
}

pub(super) fn verify_retry(cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
    // RFC 9001 section 5.8 authenticates the pseudo-packet with a fixed QUIC v1 key.
    const KEY: [u8; 16] = 0xbe0c690b9f66575a1d766b54e368c84eu128.to_be_bytes();
    const NONCE: [u8; 12] = [
        0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
    ];
    let Some(tag_offset) = payload.len().checked_sub(AES_128_GCM.tag_len()) else {
        return false;
    };
    let (token, tag) = payload.split_at(tag_offset);
    let mut pseudo = Vec::with_capacity(1 + cid.len() + header.len() + token.len());
    pseudo.push(cid.len() as u8);
    pseudo.extend_from_slice(cid);
    pseudo.extend_from_slice(header);
    pseudo.extend_from_slice(token);
    let key =
        LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &KEY).expect("fixed Retry key length"));
    let tag = Tag::try_from(tag).expect("fixed Retry tag length");
    key.open_in_place_separate_tag(
        Nonce::assume_unique_for_key(NONCE),
        Aad::from(pseudo),
        tag,
        &mut [],
        0..,
    )
    .is_ok()
}

struct Header(Box<dyn HeaderProtectionKey>);

impl Header {
    fn fields<'a>(
        &self,
        offset: usize,
        packet: &'a mut [u8],
    ) -> (&'a [u8], &'a mut u8, &'a mut [u8]) {
        // The sample starts after the maximum packet number length.
        let (prefix, ciphertext) = packet.split_at_mut(offset + 4);
        let (first, rest) = prefix.split_first_mut().expect("QUIC header");
        (
            &ciphertext[..self.sample_size()],
            first,
            &mut rest[offset - 1..],
        )
    }
}

impl HeaderKey for Header {
    fn encrypt(&self, offset: usize, packet: &mut [u8]) {
        let (sample, first, number) = self.fields(offset, packet);
        self.0
            .encrypt_in_place(sample, first, number)
            .expect("QUIC header protection bounds");
    }

    fn decrypt(&self, offset: usize, packet: &mut [u8]) {
        let (sample, first, number) = self.fields(offset, packet);
        self.0
            .decrypt_in_place(sample, first, number)
            .expect("QUIC header protection bounds");
    }

    fn sample_size(&self) -> usize {
        self.0.sample_len()
    }
}

struct Packet(Box<dyn quic::PacketKey>);

impl PacketKey for Packet {
    fn encrypt(&self, number: u64, packet: &mut [u8], header_len: usize) {
        let (header, payload) = packet.split_at_mut(header_len);
        let (body, tail) = payload.split_at_mut(payload.len() - self.tag_len());
        let tag = self
            .0
            .encrypt_in_place(number, header, body)
            .expect("QUIC packet size");
        tail.copy_from_slice(tag.as_ref());
    }

    fn decrypt(
        &self,
        number: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let length = self
            .0
            .decrypt_in_place(number, header, payload)
            .map_err(|_| CryptoError)?
            .len();
        payload.truncate(length);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}
