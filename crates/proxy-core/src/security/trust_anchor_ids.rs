use bytes::{BufMut, BytesMut};
use rustls::RootCertStore;
use sha2::{Digest, Sha256};
use shaped_tls::{Error, client::ClientHelloRawExtension};
use x509_parser::asn1_rs::{Any, Class, FromDer, Tag};

pub(super) const EXTENSION: u16 = 0xca34;
const MAX_IDS_BYTES: usize = 512;
const ID_ATTRIBUTE_OID: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 25, 3];
const RELATIVE_OID: Tag = Tag(13);

// Conventional PKIX entries from the Chromium 158 Chrome Root Store.
// Reference: https://chromium.googlesource.com/chromium/src/+/refs/tags/158.0.8127.107/net/data/ssl/chrome_root_store/root_store.textproto
// The first column identifies the root by SHA-256 of the length-prefixed DER
// subject contents followed by the DER SubjectPublicKeyInfo contents.
const KNOWN_IDS: &[(&str, &str)] = &[
    (
        "a25d19a1ba5be9db65cf1e2c50265f76ee379707678255662262d4314c49e63d",
        "839a648c9b2d010a",
    ), // DigiCert Global Root G3
    (
        "a08f494212980239cde4b3d522de421a82f82f3b70669b5b9e15aefb86944709",
        "839a648c9b2d0109",
    ), // DigiCert Global Root G2
    (
        "05a8895c81831e6e6fcdca37e849956e52628f5788801788a5a1907d11d0f7a5",
        "d6790901",
    ), // GTS Root R1
    (
        "e9fd6e917a70010d7ba32e35bd1b6768475b0c3393bf7fbad1dcf913b9fa6fb0",
        "d6790904",
    ), // GTS Root R4
    (
        "8f1416092ab77f1a4e6e9cb49567dbd81a189fb2de786bc73911dc5223086a03",
        "82df130201",
    ), // ISRG Root X1
    (
        "55161a72ec158d304d8dc6097a55d88eef83637306a77a3f71910dd577df7563",
        "839a648c9b2d0108",
    ), // QuoVadis Root CA 3 G3
    (
        "e2fb5ed05ee46b696811b37cc0b56c334cdfdb70ac2d48bb4b25cba8e6fe83a6",
        "839a648c9b2d0107",
    ), // QuoVadis Root CA 2 G3
    (
        "f651fa34e47d108f07aeaa05be2d0a4f6ae7612225a1d53ee68c0cd232e53baf",
        "82df130206",
    ), // ISRG Root X2
    (
        "21fbc520713c8962ec72bc84f50b0020b625490f763c4713ce4ee7de455ba525",
        "839a648c9b2d0113",
    ), // DigiCert TLS ECC P384 Root G5
    (
        "77e61d975a2c8cf4fcb1c039be86e36202e7de179cdb3b20199e633a65ee83d8",
        "839a648c9b2d0112",
    ), // DigiCert TLS RSA4096 Root G5
    (
        "6ec27ee2d0d745ee040a997db371b4f909cd9603bc7dbbafcd256c63bd19d262",
        "839a648c9b2d010b",
    ), // DigiCert Trusted Root G4
    (
        "4312275a34281bad5dbf681231368951eafc5a5b7b18945feba19c24f3fb975a",
        "839a648c9b2d010c",
    ), // DigiCert Assured ID Root G2
    (
        "5d1624caea91af8cdee29292b000328d064a4d817f56ec7d56dbe742019ebed3",
        "839a648c9b2d010d",
    ), // DigiCert Assured ID Root G3
];

/// Build a ClientHello extension from the trust store used by the verifier.
pub(super) fn requested(roots: &RootCertStore) -> Vec<u8> {
    let mut supported = [false; KNOWN_IDS.len()];
    let mut custom = Vec::new();
    for root in &roots.roots {
        if let Some(id) = subject_id(root.subject.as_ref()) {
            custom.push(id);
            continue;
        }
        let mut hash = Sha256::new();
        hash.update((root.subject.len() as u32).to_be_bytes());
        hash.update(root.subject.as_ref());
        hash.update(root.subject_public_key_info.as_ref());
        let hash = hash.finalize();
        if let Some(index) = KNOWN_IDS.iter().position(|(identity, _)| {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            hash.iter()
                .zip(identity.as_bytes().chunks_exact(2))
                .all(|(value, hex)| hex == [HEX[(value >> 4) as usize], HEX[(value & 15) as usize]])
        }) {
            supported[index] = true;
        }
    }
    let mut ids = BytesMut::with_capacity(2 + KNOWN_IDS.len() * 9);
    ids.put_u16(0);
    for ((_, id), included) in KNOWN_IDS.iter().zip(supported) {
        if !included {
            continue;
        }
        ids.put_u8((id.len() / 2) as u8);
        for offset in (0..id.len()).step_by(2) {
            ids.put_u8(
                u8::from_str_radix(&id[offset..offset + 2], 16)
                    .expect("hexadecimal trust anchor ID"),
            );
        }
    }
    for id in custom {
        if ids.len() + 1 + id.len() > MAX_IDS_BYTES {
            break;
        }
        if contains(&ids[2..], id) {
            continue;
        }
        ids.put_u8(id.len() as u8);
        ids.extend_from_slice(id);
    }
    if ids.len() > 2 {
        let size = (ids.len() - 2) as u16;
        ids[..2].copy_from_slice(&size.to_be_bytes());
        ids.to_vec()
    } else {
        Vec::new()
    }
}

fn contains(mut ids: &[u8], id: &[u8]) -> bool {
    while let Some((&length, rest)) = ids.split_first() {
        let (entry, rest) = rest.split_at(usize::from(length));
        if entry == id {
            return true;
        }
        ids = rest;
    }
    false
}

// The draft DN representation is a single RDN containing one RELATIVE-OID.
fn subject_id(subject: &[u8]) -> Option<&[u8]> {
    let rdn = sole_element(subject, Tag::Set)?;
    let attribute = sole_element(rdn, Tag::Sequence)?;
    let (rest, oid) = Any::from_der(attribute).ok()?;
    if oid.class() != Class::Universal || oid.tag() != Tag::Oid || oid.data != ID_ATTRIBUTE_OID {
        return None;
    }
    let id = sole_element(rest, RELATIVE_OID)?;
    if !(1..=32).contains(&id.len()) || id.last()? & 0x80 != 0 {
        return None;
    }
    let mut first = true;
    for &octet in id {
        if first && octet == 0x80 {
            return None;
        }
        first = octet & 0x80 == 0;
    }
    Some(id)
}

fn sole_element(input: &[u8], tag: Tag) -> Option<&[u8]> {
    let (rest, number) = Any::from_der(input).ok()?;
    let constructed = matches!(tag, Tag::Set | Tag::Sequence);
    (rest.is_empty()
        && number.class() == Class::Universal
        && number.tag() == tag
        && number.header.constructed() == constructed)
        .then_some(number.data)
}

pub(super) fn extension(ids: &[u8]) -> Result<Option<ClientHelloRawExtension>, Error> {
    if ids.is_empty() {
        return Ok(None);
    }
    ClientHelloRawExtension::new(EXTENSION, ids.to_vec()).map(Some)
}
