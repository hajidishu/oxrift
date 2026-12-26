use std::sync::OnceLock;

use super::{
    ALPN, COMPRESS_CERTIFICATE, EXTENDED_MASTER_SECRET, KEY_SHARE, POINT_FORMATS, PSK_MODES,
    Profile, RENEGOTIATION_INFO, SERVER_NAME, SESSION_TICKET, SIGNATURE_ALGORITHMS, STATUS_REQUEST,
    SUPPORTED_GROUPS, SUPPORTED_VERSIONS, random_bytes,
};
use shaped_tls::{
    Error, NamedGroup, ProtocolVersion,
    client::{ClientHelloContext, ClientHelloPlan},
};

// Only the profile preferences survive across connections. TLS owns the random,
// key shares, tickets and binders for each individual handshake.
fn preferences<const N: usize>(
    slot: &'static OnceLock<[u8; N]>,
) -> Result<&'static [u8; N], Error> {
    if let Some(bytes) = slot.get() {
        return Ok(bytes);
    }
    let bytes = random_bytes()?;
    Ok(slot.get_or_init(|| bytes))
}

pub(super) fn browser() -> Result<Profile, Error> {
    static CHOICE: OnceLock<[u8; 1]> = OnceLock::new();
    Ok(if preferences(&CHOICE)?[0] & 1 == 0 {
        Profile::Chrome
    } else {
        Profile::Firefox
    })
}

fn shuffle<T>(list: &mut [T], samples: &[u8]) {
    for (index, sample) in (1..list.len()).rev().zip(samples) {
        list.swap(index, usize::from(*sample) % (index + 1));
    }
}

pub(in crate::security) fn plan(
    context: ClientHelloContext<'_>,
    profile: Profile,
) -> Result<ClientHelloPlan, Error> {
    static WITH_ALPN: OnceLock<[u8; 48]> = OnceLock::new();
    static WITHOUT_ALPN: OnceLock<[u8; 48]> = OnceLock::new();
    let samples = if profile == Profile::RandomizedNoAlpn {
        if context.is_quic || !context.alpn_protocols.is_empty() {
            return Err(Error::General(
                "randomizednoalpn conflicts with ALPN".into(),
            ));
        }
        preferences(&WITHOUT_ALPN)?
    } else {
        preferences(&WITH_ALPN)?
    };

    let tls12 = !context.is_quic
        && context
            .versions
            .iter()
            .any(|v| v.version == ProtocolVersion::TLSv1_2);
    let suites = &context.crypto_provider.cipher_suites;
    let mut ciphers = Vec::with_capacity(suites.len() + 1);
    ciphers.extend(
        suites
            .iter()
            .filter(|s| s.tls13().is_some())
            .map(|s| s.suite()),
    );
    shuffle(&mut ciphers, &samples[..8]);
    if tls12 {
        let start = ciphers.len();
        ciphers.extend(
            suites
                .iter()
                .filter(|s| s.tls13().is_none())
                .map(|s| s.suite()),
        );
        shuffle(&mut ciphers[start..], &samples[8..24]);
        ciphers.push(shaped_tls::CipherSuite::TLS_EMPTY_RENEGOTIATION_INFO_SCSV);
    }
    let mut order = vec![
        SERVER_NAME,
        STATUS_REQUEST,
        SUPPORTED_GROUPS,
        POINT_FORMATS,
        SIGNATURE_ALGORITHMS,
        ALPN,
        EXTENDED_MASTER_SECRET,
        COMPRESS_CERTIFICATE,
        SESSION_TICKET,
        SUPPORTED_VERSIONS,
        PSK_MODES,
        KEY_SHARE,
        RENEGOTIATION_INFO,
    ];
    if context.is_quic {
        order.push(57); // QUIC transport parameters
    }
    shuffle(&mut order, &samples[24..]);
    let mut shares = vec![NamedGroup::X25519MLKEM768, NamedGroup::X25519];
    if samples[47] & 1 != 0 {
        shares.push(NamedGroup::secp256r1);
    }
    Ok(ClientHelloPlan::new()
        .with_cipher_suites(ciphers.try_into()?)
        .with_key_share_plan(shares.try_into()?)
        .with_extension_order(order.try_into()?))
}
