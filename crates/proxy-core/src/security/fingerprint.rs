pub(super) mod randomized;

use super::trust_anchor_ids;
use proxy_config::Fingerprint;
use ring::rand::{SecureRandom, SystemRandom};
use shaped_tls::{
    CertificateCompressionAlgorithm, CipherSuite, ClientConfig, Error, NamedGroup, ProtocolVersion,
    client::{
        ClientHelloContext, ClientHelloCustomizer, ClientHelloExactExtension,
        ClientHelloForcedExtensions, ClientHelloGreaseExtension, ClientHelloGreasePlan,
        ClientHelloPlan, ClientHelloRawExtension, Resumption, Tls12Resumption,
    },
    compress::{BROTLI_DECOMPRESSOR, CertDecompressor, DecompressionFailed, ZLIB_DECOMPRESSOR},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Profile {
    Rustls,
    Chrome,
    Firefox,
    Randomized,
    RandomizedNoAlpn,
}

impl Profile {
    pub(crate) fn resolve(value: Fingerprint) -> Result<Self, Error> {
        Ok(match value {
            Fingerprint::Rustls => Self::Rustls,
            Fingerprint::Chrome => Self::Chrome,
            Fingerprint::Firefox => Self::Firefox,
            Fingerprint::Random => randomized::browser()?,
            Fingerprint::Randomized => Self::Randomized,
            Fingerprint::RandomizedNoAlpn => Self::RandomizedNoAlpn,
        })
    }
}

const SERVER_NAME: u16 = 0;
const STATUS_REQUEST: u16 = 5;
const SUPPORTED_GROUPS: u16 = 10;
const POINT_FORMATS: u16 = 11;
const SIGNATURE_ALGORITHMS: u16 = 13;
const ALPN: u16 = 16;
const SCT: u16 = 18;
const EXTENDED_MASTER_SECRET: u16 = 23;
const COMPRESS_CERTIFICATE: u16 = 27;
const RECORD_SIZE_LIMIT: u16 = 28;
const DELEGATED_CREDENTIALS: u16 = 34;
const SESSION_TICKET: u16 = 35;
const SUPPORTED_VERSIONS: u16 = 43;
const PSK_MODES: u16 = 45;
const KEY_SHARE: u16 = 51;
const ALPS: u16 = 0x44cd;
const ECH: u16 = 0xfe0d;
const SERVER_PADDING: u16 = 0x12e0;
const RENEGOTIATION_INFO: u16 = 0xff01;

// Chromium 158 and Firefox 148 handshake profiles.
const CHROME_CIPHERS: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];
const FIREFOX_CIPHERS: &[u16] = &[
    0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013,
    0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
];
const CHROME_SIGNATURES: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];
const FIREFOX_SIGNATURES: &[u16] = &[
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
];
const FIREFOX_DELEGATED_SIGNATURES: &[u16] = &[0x0403, 0x0503, 0x0603, 0x0203];

#[derive(Debug)]
pub(super) struct BrowserHello(pub Profile, pub Vec<u8>);

pub(super) fn configure(config: &mut ClientConfig, fingerprint: Profile) {
    config.cert_decompressors = match fingerprint {
        Profile::Rustls => Vec::new(),
        Profile::Randomized | Profile::RandomizedNoAlpn => {
            vec![BROTLI_DECOMPRESSOR, ZLIB_DECOMPRESSOR]
        }
        Profile::Chrome => vec![BROTLI_DECOMPRESSOR],
        Profile::Firefox => {
            // Keep TLS 1.2 tickets out of this profile. TLS 1.3 uses PSK-DHE.
            config.resumption =
                Resumption::in_memory_sessions(1).tls12_resumption(Tls12Resumption::SessionIdOnly);
            vec![ZLIB_DECOMPRESSOR, BROTLI_DECOMPRESSOR, &ZstdCertificate]
        }
    };
}

#[derive(Debug)]
pub(super) struct ZstdCertificate;

impl CertDecompressor for ZstdCertificate {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        if zstd_safe::find_frame_compressed_size(input) != Ok(input.len())
            || zstd_safe::decompress(output, input) != Ok(output.len())
        {
            return Err(DecompressionFailed);
        }
        Ok(())
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Zstd
    }
}

impl ClientHelloCustomizer for BrowserHello {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        Ok(Some(match self.0 {
            Profile::Rustls => ClientHelloPlan::new(),
            Profile::Chrome => chrome(context, &self.1)?,
            Profile::Firefox => firefox()?,
            Profile::Randomized | Profile::RandomizedNoAlpn => randomized::plan(context, self.0)?,
        }))
    }
}

fn chrome(context: ClientHelloContext<'_>, anchor_ids: &[u8]) -> Result<ClientHelloPlan, Error> {
    use NamedGroup::*;

    let random = random_bytes::<{ 17 * 2 + 7 }>()?;
    let cipher = grease_value(random[0]);
    let group = grease_value(random[1]);
    let version = grease_value(random[2]);
    let first_extension = grease_value(random[3]);
    let mut last_extension = grease_value(random[4]);
    if last_extension == first_extension {
        last_extension ^= 0x1010;
    }
    let mut order = vec![
        SERVER_NAME,
        EXTENDED_MASTER_SECRET,
        RENEGOTIATION_INFO,
        SUPPORTED_GROUPS,
        POINT_FORMATS,
        SESSION_TICKET,
        ALPN,
        STATUS_REQUEST,
        SIGNATURE_ALGORITHMS,
        SCT,
        KEY_SHARE,
        PSK_MODES,
        SUPPORTED_VERSIONS,
        COMPRESS_CERTIFICATE,
        ECH,
    ];
    let advertises_h2 = context.alpn_protocols.iter().any(|name| name == b"h2");
    let mut raw_extensions = Vec::new();
    if advertises_h2 {
        order.push(ALPS);
        raw_extensions.push(ClientHelloRawExtension::new(
            ALPS,
            b"\x00\x03\x02h2".to_vec(),
        )?);
    }
    let mut signatures = Vec::from(CHROME_SIGNATURES);
    chrome_extensions(&mut order, &mut raw_extensions, anchor_ids)?;
    let signature_grease = grease_value(random_bytes::<1>()?[0]);
    signatures.splice(..0, [signature_grease, 0x0904, 0x0905, 0x0906]);
    // Chrome permutes the regular extensions between two fixed GREASE slots.
    for (index, sample) in (1..order.len()).rev().zip(random[7..].chunks_exact(2)) {
        let sample = usize::from(u16::from_le_bytes([sample[0], sample[1]]));
        order.swap(index, sample % (index + 1));
    }
    let grease = ClientHelloGreasePlan::new(cipher)?
        .with_cipher_suite_position(0)
        .with_extension(ClientHelloGreaseExtension::new(
            first_extension,
            0,
            Vec::new(),
        )?)?
        .with_extension(ClientHelloGreaseExtension::new(
            last_extension,
            order.len(),
            vec![0],
        )?)?;
    let mut plan = base_plan(
        CHROME_CIPHERS,
        &signatures,
        vec![
            ProtocolVersion::from(version),
            ProtocolVersion::TLSv1_3,
            ProtocolVersion::TLSv1_2,
        ],
        grease_ech(1, 144 + u16::from(random[5] & 3) * 32, random[6])?,
    )?
    .with_advertised_supported_groups(
        vec![
            NamedGroup::from(group),
            X25519MLKEM768,
            X25519,
            secp256r1,
            secp384r1,
        ]
        .try_into()?,
    )
    .with_key_share_plan(vec![X25519MLKEM768, X25519].try_into()?)
    .with_raw_key_shares(
        vec![shaped_tls::client::ClientHelloRawKeyShare::new_at(
            0,
            NamedGroup::from(group),
            vec![0],
        )?]
        .try_into()?,
    )
    .with_forced_extensions(forced_extensions().with_signed_certificate_timestamp_empty())
    .with_extension_order(order.try_into()?)
    .with_grease(grease);
    if !raw_extensions.is_empty() {
        plan = plan.with_raw_extensions(raw_extensions.try_into()?);
    }
    Ok(plan)
}

// Chromium 158 requests zero bytes of server padding on both TCP and QUIC.
pub(super) fn chrome_extensions(
    order: &mut Vec<u16>,
    raw: &mut Vec<ClientHelloRawExtension>,
    anchor_ids: &[u8],
) -> Result<(), Error> {
    order.push(SERVER_PADDING);
    raw.push(ClientHelloRawExtension::new(SERVER_PADDING, vec![0, 0])?);
    if let Some(extension) = trust_anchor_ids::extension(anchor_ids)? {
        order.push(trust_anchor_ids::EXTENSION);
        raw.push(extension);
    }
    Ok(())
}

fn firefox() -> Result<ClientHelloPlan, Error> {
    use NamedGroup::*;

    let [choice, config_id] = random_bytes::<2>()?;
    let raw = vec![
        ClientHelloRawExtension::new(
            DELEGATED_CREDENTIALS,
            u16_vector(FIREFOX_DELEGATED_SIGNATURES),
        )?,
        ClientHelloRawExtension::new(RECORD_SIZE_LIMIT, 0x4001u16.to_be_bytes().to_vec())?,
    ];
    let order = vec![
        SERVER_NAME,
        EXTENDED_MASTER_SECRET,
        RENEGOTIATION_INFO,
        SUPPORTED_GROUPS,
        POINT_FORMATS,
        ALPN,
        STATUS_REQUEST,
        DELEGATED_CREDENTIALS,
        SCT,
        PSK_MODES,
        KEY_SHARE,
        SUPPORTED_VERSIONS,
        SIGNATURE_ALGORITHMS,
        RECORD_SIZE_LIMIT,
        COMPRESS_CERTIFICATE,
        ECH,
    ];
    Ok(base_plan(
        FIREFOX_CIPHERS,
        FIREFOX_SIGNATURES,
        vec![ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2],
        grease_ech(if choice & 1 == 0 { 1 } else { 3 }, 239, config_id)?,
    )?
    .with_advertised_supported_groups(
        vec![
            X25519MLKEM768,
            X25519,
            secp256r1,
            secp384r1,
            secp521r1,
            FFDHE2048,
            FFDHE3072,
        ]
        .try_into()?,
    )
    .with_key_share_plan(vec![X25519MLKEM768, X25519, secp256r1].try_into()?)
    .with_extensions(vec![SESSION_TICKET].try_into()?)
    .with_forced_extensions(
        ClientHelloForcedExtensions::new()
            .with_renegotiation_info_empty()
            .with_signed_certificate_timestamp_empty(),
    )
    .with_raw_extensions(raw.try_into()?)
    .with_extension_order(order.try_into()?))
}

pub(super) fn base_plan(
    ciphers: &[u16],
    signatures: &[u16],
    versions: Vec<ProtocolVersion>,
    ech: Vec<u8>,
) -> Result<ClientHelloPlan, Error> {
    let exact = vec![
        ClientHelloExactExtension::new(SIGNATURE_ALGORITHMS, u16_vector(signatures))?,
        ClientHelloExactExtension::new(ECH, ech)?,
    ];
    Ok(ClientHelloPlan::new()
        .with_advertised_cipher_suites(
            ciphers
                .iter()
                .copied()
                .map(CipherSuite::from)
                .collect::<Vec<_>>()
                .try_into()?,
        )
        .with_advertised_supported_versions(versions.try_into()?)
        .with_exact_extensions(exact.try_into()?))
}

fn forced_extensions() -> ClientHelloForcedExtensions {
    ClientHelloForcedExtensions::new()
        .with_renegotiation_info_empty()
        .with_session_ticket_request()
}

pub(super) fn u16_vector(values: &[u16]) -> Vec<u8> {
    let mut payload = ((2 * values.len()) as u16).to_be_bytes().to_vec();
    payload.extend(values.iter().flat_map(|value| value.to_be_bytes()));
    payload
}

fn grease_value(sample: u8) -> u16 {
    u16::from(sample & 0xf0 | 0x0a) * 0x0101
}

pub(super) fn grease_ech(aead: u8, length: u16, config_id: u8) -> Result<Vec<u8>, Error> {
    use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};

    // RFC 9849 outer extension with an ephemeral X25519 encapsulation and a
    // random dummy ciphertext. It offers GREASE without enabling real ECH.
    let mut output = vec![0, 0, 1, 0, aead, config_id, 0, 32];
    output.extend(x25519(random_bytes()?, X25519_BASEPOINT_BYTES));
    output.extend(length.to_be_bytes());
    let start = output.len();
    output.resize(start + usize::from(length), 0);
    SystemRandom::new()
        .fill(&mut output[start..])
        .map_err(|_| Error::FailedToGetRandomBytes)?;
    Ok(output)
}

pub(super) fn random_bytes<const N: usize>() -> Result<[u8; N], Error> {
    let mut output = [0; N];
    SystemRandom::new()
        .fill(&mut output)
        .map_err(|_| Error::FailedToGetRandomBytes)?;
    Ok(output)
}
