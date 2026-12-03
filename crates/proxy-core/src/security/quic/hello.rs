use super::super::trust_anchor_ids;

use proxy_config::Fingerprint;
use shaped_tls::{
    ClientConfig, Error,
    NamedGroup::*,
    ProtocolVersion,
    client::{
        ClientHelloContext, ClientHelloCustomizer, ClientHelloForcedExtensions, ClientHelloPlan,
        ClientHelloRawExtension,
    },
    compress::{BROTLI_DECOMPRESSOR, ZLIB_DECOMPRESSOR},
};

use super::super::fingerprint::{
    SERVER_PADDING, ZstdCertificate, base_plan, grease_ech, random_bytes, server_padding,
    u16_vector,
};

const SERVER_NAME: u16 = 0;
const STATUS_REQUEST: u16 = 5;
const SUPPORTED_GROUPS: u16 = 10;
const POINT_FORMATS: u16 = 11;
const SIGNATURE_ALGORITHMS: u16 = 13;
const ALPN: u16 = 16;
const EXTENDED_MASTER_SECRET: u16 = 23;
const COMPRESS_CERTIFICATE: u16 = 27;
const RECORD_SIZE_LIMIT: u16 = 28;
const DELEGATED_CREDENTIALS: u16 = 34;
const SUPPORTED_VERSIONS: u16 = 43;
const PSK_MODES: u16 = 45;
const KEY_SHARE: u16 = 51;
const QUIC_TRANSPORT_PARAMETERS: u16 = 57;
const ALPS: u16 = 0x44cd;
const ECH: u16 = 0xfe0d;
const RENEGOTIATION_INFO: u16 = 0xff01;

#[derive(Debug)]
pub(super) struct BrowserHello(pub Fingerprint);

#[derive(Debug)]
pub(super) struct NaiveChromeHello(pub Vec<u8>);

impl ClientHelloCustomizer for NaiveChromeHello {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        chrome(context, true, &self.0).map(Some)
    }
}

pub(super) fn configure(config: &mut ClientConfig, fingerprint: Fingerprint) {
    config.cert_decompressors = match fingerprint {
        Fingerprint::Chrome => vec![BROTLI_DECOMPRESSOR],
        Fingerprint::Firefox => vec![ZLIB_DECOMPRESSOR, &ZstdCertificate, BROTLI_DECOMPRESSOR],
        Fingerprint::Rustls => return,
    };
}

impl ClientHelloCustomizer for BrowserHello {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        match self.0 {
            Fingerprint::Rustls => Ok(None),
            Fingerprint::Chrome => chrome(context, false, &[]).map(Some),
            Fingerprint::Firefox => firefox().map(Some),
        }
    }
}

// Fields from Chromium 156 HTTP/3 initial handshakes with TLS Trust Anchor IDs disabled.
fn chrome(
    context: ClientHelloContext<'_>,
    naive: bool,
    anchor_ids: &[u8],
) -> Result<ClientHelloPlan, Error> {
    let [size, config_id] = random_bytes::<2>()?;
    let mut order = vec![
        SERVER_NAME,
        SUPPORTED_GROUPS,
        SIGNATURE_ALGORITHMS,
        ALPN,
        COMPRESS_CERTIFICATE,
        SUPPORTED_VERSIONS,
        PSK_MODES,
        KEY_SHARE,
        QUIC_TRANSPORT_PARAMETERS,
        ECH,
    ];
    let mut plan = base_plan(
        &[0x1301, 0x1302, 0x1303],
        &[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ],
        vec![ProtocolVersion::TLSv1_3],
        grease_ech(1, 144 + 32 * u16::from(size & 3), config_id)?,
    )?
    .with_supported_groups(vec![X25519MLKEM768, X25519, secp256r1, secp384r1].try_into()?)
    .with_key_share_plan(vec![X25519MLKEM768, X25519].try_into()?)
    .with_extensions(vec![STATUS_REQUEST, POINT_FORMATS, EXTENDED_MASTER_SECRET].try_into()?);
    let mut raw_extensions = Vec::new();
    if context
        .alpn_protocols
        .iter()
        .any(|protocol| protocol == b"h3")
    {
        order.push(ALPS);
        raw_extensions.push(ClientHelloRawExtension::new(
            ALPS,
            b"\x00\x03\x02h3".to_vec(),
        )?);
    }
    if naive {
        order.push(SERVER_PADDING);
        raw_extensions.push(server_padding()?);
        if let Some(extension) = trust_anchor_ids::extension(anchor_ids)? {
            order.push(trust_anchor_ids::EXTENSION);
            raw_extensions.push(extension);
        }
    }
    if !raw_extensions.is_empty() {
        plan = plan.with_raw_extensions(raw_extensions.try_into()?);
    }
    shuffle(&mut order)?;
    Ok(plan.with_extension_order(order.try_into()?))
}

// Firefox 148 permutes its NSS extensions, followed by QUIC parameters and ECH.
fn firefox() -> Result<ClientHelloPlan, Error> {
    let [aead, config_id] = random_bytes::<2>()?;
    let mut order = vec![
        SERVER_NAME,
        STATUS_REQUEST,
        SUPPORTED_GROUPS,
        SIGNATURE_ALGORITHMS,
        ALPN,
        EXTENDED_MASTER_SECRET,
        COMPRESS_CERTIFICATE,
        RECORD_SIZE_LIMIT,
        DELEGATED_CREDENTIALS,
        SUPPORTED_VERSIONS,
        PSK_MODES,
        KEY_SHARE,
        RENEGOTIATION_INFO,
    ];
    shuffle(&mut order)?;
    order.extend([QUIC_TRANSPORT_PARAMETERS, ECH]);
    let signatures = [
        0x0403, 0x0503, 0x0603, 0x0203, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201,
    ];
    Ok(base_plan(
        &[0x1301, 0x1303, 0x1302],
        &signatures,
        vec![ProtocolVersion::TLSv1_3],
        grease_ech(if aead & 1 == 0 { 1 } else { 3 }, 239, config_id)?,
    )?
    .with_supported_groups(
        vec![X25519MLKEM768, X25519, secp256r1, secp384r1, secp521r1].try_into()?,
    )
    .with_key_share_plan(vec![X25519MLKEM768, X25519, secp256r1].try_into()?)
    .with_extensions(vec![POINT_FORMATS].try_into()?)
    .with_forced_extensions(ClientHelloForcedExtensions::new().with_renegotiation_info_empty())
    .with_raw_extensions(
        vec![
            ClientHelloRawExtension::new(
                DELEGATED_CREDENTIALS,
                u16_vector(&[0x0403, 0x0503, 0x0603, 0x0203]),
            )?,
            ClientHelloRawExtension::new(RECORD_SIZE_LIMIT, 0x4001u16.to_be_bytes().to_vec())?,
        ]
        .try_into()?,
    )
    .with_extension_order(order.try_into()?))
}

fn shuffle(extensions: &mut [u16]) -> Result<(), Error> {
    let random = random_bytes::<32>()?;
    for (index, sample) in (1..extensions.len()).rev().zip(random.chunks_exact(2)) {
        let sample = usize::from(u16::from_be_bytes([sample[0], sample[1]]));
        extensions.swap(index, sample % (index + 1));
    }
    Ok(())
}
