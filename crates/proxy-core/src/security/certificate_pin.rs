use std::sync::LazyLock;

use proxy_config::CertificatePin;
use ring::digest::{SHA256, digest};

#[derive(Debug)]
pub(super) struct PinnedCertificate {
    pub(super) pin: CertificatePin,
}

// The browser and native TLS stacks use the same pin policy and retain their own
// provider's verification of proof of possession during the handshake.
macro_rules! verify_pinned_certificate {
    ($tls:ident, $provider:ident, $algorithms:ident) => {
        static $algorithms: LazyLock<$tls::crypto::WebPkiSupportedAlgorithms> =
            LazyLock::new(|| {
                $tls::crypto::$provider::default_provider().signature_verification_algorithms
            });

        impl $tls::client::danger::ServerCertVerifier for PinnedCertificate {
            fn verify_server_cert(
                &self,
                leaf: &$tls::pki_types::CertificateDer<'_>,
                _chain: &[$tls::pki_types::CertificateDer<'_>],
                _name: &$tls::pki_types::ServerName<'_>,
                _ocsp: &[u8],
                _now: $tls::pki_types::UnixTime,
            ) -> Result<$tls::client::danger::ServerCertVerified, $tls::Error> {
                if digest(&SHA256, leaf.as_ref()).as_ref() == self.pin.0 {
                    Ok($tls::client::danger::ServerCertVerified::assertion())
                } else {
                    Err($tls::Error::General(
                        "TLS peer certificate SHA-256 does not match the configured pin".into(),
                    ))
                }
            }

            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &$tls::pki_types::CertificateDer<'_>,
                signature: &$tls::DigitallySignedStruct,
            ) -> Result<$tls::client::danger::HandshakeSignatureValid, $tls::Error> {
                $tls::crypto::verify_tls12_signature(message, cert, signature, &$algorithms)
            }

            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &$tls::pki_types::CertificateDer<'_>,
                signature: &$tls::DigitallySignedStruct,
            ) -> Result<$tls::client::danger::HandshakeSignatureValid, $tls::Error> {
                $tls::crypto::verify_tls13_signature(message, cert, signature, &$algorithms)
            }

            fn supported_verify_schemes(&self) -> Vec<$tls::SignatureScheme> {
                $algorithms.supported_schemes()
            }
        }
    };
}

verify_pinned_certificate!(rustls, ring, NATIVE_SIGNATURES);
verify_pinned_certificate!(shaped_tls, aws_lc_rs, BROWSER_SIGNATURES);
