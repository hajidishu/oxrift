use std::{collections::HashSet, path::Path, sync::Arc};

use anyhow::{Context, Result, ensure};
use proxy_config::{Security, Transport};
use ring::{aead, hmac};
use rustls::{
    ServerConfig, SignatureAlgorithm, SignatureScheme,
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::{ClientHello, ResolvesServerCert},
    sign::{CertifiedKey, Signer, SigningKey},
};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use super::{
    RANDOM_START, SESSION_START, aead_key, hello, nonce, parse_id, parse_key, session_key,
    unix_time,
};
use crate::{
    Stream,
    security::switchable::{RecordSocket, Switchable},
};

#[derive(Clone)]
pub(crate) struct RealityServer(Arc<Settings>);

struct Settings {
    key: Zeroizing<[u8; 32]>,
    names: HashSet<String>,
    short_ids: HashSet<[u8; 8]>,
    certificate_der: Vec<u8>,
    signing_key: Arc<dyn SigningKey>,
    provider: Arc<CryptoProvider>,
    public_key: Vec<u8>,
    target: String,
    transport: Transport,
}

pub(crate) enum Accepted {
    Authenticated(Stream),
    Forward(Stream, String, anyhow::Error),
}

impl RealityServer {
    pub fn new(security: &Security, transport: &Transport, base: &Path) -> Result<Self> {
        let Security::Reality {
            target,
            server_names,
            private_key,
            short_ids,
            ..
        } = security
        else {
            unreachable!()
        };
        let key = Zeroizing::new(
            private_key
                .as_ref()
                .context("missing REALITY private key")?
                .read(base)?,
        );
        Self::from_values(
            transport,
            target.as_deref().context("missing REALITY target")?,
            server_names,
            &key,
            short_ids,
        )
    }

    pub fn from_values(
        transport: &Transport,
        target: &str,
        server_names: &[String],
        private_key: &str,
        short_ids: &[String],
    ) -> Result<Self> {
        ensure!(
            matches!(transport, Transport::Raw)
                || transport.uses_h2() && !matches!(transport, Transport::H2 { .. }),
            "REALITY requires RAW, gRPC, or XHTTP over HTTP/2"
        );
        ensure!(
            target
                .rsplit_once(':')
                .is_some_and(|(host, port)| !host.is_empty()
                    && port.parse::<u16>().is_ok_and(|port| port > 0)),
            "invalid REALITY target"
        );
        let key = Zeroizing::new(parse_key(private_key)?);
        ensure!(
            !server_names.is_empty() && !short_ids.is_empty(),
            "REALITY requires server_names and short_ids"
        );
        let names = server_names
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .collect();
        let short_ids = short_ids
            .iter()
            .map(|text| parse_id(text))
            .collect::<Result<_>>()?;
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
        let certificate_der = rcgen::CertificateParams::new(server_names.to_vec())?
            .self_signed(&pair)?
            .der()
            .as_ref()
            .to_vec();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let signing_key = Arc::new(RealitySigningKey(provider.key_provider.load_private_key(
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pair.serialize_der())),
        )?));
        let public_key = pair.public_key_raw().to_vec();
        Ok(Self(Arc::new(Settings {
            key,
            names,
            short_ids,
            certificate_der,
            signing_key,
            provider,
            public_key,
            target: target.to_owned(),
            transport: transport.clone(),
        })))
    }

    pub async fn accept(&self, mut socket: TcpStream, switchable: bool) -> Result<Accepted> {
        let (prefix, handshake) = hello::read(&mut socket).await?;
        let key = match self.authenticate(handshake) {
            Ok(key) => key,
            Err(error) => {
                return Ok(Accepted::Forward(
                    Box::new(hello::Prefixed::new(socket, prefix)),
                    self.0.target.clone(),
                    error,
                ));
            }
        };
        let mut der = self.0.certificate_der.clone();
        let signature = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA512, &*key),
            &self.0.public_key,
        );
        // An Ed25519 certificate ends with its 64-byte signature BIT STRING.
        let start = der.len() - signature.as_ref().len();
        der[start..].copy_from_slice(signature.as_ref());
        let certified =
            CertifiedKey::new(vec![CertificateDer::from(der)], self.0.signing_key.clone());
        let mut config = ServerConfig::builder_with_provider(self.0.provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(RealityCertificate(Arc::new(certified))));
        config.send_tls13_tickets = 0;
        config.alpn_protocols = match &self.0.transport {
            transport if transport.uses_h2() => vec![b"h2".to_vec()],
            _ => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        };
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let stream: Stream = if switchable {
            Switchable::wrap(
                acceptor
                    .accept(RecordSocket::with_prefix(socket, prefix))
                    .await?,
            )
        } else {
            Box::new(
                acceptor
                    .accept(hello::Prefixed::new(socket, prefix))
                    .await?,
            )
        };
        Ok(Accepted::Authenticated(stream))
    }

    fn authenticate(&self, mut hello_bytes: Vec<u8>) -> Result<Zeroizing<[u8; 32]>> {
        let parsed = hello::parse(&hello_bytes)?;
        ensure!(
            self.0.names.contains(&parsed.server_name),
            "unrecognized REALITY server name"
        );
        ensure!(
            hello_bytes.get(SESSION_START - 1) == Some(&32)
                && hello_bytes.len() >= SESSION_START + 32,
            "invalid REALITY session ID"
        );
        let random: [u8; 32] = hello_bytes[RANDOM_START..RANDOM_START + 32].try_into()?;
        let shared = x25519_dalek::x25519(*self.0.key, parsed.x25519);
        let key = Zeroizing::new(session_key(shared, &random)?);
        let mut session: [u8; 32] = hello_bytes[SESSION_START..SESSION_START + 32].try_into()?;
        hello_bytes[SESSION_START..SESSION_START + 32].fill(0);
        let plaintext = aead_key(&key)
            .open_in_place(
                nonce(&random),
                aead::Aad::from(hello_bytes.as_slice()),
                &mut session,
            )
            .map_err(|_| anyhow::anyhow!("invalid REALITY authentication"))?;
        ensure!(
            plaintext.len() == 16 && plaintext[3] == 0,
            "invalid REALITY authentication data"
        );
        let timestamp = u32::from_be_bytes(plaintext[4..8].try_into()?) as u64;
        let short_id: [u8; 8] = plaintext[8..16].try_into()?;
        ensure!(
            unix_time().abs_diff(timestamp) <= 120 && self.0.short_ids.contains(&short_id),
            "invalid REALITY client"
        );
        Ok(key)
    }
}

#[derive(Debug)]
struct RealitySigningKey(Arc<dyn SigningKey>);

impl SigningKey for RealitySigningKey {
    fn choose_scheme(&self, _: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        // The REALITY certificate proof uses Ed25519 even with browser-shaped offers.
        self.0.choose_scheme(&[SignatureScheme::ED25519])
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.0.algorithm()
    }
}

#[derive(Debug)]
struct RealityCertificate(Arc<CertifiedKey>);

impl ResolvesServerCert for RealityCertificate {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}
