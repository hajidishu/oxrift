use std::{
    cell::RefCell,
    fmt,
    path::Path,
    sync::{Arc, OnceLock},
};

use anyhow::{Context, Result, ensure};
use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_768};
use proxy_config::{Security, Transport};
use ring::{
    aead, hmac,
    rand::{SecureRandom, SystemRandom},
};
use shaped_tls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, NamedGroup, SignatureScheme,
    client::{
        ClientHelloContext, ClientHelloCustomizer, ClientHelloPlan, FinalizesClientHello,
        Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{
        ActiveKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup, verify_tls13_signature,
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio::net::TcpStream;
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};
use zeroize::Zeroizing;

use super::{
    KEM_CIPHER_LEN, KEM_PUBLIC_LEN, RANDOM_START, SESSION_START, aead_key, nonce, parse_id,
    parse_key, session_key, unix_time,
};
use crate::Stream;
use crate::security::{
    fingerprint::{self, BrowserHello, Profile},
    shaped_io::TlsStream,
    switchable::{RecordSocket, Switchable},
};
use crate::transport::ProxyIo;

#[derive(Clone)]
pub(crate) struct RealityClient {
    public_key: [u8; 32],
    short_id: [u8; 8],
    server_name: ServerName<'static>,
    h2: bool,
    fingerprint: Profile,
    provider: Arc<CryptoProvider>,
}

impl RealityClient {
    pub fn new(security: &Security, transport: &Transport, base: &Path) -> Result<Self> {
        let Security::Reality {
            public_key,
            short_id,
            server_name,
            ..
        } = security
        else {
            unreachable!()
        };
        let public_key = parse_key(
            &public_key
                .as_ref()
                .context("REALITY public key is required")?
                .read(base)?,
        )?;
        let short_id = parse_id(
            short_id
                .as_deref()
                .context("REALITY short ID is required")?,
        )?;
        let name = server_name
            .clone()
            .context("REALITY server name is required")?;
        let server_name = ServerName::try_from(name)?;
        ensure!(
            matches!(server_name, ServerName::DnsName(_)),
            "REALITY server name must be a DNS name"
        );
        let fingerprint = Profile::resolve(security.fingerprint())?;
        let mut provider = shaped_tls::crypto::ring::default_provider();
        provider
            .cipher_suites
            .retain(|suite| suite.tls13().is_some());
        use shaped_tls::crypto::ring::kx_group::{SECP256R1, SECP384R1, X25519};
        provider.kx_groups = if fingerprint == Profile::Rustls {
            vec![&Hybrid, X25519]
        } else {
            vec![&Hybrid, X25519, SECP256R1, SECP384R1]
        };
        Ok(Self {
            public_key,
            short_id,
            server_name,
            h2: transport.uses_h2(),
            fingerprint,
            provider: Arc::new(provider),
        })
    }

    pub async fn connect(&self, socket: TcpStream) -> Result<Stream> {
        Ok(Box::new(self.handshake(socket).await?))
    }

    pub async fn connect_switchable(&self, socket: TcpStream) -> Result<Stream> {
        Ok(Switchable::wrap(
            self.handshake(RecordSocket::new(socket)).await?,
        ))
    }

    async fn handshake<T: ProxyIo>(&self, socket: T) -> Result<TlsStream<T>> {
        let auth = Arc::new(Authentication {
            server_public: self.public_key,
            short_id: self.short_id,
            shared: OnceLock::new(),
            key: OnceLock::new(),
        });
        let mut config = ClientConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(&[&shaped_tls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(auth.clone())
            .with_no_client_auth();
        config.client_hello_customizer = Some(Arc::new(Plan {
            profile: BrowserHello(self.fingerprint, Vec::new()),
            auth: auth.clone(),
        }));
        fingerprint::configure(&mut config, self.fingerprint);
        config.resumption = Resumption::disabled();
        config.alpn_protocols = if self.fingerprint == Profile::RandomizedNoAlpn {
            Vec::new()
        } else if self.h2 {
            vec![b"h2".to_vec()]
        } else {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        };
        let connection = STARTING_AUTH.with(|slot| {
            let previous = slot.replace(Some(auth));
            let connection = ClientConnection::new(Arc::new(config), self.server_name.clone());
            slot.replace(previous);
            connection
        })?;
        let mut tls = TlsStream::new(socket, connection);
        tls.handshake().await?;
        Ok(tls)
    }
}

thread_local! {
    static STARTING_AUTH: RefCell<Option<Arc<Authentication>>> = const { RefCell::new(None) };
}

struct Authentication {
    server_public: [u8; 32],
    short_id: [u8; 8],
    shared: OnceLock<Zeroizing<[u8; 32]>>,
    key: OnceLock<Zeroizing<[u8; 32]>>,
}

impl fmt::Debug for Authentication {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityAuthentication")
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct Plan {
    profile: BrowserHello,
    auth: Arc<Authentication>,
}

impl ClientHelloCustomizer for Plan {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> std::result::Result<Option<ClientHelloPlan>, Error> {
        let plan = self
            .profile
            .build_client_hello_plan(context)?
            .unwrap_or_default();
        Ok(Some(plan.with_finalizer(self.auth.clone())))
    }
}

impl FinalizesClientHello for Authentication {
    fn finalize_client_hello(&self, message: &mut Vec<u8>) -> std::result::Result<(), Error> {
        let malformed = || Error::General("invalid REALITY ClientHello".to_owned());
        if message.get(SESSION_START - 1) != Some(&32) || message.len() < SESSION_START + 32 {
            return Err(malformed());
        }
        let shared = self.shared.get().ok_or_else(malformed)?;
        let random: [u8; 32] = message[RANDOM_START..RANDOM_START + 32]
            .try_into()
            .map_err(|_| malformed())?;
        let key = Zeroizing::new(session_key(**shared, &random).map_err(|_| malformed())?);
        let mut session = [0; 16];
        session[..3].copy_from_slice(&[26, 11, 9]);
        session[4..8].copy_from_slice(&(unix_time() as u32).to_be_bytes());
        session[8..].copy_from_slice(&self.short_id);
        message[SESSION_START..SESSION_START + 32].fill(0);
        let tag = aead_key(&key)
            .seal_in_place_separate_tag(nonce(&random), aead::Aad::from(&*message), &mut session)
            .map_err(|_| malformed())?;
        message[SESSION_START..SESSION_START + 16].copy_from_slice(&session);
        message[SESSION_START + 16..SESSION_START + 32].copy_from_slice(tag.as_ref());
        self.key.set(key).map_err(|_| malformed())?;
        Ok(())
    }
}

impl ServerCertVerifier for Authentication {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _chain: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, Error> {
        let invalid = || Error::General("REALITY peer authentication failed".to_owned());
        let (_, cert) =
            x509_parser::parse_x509_certificate(end_entity.as_ref()).map_err(|_| invalid())?;
        let public = cert.public_key();
        if public.algorithm.algorithm.as_bytes() != [0x2b, 0x65, 0x70]
            || public.subject_public_key.data.len() != 32
        {
            return Err(invalid());
        }
        let key = self.key.get().ok_or_else(invalid)?;
        hmac::verify(
            &hmac::Key::new(hmac::HMAC_SHA512, &**key),
            public.subject_public_key.data.as_ref(),
            cert.signature_value.data.as_ref(),
        )
        .map_err(|_| invalid())?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        Err(Error::General("REALITY needs TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            signature,
            &shaped_tls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        shaped_tls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct Hybrid;

fn ephemeral_x25519() -> std::result::Result<Zeroizing<[u8; 32]>, Error> {
    let mut secret = Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(&mut *secret)
        .map_err(|_| Error::FailedToGetRandomBytes)?;
    STARTING_AUTH.with(|slot| {
        if let Some(auth) = slot.borrow().as_ref() {
            let shared = curve_secret(*secret, &auth.server_public)?;
            auth.shared
                .set(Zeroizing::new(shared))
                .map_err(|_| Error::General("duplicate REALITY authentication key share".into()))?;
        }
        Ok::<_, Error>(())
    })?;
    Ok(secret)
}

struct HybridShare {
    kyber: DecapsulationKey,
    secret: Zeroizing<[u8; 32]>,
    public: Vec<u8>,
}

impl SupportedKxGroup for Hybrid {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn start(&self) -> std::result::Result<Box<dyn ActiveKeyExchange>, Error> {
        let error = || Error::General("could not generate hybrid key share".into());
        let secret = ephemeral_x25519()?;
        let kyber = DecapsulationKey::generate(&ML_KEM_768).map_err(|_| error())?;
        let key = kyber
            .encapsulation_key()
            .and_then(|key| key.key_bytes())
            .map_err(|_| error())?;
        ensure_key_length(key.as_ref().len(), KEM_PUBLIC_LEN)?;
        let mut public = key.as_ref().to_vec();
        public.extend(x25519(*secret, X25519_BASEPOINT_BYTES));
        Ok(Box::new(HybridShare {
            kyber,
            secret,
            public,
        }))
    }
}

impl ActiveKeyExchange for HybridShare {
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn complete(self: Box<Self>, peer: &[u8]) -> std::result::Result<SharedSecret, Error> {
        ensure_key_length(peer.len(), KEM_CIPHER_LEN + 32)?;
        let (ciphertext, curve) = peer.split_at(KEM_CIPHER_LEN);
        let secret = self
            .kyber
            .decapsulate(ciphertext.into())
            .map_err(|_| Error::General("hybrid key agreement failed".into()))?;
        let mut joined = Zeroizing::new([0u8; 64]);
        joined[..32].copy_from_slice(secret.as_ref());
        joined[32..].copy_from_slice(&curve_secret(*self.secret, curve)?);
        Ok(SharedSecret::from(joined.as_slice()))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, &self.public[KEM_PUBLIC_LEN..]))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer: &[u8],
    ) -> std::result::Result<SharedSecret, Error> {
        let curve = Zeroizing::new(curve_secret(*self.secret, peer)?);
        Ok(SharedSecret::from(curve.as_slice()))
    }
}

fn ensure_key_length(length: usize, expected: usize) -> std::result::Result<(), Error> {
    if length == expected {
        Ok(())
    } else {
        Err(Error::General("invalid hybrid key share length".into()))
    }
}

fn curve_secret(secret: [u8; 32], peer: &[u8]) -> std::result::Result<[u8; 32], Error> {
    ensure_key_length(peer.len(), 32)?;
    let output = x25519(secret, peer.try_into().expect("checked X25519 length"));
    if output == [0; 32] {
        return Err(Error::General("invalid X25519 shared secret".into()));
    }
    Ok(output)
}
