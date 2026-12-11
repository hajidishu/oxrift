use std::{fmt, io::Cursor, sync::Arc, time::SystemTime};

use anyhow::{Context, Result};
use arc_swap::ArcSwapOption;
use rustls::{
    crypto::ring,
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};

#[derive(Default)]
pub struct LiveCertificate {
    certificate: ArcSwapOption<Certificate>,
}

pub struct Certificate {
    key: Arc<CertifiedKey>,
    expires: SystemTime,
}

impl Certificate {
    pub fn from_pem(chain: &str, key: &str, expires: SystemTime) -> Result<Self> {
        let chain =
            rustls_pemfile::certs(&mut Cursor::new(chain)).collect::<std::io::Result<Vec<_>>>()?;
        let key = rustls_pemfile::private_key(&mut Cursor::new(key))?
            .context("missing PEM private key")?;
        let key = CertifiedKey::from_der(chain, key, &ring::default_provider())?;
        key.keys_match()
            .context("certificate private key mismatch")?;
        Ok(Self {
            key: Arc::new(key),
            expires,
        })
    }
}

impl LiveCertificate {
    pub fn is_ready(&self) -> bool {
        self.certificate
            .load()
            .as_ref()
            .is_some_and(|cert| SystemTime::now() < cert.expires)
    }

    pub fn publish(&self, certificate: Certificate) {
        self.certificate.store(Some(Arc::new(certificate)));
    }
}

impl fmt::Debug for LiveCertificate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LiveCertificate")
            .finish_non_exhaustive()
    }
}

impl ResolvesServerCert for LiveCertificate {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let certificate = self.certificate.load();
        let certificate = certificate.as_ref()?;
        (SystemTime::now() < certificate.expires).then(|| certificate.key.clone())
    }
}
