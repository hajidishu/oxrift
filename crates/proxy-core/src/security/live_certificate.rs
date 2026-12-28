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
    certificate: Arc<ArcSwapOption<Certificate>>,
    allowed_sni: Option<Vec<String>>,
}

pub struct Certificate {
    pub(super) key: Arc<CertifiedKey>,
    pub(super) ech: std::sync::OnceLock<Option<super::ech::Identity>>,
    pub(super) private: rustls::pki_types::PrivateKeyDer<'static>,
    expires: Option<SystemTime>,
}

impl Certificate {
    pub fn from_pem(chain: &str, key: &str, expires: SystemTime) -> Result<Self> {
        Self::parse(chain, key, Some(expires))
    }

    fn parse(chain: &str, key: &str, expires: Option<SystemTime>) -> Result<Self> {
        let chain =
            rustls_pemfile::certs(&mut Cursor::new(chain)).collect::<std::io::Result<Vec<_>>>()?;
        let key = rustls_pemfile::private_key(&mut Cursor::new(key))?
            .context("missing PEM private key")?;
        let private = key.clone_key();
        let key = CertifiedKey::from_der(chain, key, &ring::default_provider())?;
        key.keys_match()
            .context("certificate private key mismatch")?;
        Ok(Self {
            ech: Default::default(),
            private,
            key: Arc::new(key),
            expires,
        })
    }
}

impl LiveCertificate {
    pub fn from_pem(chain: &str, key: &str) -> Result<Self> {
        let live = Self::default();
        live.publish(Certificate::parse(chain, key, None)?);
        Ok(live)
    }

    // A certificate may be shared by ACME listeners with different name policies.
    pub fn restricted(&self, names: &[String]) -> Result<Self> {
        for name in names {
            let domain = name.strip_prefix("*.").unwrap_or(name);
            rustls::pki_types::DnsName::try_from(domain).context("invalid TLS server_name")?;
        }
        Ok(Self {
            certificate: self.certificate.clone(),
            allowed_sni: Some(names.to_vec()),
        })
    }

    pub fn is_ready(&self) -> bool {
        self.certificate
            .load()
            .as_ref()
            .is_some_and(|cert| cert.expires.is_none_or(|end| SystemTime::now() < end))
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
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.select(hello.server_name())
            .map(|cert| cert.key.clone())
    }
}

impl LiveCertificate {
    pub(super) fn select(&self, name: Option<&str>) -> Option<Arc<Certificate>> {
        let certificate = self.certificate.load_full()?;
        if certificate
            .expires
            .is_some_and(|end| SystemTime::now() >= end)
        {
            return None;
        }
        if let Some(names) = &self.allowed_sni {
            let name = name?;
            if names.is_empty() {
                let parsed =
                    rustls::server::ParsedCertificate::try_from(certificate.key.cert.first()?)
                        .ok()?;
                let dns = rustls::pki_types::DnsName::try_from(name).ok()?;
                rustls::client::verify_server_name(&parsed, &dns.into()).ok()?;
            } else if !names
                .iter()
                .any(|pattern| match pattern.strip_prefix("*.") {
                    Some(suffix) => name
                        .split_once('.')
                        .is_some_and(|(_, rest)| rest.eq_ignore_ascii_case(suffix)),
                    None => name.eq_ignore_ascii_case(pattern),
                })
            {
                return None;
            }
        }
        Some(certificate)
    }
}
