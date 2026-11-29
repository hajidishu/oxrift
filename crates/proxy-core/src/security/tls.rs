use std::{fs, io::Cursor, path::Path, sync::Arc};

use anyhow::{Context, Result, bail};
use proxy_config::{Security, Transport};
use rustls::{ClientConfig, RootCertStore, ServerConfig, pki_types::ServerName};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn alpn(configured: &[String], transport: &Transport) -> Vec<Vec<u8>> {
    if !configured.is_empty() {
        return configured
            .iter()
            .map(|value| value.as_bytes().to_vec())
            .collect();
    }
    match transport {
        Transport::H2 { .. } | Transport::Grpc { .. } => vec![b"h2".to_vec()],
        Transport::Ws { .. } | Transport::HttpUpgrade(_) => vec![b"http/1.1".to_vec()],
        Transport::Raw | Transport::Mkcp(_) => Vec::new(),
        Transport::Quic => vec![b"h3".to_vec()],
        Transport::Xhttp(settings) => vec![match settings.http_version {
            proxy_config::HttpVersion::H1 => b"http/1.1".to_vec(),
            proxy_config::HttpVersion::H2 => b"h2".to_vec(),
            proxy_config::HttpVersion::H3 => b"h3".to_vec(),
        }],
    }
}

pub(crate) fn acceptor(
    security: &Security,
    transport: &Transport,
    base: &Path,
) -> Result<Option<TlsAcceptor>> {
    match security {
        Security::None => Ok(None),
        Security::Reality { .. } => bail!("REALITY is not implemented"),
        Security::Tls {
            certificate_file,
            private_key,
            alpn: configured,
            ..
        } => {
            let certificate_file = base.join(
                certificate_file
                    .as_ref()
                    .context("security.certificate_file is required")?,
            );
            let pem = fs::read(&certificate_file)
                .with_context(|| format!("read {}", certificate_file.display()))?;
            let pem_key = private_key
                .as_ref()
                .context("security.private_key is required")?
                .read(base)?;
            Ok(Some(accept_pem(
                &pem,
                pem_key.as_bytes(),
                transport,
                configured,
            )?))
        }
    }
}

pub(crate) fn accept_pem(
    certificate: &[u8],
    key: &[u8],
    transport: &Transport,
    configured: &[String],
) -> Result<TlsAcceptor> {
    let mut config = server_config(certificate, key)?;
    config.alpn_protocols = alpn(configured, transport);
    Ok(TlsAcceptor::from(Arc::new(config)))
}

pub(crate) fn server_config(certificate: &[u8], key: &[u8]) -> Result<ServerConfig> {
    let chain = rustls_pemfile::certs(&mut Cursor::new(certificate))
        .collect::<std::io::Result<Vec<_>>>()?;
    let key = rustls_pemfile::private_key(&mut Cursor::new(key))?.context("no PEM private key")?;
    Ok(ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)?)
}

pub(crate) fn client_config(ca_file: Option<&Path>, base: &Path) -> Result<ClientConfig> {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = ca_file {
        let pem = fs::read(base.join(path)).context("read TLS trust certificates")?;
        for cert in rustls_pemfile::certs(&mut Cursor::new(pem)) {
            roots.add(cert?)?;
        }
    }
    Ok(ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth())
}

pub(crate) fn connector(
    security: &Security,
    transport: &Transport,
    server: &str,
    base: &Path,
) -> Result<(Option<TlsConnector>, Option<ServerName<'static>>)> {
    match security {
        Security::None => Ok((None, None)),
        Security::Reality { .. } => bail!("REALITY is not implemented"),
        Security::Tls {
            server_name,
            ca_file,
            alpn: configured,
            ..
        } => {
            let mut config = client_config(ca_file.as_deref(), base)?;
            config.alpn_protocols = alpn(configured, transport);
            let name = ServerName::try_from(server_name.as_deref().unwrap_or(server).to_owned())?;
            Ok((Some(TlsConnector::from(Arc::new(config))), Some(name)))
        }
    }
}
