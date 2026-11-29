mod http2;
mod http_upgrade;
pub mod quic;
mod websocket;

use std::{path::Path, time::Duration};

use anyhow::{Result, bail};
use proxy_config::{Security, Transport};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::mpsc,
};

pub use crate::security::init_crypto;
use crate::security::{reality, tls};

pub trait ProxyIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ProxyIo for T {}
pub type Stream = Box<dyn ProxyIo>;

#[derive(Clone)]
pub struct Ingress {
    transport: Transport,
    tls: Option<tokio_rustls::TlsAcceptor>,
    reality: Option<reality::RealityServer>,
}

pub enum Incoming {
    One(Stream),
    Multiplexed(mpsc::Receiver<Stream>),
    Fallback(Stream, String, anyhow::Error),
}

impl Ingress {
    pub fn new(transport: Transport, security: &Security, base: &Path) -> Result<Self> {
        let (tls, reality) = if matches!(security, Security::Reality { .. }) {
            (
                None,
                Some(reality::RealityServer::new(security, &transport, base)?),
            )
        } else {
            (tls::acceptor(security, &transport, base)?, None)
        };
        Ok(Self {
            transport,
            tls,
            reality,
        })
    }

    pub fn with_pem(transport: Transport, certificate: &str, key: &str) -> Result<Self> {
        let tls = Some(tls::accept_pem(
            certificate.as_bytes(),
            key.as_bytes(),
            &transport,
            &[],
        )?);
        Ok(Self {
            transport,
            tls,
            reality: None,
        })
    }

    pub fn with_reality(
        transport: Transport,
        target: &str,
        names: &[String],
        key: &str,
        short_ids: &[String],
    ) -> Result<Self> {
        anyhow::ensure!(
            !matches!(transport, Transport::HttpUpgrade(_)),
            "HTTPUpgrade supports plain TCP or TLS"
        );
        let reality = Some(reality::RealityServer::from_values(
            &transport, target, names, key, short_ids,
        )?);
        Ok(Self {
            transport,
            tls: None,
            reality,
        })
    }

    pub async fn accept(&self, socket: TcpStream, timeout: Duration) -> Result<Incoming> {
        socket.set_nodelay(true)?;
        let stream: Stream = if let Some(reality) = &self.reality {
            match reality.accept(socket).await? {
                reality::Accepted::Authenticated(stream) => stream,
                reality::Accepted::Forward(stream, target, reason) => {
                    return Ok(Incoming::Fallback(stream, target, reason));
                }
            }
        } else if let Some(tls) = &self.tls {
            Box::new(tls.accept(socket).await?)
        } else {
            Box::new(socket)
        };
        match &self.transport {
            Transport::Quic => bail!("QUIC transport requires a UDP listener"),
            Transport::Raw => Ok(Incoming::One(stream)),
            Transport::HttpUpgrade(settings) => {
                Ok(Incoming::One(http_upgrade::accept(stream, settings).await?))
            }
            Transport::Ws { path, .. } => Ok(Incoming::One(websocket::accept(stream, path).await?)),
            Transport::H2 { .. } | Transport::Grpc { .. } => Ok(Incoming::Multiplexed(
                http2::accept(stream, &self.transport, timeout).await?,
            )),
        }
    }
}

#[derive(Clone)]
pub struct Egress {
    transport: Transport,
    tls: Option<tokio_rustls::TlsConnector>,
    server_name: Option<rustls::pki_types::ServerName<'static>>,
    reality: Option<reality::RealityClient>,
    quic: Option<std::sync::Arc<quic::Client>>,
}

impl Egress {
    pub fn new(
        transport: Transport,
        security: &Security,
        server: &str,
        base: &Path,
    ) -> Result<Self> {
        let quic = matches!(transport, Transport::Quic)
            .then(|| quic::Client::new(security, server, base).map(std::sync::Arc::new))
            .transpose()?;
        let (tls, server_name, reality) = if quic.is_some() {
            (None, None, None)
        } else if matches!(security, Security::Reality { .. }) {
            (
                None,
                None,
                Some(reality::RealityClient::new(security, &transport, base)?),
            )
        } else {
            let (tls, server_name) = tls::connector(security, &transport, server, base)?;
            (tls, server_name, None)
        };
        Ok(Self {
            transport,
            tls,
            server_name,
            reality,
            quic,
        })
    }

    pub async fn connect(&self, server: &str, port: u16) -> Result<Stream> {
        if let Some(quic) = &self.quic {
            return quic.open(server, port).await;
        }
        let socket = TcpStream::connect((server, port)).await?;
        socket.set_nodelay(true)?;
        let stream: Stream = if let Some(reality) = &self.reality {
            reality.connect(socket).await?
        } else if let Some(tls) = &self.tls {
            let Some(name) = self.server_name.clone() else {
                bail!("TLS server name missing");
            };
            Box::new(tls.connect(name, socket).await?)
        } else {
            Box::new(socket)
        };
        match &self.transport {
            Transport::Quic => bail!("QUIC transport was not configured"),
            Transport::Raw => Ok(stream),
            Transport::HttpUpgrade(settings) => {
                let host = self
                    .server_name
                    .as_ref()
                    .and_then(|name| match name {
                        rustls::pki_types::ServerName::DnsName(name) => Some(name.as_ref()),
                        _ => None,
                    })
                    .unwrap_or(server);
                http_upgrade::connect(stream, settings, host).await
            }
            Transport::Ws { path, host } => {
                websocket::connect(
                    stream,
                    path,
                    host.as_deref().unwrap_or(server),
                    self.tls.is_some(),
                )
                .await
            }
            Transport::H2 { .. } | Transport::Grpc { .. } => {
                http2::connect(
                    stream,
                    &self.transport,
                    server,
                    self.tls.is_some() || self.reality.is_some(),
                )
                .await
            }
        }
    }
}
