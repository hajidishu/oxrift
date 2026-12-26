//! Outer TCP framing. Inner TLS, when configured, runs over the resulting stream.
mod obfs;
mod shadowtls;

use std::{path::Path, sync::Arc};

use anyhow::{Context, Result, ensure};
use proxy_config::{ObfsMode, Wrapper};
use tokio::net::TcpStream;

use crate::{Stream, transport::Incoming};

#[derive(Clone)]
pub(crate) enum Server {
    Obfs(ObfsMode),
    ShadowTls(Arc<shadowtls::Server>),
}

impl Server {
    pub(crate) fn new(wrapper: &Wrapper, base: &Path) -> Result<Self> {
        match wrapper {
            Wrapper::Obfs { mode, .. } => Ok(Self::Obfs(*mode)),
            Wrapper::ShadowTls {
                password,
                handshake_server,
                strict,
                server_name,
                ca_file,
                ..
            } => {
                ensure!(
                    server_name.is_none() && ca_file.is_none(),
                    "wrapper.server_name and wrapper.ca_file apply to outbounds"
                );
                Ok(Self::ShadowTls(Arc::new(shadowtls::Server::new(
                    password,
                    handshake_server
                        .as_deref()
                        .context("ShadowTLS requires wrapper.handshake_server")?,
                    strict.unwrap_or(true),
                    base,
                )?)))
            }
        }
    }

    pub(crate) async fn accept(&self, socket: TcpStream) -> Result<Incoming> {
        match self {
            Self::Obfs(mode) => Ok(Incoming::One(obfs::accept(Box::new(socket), *mode).await?)),
            Self::ShadowTls(server) => server.accept(socket).await,
        }
    }
}

pub(crate) enum Client {
    Obfs(obfs::Client),
    ShadowTls(shadowtls::Client),
}

impl Client {
    pub(crate) fn new(wrapper: Wrapper, server: &str, port: u16, base: &Path) -> Result<Self> {
        match wrapper {
            Wrapper::Obfs { mode, host } => {
                Ok(Self::Obfs(obfs::Client::new(mode, host, server, port)?))
            }
            Wrapper::ShadowTls {
                password,
                server_name,
                ca_file,
                handshake_server,
                strict,
                ..
            } => {
                ensure!(
                    handshake_server.is_none() && strict.is_none(),
                    "wrapper.handshake_server and wrapper.strict apply to inbounds"
                );
                Ok(Self::ShadowTls(shadowtls::Client::new(
                    &password,
                    server_name
                        .as_deref()
                        .context("ShadowTLS requires wrapper.server_name")?,
                    ca_file.as_deref(),
                    base,
                )?))
            }
        }
    }

    pub(crate) async fn connect(&self, socket: TcpStream) -> Result<Stream> {
        match self {
            Self::Obfs(client) => Ok(client.wrap(socket)),
            Self::ShadowTls(client) => client.connect(socket).await,
        }
    }
}
