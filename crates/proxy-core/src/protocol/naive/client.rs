use std::{path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use http::{HeaderValue, Request};
use proxy_config::{Congestion, Outbound, Transport};
use tokio::{sync::Mutex, time::timeout};
use tokio_util::sync::CancellationToken;

use crate::{Stream, dns::NodeResolver, protocol::quic, security::tls, transport::http2};

use super::{Destination, HEADER_LIMIT, PADDING, authorization, h3, padding, request, versions};

pub(crate) struct Client {
    server: String,
    port: u16,
    authorization: HeaderValue,
    resolver: NodeResolver,
    carrier: Carrier,
    session: Mutex<Option<Session>>,
}

enum Carrier {
    H2 {
        connector: tls::Connector,
        name: rustls::pki_types::ServerName<'static>,
    },
    H3 {
        config: quinn::ClientConfig,
        name: String,
    },
}

#[derive(Clone)]
struct Session {
    kind: SessionKind,
    closed: CancellationToken,
}

#[derive(Clone)]
enum SessionKind {
    H2(h2::client::SendRequest<Bytes>),
    H3(Arc<h3::Session>),
}

impl Client {
    pub(crate) fn new(config: Outbound, base: &Path, resolver: NodeResolver) -> Result<Self> {
        ensure!(
            matches!(config.transport, Transport::Raw),
            "Naive selects HTTP/2 or HTTP/3 through TLS ALPN"
        );
        let (h2, h3) = versions(&config.security)?;
        ensure!(h2 != h3, "Naive outbound requires one HTTP version");
        let server = config
            .server
            .filter(|value| !value.is_empty())
            .context("server is required")?;
        let port = config.port.unwrap_or(443);
        ensure!(port != 0, "Naive port must be nonzero");
        let username = config.username.context("username is required")?;
        let password = config
            .password
            .context("password is required")?
            .read(base)?;
        let carrier = if h2 {
            let (connector, name) = tls::connector(
                &tls::with_alpn(&config.security, "h2"),
                &Transport::Raw,
                &server,
                base,
            )?;
            Carrier::H2 {
                connector: connector.context("Naive requires TLS")?,
                name: name.context("Naive requires a TLS server name")?,
            }
        } else {
            let (mut config, name) =
                quic::client_config(&config.security, &server, base, false, Congestion::Cubic)?;
            config.transport_config(h3::transport(true));
            Carrier::H3 { config, name }
        };
        Ok(Self {
            server,
            port,
            authorization: authorization(&username, &password)?,
            resolver,
            carrier,
            session: Mutex::new(None),
        })
    }

    pub(crate) async fn connect(&self, target: &Destination) -> Result<Stream> {
        let request = request(target, &self.authorization)?;
        let session = self.session().await?;
        match session.open(request.clone()).await {
            Err(error) if session.retire(&error) => {
                let replacement = self.session().await?;
                let result = replacement.open(request).await;
                if let Err(error) = &result {
                    replacement.retire(error);
                }
                result
            }
            result => result,
        }
    }

    async fn session(&self) -> Result<Session> {
        let mut cached = self.session.lock().await;
        if let Some(session) = cached.as_ref().filter(|session| session.usable()) {
            return Ok(session.clone());
        }
        let closed = CancellationToken::new();
        let kind = timeout(Duration::from_secs(10), async {
            match &self.carrier {
                Carrier::H2 { connector, name } => {
                    let socket = self.resolver.tcp(&self.server, self.port).await?;
                    socket.set_nodelay(true)?;
                    let stream = connector
                        .connect_with_alpn(name.clone(), socket, Some(b"h2"))
                        .await?;
                    let (sender, driver) = h2::client::Builder::new()
                        .max_header_list_size(HEADER_LIMIT as u32)
                        .handshake::<_, Bytes>(stream)
                        .await?;
                    let completion = closed.clone();
                    tokio::spawn(async move {
                        let _ = driver.await;
                        completion.cancel();
                    });
                    Ok::<_, anyhow::Error>(SessionKind::H2(sender))
                }
                Carrier::H3 { config, name } => {
                    let session = h3::Session::new(
                        config,
                        name,
                        &self.server,
                        self.port,
                        &self.resolver,
                        closed.clone(),
                    )
                    .await?;
                    Ok(SessionKind::H3(Arc::new(session)))
                }
            }
        })
        .await
        .context("Naive connection timed out")??;
        let session = Session { kind, closed };
        *cached = Some(session.clone());
        Ok(session)
    }
}

impl Session {
    fn usable(&self) -> bool {
        !self.closed.is_cancelled()
            && match &self.kind {
                SessionKind::H2(_) => true,
                SessionKind::H3(session) => session.connection.close_reason().is_none(),
            }
    }

    fn retire(&self, error: &anyhow::Error) -> bool {
        let retire = match &self.kind {
            SessionKind::H2(_) => error.downcast_ref::<h2::Error>().is_some_and(|error| {
                error.is_go_away()
                    || error.is_io()
                    || error.reason().is_none()
                    || error.reason() == Some(h2::Reason::REFUSED_STREAM)
            }),
            SessionKind::H3(_) => h3::retire(error),
        };
        if retire {
            self.closed.cancel();
        }
        retire
    }

    async fn open(&self, request: Request<()>) -> Result<Stream> {
        match &self.kind {
            SessionKind::H2(sender) => {
                let (response, output) =
                    sender.clone().ready().await?.send_request(request, false)?;
                let response = response.await?;
                ensure!(
                    response.status().is_success(),
                    "Naive peer rejected CONNECT with {}",
                    response.status()
                );
                let enabled = response
                    .headers()
                    .get(PADDING)
                    .is_some_and(|value| !value.is_empty());
                Ok(padding::wrap(
                    http2::accepted_stream(response.into_body(), output),
                    enabled,
                ))
            }
            SessionKind::H3(session) => session.open(request).await,
        }
    }
}
