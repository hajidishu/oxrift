use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode, header, uri::Authority};
use http_body_util::Empty;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use proxy_config::{Outbound, Security, Transport};

use crate::{Stream, dns::NodeResolver, relay, security, transport::Egress};

use super::Destination;

const MAX_HEAD: usize = 32 * 1024;

pub(crate) struct Client {
    server: String,
    port: u16,
    transport: Egress,
    authorization: Option<HeaderValue>,
}

impl Client {
    pub(crate) fn new(config: Outbound, base: &Path, resolver: NodeResolver) -> Result<Self> {
        ensure!(
            matches!(config.transport, Transport::Raw)
                && matches!(config.security, Security::None | Security::Tls { .. }),
            "HTTP outbound uses RAW with optional TLS"
        );
        ensure!(
            config.uuid.is_none() && config.cipher.is_none(),
            "invalid HTTP outbound credentials"
        );
        let server = config
            .server
            .filter(|server| !server.trim().is_empty())
            .context("server is required")?;
        let port = config
            .port
            .filter(|&port| port > 0)
            .context("port is required")?;
        let authorization = match (config.username, config.password) {
            (Some(name), Some(password)) => {
                Some(basic_authorization(&name, &password.read(base)?)?)
            }
            (None, None) => None,
            _ => bail!("HTTP username and password must be configured together"),
        };
        if let Security::Tls { alpn, .. } = &config.security {
            ensure!(
                alpn.is_empty() || alpn.as_slice() == ["http/1.1"],
                "HTTP outbound requires http/1.1 ALPN"
            );
        }
        let security = security::with_alpn(&config.security, "http/1.1");
        let transport = Egress::new(
            config.transport,
            &security,
            None,
            &server,
            port,
            base,
            resolver,
        )?;
        Ok(Self {
            server,
            port,
            transport,
            authorization,
        })
    }

    pub(crate) async fn connect(&self, target: &Destination) -> Result<Stream> {
        let authority: Authority = target
            .to_string()
            .parse()
            .context("invalid HTTP CONNECT authority")?;
        ensure!(
            !authority.as_str().contains('@')
                && authority.port_u16() == Some(target.port)
                && target.port > 0,
            "invalid HTTP CONNECT authority"
        );
        let mut request = Request::builder()
            .method(Method::CONNECT)
            .header(header::HOST, authority.as_str())
            .uri(authority.as_str());
        if let Some(authorization) = &self.authorization {
            request = request.header(header::PROXY_AUTHORIZATION, authorization);
        }
        let request = request.body(Empty::<Bytes>::new())?;
        let stream = self.transport.connect(&self.server, self.port).await?;
        let (mut sender, driver) = http1::Builder::new()
            .max_buf_size(MAX_HEAD)
            .handshake(TokioIo::new(stream))
            .await?;
        let connect = async {
            let response = sender
                .send_request(request)
                .await
                .context("HTTP CONNECT response")?;
            ensure!(
                response.status() != StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                "upstream HTTP proxy requires valid credentials (407)"
            );
            ensure!(
                response.status().is_success(),
                "upstream HTTP proxy refused CONNECT ({})",
                response.status()
            );
            hyper::upgrade::on(response)
                .await
                .context("upgrade HTTP CONNECT tunnel")
        };
        let drive = async {
            driver
                .with_upgrades()
                .await
                .context("HTTP CONNECT connection")
        };
        let (upgrade, ()) = tokio::try_join!(connect, drive)?;
        let parts = upgrade
            .downcast::<TokioIo<Stream>>()
            .map_err(|_| anyhow::anyhow!("unexpected HTTP CONNECT stream"))?;
        Ok(relay::with_prefix(parts.io.into_inner(), parts.read_buf))
    }
}

fn basic_authorization(name: &str, password: &str) -> Result<HeaderValue> {
    ensure!(
        !name.is_empty() && !name.contains(':') && !name.chars().any(char::is_control),
        "invalid HTTP proxy username"
    );
    ensure!(
        !password.is_empty() && !password.chars().any(char::is_control),
        "invalid HTTP proxy password"
    );
    let encoded = STANDARD.encode(format!("{name}:{password}"));
    ensure!(
        encoded.len() + 6 < MAX_HEAD,
        "HTTP proxy credentials are too long"
    );
    let mut value = HeaderValue::from_str(&format!("Basic {encoded}"))?;
    value.set_sensitive(true);
    Ok(value)
}
