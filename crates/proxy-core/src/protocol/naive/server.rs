use std::{collections::HashMap, net::SocketAddr, path::Path, sync::Arc, time::Duration};

use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use proxy_config::{Congestion, Security, Transport};
use sha2::{Digest, Sha256};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{
    Stream,
    protocol::quic,
    relay::{self, BufferBudget},
    routing::Router,
    security::tls,
    transport::http2,
    users::{Session, Users},
};

use super::{
    HEADER_LIMIT, PADDING, STREAM_LIMIT, credential, destination, h3 as http3, padding, versions,
};

const HOME: &str =
    "<!doctype html><html lang=en><meta charset=utf-8><title>Home</title><p>Welcome.</p></html>";

pub struct Server {
    pub http2: bool,
    pub http3: Option<quinn::ServerConfig>,
    accounts: HashMap<String, ([u8; 32], Uuid)>,
    homepage: Bytes,
}

#[derive(Clone)]
pub struct Forward {
    pub inbound: String,
    pub router: Arc<Router>,
    pub users: Arc<Users>,
    pub permits: Arc<Semaphore>,
    pub budget: BufferBudget,
    pub handshake: Duration,
    pub connect: Duration,
    pub idle: Duration,
    pub stop: CancellationToken,
}

struct Tunnel {
    target: Stream,
    session: Session,
    padding: bool,
    _permit: OwnedSemaphorePermit,
}

struct Reply {
    headers: Response<()>,
    body: Bytes,
    tunnel: Option<Tunnel>,
}

impl Server {
    pub fn new(
        accounts: impl IntoIterator<Item = (String, String, Uuid)>,
        homepage: Option<Vec<u8>>,
        security: &Security,
        base: &Path,
    ) -> Result<Self> {
        proxy_config::validate_inbound_layers(&Transport::Raw, security)?;
        let (h2, h3) = versions(security)?;
        let http3 = if h3 {
            let mut config = quic::server_from_files(
                &tls::with_alpn(security, "h3"),
                base,
                false,
                Congestion::Cubic,
                false,
            )?;
            config.transport_config(http3::transport(false));
            Some(config)
        } else {
            None
        };
        let mut credentials = HashMap::new();
        for (name, password, id) in accounts {
            credential(&name, &password)?;
            credentials.insert(name, (Sha256::digest(password).into(), id));
        }
        ensure!(!credentials.is_empty(), "Naive user_set is empty");
        Ok(Self {
            http2: h2,
            http3,
            accounts: credentials,
            homepage: homepage.map_or_else(|| Bytes::from_static(HOME.as_bytes()), Bytes::from),
        })
    }

    pub async fn h2(
        self: &Arc<Self>,
        stream: Stream,
        forward: Forward,
        peer: SocketAddr,
        authenticated: impl FnOnce(),
    ) -> Result<()> {
        let mut driver = timeout(
            forward.handshake,
            h2::server::Builder::new()
                .max_concurrent_streams(STREAM_LIMIT)
                .max_header_list_size(HEADER_LIMIT as u32)
                .handshake::<_, Bytes>(stream),
        )
        .await??;
        authenticated();
        let mut requests = JoinSet::new();
        loop {
            tokio::select! {
                _ = forward.stop.cancelled() => return Ok(()),
                _ = sleep(forward.idle), if requests.is_empty() => return Ok(()),
                _ = requests.join_next(), if !requests.is_empty() => {}
                request = driver.accept() => {
                    let Some(request) = request else { return Ok(()); };
                    let (request, reply) = request?;
                    let server = self.clone();
                    let forward = forward.clone();
                    requests.spawn(async move {
                        let _ = server.h2_request(request, reply, forward, peer).await;
                    });
                }
            }
        }
    }

    pub async fn h3(
        self: &Arc<Self>,
        connection: quinn::Connection,
        forward: Forward,
        peer: SocketAddr,
        authenticated: impl FnOnce(),
    ) -> Result<()> {
        let mut driver = timeout(
            forward.handshake,
            h3::server::builder()
                .max_field_section_size(HEADER_LIMIT as u64)
                .build(h3_quinn::Connection::new(connection)),
        )
        .await??;
        authenticated();
        let mut requests = JoinSet::new();
        loop {
            tokio::select! {
                _ = forward.stop.cancelled() => return Ok(()),
                _ = sleep(forward.idle), if requests.is_empty() => return Ok(()),
                _ = requests.join_next(), if !requests.is_empty() => {}
                request = driver.accept(), if requests.len() < STREAM_LIMIT as usize => {
                    let Some(request) = request? else { return Ok(()); };
                    let server = self.clone();
                    let forward = forward.clone();
                    requests.spawn(async move {
                        let Ok(Ok((request, mut stream))) = timeout(forward.handshake, request.resolve_request()).await else { return; };
                        let reply = server.respond(request, &forward, peer).await;
                        let _ = async {
                            stream.send_response(reply.headers).await?;
                            if let Some(tunnel) = reply.tunnel {
                                tunnel.forward(http3::accepted(stream), &forward).await?;
                            } else {
                                if !reply.body.is_empty() {
                                    timeout(forward.handshake, stream.send_data(reply.body)).await??;
                                }
                                stream.finish().await?;
                            }
                            Ok::<_, anyhow::Error>(())
                        }.await;
                    });
                }
            }
        }
    }

    async fn h2_request(
        &self,
        request: Request<h2::RecvStream>,
        mut output: h2::server::SendResponse<Bytes>,
        forward: Forward,
        peer: SocketAddr,
    ) -> Result<()> {
        let (parts, input) = request.into_parts();
        let reply = self
            .respond(Request::from_parts(parts, ()), &forward, peer)
            .await;
        let end_stream = reply.body.is_empty() && reply.tunnel.is_none();
        let output = output.send_response(reply.headers, end_stream)?;
        let mut stream = http2::accepted_stream(input, output);
        if let Some(tunnel) = reply.tunnel {
            tunnel.forward(stream, &forward).await?;
        } else if !reply.body.is_empty() {
            use tokio::io::AsyncWriteExt;
            timeout(forward.handshake, async {
                stream.write_all(&reply.body).await?;
                stream.shutdown().await
            })
            .await??;
        }
        Ok(())
    }

    async fn respond(&self, request: Request<()>, forward: &Forward, peer: SocketAddr) -> Reply {
        if request.method() != Method::CONNECT {
            let is_home = matches!(*request.method(), Method::GET | Method::HEAD)
                && request.uri().path() == "/";
            if is_home {
                let mut reply = Reply::empty(StatusCode::OK);
                reply.headers.headers_mut().insert(
                    header::CONTENT_TYPE,
                    http::HeaderValue::from_static("text/html; charset=utf-8"),
                );
                reply
                    .headers
                    .headers_mut()
                    .insert(header::CONTENT_LENGTH, self.homepage.len().into());
                if request.method() == Method::GET {
                    reply.body = self.homepage.clone();
                }
                return reply;
            }
            return Reply::empty(StatusCode::NOT_FOUND);
        }

        let Some(id) = self.authorize(&request) else {
            let mut reply = Reply::empty(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
            reply.headers.headers_mut().insert(
                header::PROXY_AUTHENTICATE,
                http::HeaderValue::from_static("Basic realm=\"proxy\""),
            );
            return reply;
        };
        let Ok(destination) = destination(&request) else {
            return Reply::empty(StatusCode::BAD_REQUEST);
        };
        // These are the service names used by the optional sing-box UDP-over-TCP extension.
        if let crate::protocol::address::Host::Domain(host) = &destination.host
            && matches!(
                host.trim_end_matches('.').to_ascii_lowercase().as_str(),
                "sp.udp-over-tcp.arpa" | "sp.v2.udp-over-tcp.arpa"
            )
        {
            return Reply::empty(StatusCode::NOT_IMPLEMENTED);
        }
        let Ok(permit) = forward.permits.clone().try_acquire_owned() else {
            return Reply::empty(StatusCode::SERVICE_UNAVAILABLE);
        };
        let Ok(session) = forward.users.connect_exact(id, peer.ip()) else {
            return Reply::empty(StatusCode::FORBIDDEN);
        };
        let target = match timeout(
            forward.connect,
            forward.router.connect(&forward.inbound, peer, &destination),
        )
        .await
        {
            Ok(Ok(target)) => target,
            Ok(Err(_)) => return Reply::empty(StatusCode::BAD_GATEWAY),
            Err(_) => return Reply::empty(StatusCode::GATEWAY_TIMEOUT),
        };
        let padding = request
            .headers()
            .get(PADDING)
            .is_some_and(|value| !value.is_empty());
        let mut reply = Reply::empty(StatusCode::OK);
        if padding {
            reply
                .headers
                .headers_mut()
                .insert(PADDING, padding::header(true));
        }
        reply.tunnel = Some(Tunnel {
            target,
            session,
            padding,
            _permit: permit,
        });
        reply
    }

    fn authorize(&self, request: &Request<()>) -> Option<Uuid> {
        let mut values = request
            .headers()
            .get_all(header::PROXY_AUTHORIZATION)
            .iter();
        let value = values.next()?.as_bytes();
        if values.next().is_some() || !value.get(..6)?.eq_ignore_ascii_case(b"Basic ") {
            return None;
        }
        let data = STANDARD.decode(value.get(6..)?).ok()?;
        let (name, password) = std::str::from_utf8(&data).ok()?.split_once(':')?;
        let (expected, id) = self.accounts.get(name)?;
        aws_lc_rs::constant_time::verify_slices_are_equal(&Sha256::digest(password), expected)
            .ok()?;
        Some(*id)
    }
}

impl Reply {
    fn empty(status: StatusCode) -> Self {
        Self {
            headers: Response::builder()
                .status(status)
                .body(())
                .expect("valid response"),
            body: Bytes::new(),
            tunnel: None,
        }
    }
}

impl Tunnel {
    async fn forward(self, stream: Stream, forward: &Forward) -> Result<()> {
        let Self {
            mut target,
            session,
            padding: enabled,
            _permit,
        } = self;
        let mut stream = padding::wrap(stream, enabled);
        tokio::select! {
            _ = session.cancel().cancelled() => {}
            result = relay::relay_streams(
                &mut *stream,
                &mut *target,
                &forward.budget,
                forward.idle,
                session.rate(),
                |flow, size| session.count(flow, size),
            ) => result?,
        }
        Ok(())
    }
}
