mod http;
mod stream;
mod tls;

use crate::Stream;
use anyhow::{Result, ensure};
use bytes::Bytes;
use proxy_config::ObfsMode;
use ring::rand::{SecureRandom, SystemRandom};
use std::{io, net::Ipv6Addr, sync::Arc};
use stream::{FirstWrite, ObfsStream, Reader};

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("obfs random bytes"))?;
    Ok(bytes)
}

pub(crate) struct Client {
    mode: ObfsMode,
    host: Arc<str>,
}

impl Client {
    pub(super) fn new(
        mode: ObfsMode,
        host: Option<String>,
        server: &str,
        port: u16,
    ) -> Result<Self> {
        let mut host = host.unwrap_or_else(|| server.to_owned());
        let ipv6 = host.parse::<Ipv6Addr>().is_ok();
        ensure!(
            !host.is_empty()
                && host.len() <= 253
                && (ipv6
                    || host
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_'))),
            "invalid wrapper.host"
        );
        if mode == ObfsMode::Http {
            if ipv6 {
                host = format!("[{host}]");
            }
            if port != 80 {
                host = format!("{host}:{port}");
            }
        }
        Ok(Self {
            mode,
            host: host.into(),
        })
    }
    pub(super) fn wrap(&self, socket: tokio::net::TcpStream) -> Stream {
        let (reader, writer) = match self.mode {
            ObfsMode::Http => (
                Reader::Http(Default::default()),
                FirstWrite::HttpRequest(self.host.clone()),
            ),
            ObfsMode::Tls => (
                Reader::TlsResponse(Box::new([0; tls::RESPONSE]), 0),
                FirstWrite::TlsRequest(self.host.clone()),
            ),
        };
        ObfsStream::wrap(Box::new(socket), reader, writer, Bytes::new())
    }
}

pub(super) async fn accept(mut stream: Stream, mode: ObfsMode) -> Result<Stream> {
    let (reader, writer, prefix) = match mode {
        ObfsMode::Http => {
            let (response, prefix) = http::accept(&mut stream).await?;
            (Reader::Plain, FirstWrite::HttpResponse(response), prefix)
        }
        ObfsMode::Tls => {
            let (session, prefix) = tls::accept(&mut stream).await?;
            (Reader::Records, FirstWrite::TlsResponse(session), prefix)
        }
    };
    Ok(ObfsStream::wrap(stream, reader, writer, prefix))
}
