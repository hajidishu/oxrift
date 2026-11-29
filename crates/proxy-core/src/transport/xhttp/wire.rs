use std::net::Ipv6Addr;

use anyhow::{Result, ensure};
use http::{HeaderMap, HeaderValue, Method, Request, header, uri::Authority};
use proxy_config::Xhttp;
use ring::rand::{SecureRandom, SystemRandom};

use super::body::Body;

pub(super) struct Wire {
    path: String,
    query: Option<String>,
    host: Option<Authority>,
    headers: HeaderMap,
    padding_bytes: [u16; 2],
}

impl Wire {
    pub(super) fn new(settings: &Xhttp) -> Self {
        let (path, query) = settings
            .path
            .split_once('?')
            .map_or((settings.path.as_str(), None), |(path, query)| {
                (path, Some(query.to_owned()))
            });
        Self {
            path: format!("{}/", path.trim_end_matches('/')),
            query,
            host: settings
                .host
                .as_ref()
                .map(|host| host.parse().expect("validated HTTP host")),
            headers: settings
                .headers
                .iter()
                .map(|(name, value)| {
                    (
                        header::HeaderName::from_bytes(name.as_bytes())
                            .expect("validated header name"),
                        HeaderValue::from_str(value).expect("validated header value"),
                    )
                })
                .collect(),
            padding_bytes: settings.padding_bytes,
        }
    }

    pub(super) fn host_matches(&self, request: &Request<Body>) -> bool {
        let Some(expected) = &self.host else {
            return true;
        };
        let from_header = request
            .headers()
            .get(header::HOST)
            .and_then(|host| host.to_str().ok())
            .and_then(|host| host.parse::<Authority>().ok());
        request
            .uri()
            .authority()
            .or(from_header.as_ref())
            .is_some_and(|host| {
                host.host().eq_ignore_ascii_case(expected.host())
                    && expected
                        .port_u16()
                        .is_none_or(|port| host.port_u16() == Some(port))
            })
    }

    pub(super) fn route<'a>(
        &self,
        request_path: &'a str,
    ) -> Option<(Option<&'a str>, Option<u64>)> {
        let rest = request_path.strip_prefix(&self.path)?;
        if rest.is_empty() {
            return Some((None, None));
        }
        let (session, sequence) = match rest.split_once('/') {
            Some((session, sequence)) => (session, Some(sequence.parse().ok()?)),
            None => (rest, None),
        };
        if session.is_empty()
            || session.len() > 128
            || !session
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte))
        {
            return None;
        }
        Some((Some(session), sequence))
    }

    pub(super) fn padding_matches(&self, headers: &HeaderMap) -> bool {
        let padded = headers
            .get(header::REFERER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split_once('?'))
            .and_then(|(_, query)| {
                query
                    .split('&')
                    .find_map(|item| item.strip_prefix("x_padding="))
            })
            .unwrap_or("");
        let [min, max] = self.padding_bytes;
        (usize::from(min)..=usize::from(max)).contains(&padded.len())
            && padded.bytes().all(|byte| byte == b'X')
    }

    pub(super) fn request(
        &self,
        kind: RequestKind<'_>,
        scheme: &str,
        server: &str,
        body: Body,
    ) -> Result<Request<Body>> {
        let host = self.host.as_ref().map(Authority::as_str);
        let default_authority = if server.parse::<Ipv6Addr>().is_ok() {
            format!("[{server}]")
        } else {
            server.to_owned()
        };
        let host = host.unwrap_or(&default_authority);
        let query = self
            .query
            .as_ref()
            .map_or(String::new(), |query| format!("?{query}"));
        let suffix = match kind {
            RequestKind::Upload(Some(id)) | RequestKind::Download(id) => id.to_owned(),
            RequestKind::Packet(id, sequence) => format!("{id}/{sequence}"),
            RequestKind::Upload(None) => String::new(),
        };
        let method = if matches!(kind, RequestKind::Download(_)) {
            Method::GET
        } else {
            Method::POST
        };
        let referer = format!(
            "{scheme}://{host}{}?x_padding={}",
            self.path,
            padding(self.padding_bytes).to_str()?
        );
        let uri = format!("{scheme}://{host}{}{suffix}{query}", self.path);
        let mut request = Request::builder().method(method).uri(uri).body(body)?;
        let headers = request.headers_mut();
        *headers = self.headers.clone();
        headers.insert(header::HOST, host.parse()?);
        headers.insert(header::REFERER, referer.parse()?);
        if matches!(kind, RequestKind::Upload(_)) {
            headers
                .entry(header::CONTENT_TYPE)
                .or_insert(HeaderValue::from_static("application/grpc"));
        }
        Ok(request)
    }
}

#[derive(Clone, Copy)]
pub(super) enum RequestKind<'a> {
    Download(&'a str),
    Upload(Option<&'a str>),
    Packet(&'a str, u64),
}

pub(super) fn padding([min, max]: [u16; 2]) -> HeaderValue {
    let mut random = [0; 2];
    let _ = SystemRandom::new().fill(&mut random);
    let length = min + u16::from_ne_bytes(random) % (max - min + 1);
    HeaderValue::from_bytes(&vec![b'X'; length.into()]).expect("valid padding header")
}

pub(super) fn session_id() -> Result<String> {
    let mut random = [0; 16];
    ensure!(
        SystemRandom::new().fill(&mut random).is_ok(),
        "generate XHTTP session ID"
    );
    Ok(uuid::Builder::from_random_bytes(random)
        .into_uuid()
        .to_string())
}
