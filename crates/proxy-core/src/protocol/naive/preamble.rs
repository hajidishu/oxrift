use std::{io::Read, net::Ipv6Addr, sync::LazyLock, time::Duration};

use anyhow::{Context, Result, ensure};
use flate2::read::GzDecoder;
use http::{HeaderMap, Request, header, response::Parts};
use proxy_config::Security;
use regex::Regex;
use url::Url;

use super::site::HOME_LIMIT;

pub(super) const HOME_TIMEOUT: Duration = Duration::from_millis(400);
pub(super) const ASSET_TIMEOUT: Duration = Duration::from_secs(1);
pub(super) const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
const MAX_RESOURCES: usize = 4;
const MAX_URL_LENGTH: usize = 2048;

static RESOURCE_TAGS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<!--.*?(?:-->|$)|<(link|script|img)\b((?:[^"'<>]|"[^"]*"|'[^']*')*)>"#)
        .expect("valid resource tags")
});
static ATTRIBUTES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)([^\s='"<>/]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>]+)))?"#)
        .expect("valid resource attributes")
});

pub(super) struct Preamble {
    origin: Url,
}

impl Preamble {
    pub fn new(security: &Security, server: &str, port: u16) -> Result<Self> {
        let Security::Tls { server_name, .. } = security else {
            anyhow::bail!("Naive requires TLS");
        };
        let name = server_name.as_deref().unwrap_or(server);
        let host = if name.parse::<Ipv6Addr>().is_ok() {
            format!("[{name}]")
        } else {
            name.to_owned()
        };
        let origin =
            Url::parse(&format!("https://{host}:{port}/")).context("invalid Naive site origin")?;
        ensure!(
            origin.path() == "/"
                && origin.username().is_empty()
                && origin.password().is_none()
                && origin.query().is_none()
                && origin.fragment().is_none(),
            "invalid Naive site origin"
        );
        Ok(Self { origin })
    }

    pub fn homepage(&self) -> Result<Request<()>> {
        Ok(Request::get(self.origin.as_str())
            .header(header::USER_AGENT, USER_AGENT)
            .header(
                header::ACCEPT,
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            )
            .header(header::ACCEPT_ENCODING, "gzip")
            .header(header::ACCEPT_LANGUAGE, "en-US,en;q=0.9")
            .header("upgrade-insecure-requests", "1")
            .header("sec-fetch-site", "none")
            .header("sec-fetch-mode", "navigate")
            .header("sec-fetch-user", "?1")
            .header("sec-fetch-dest", "document")
            .body(())?)
    }

    pub fn resources(&self, parts: Parts, body: Vec<u8>) -> Vec<Request<()>> {
        if !parts.status.is_success() {
            return Vec::new();
        }
        if let Some(media) = parts.headers.get(header::CONTENT_TYPE)
            && !media.to_str().is_ok_and(|value| {
                matches!(
                    value.split(';').next().unwrap_or_default().trim(),
                    "text/html" | "application/xhtml+xml"
                )
            })
        {
            return Vec::new();
        }
        let Some(page) = decode_page(&parts.headers, body) else {
            return Vec::new();
        };
        let mut resources: Vec<Request<()>> = Vec::new();
        for tag in RESOURCE_TAGS.captures_iter(&page) {
            let Some((source, purpose)) =
                tag.get(1).and_then(|kind| resource(kind.as_str(), &tag[2]))
            else {
                continue;
            };
            let source = source.replace("&amp;", "&");
            if source.len() > MAX_URL_LENGTH {
                continue;
            }
            let Ok(mut url) = self.origin.join(&source) else {
                continue;
            };
            if url.origin() != self.origin.origin()
                || !url.username().is_empty()
                || url.password().is_some()
            {
                continue;
            }
            url.set_fragment(None);
            if url == self.origin
                || resources
                    .iter()
                    .any(|request| request.uri() == url.as_str())
            {
                continue;
            }
            if let Ok(request) = Request::get(url.as_str())
                .header(header::USER_AGENT, USER_AGENT)
                .header(header::ACCEPT, purpose.accept())
                .header(header::ACCEPT_ENCODING, "gzip")
                .header(header::ACCEPT_LANGUAGE, "en-US,en;q=0.9")
                .header(header::REFERER, self.origin.as_str())
                .header("sec-fetch-site", "same-origin")
                .header("sec-fetch-mode", "no-cors")
                .header("sec-fetch-dest", purpose.as_str())
                .body(())
            {
                resources.push(request);
                if resources.len() == MAX_RESOURCES {
                    break;
                }
            }
        }
        resources
    }
}

fn decode_page(headers: &HeaderMap, body: Vec<u8>) -> Option<String> {
    let encoding = headers
        .get(header::CONTENT_ENCODING)
        .map_or(b"identity".as_slice(), |value| value.as_bytes());
    if encoding.eq_ignore_ascii_case(b"identity") {
        return String::from_utf8(body).ok();
    }
    if encoding.eq_ignore_ascii_case(b"gzip") {
        let mut page = String::new();
        GzDecoder::new(body.as_slice())
            .take(HOME_LIMIT as u64 + 1)
            .read_to_string(&mut page)
            .ok()?;
        return (page.len() <= HOME_LIMIT).then_some(page);
    }
    None
}

fn resource<'a>(kind: &str, source: &'a str) -> Option<(&'a str, Purpose)> {
    let (mut href, mut src, mut rel) = (None, None, None);
    for field in ATTRIBUTES.captures_iter(source) {
        let key = field.get(1)?.as_str();
        let Some(value) = field
            .get(2)
            .or_else(|| field.get(3))
            .or_else(|| field.get(4))
        else {
            continue;
        };
        if key.eq_ignore_ascii_case("href") {
            href = Some(value.as_str());
        } else if key.eq_ignore_ascii_case("src") {
            src = Some(value.as_str());
        } else if key.eq_ignore_ascii_case("rel") {
            rel = Some(value.as_str());
        }
    }
    match kind.to_ascii_lowercase().as_str() {
        "script" => Some((src?, Purpose::Script)),
        "img" => Some((src?, Purpose::Image)),
        "link"
            if rel?
                .split_ascii_whitespace()
                .any(|value| value.eq_ignore_ascii_case("stylesheet")) =>
        {
            Some((href?, Purpose::Style))
        }
        "link"
            if rel?
                .split_ascii_whitespace()
                .any(|value| value.eq_ignore_ascii_case("icon")) =>
        {
            Some((href?, Purpose::Image))
        }
        _ => None,
    }
}

enum Purpose {
    Style,
    Script,
    Image,
}

impl Purpose {
    fn accept(&self) -> &'static str {
        match self {
            Self::Style => "text/css,*/*;q=0.1",
            Self::Script => "*/*",
            Self::Image => "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
        }
    }

    fn as_str(&self) -> &'static str {
        match self {
            Self::Style => "style",
            Self::Script => "script",
            Self::Image => "image",
        }
    }
}
