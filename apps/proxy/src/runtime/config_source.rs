use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::Result;
use reqwest::{Client, Url, redirect::Policy};

pub(super) fn cache_directory(
    app: &Path,
    resource: &str,
    source_kind: &str,
    name: &str,
) -> PathBuf {
    let mut key = blake3::Hasher::new();
    key.update(app.file_name().unwrap_or_default().as_encoded_bytes());
    key.update(&[0]);
    key.update(source_kind.as_bytes());
    key.update(&[0]);
    key.update(name.as_bytes());
    app.with_file_name(".oxrift-cache")
        .join(resource)
        .join(key.finalize().to_hex().as_str())
}

pub(super) fn http_client(proxy: Option<reqwest::Proxy>) -> Result<Client> {
    let mut builder = Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(120))
        .redirect(Policy::custom(|attempt| {
            let downgrade = attempt.url().scheme() == "http"
                && attempt.previous().iter().any(|url| url.scheme() == "https");
            if attempt.previous().len() >= 8 || downgrade || !supports_url(attempt.url()) {
                attempt.error("unsupported configuration download redirect")
            } else {
                attempt.follow()
            }
        }));
    if let Some(proxy) = proxy {
        builder = builder.proxy(proxy);
    }
    Ok(builder.build()?)
}

pub(super) fn supports_url(url: &Url) -> bool {
    let local = url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    (url.scheme() == "https" || local && url.scheme() == "http")
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
}
