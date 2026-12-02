use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use proxy_core::routing::geodata::{Kind, MAX_DATABASE_BYTES};
use reqwest::{
    Client, StatusCode, Url,
    header::{self, HeaderValue},
    redirect::Policy,
};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use tokio::io::AsyncWriteExt;

use super::cache::{self, Candidate};

pub(super) struct Asset {
    pub kind: Kind,
    pub path: PathBuf,
    url: Url,
    sha256: Option<[u8; 32]>,
}

impl Asset {
    pub fn new(kind: Kind, directory: &Path, url: &str, sha256: Option<&str>) -> Result<Self> {
        let url = Url::parse(url).context("invalid Geo source URL")?;
        ensure!(
            supported(&url),
            "Geo source requires HTTPS or loopback HTTP"
        );
        let sha256 = sha256.map(parse_sha256).transpose()?;
        let mut key = blake3::Hasher::new();
        key.update(url.as_str().as_bytes());
        if let Some(hash) = sha256 {
            key.update(&[0]);
            key.update(&hash);
        }
        let path = directory.join(format!("{}-{}.cache", kind.name(), key.finalize().to_hex()));
        Ok(Self {
            kind,
            path,
            url,
            sha256,
        })
    }

    pub async fn download(
        &self,
        client: &Client,
        tag: Option<&HeaderValue>,
    ) -> Result<Option<Candidate>> {
        let mut request = client
            .get(self.url.clone())
            .header(header::ACCEPT_ENCODING, "identity");
        if let Some(tag) = tag {
            request = request.header(header::IF_NONE_MATCH, tag);
        }
        let mut response = request.send().await.map_err(reqwest::Error::without_url)?;
        if response.status() == StatusCode::NOT_MODIFIED {
            ensure!(tag.is_some(), "unexpected Geo HTTP 304");
            return Ok(None);
        }
        ensure!(
            response.status() == StatusCode::OK,
            "Geo source HTTP {}",
            response.status()
        );
        ensure!(
            response
                .content_length()
                .is_none_or(|bytes| bytes <= MAX_DATABASE_BYTES),
            "Geo download exceeds size limit"
        );
        let etag = response
            .headers()
            .get(header::ETAG)
            .filter(|tag| tag.len() <= cache::MAX_ETAG && !tag.is_empty())
            .cloned();
        let directory = self
            .path
            .parent()
            .expect("cache path has a parent")
            .to_owned();
        let wire = NamedTempFile::new_in(&directory)?;
        let mut output = tokio::fs::File::from_std(wire.reopen()?);
        let mut received = 0;
        let mut digest = self.sha256.map(|_| Sha256::new());
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)?
        {
            received += chunk.len() as u64;
            ensure!(
                received <= MAX_DATABASE_BYTES,
                "Geo download exceeds size limit"
            );
            if let Some(digest) = &mut digest {
                digest.update(&chunk);
            }
            output.write_all(&chunk).await?;
        }
        output.flush().await?;
        drop(output);
        if let Some((digest, expected)) = digest.zip(self.sha256) {
            ensure!(
                <[u8; 32]>::from(digest.finalize()) == expected,
                "Geo download SHA-256 does not match"
            );
        }
        Ok(Some(
            tokio::task::spawn_blocking(move || cache::prepare(wire, directory, etag)).await??,
        ))
    }
}

pub(super) fn client(proxy: Option<reqwest::Proxy>) -> Result<Client> {
    let mut builder = Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(120))
        .redirect(Policy::custom(|attempt| {
            let downgrade = attempt.url().scheme() == "http"
                && attempt.previous().iter().any(|url| url.scheme() == "https");
            if attempt.previous().len() >= 8 || downgrade || !supported(attempt.url()) {
                attempt.error("unsupported Geo download redirect")
            } else {
                attempt.follow()
            }
        }));
    if let Some(proxy) = proxy {
        builder = builder.proxy(proxy);
    }
    Ok(builder.build()?)
}

fn supported(url: &Url) -> bool {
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

fn parse_sha256(value: &str) -> Result<[u8; 32]> {
    ensure!(
        value.len() == 64 && value.is_ascii(),
        "Geo sha256 must be 64 hexadecimal characters"
    );
    let mut hash = [0; 32];
    for (i, byte) in hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[i * 2..i * 2 + 2], 16).context("invalid Geo sha256")?;
    }
    Ok(hash)
}
