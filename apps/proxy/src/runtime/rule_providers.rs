use std::{
    collections::BTreeMap,
    fs::File,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use proxy_config::{RuleProvider, RuleProviderFormat};
use proxy_core::routing::rule_sets::{DomainRuleSet, MAX_RULE_FILE_BYTES, RuleSets};
use reqwest::{
    Client, StatusCode, Url,
    header::{self, HeaderValue},
};
use tempfile::NamedTempFile;
use tokio_util::sync::CancellationToken;

use super::config_source;

pub(super) async fn prepare(
    configs: BTreeMap<String, RuleProvider>,
    base: &Path,
    directory: &Path,
    proxy: Option<reqwest::Proxy>,
) -> Result<(Arc<RuleSets>, Vec<Remote>)> {
    let sets = Arc::new(RuleSets::default());
    let mut remotes = Vec::new();
    let mut client = None;
    for (name, config) in configs {
        ensure!(
            !name.is_empty() && name.trim() == name,
            "invalid rule provider name"
        );
        match config {
            RuleProvider::Local { file, format } => {
                let rules = read(base.join(file), format)
                    .await
                    .with_context(|| format!("rule_providers.{name}.file"))?
                    .context("rule file does not exist")?;
                sets.install(&name, rules);
            }
            RuleProvider::Remote {
                url,
                format,
                refresh_interval,
            } => {
                if client.is_none() {
                    tokio::fs::create_dir_all(directory).await?;
                    client = Some(config_source::http_client(proxy.clone())?);
                }
                remotes.push(
                    Remote::start(
                        name.clone(),
                        format,
                        directory,
                        &url,
                        refresh_interval.as_deref(),
                        client.as_ref().expect("remote rule HTTP client").clone(),
                        &sets,
                    )
                    .await
                    .with_context(|| format!("rule_providers.{name}"))?,
                );
            }
        }
    }
    Ok((sets, remotes))
}

pub(super) struct Remote {
    name: String,
    format: RuleProviderFormat,
    cache: PathBuf,
    client: Client,
    url: Url,
    interval: Duration,
    etag: Option<HeaderValue>,
    from_cache: bool,
}

impl Remote {
    async fn start(
        name: String,
        format: RuleProviderFormat,
        directory: &Path,
        url: &str,
        interval: Option<&str>,
        client: Client,
        sets: &RuleSets,
    ) -> Result<Self> {
        let url = Url::parse(url).context("invalid rule provider URL")?;
        ensure!(
            config_source::supports_url(&url),
            "rule provider requires HTTPS or loopback HTTP"
        );
        let interval = interval
            .map(proxy_config::parse_duration)
            .transpose()?
            .unwrap_or(Duration::from_secs(3600));
        ensure!(
            interval >= Duration::from_secs(1),
            "refresh_interval must be at least 1s"
        );
        let mut key = blake3::Hasher::new();
        key.update(name.as_bytes());
        key.update(&[0]);
        key.update(url.as_str().as_bytes());
        let ext = match format {
            RuleProviderFormat::NativeYaml => "yaml",
            RuleProviderFormat::Mrs => "mrs",
            RuleProviderFormat::Srs => "srs",
        };
        let cache = directory.join(format!("{}.{ext}", key.finalize().to_hex()));
        let mut remote = Self {
            name,
            format,
            cache,
            client,
            url,
            interval,
            etag: None,
            from_cache: false,
        };
        match read(remote.cache.clone(), format).await {
            Ok(Some(rules)) => {
                sets.install(&remote.name, rules);
                remote.from_cache = true;
            }
            result => {
                if let Err(error) = result {
                    log::warn!("rule_providers.{} cache: {error:#}", remote.name);
                }
                remote.refresh(sets).await?;
            }
        }
        Ok(remote)
    }

    pub(super) async fn run(mut self, sets: Arc<RuleSets>, shutdown: CancellationToken) {
        let now = tokio::time::Instant::now();
        let start = if self.from_cache {
            now
        } else {
            now + self.interval
        };
        let mut ticks = tokio::time::interval_at(start, self.interval);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = ticks.tick() => {}
            }
            let result = tokio::select! {
                _ = shutdown.cancelled() => break,
                result = self.refresh(&sets) => result,
            };
            if let Err(error) = result {
                log::warn!("rule_providers.{} refresh: {error:#}", self.name);
            }
        }
    }

    async fn refresh(&mut self, sets: &RuleSets) -> Result<()> {
        let mut request = self
            .client
            .get(self.url.clone())
            .header(header::ACCEPT_ENCODING, "identity");
        if let Some(tag) = &self.etag {
            request = request.header(header::IF_NONE_MATCH, tag);
        }
        let mut reply = request.send().await.map_err(reqwest::Error::without_url)?;
        if reply.status() == StatusCode::NOT_MODIFIED {
            ensure!(self.etag.is_some(), "unexpected HTTP 304");
            return Ok(());
        }
        ensure!(
            reply.status() == StatusCode::OK,
            "rule provider HTTP {}",
            reply.status()
        );
        ensure!(
            reply
                .content_length()
                .is_none_or(|len| len <= MAX_RULE_FILE_BYTES as u64),
            "rule download exceeds size limit"
        );
        let tag = reply
            .headers()
            .get(header::ETAG)
            .filter(|tag| !tag.is_empty() && tag.len() <= 4096)
            .cloned();
        let mut bytes = Vec::new();
        while let Some(chunk) = reply.chunk().await.map_err(reqwest::Error::without_url)? {
            ensure!(
                bytes.len() + chunk.len() <= MAX_RULE_FILE_BYTES,
                "rule download exceeds size limit"
            );
            bytes.extend_from_slice(&chunk);
        }
        let cache = self.cache.clone();
        let format = self.format;
        let rules = tokio::task::spawn_blocking(move || {
            let rules = DomainRuleSet::parse(&bytes, format)?;
            let parent = cache.parent().expect("rule cache has a directory");
            let mut candidate = NamedTempFile::new_in(parent)?;
            candidate.write_all(&bytes)?;
            candidate.as_file().sync_all()?;
            candidate.persist(cache).map_err(|error| error.error)?;
            Ok::<_, anyhow::Error>(rules)
        })
        .await??;
        sets.install(&self.name, rules);
        self.etag = tag;
        Ok(())
    }
}

async fn read(path: PathBuf, format: RuleProviderFormat) -> Result<Option<DomainRuleSet>> {
    tokio::task::spawn_blocking(move || {
        let file = match File::open(&path) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            result => result.with_context(|| format!("open {}", path.display()))?,
        };
        let mut bytes = Vec::new();
        file.take(MAX_RULE_FILE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        DomainRuleSet::parse(&bytes, format)
            .map(Some)
            .with_context(|| format!("parse {}", path.display()))
    })
    .await?
}
