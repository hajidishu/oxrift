mod cache;
mod download;

use std::{fs::File, path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use proxy_config::GeoSource;
use proxy_core::routing::geodata::{Database, GeoData, Kind, MissingCategory};
use reqwest::{Client, header::HeaderValue};
use tempfile::NamedTempFile;
use tokio_util::sync::CancellationToken;

use self::{cache::Cache, download::Asset};

pub(super) struct Refresh {
    client: Client,
    assets: Vec<Remote>,
}

struct Remote {
    asset: Asset,
    interval: Duration,
    etag: Option<HeaderValue>,
    initial: Option<NamedTempFile>,
    refresh_on_start: bool,
}

pub(super) async fn prepare(
    config: Option<proxy_config::GeoData>,
    base: &Path,
    directory: &Path,
    proxy: Option<reqwest::Proxy>,
) -> Result<(Arc<GeoData>, Option<Refresh>)> {
    let settings = config.unwrap_or_default();
    let data = Arc::new(GeoData::new(&settings));
    let interval = settings
        .refresh_interval
        .as_deref()
        .map_or(
            Ok(Duration::from_secs(86_400)),
            proxy_config::parse_duration,
        )
        .context("geodata.refresh_interval")?;
    let mut refresh = None;
    for (kind, sources) in [(Kind::Site, settings.geosite), (Kind::Ip, settings.geoip)] {
        for (name, source) in sources.entries {
            match source {
                GeoSource::File { file } => {
                    let path = base.join(file);
                    let file = File::open(&path).with_context(|| {
                        format!(
                            "open geodata.{}.{name}.file {}",
                            kind.name(),
                            path.display()
                        )
                    })?;
                    let database = Database::open(file, 0).with_context(|| {
                        format!("geodata.{}.{name}.file {}", kind.name(), path.display())
                    })?;
                    data.install(kind, &name, database, || Ok(()))?;
                }
                GeoSource::Remote {
                    url,
                    sha256,
                    refresh_interval,
                } => {
                    let interval = refresh_interval
                        .as_deref()
                        .map_or(Ok(interval), proxy_config::parse_duration)
                        .with_context(|| {
                            format!("geodata.{}.{name}.refresh_interval", kind.name())
                        })?;
                    if refresh.is_none() {
                        tokio::fs::create_dir_all(directory)
                            .await
                            .context("create Geo cache directory")?;
                        refresh = Some(Refresh {
                            client: super::config_source::http_client(proxy.clone())?,
                            assets: Vec::new(),
                        });
                    }
                    let refresh = refresh.as_mut().expect("remote Geo configuration");
                    let asset = Asset::new(kind, name.clone(), directory, &url, sha256.as_deref())
                        .with_context(|| format!("geodata.{}.{name}", kind.name()))?;
                    let remote = Remote::start(asset, interval, &refresh.client, &data)
                        .await
                        .with_context(|| format!("geodata.{}.{name} download", kind.name()))?;
                    refresh.assets.push(remote);
                }
            }
        }
    }
    Ok((data, refresh))
}

impl Remote {
    async fn start(
        asset: Asset,
        interval: Duration,
        client: &Client,
        data: &GeoData,
    ) -> Result<Self> {
        let (cache, initial) = match cache::open(&asset.path) {
            Ok(Some(cache)) => (cache, None),
            invalid => {
                if let Err(error) = invalid {
                    log::warn!(
                        "geodata.{}.{} cache: {error:#}",
                        asset.kind.name(),
                        asset.source
                    );
                }
                let candidate = asset
                    .download(client, None)
                    .await?
                    .context("missing initial Geo download")?;
                (candidate.cache, Some(candidate.temporary))
            }
        };
        let Cache { database, etag } = cache;
        data.install(asset.kind, &asset.source, database, || Ok(()))?;
        Ok(Self {
            asset,
            interval,
            etag,
            refresh_on_start: initial.is_none(),
            initial,
        })
    }

    async fn update(
        &mut self,
        client: &Client,
        data: &Arc<GeoData>,
        shutdown: &CancellationToken,
    ) -> Result<()> {
        let next = tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            next = self.asset.download(client, self.etag.as_ref()) => next?,
        };
        let Some(next) = next else { return Ok(()) };
        let kind = self.asset.kind;
        let source = self.asset.source.clone();
        let path = self.asset.path.clone();
        let data = Arc::clone(data);
        let Cache { database, etag } = next.cache;
        tokio::task::spawn_blocking(move || {
            data.install(kind, &source, database, || {
                cache::persist(next.temporary, &path)
            })
        })
        .await??;
        self.etag = etag;
        Ok(())
    }
}

impl Refresh {
    pub(super) fn has_cached_assets(&self) -> bool {
        self.assets.iter().any(|remote| remote.refresh_on_start)
    }

    pub(super) async fn fetch_cached(
        &mut self,
        missing: &MissingCategory,
        data: &GeoData,
    ) -> Result<bool> {
        let Some(remote) = self.assets.iter_mut().find(|remote| {
            remote.asset.kind == missing.kind
                && remote.asset.source == missing.source
                && remote.refresh_on_start
        }) else {
            return Ok(false);
        };
        let Some(next) = remote
            .asset
            .download(&self.client, remote.etag.as_ref())
            .await?
        else {
            return Ok(false);
        };
        let Cache { database, etag } = next.cache;
        data.install(missing.kind, &missing.source, database, || Ok(()))?;
        remote.etag = etag;
        remote.initial = Some(next.temporary);
        remote.refresh_on_start = false;
        Ok(true)
    }

    pub(super) fn commit_initial(&mut self) -> Result<()> {
        for remote in &mut self.assets {
            if let Some(temporary) = remote.initial.take() {
                cache::persist(temporary, &remote.asset.path)?;
            }
        }
        Ok(())
    }

    pub(super) async fn run(self, data: Arc<GeoData>, shutdown: CancellationToken) {
        let mut tasks = tokio::task::JoinSet::new();
        for mut remote in self.assets {
            let client = self.client.clone();
            let data = Arc::clone(&data);
            let shutdown = shutdown.clone();
            tasks.spawn(async move {
                let mut immediate = remote.refresh_on_start;
                loop {
                    if !immediate {
                        tokio::select! {
                            _ = shutdown.cancelled() => return,
                            _ = tokio::time::sleep(remote.interval) => {}
                        }
                    }
                    immediate = false;
                    if let Err(error) = remote.update(&client, &data, &shutdown).await {
                        log::warn!(
                            "geodata.{}.{} refresh: {error:#}",
                            remote.asset.kind.name(),
                            remote.asset.source
                        );
                    }
                }
            });
        }
        while let Some(result) = tasks.join_next().await {
            if let Err(error) = result {
                log::warn!("Geo refresh task failed: {error}");
            }
        }
    }
}
