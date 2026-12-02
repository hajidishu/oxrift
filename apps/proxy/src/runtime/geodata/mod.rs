mod cache;
mod download;

use std::{
    fs::File,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use proxy_config::GeoSource;
use proxy_core::routing::geodata::{Database, GeoData, Kind};
use reqwest::{Client, header::HeaderValue};
use tempfile::NamedTempFile;
use tokio_util::sync::CancellationToken;

use self::{cache::Cache, download::Asset};

pub(super) struct Refresh {
    client: Client,
    assets: Vec<Remote>,
    interval: Duration,
}

struct Remote {
    asset: Asset,
    etag: Option<HeaderValue>,
    initial: Option<NamedTempFile>,
    refresh_on_start: bool,
}

pub(super) fn cache_directory(app: &Path, source_kind: &str, name: &str) -> PathBuf {
    let mut key = blake3::Hasher::new();
    key.update(app.file_name().unwrap_or_default().as_encoded_bytes());
    key.update(&[0]);
    key.update(source_kind.as_bytes());
    key.update(&[0]);
    key.update(name.as_bytes());
    app.with_file_name(".oxrift-cache")
        .join("geodata")
        .join(key.finalize().to_hex().as_str())
}

pub(super) async fn prepare(
    config: Option<proxy_config::GeoData>,
    base: &Path,
    directory: &Path,
    proxy: Option<reqwest::Proxy>,
) -> Result<(Arc<GeoData>, Option<Refresh>)> {
    let data = Arc::new(GeoData::default());
    let settings = config.unwrap_or_default();
    let interval = settings
        .refresh_interval
        .as_deref()
        .map_or(
            Ok(Duration::from_secs(86_400)),
            proxy_config::parse_duration,
        )
        .context("geodata.refresh_interval")?;
    let mut refresh = None;
    for (kind, source) in [(Kind::Site, settings.geosite), (Kind::Ip, settings.geoip)] {
        match source {
            Some(GeoSource::File { file }) => {
                let path = base.join(file);
                let file = File::open(&path).with_context(|| {
                    format!("open geodata.{}.file {}", kind.name(), path.display())
                })?;
                let database = Database::open(file, 0)
                    .with_context(|| format!("geodata.{}.file {}", kind.name(), path.display()))?;
                data.install(kind, database, || Ok(()))?;
            }
            Some(GeoSource::Remote { url, sha256 }) => {
                if refresh.is_none() {
                    tokio::fs::create_dir_all(directory)
                        .await
                        .context("create Geo cache directory")?;
                    refresh = Some(Refresh {
                        client: download::client(proxy.clone())?,
                        assets: Vec::new(),
                        interval,
                    });
                }
                let refresh = refresh.as_mut().expect("remote Geo configuration");
                let asset = Asset::new(kind, directory, &url, sha256.as_deref())
                    .with_context(|| format!("geodata.{}", kind.name()))?;
                let remote = Remote::start(asset, &refresh.client, &data)
                    .await
                    .with_context(|| format!("geodata.{} download", kind.name()))?;
                refresh.assets.push(remote);
            }
            None => {}
        }
    }
    Ok((data, refresh))
}

impl Remote {
    async fn start(asset: Asset, client: &Client, data: &GeoData) -> Result<Self> {
        let (cache, initial) = match cache::open(&asset.path) {
            Ok(Some(cache)) => (cache, None),
            invalid => {
                if let Err(error) = invalid {
                    log::warn!("geodata.{} cache: {error:#}", asset.kind.name());
                }
                let candidate = asset
                    .download(client, None)
                    .await?
                    .context("missing initial Geo download")?;
                (candidate.cache, Some(candidate.temporary))
            }
        };
        let Cache { database, etag } = cache;
        data.install(asset.kind, database, || Ok(()))?;
        Ok(Self {
            asset,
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
        let path = self.asset.path.clone();
        let data = Arc::clone(data);
        let Cache { database, etag } = next.cache;
        tokio::task::spawn_blocking(move || {
            data.install(kind, database, || cache::persist(next.temporary, &path))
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

    pub(super) async fn fetch_cached(&mut self, kind: Kind, data: &GeoData) -> Result<bool> {
        let Some(remote) = self
            .assets
            .iter_mut()
            .find(|remote| remote.asset.kind == kind && remote.refresh_on_start)
        else {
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
        data.install(kind, database, || Ok(()))?;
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

    pub(super) async fn run(mut self, data: Arc<GeoData>, shutdown: CancellationToken) {
        let mut first = true;
        loop {
            for remote in &mut self.assets {
                if shutdown.is_cancelled() {
                    return;
                }
                if (!first || remote.refresh_on_start)
                    && let Err(error) = remote.update(&self.client, &data, &shutdown).await
                {
                    log::warn!("geodata.{} refresh: {error:#}", remote.asset.kind.name());
                }
            }
            first = false;
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(self.interval) => {}
            }
        }
    }
}
