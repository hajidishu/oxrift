use std::{path::Path, sync::Arc};

use anyhow::{Context, Result};
use panel_adapters::RoutingPolicy;
use proxy_core::routing::{Router, geodata::GeoData};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::runtime::geodata;

#[derive(Default)]
pub(super) struct Geodata {
    settings: Option<proxy_config::GeoData>,
    data: Arc<GeoData>,
    task: Option<(CancellationToken, JoinHandle<()>)>,
}

pub(super) struct Candidate {
    settings: Option<proxy_config::GeoData>,
    data: Arc<GeoData>,
    refresh: Option<geodata::Refresh>,
}

impl Geodata {
    pub(super) async fn prepare(
        &self,
        mut policy: Option<RoutingPolicy>,
        cache: &Path,
    ) -> Result<(Arc<Router>, Option<Candidate>)> {
        let settings = policy.as_mut().and_then(|policy| policy.geodata.take());
        let base = Path::new(".");
        let change = if settings == self.settings {
            None
        } else {
            let (data, refresh) = geodata::prepare(settings.clone(), base, cache)
                .await
                .context("assigned Geo data sources")?;
            Some(Candidate { settings, data, refresh })
        };
        let data = Arc::clone(change.as_ref().map_or(&self.data, |candidate| &candidate.data));

        tokio::task::spawn_blocking(move || {
            let router = match policy {
                Some(policy) => Router::with_dns(
                    Some(policy.routing),
                    policy.outbounds,
                    policy.dns,
                    base,
                    &data,
                )
                .context("invalid assigned routing and DNS policy")?,
                None => Router::direct(Default::default()),
            };
            let mut change = change;
            if let Some(refresh) = change.as_mut().and_then(|candidate| candidate.refresh.as_mut()) {
                refresh.commit_initial().context("store assigned Geo data")?;
            }
            Ok((Arc::new(router), change))
        })
        .await?
    }

    pub(super) async fn activate(&mut self, candidate: Candidate, shutdown: &CancellationToken) {
        self.stop().await;
        self.settings = candidate.settings;
        self.data = candidate.data;
        if let Some(refresh) = candidate.refresh {
            let stop = shutdown.child_token();
            let task = tokio::spawn(refresh.run(Arc::clone(&self.data), stop.clone()));
            self.task = Some((stop, task));
        }
    }

    pub(super) fn release_unused(&self) {
        if self.settings.is_some() {
            self.data.release_unused();
        }
    }

    pub(super) async fn stop(&mut self) {
        if let Some((stop, task)) = self.task.take() {
            stop.cancel();
            let _ = task.await;
        }
    }
}
