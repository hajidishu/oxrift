use std::{fs::File, path::Path, sync::Arc};

use anyhow::{Context, Result};
use proxy_core::routing::geodata::{Database, GeoData, Kind};

pub(super) fn prepare(config: Option<proxy_config::GeoData>, base: &Path) -> Result<Arc<GeoData>> {
    let data = Arc::new(GeoData::default());
    let settings = config.unwrap_or_default();
    for (kind, source) in [(Kind::Site, settings.geosite), (Kind::Ip, settings.geoip)] {
        if let Some(source) = source {
            let path = base.join(source.file);
            let file = File::open(&path).with_context(|| format!("open {}", path.display()))?;
            let database = Database::open(file, 0)
                .with_context(|| format!("geodata.{}.file {}", kind.name(), path.display()))?;
            data.install(kind, database, || Ok(()))?;
        }
    }
    Ok(data)
}
