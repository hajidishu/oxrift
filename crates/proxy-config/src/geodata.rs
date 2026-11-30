use std::path::PathBuf;

use serde::Deserialize;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoData {
    pub geosite: Option<GeoSource>,
    pub geoip: Option<GeoSource>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoSource {
    pub file: PathBuf,
}
