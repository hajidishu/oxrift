use std::path::PathBuf;

use serde::Deserialize;

#[derive(Clone, Debug, Eq, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoData {
    pub geosite: Option<GeoSource>,
    pub geoip: Option<GeoSource>,
    pub refresh_interval: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum GeoSource {
    File { file: PathBuf },
    Remote { url: String, sha256: Option<String> },
}
