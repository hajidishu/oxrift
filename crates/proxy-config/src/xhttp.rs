use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use http::{
    HeaderName, HeaderValue,
    uri::{Authority, PathAndQuery},
};
use serde::Deserialize;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum HttpVersion {
    H1,
    #[default]
    H2,
    H3,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum XhttpMode {
    #[default]
    Auto,
    PacketUp,
    StreamUp,
    StreamOne,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Xhttp {
    pub http_version: HttpVersion,
    #[serde(default)]
    pub mode: XhttpMode,
    #[serde(default = "root_path")]
    pub path: String,
    pub host: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default = "default_padding")]
    pub padding_bytes: [u16; 2],
    #[serde(default = "default_post")]
    pub max_post_bytes: usize,
}

impl Default for Xhttp {
    fn default() -> Self {
        Self {
            http_version: HttpVersion::default(),
            mode: XhttpMode::default(),
            path: root_path(),
            host: None,
            headers: BTreeMap::new(),
            padding_bytes: default_padding(),
            max_post_bytes: default_post(),
        }
    }
}

fn root_path() -> String {
    "/".into()
}

fn default_padding() -> [u16; 2] {
    [100, 1000]
}

fn default_post() -> usize {
    1_000_000
}

impl Xhttp {
    pub fn validate(&self) -> Result<()> {
        let path: PathAndQuery = self.path.parse().context("invalid XHTTP transport.path")?;
        ensure!(
            path.path().starts_with('/') && !self.path.contains('#'),
            "XHTTP transport.path must start with /"
        );
        if let Some(host) = &self.host {
            host.parse::<Authority>()
                .context("invalid XHTTP transport.host")?;
            ensure!(!host.contains('@'), "invalid XHTTP transport.host");
        }
        let [min, max] = self.padding_bytes;
        ensure!(
            min <= max && max <= 4096,
            "invalid XHTTP transport.padding_bytes"
        );
        ensure!(
            (1..=4 * 1024 * 1024).contains(&self.max_post_bytes),
            "invalid XHTTP transport.max_post_bytes"
        );
        for (name, value) in &self.headers {
            let name =
                HeaderName::from_bytes(name.as_bytes()).context("invalid XHTTP header name")?;
            ensure!(
                !matches!(
                    name.as_str(),
                    "host"
                        | "content-length"
                        | "connection"
                        | "upgrade"
                        | "transfer-encoding"
                        | "referer"
                        | "x-padding"
                ),
                "XHTTP manages the {name} header"
            );
            HeaderValue::from_str(value).context("invalid XHTTP header value")?;
        }
        Ok(())
    }
}
