use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use http::{
    HeaderName, HeaderValue,
    uri::{Authority, PathAndQuery},
};
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpUpgrade {
    pub path: String,
    pub host: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub fast_open: bool,
    pub websocket_key: bool,
}

impl Default for HttpUpgrade {
    fn default() -> Self {
        Self {
            path: "/".to_owned(),
            host: None,
            headers: BTreeMap::new(),
            fast_open: false,
            websocket_key: false,
        }
    }
}

impl HttpUpgrade {
    pub fn validate(&self) -> Result<()> {
        let path: PathAndQuery = self
            .path
            .parse()
            .context("invalid HTTPUpgrade transport.path")?;
        ensure!(
            path.path().starts_with('/') && path.query().is_none() && !self.path.contains('#'),
            "HTTPUpgrade transport.path must be an absolute path"
        );
        if let Some(host) = &self.host {
            host.parse::<Authority>()
                .context("invalid HTTPUpgrade transport.host")?;
            ensure!(!host.contains('@'), "invalid HTTPUpgrade transport.host");
        }
        for (name, value) in &self.headers {
            let name = HeaderName::from_bytes(name.as_bytes())
                .context("invalid HTTPUpgrade header name")?;
            ensure!(
                !matches!(
                    name.as_str(),
                    "host"
                        | "connection"
                        | "upgrade"
                        | "content-length"
                        | "transfer-encoding"
                        | "sec-websocket-key"
                        | "sec-websocket-version"
                ),
                "HTTPUpgrade manages the {name} header"
            );
            HeaderValue::from_str(value).context("invalid HTTPUpgrade header value")?;
        }
        Ok(())
    }
}
