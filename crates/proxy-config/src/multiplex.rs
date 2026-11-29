use std::time::Duration;

use anyhow::{Result, ensure};
use serde::Deserialize;

use crate::parse_duration;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum MultiplexProtocol {
    #[default]
    H2mux,
    Smux,
    Yamux,
}

impl MultiplexProtocol {
    pub const ALL: &'static [Self] = &[Self::H2mux, Self::Smux, Self::Yamux];
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultiplexOutbound {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub protocol: MultiplexProtocol,
    pub max_connections: Option<usize>,
    pub max_streams_per_connection: Option<usize>,
    pub idle_timeout: Option<String>,
    #[serde(default)]
    pub padding: bool,
}

impl MultiplexOutbound {
    pub fn limits(&self) -> Result<(usize, usize, Duration)> {
        let connections = self.max_connections.unwrap_or(2);
        ensure!(
            (1..=64).contains(&connections),
            "multiplex.max_connections must be between 1 and 64"
        );
        let streams = stream_limit(self.max_streams_per_connection, 8)?;
        let idle = self
            .idle_timeout
            .as_deref()
            .map_or(Ok(Duration::from_secs(30)), parse_duration)?;
        Ok((connections, streams, idle))
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultiplexInbound {
    #[serde(default)]
    pub enabled: bool,
    pub protocols: Option<Vec<MultiplexProtocol>>,
    pub max_streams_per_connection: Option<usize>,
    #[serde(default)]
    pub require_padding: bool,
}

impl MultiplexInbound {
    pub fn protocols(&self) -> &[MultiplexProtocol] {
        self.protocols.as_deref().unwrap_or(MultiplexProtocol::ALL)
    }

    pub fn stream_limit(&self) -> Result<usize> {
        let protocols = self.protocols();
        ensure!(!protocols.is_empty(), "multiplex.protocols is empty");
        for (index, protocol) in protocols.iter().enumerate() {
            ensure!(
                !protocols[..index].contains(protocol),
                "duplicate multiplex protocol"
            );
        }
        stream_limit(self.max_streams_per_connection, 16)
    }
}

fn stream_limit(configured: Option<usize>, default: usize) -> Result<usize> {
    let limit = configured.unwrap_or(default);
    ensure!(
        (1..=128).contains(&limit),
        "multiplex.max_streams_per_connection must be between 1 and 128"
    );
    Ok(limit)
}
