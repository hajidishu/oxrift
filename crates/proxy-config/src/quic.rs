use anyhow::{Result, ensure};
use serde::Deserialize;

use crate::SecretValue;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Congestion {
    #[default]
    Bbr,
    Cubic,
    NewReno,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum UdpRelayMode {
    #[default]
    Native,
    Quic,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bandwidth {
    #[serde(default)]
    pub up_mbps: f64,
    #[serde(default)]
    pub down_mbps: f64,
}

impl Bandwidth {
    pub fn bytes_per_second(self) -> Result<[u64; 2]> {
        let convert = |mbps: f64| {
            let rate = mbps * 125_000.0;
            ensure!(
                rate.is_finite()
                    && (0.0..=u32::MAX as f64 * 125_000.0).contains(&rate)
                    && (rate == 0.0 || rate >= 1.0),
                "bandwidth must be zero or between 8 bit/s and 4294967295 Mbps"
            );
            Ok(rate.round() as u64)
        };
        Ok([convert(self.up_mbps)?, convert(self.down_mbps)?])
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2Inbound {
    #[serde(default)]
    pub bandwidth: Bandwidth,
    #[serde(default)]
    pub ignore_client_bandwidth: bool,
    pub obfs: Option<Hysteria2Obfs>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2Outbound {
    #[serde(default)]
    pub bandwidth: Bandwidth,
    pub obfs: Option<Hysteria2Obfs>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Hysteria2Obfs {
    Salamander { password: SecretValue },
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TuicInbound {
    #[serde(default)]
    pub congestion_control: Congestion,
    #[serde(default)]
    pub zero_rtt_handshake: bool,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TuicOutbound {
    #[serde(default)]
    pub congestion_control: Congestion,
    #[serde(default)]
    pub udp_relay_mode: UdpRelayMode,
}
