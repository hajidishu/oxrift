use anyhow::{Result, ensure};
use serde::Deserialize;

use crate::SecretValue;

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MkcpMode {
    #[default]
    Modern,
    Legacy,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MkcpHeader {
    #[default]
    None,
    Srtp,
    Utp,
    #[serde(alias = "wechat-video")]
    WechatVideo,
    Dtls,
    Wireguard,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Mkcp {
    pub mode: MkcpMode,
    pub mtu: usize,
    pub tti_ms: u16,
    pub uplink_mb_per_sec: u32,
    pub downlink_mb_per_sec: u32,
    pub cwnd_multiplier: u8,
    pub max_sending_window_bytes: usize,
    pub seed: Option<SecretValue>,
    pub header: MkcpHeader,
}

impl Default for Mkcp {
    fn default() -> Self {
        Self {
            mode: MkcpMode::Modern,
            mtu: 1350,
            tti_ms: 50,
            uplink_mb_per_sec: 5,
            downlink_mb_per_sec: 20,
            cwnd_multiplier: 1,
            max_sending_window_bytes: 2 * 1024 * 1024,
            seed: None,
            header: MkcpHeader::None,
        }
    }
}

impl Mkcp {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (576..=1460).contains(&self.mtu),
            "mKCP MTU must be 576 to 1460 bytes"
        );
        ensure!(
            (10..=100).contains(&self.tti_ms),
            "mKCP TTI must be 10 to 100 ms"
        );
        ensure!(
            (1..=32).contains(&self.cwnd_multiplier),
            "invalid mKCP congestion window multiplier"
        );
        ensure!(
            (self.mtu..=32 * 1024 * 1024).contains(&self.max_sending_window_bytes),
            "invalid mKCP sending window"
        );
        ensure!(
            self.mode == MkcpMode::Legacy
                || (self.seed.is_none() && self.header == MkcpHeader::None),
            "mKCP seed and header require legacy mode"
        );
        Ok(())
    }
}
