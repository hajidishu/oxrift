use serde::Deserialize;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(try_from = "u8")]
pub enum UotVersion {
    V1,
    #[default]
    V2,
}

impl TryFrom<u8> for UotVersion {
    type Error = &'static str;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            _ => Err("udp_over_tcp.version must be 1 or 2"),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(untagged)]
pub enum UdpOverTcp {
    Enabled(bool),
    Options(UdpOverTcpOptions),
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UdpOverTcpOptions {
    #[serde(default)]
    pub version: UotVersion,
}

impl UdpOverTcp {
    pub fn version(self) -> Option<UotVersion> {
        match self {
            Self::Enabled(false) => None,
            Self::Enabled(true) => Some(UotVersion::V2),
            Self::Options(options) => Some(options.version),
        }
    }
}
