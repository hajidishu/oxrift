use std::fmt;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use zeroize::Zeroizing;

const SCHEME: &str = "mlkem768x25519plus";
const MAX_KEYS: usize = 16;
const MAX_PADDING: u32 = 65_553;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Appearance {
    Native,
    XorPublicKey,
    Random,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resumption {
    Disabled,
    Client,
    Server { min: u16, max: u16 },
}

#[derive(Clone, Copy, Debug)]
pub struct PaddingRange {
    pub chance: u8,
    pub min: u32,
    pub max: u32,
}

#[derive(Clone)]
pub struct EncryptionProfile {
    pub appearance: Appearance,
    pub resumption: Resumption,
    pub padding: Vec<PaddingRange>,
    pub keys: Vec<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for EncryptionProfile {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("EncryptionProfile")
            .field("appearance", &self.appearance)
            .field("resumption", &self.resumption)
            .field("key_count", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl EncryptionProfile {
    pub fn outbound(value: &str) -> Result<Option<Self>> {
        Self::parse(value, false)
    }

    pub fn inbound(value: &str) -> Result<Option<Self>> {
        Self::parse(value, true)
    }

    fn parse(value: &str, inbound: bool) -> Result<Option<Self>> {
        if value == "none" {
            return Ok(None);
        }
        let mut fields = value.split('.');
        ensure!(
            fields.next() == Some(SCHEME),
            "invalid VLESS encryption scheme"
        );
        let appearance = match fields.next() {
            Some("native") => Appearance::Native,
            Some("xorpub") => Appearance::XorPublicKey,
            Some("random") => Appearance::Random,
            _ => bail!("invalid VLESS encryption appearance"),
        };
        let session = fields
            .next()
            .context("missing VLESS encryption resumption mode")?;
        let resumption = if inbound {
            parse_lifetime(session)?
        } else {
            match session {
                "1rtt" => Resumption::Disabled,
                "0rtt" => Resumption::Client,
                _ => bail!("invalid VLESS encryption resumption mode"),
            }
        };
        let mut padding = Vec::new();
        let mut keys = Vec::new();
        for field in fields {
            if keys.is_empty() && field.len() < 43 && field.contains('-') {
                ensure!(padding.len() < 32, "too many VLESS padding ranges");
                padding.push(parse_padding(field)?);
            } else {
                ensure!(keys.len() < MAX_KEYS, "too many VLESS relay keys");
                let key = Zeroizing::new(
                    URL_SAFE_NO_PAD
                        .decode(field)
                        .map_err(|_| anyhow::anyhow!("invalid VLESS relay key encoding"))?,
                );
                let long = if inbound { 64 } else { 1184 };
                ensure!(
                    matches!(key.len(), 32) || key.len() == long,
                    "invalid VLESS relay key length"
                );
                keys.push(key);
            }
        }
        ensure!(!keys.is_empty(), "missing VLESS relay key");
        if !padding.is_empty() {
            ensure!(
                padding.len() % 2 == 1,
                "VLESS padding must end with a length"
            );
            ensure!(
                padding[0].chance == 100 && padding[0].min >= 35,
                "invalid first VLESS padding range"
            );
            ensure!(
                padding
                    .iter()
                    .step_by(2)
                    .map(|range| range.max)
                    .sum::<u32>()
                    <= MAX_PADDING,
                "VLESS padding is too large"
            );
        }
        Ok(Some(Self {
            appearance,
            resumption,
            padding,
            keys,
        }))
    }
}

fn parse_padding(value: &str) -> Result<PaddingRange> {
    let mut fields = value.split('-');
    let chance: u8 = fields
        .next()
        .context("missing VLESS padding chance")?
        .parse()
        .context("invalid VLESS padding chance")?;
    let min: u32 = fields
        .next()
        .context("missing VLESS padding minimum")?
        .parse()
        .context("invalid VLESS padding minimum")?;
    let max: u32 = fields
        .next()
        .context("missing VLESS padding maximum")?
        .parse()
        .context("invalid VLESS padding maximum")?;
    ensure!(
        fields.next().is_none() && chance <= 100 && min <= max && max <= MAX_PADDING,
        "invalid VLESS padding range"
    );
    Ok(PaddingRange { chance, min, max })
}

fn parse_lifetime(value: &str) -> Result<Resumption> {
    let seconds = value
        .strip_suffix('s')
        .context("VLESS ticket lifetime must use seconds")?;
    let (min, max) = match seconds.split_once('-') {
        Some((min, max)) => (
            min.parse::<u16>()
                .context("invalid minimum VLESS ticket lifetime")?,
            max.parse::<u16>()
                .context("invalid maximum VLESS ticket lifetime")?,
        ),
        None => {
            let max: u16 = seconds.parse().context("invalid VLESS ticket lifetime")?;
            (max / 2, max)
        }
    };
    ensure!(min <= max, "invalid VLESS ticket lifetime range");
    Ok(if max == 0 {
        Resumption::Disabled
    } else {
        Resumption::Server { min, max }
    })
}
