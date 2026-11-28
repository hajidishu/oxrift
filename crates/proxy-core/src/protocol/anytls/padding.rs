use std::collections::BTreeMap;

use anyhow::{Context, Result, bail, ensure};
use md5::{Digest, Md5};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::session::{HEADER_SIZE, Kind, append_header};

const DEFAULT: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

pub struct PaddingScheme {
    text: String,
    checksum: String,
    stop: u32,
    steps: BTreeMap<u32, Vec<Step>>,
}

enum Step {
    Range(u16, u16),
    Check,
}

impl Default for PaddingScheme {
    fn default() -> Self {
        Self::parse(DEFAULT).expect("valid default AnyTLS padding scheme")
    }
}

impl PaddingScheme {
    pub fn parse(text: &str) -> Result<Self> {
        ensure!(
            text.len() <= usize::from(u16::MAX),
            "AnyTLS padding scheme is too large"
        );
        let mut stop = None;
        let mut steps = BTreeMap::new();
        for line in text.lines().filter(|line| !line.is_empty()) {
            let (key, value) = line
                .split_once('=')
                .context("invalid AnyTLS padding line")?;
            if key == "stop" {
                ensure!(
                    stop.replace(value.parse::<u32>()?).is_none(),
                    "duplicate AnyTLS padding stop"
                );
                continue;
            }
            let packet = key.parse::<u32>()?;
            let mut plan = Vec::new();
            let mut max_bytes = 0;
            for step in value.split(',') {
                if step == "c" && packet != 0 {
                    plan.push(Step::Check);
                } else if let Some((first, last)) = step.split_once('-') {
                    let first = first.parse::<u16>()?;
                    let last = last.parse::<u16>()?;
                    ensure!(
                        first <= last && (packet == 0 || first > 0),
                        "invalid AnyTLS padding range"
                    );
                    max_bytes += u32::from(last);
                    ensure!(
                        max_bytes <= u32::from(u16::MAX),
                        "AnyTLS packet padding is too large"
                    );
                    plan.push(Step::Range(first, last));
                } else {
                    bail!("invalid AnyTLS padding step");
                }
            }
            ensure!(
                packet != 0 || plan.len() == 1,
                "AnyTLS authentication needs one padding range"
            );
            ensure!(
                steps.insert(packet, plan).is_none(),
                "duplicate AnyTLS padding packet"
            );
        }
        let checksum: [u8; 16] = Md5::digest(text.as_bytes()).into();
        Ok(Self {
            text: text.to_owned(),
            checksum: format!("{:032x}", u128::from_be_bytes(checksum)),
            stop: stop.context("missing AnyTLS padding stop")?,
            steps,
        })
    }

    pub fn checksum(&self) -> &str {
        &self.checksum
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        self.text.as_bytes()
    }

    pub(super) fn authentication_size(&self) -> u16 {
        match self.steps.get(&0).and_then(|plan| plan.first()) {
            Some(Step::Range(first, last)) => sample(*first, *last, &SystemRandom::new()),
            _ => 0,
        }
    }

    pub(super) async fn write(
        &self,
        writer: &mut (impl AsyncWrite + Unpin),
        packet: u32,
        mut payload: &[u8],
    ) -> Result<()> {
        if packet < self.stop
            && let Some(steps) = self.steps.get(&packet)
        {
            let rng = SystemRandom::new();
            let mut padded = Vec::new();
            for step in steps {
                let size = match *step {
                    Step::Check if payload.is_empty() => break,
                    Step::Check => continue,
                    Step::Range(first, last) => usize::from(sample(first, last, &rng)),
                };
                if payload.len() >= size {
                    let (chunk, remaining) = payload.split_at(size);
                    writer.write_all(chunk).await?;
                    writer.flush().await?;
                    payload = remaining;
                } else if size - payload.len() >= HEADER_SIZE {
                    padded.clear();
                    padded.extend_from_slice(payload);
                    let length = size - padded.len() - HEADER_SIZE;
                    append_header(&mut padded, Kind::Waste, 0, length as u16);
                    padded.resize(size, 0);
                    writer.write_all(&padded).await?;
                    writer.flush().await?;
                    payload = &[];
                } else {
                    writer.write_all(payload).await?;
                    writer.flush().await?;
                    payload = &[];
                }
            }
        }
        if !payload.is_empty() {
            writer.write_all(payload).await?;
            writer.flush().await?;
        }
        Ok(())
    }
}

fn sample(first: u16, last: u16, rng: &SystemRandom) -> u16 {
    if first == last {
        return first;
    }
    let mut bytes = [0; 4];
    rng.fill(&mut bytes).expect("system randomness");
    first + (u32::from_be_bytes(bytes) % (u32::from(last - first) + 1)) as u16
}
