mod alidns;
mod digitalocean;
mod dnspod;

use super::cloudflare;
use anyhow::{Context, Result, ensure};
use aws_lc_rs::hmac;
use proxy_config::{AcmeDns, SecretValue};
use reqwest::Client;
use serde::Deserialize;
use std::{path::Path, time::Duration};
use tokio::time::{Instant, sleep};
use tokio_util::task::TaskTracker;

const DNS: &str = "https://cloudflare-dns.com/dns-query";

#[derive(Clone, PartialEq, Eq)]
pub(super) enum Credentials {
    Cloudflare(cloudflare::Credentials),
    Other {
        provider: Provider,
        zone: Option<String>,
    },
}

#[derive(Clone, PartialEq, Eq)]
pub(super) enum Provider {
    Ali(Key),
    Tencent(Key),
    DigitalOcean(String),
}
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Key {
    id: String,
    secret: String,
}

impl Credentials {
    pub(super) fn resolve(settings: &AcmeDns, base: &Path) -> Result<Self> {
        let read = |secret: &SecretValue| -> Result<String> {
            let value = secret.read(base)?;
            ensure!(!value.trim().is_empty(), "empty ACME DNS credential");
            Ok(value)
        };
        let key = |id: &SecretValue, secret: &SecretValue| -> Result<Key> {
            let id = read(id)?;
            ensure!(
                id.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
                "invalid DNS access key ID"
            );
            Ok(Key {
                id,
                secret: read(secret)?,
            })
        };
        let (provider, zone) = match settings {
            AcmeDns::Cloudflare {
                api_token,
                zone_api_token,
            } => {
                let token = read(api_token)?;
                let zone_token = zone_api_token
                    .as_ref()
                    .map(read)
                    .transpose()?
                    .unwrap_or_else(|| token.clone());
                return Ok(Self::Cloudflare(cloudflare::Credentials {
                    token,
                    zone_token,
                }));
            }
            AcmeDns::Alidns {
                access_key_id,
                access_key_secret,
                zone,
            } => (Provider::Ali(key(access_key_id, access_key_secret)?), zone),
            AcmeDns::Dnspod {
                secret_id,
                secret_key,
                zone,
            } => (Provider::Tencent(key(secret_id, secret_key)?), zone),
            AcmeDns::DigitalOcean { api_token, zone } => {
                (Provider::DigitalOcean(read(api_token)?), zone)
            }
        };
        Ok(Self::Other {
            provider,
            zone: zone
                .as_ref()
                .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase()),
        })
    }
}

pub(super) struct Lease {
    _cloudflare: Option<cloudflare::DnsLease>,
    cleanup: Option<(Client, Provider, String, String, TaskTracker)>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some((client, provider, zone, id, tasks)) = self.cleanup.take() {
            tasks.spawn(async move {
                let result = match provider {
                    Provider::Ali(key) => alidns::delete(&client, &key, &id).await,
                    Provider::Tencent(key) => dnspod::delete(&client, &key, &zone, &id).await,
                    Provider::DigitalOcean(token) => {
                        digitalocean::delete(&client, &token, &zone, &id).await
                    }
                };
                if let Err(e) = result {
                    log::warn!("remove ACME TXT record: {e:#}")
                }
            });
        }
    }
}

fn mac(key: &[u8], data: &str) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data.as_bytes())
}
fn hex(data: &[u8]) -> String {
    use std::fmt::Write;
    data.iter()
        .fold(String::with_capacity(data.len() * 2), |mut s, b| {
            write!(s, "{b:02x}").unwrap();
            s
        })
}
fn hash(s: &str) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(s.as_bytes()))
}
#[derive(Deserialize)]
struct DnsResponse {
    #[serde(default, rename = "Answer")]
    answers: Vec<DnsAnswer>,
}

#[derive(Deserialize)]
struct DnsAnswer {
    #[serde(default)]
    name: String,
    #[serde(rename = "type")]
    kind: u16,
    data: String,
}

async fn find_zone(client: &Client, domain: &str) -> Result<String> {
    let mut candidate = domain;
    while let Some((_, parent)) = candidate.split_once('.') {
        let response = client
            .get(DNS)
            .header(reqwest::header::ACCEPT, "application/dns-json")
            .query(&[("name", candidate), ("type", "SOA")])
            .send()
            .await?
            .error_for_status()?
            .json::<DnsResponse>()
            .await?;
        if response
            .answers
            .iter()
            .any(|r| r.kind == 6 && r.name.trim_end_matches('.').eq_ignore_ascii_case(candidate))
        {
            return Ok(candidate.to_owned());
        }
        candidate = parent;
    }
    anyhow::bail!("no authoritative DNS zone found, set dns.zone explicitly")
}

pub(super) async fn prepare(
    client: &Client,
    credentials: &Credentials,
    domain: &str,
    value: &str,
    tasks: &TaskTracker,
) -> Result<Lease> {
    let domain = domain.trim_start_matches("*.");
    let name = format!("_acme-challenge.{domain}");
    let lease = match credentials {
        Credentials::Cloudflare(c) => Lease {
            _cloudflare: Some(cloudflare::prepare(client, c, domain, value, tasks).await?),
            cleanup: None,
        },
        Credentials::Other { provider, zone } => {
            let zone = match zone {
                Some(z) => z.clone(),
                None => find_zone(client, domain).await?,
            };
            ensure!(
                zone.contains('.')
                    && !zone.starts_with('.')
                    && domain.split('.').all(|s| !s.is_empty()
                        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')),
                "invalid DNS zone or domain"
            );
            let host = name
                .strip_suffix(&format!(".{zone}"))
                .context("ACME domain outside configured zone")?;
            let id = match provider {
                Provider::Ali(k) => alidns::create(client, k, &zone, host, value).await?,
                Provider::Tencent(k) => dnspod::create(client, k, &zone, host, value).await?,
                Provider::DigitalOcean(t) => {
                    digitalocean::create(client, t, &zone, host, value).await?
                }
            };
            Lease {
                _cloudflare: None,
                cleanup: Some((client.clone(), provider.clone(), zone, id, tasks.clone())),
            }
        }
    };
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        let reply = client
            .get(DNS)
            .header(reqwest::header::ACCEPT, "application/dns-json")
            .query(&[("name", name.as_str()), ("type", "TXT")])
            .send()
            .await;
        if let Ok(reply) = reply
            && let Ok(answer) = reply.json::<DnsResponse>().await
            && answer
                .answers
                .iter()
                .any(|answer| answer.kind == 16 && answer.data.trim_matches('"') == value)
        {
            return Ok(lease);
        }
        ensure!(
            Instant::now() < deadline,
            "ACME TXT record did not propagate within 180 seconds"
        );
        sleep(Duration::from_secs(5)).await;
    }
}
