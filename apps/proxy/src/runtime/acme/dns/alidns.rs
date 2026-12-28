use super::{Key, hash, hex, mac};
use anyhow::{Context, Result, ensure};
use reqwest::Client;
use serde_json::Value;
use time::OffsetDateTime;

const HOST: &str = "alidns.aliyuncs.com";

pub(super) async fn create(
    client: &Client,
    key: &Key,
    zone: &str,
    host: &str,
    value: &str,
) -> Result<String> {
    // These values contain only RFC 3986 unreserved ASCII (including base64url).
    let query = format!("DomainName={zone}&RR={host}&Type=TXT&Value={value}");
    request(client, key, "AddDomainRecord", &query).await
}
pub(super) async fn delete(client: &Client, key: &Key, id: &str) -> Result<()> {
    request(client, key, "DeleteDomainRecord", &format!("RecordId={id}")).await?;
    Ok(())
}

async fn request(client: &Client, key: &Key, action: &str, query: &str) -> Result<String> {
    let now = OffsetDateTime::now_utc();
    let date = format!(
        "{}T{:02}:{:02}:{:02}Z",
        now.date(),
        now.hour(),
        now.minute(),
        now.second()
    );
    let nonce = uuid::Uuid::new_v4().to_string();
    let payload = hash("");
    let headers = format!(
        "host:{HOST}\nx-acs-action:{action}\nx-acs-content-sha256:{payload}\nx-acs-date:{date}\nx-acs-signature-nonce:{nonce}\nx-acs-version:2015-01-09\n"
    );
    let signed =
        "host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version";
    let canonical = format!("POST\n/\n{query}\n{headers}\n{signed}\n{payload}");
    let signature = hex(mac(
        key.secret.as_bytes(),
        &format!("ACS3-HMAC-SHA256\n{}", hash(&canonical)),
    )
    .as_ref());
    let auth = format!(
        "ACS3-HMAC-SHA256 Credential={},SignedHeaders={signed},Signature={signature}",
        key.id
    );
    let response = client
        .post(format!("https://{HOST}/?{query}"))
        .header("x-acs-action", action)
        .header("x-acs-content-sha256", payload)
        .header("x-acs-date", date)
        .header("x-acs-signature-nonce", nonce)
        .header("x-acs-version", "2015-01-09")
        .header("Authorization", auth)
        .send()
        .await
        .map_err(reqwest::Error::without_url)?;
    ensure!(
        response.status().is_success(),
        "AliDNS {action}: HTTP {}",
        response.status()
    );
    let reply = response
        .json::<Value>()
        .await
        .map_err(reqwest::Error::without_url)?;
    let id = reply["RecordId"]
        .as_str()
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .context("AliDNS missing RecordId")?;
    Ok(id.to_owned())
}
