use anyhow::{Context, Result, ensure};
use reqwest::Client;
use serde_json::{Value, json};

const API: &str = "https://api.digitalocean.com/v2/domains";

pub(super) async fn create(
    client: &Client,
    token: &str,
    zone: &str,
    host: &str,
    value: &str,
) -> Result<String> {
    let reply = client
        .post(format!("{API}/{zone}/records"))
        .bearer_auth(token)
        .json(&json!({"type":"TXT","name":host,"data":value,"ttl":60}))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    Ok(reply["domain_record"]["id"]
        .as_u64()
        .context("DigitalOcean missing record ID")?
        .to_string())
}
pub(super) async fn delete(client: &Client, token: &str, zone: &str, id: &str) -> Result<()> {
    let reply = client
        .delete(format!("{API}/{zone}/records/{id}"))
        .bearer_auth(token)
        .send()
        .await?;
    ensure!(
        reply.status() == reqwest::StatusCode::NO_CONTENT,
        "DigitalOcean delete: HTTP {}",
        reply.status()
    );
    Ok(())
}
