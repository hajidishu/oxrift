use super::{Key, hash, hex, mac};
use anyhow::{Context, Result, ensure};
use reqwest::Client;
use serde_json::{Value, json};
use time::OffsetDateTime;

const HOST: &str = "dnspod.tencentcloudapi.com";
const MIME: &str = "application/json; charset=utf-8";

pub(super) async fn create(
    client: &Client,
    key: &Key,
    zone: &str,
    host: &str,
    value: &str,
) -> Result<String> {
    let data = json!({"Domain":zone,"SubDomain":host,"RecordType":"TXT","RecordLine":"默认","Value":value});
    let reply = request(client, key, "CreateRecord", data).await?;
    Ok(reply["RecordId"]
        .as_u64()
        .context("DNSPod missing RecordId")?
        .to_string())
}

pub(super) async fn delete(client: &Client, key: &Key, zone: &str, id: &str) -> Result<()> {
    request(
        client,
        key,
        "DeleteRecord",
        json!({"Domain":zone,"RecordId":id.parse::<u64>()?}),
    )
    .await?;
    Ok(())
}

async fn request(client: &Client, key: &Key, action: &str, data: Value) -> Result<Value> {
    let now = OffsetDateTime::now_utc();
    let date = now.date().to_string();
    let timestamp = now.unix_timestamp();
    let body = data.to_string();
    let scope = format!("{date}/dnspod/tc3_request");
    let canonical = format!(
        "POST\n/\n\ncontent-type:{MIME}\nhost:{HOST}\n\ncontent-type;host\n{}",
        hash(&body)
    );
    let string = format!(
        "TC3-HMAC-SHA256\n{timestamp}\n{scope}\n{}",
        hash(&canonical)
    );
    let day = mac(format!("TC3{}", key.secret).as_bytes(), &date);
    let service = mac(day.as_ref(), "dnspod");
    let signing = mac(service.as_ref(), "tc3_request");
    let signature = hex(mac(signing.as_ref(), &string).as_ref());
    let auth = format!(
        "TC3-HMAC-SHA256 Credential={}/{scope}, SignedHeaders=content-type;host, Signature={signature}",
        key.id
    );
    let response = client
        .post(format!("https://{HOST}/"))
        .header("Content-Type", MIME)
        .header("X-TC-Action", action)
        .header("X-TC-Timestamp", timestamp.to_string())
        .header("X-TC-Version", "2021-03-23")
        .header("Authorization", auth)
        .body(body)
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let reply = &response["Response"];
    ensure!(
        reply["Error"].is_null() && reply["RequestId"].is_string(),
        "DNSPod rejected {action}"
    );
    Ok(reply.clone())
}
