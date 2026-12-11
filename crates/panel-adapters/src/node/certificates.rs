use anyhow::{Context, Result};
use serde_json::Value;

use crate::{PemIdentity, TlsIdentity};

pub(super) fn decode(settings: &Value) -> Result<TlsIdentity> {
    let text = |key| {
        settings
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    };
    if let Some(mode @ ("http" | "dns")) = text("cert_mode") {
        return crate::acme::panel_request(
            mode,
            text("server_name"),
            text("provider"),
            settings.get("dns_env").unwrap_or(&Value::Null),
            text("email"),
        );
    }
    if text("cert_mode") == Some("self") {
        let mut server_names = match settings.get("server_names") {
            Some(value) if !value.is_null() => {
                serde_json::from_value(value.clone()).context("invalid managed TLS server_names")?
            }
            _ => Vec::new(),
        };
        if server_names.is_empty()
            && let Some(name) = text("server_name")
        {
            server_names.push(name.to_owned());
        }
        return Ok(TlsIdentity::SelfSigned { server_names });
    }
    let certificate = text("tls_cert").context("managed TLS certificate PEM is missing")?;
    let private_key = text("tls_key").context("managed TLS private key PEM is missing")?;
    Ok(TlsIdentity::Pem(PemIdentity {
        certificate: certificate.to_owned(),
        private_key: private_key.to_owned(),
    }))
}
