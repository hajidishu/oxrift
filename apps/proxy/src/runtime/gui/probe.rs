use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Empty};
use hyper::{Request, body::Bytes};
use hyper_util::rt::TokioIo;
use proxy_core::{
    Stream,
    protocol::{Destination, address::Host},
    routing::Router,
};
use serde_json::{Value, json};
use std::{sync::Arc, time::Instant};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};

pub(super) async fn http(router: &Router, outbound: &str, url: &str, body: bool) -> Result<Value> {
    let url = reqwest::Url::parse(url)?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.username().is_empty()
            && url.password().is_none(),
        "expected an HTTP(S) URL without credentials"
    );
    let tls = url.scheme() == "https";
    let hostname = url.host_str().context("missing host")?;
    let host = hostname.trim_matches(['[', ']']);
    let target = Destination {
        host: host
            .parse()
            .map_or_else(|_| Host::Domain(host.into()), Host::Ip),
        port: url.port_or_known_default().context("missing port")?,
    };
    let start = Instant::now();
    let mut stream = router.probe_tcp(outbound, &target).await?;
    if tls {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let client = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let socket = TlsConnector::from(Arc::new(client))
            .connect(ServerName::try_from(host.to_owned())?, stream)
            .await?;
        stream = Box::new(socket) as Stream;
    }
    let (mut sender, driver) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    let uri = if let Some(query) = url.query() {
        format!("{}?{query}", url.path())
    } else {
        url.path().to_owned()
    };
    let authority = url
        .port()
        .map_or_else(|| hostname.to_owned(), |p| format!("{hostname}:{p}"));
    let request = Request::get(uri)
        .header("host", authority)
        .header("connection", "close")
        .body(Empty::<Bytes>::new())?;
    let fetch = async {
        let response = sender.send_request(request).await?;
        let mut result =
            json!({"status":response.status().as_u16(),"elapsed_ms":start.elapsed().as_millis()});
        if body {
            let mut data = Vec::new();
            let mut body = response.into_body();
            while let Some(frame) = body.frame().await {
                if let Ok(bytes) = frame?.into_data() {
                    ensure!(
                        data.len() + bytes.len() <= 1024 * 1024,
                        "response exceeds 1 MiB"
                    );
                    data.extend_from_slice(&bytes);
                }
            }
            result["body"] = String::from_utf8(data)?.into();
        }
        Ok::<_, anyhow::Error>(result)
    };
    // Poll the HTTP driver with the request, so timeouts also drop the socket.
    tokio::pin!(fetch);
    tokio::select! {response=&mut fetch=>response,done=driver=>{done?;fetch.await}}
}
