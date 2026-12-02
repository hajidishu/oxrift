use std::{
    net::SocketAddr,
    sync::{Arc, RwLock},
};

use anyhow::{Result, ensure};
use hickory_proto::{
    op::{Edns, Message, Query, ResponseCode},
    rr::{RData, RecordType},
};
use tokio::time::timeout;

use super::{
    QUERY_TIMEOUT,
    upstream::{Connectors, Endpoint, domain_name},
};

static ORIGINAL: RwLock<Option<Arc<[SocketAddr]>>> = RwLock::new(None);

pub struct Guard;

impl Guard {
    pub fn set(original: Vec<SocketAddr>) -> Result<Self> {
        ensure!(
            !original.is_empty(),
            "the OS has no usable upstream DNS address"
        );
        let mut guard = ORIGINAL.write().expect("DNS configuration lock poisoned");
        ensure!(guard.is_none(), "system DNS has already been captured");
        *guard = Some(original.into());
        Ok(Self)
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        *ORIGINAL.write().expect("DNS configuration lock poisoned") = None;
    }
}

fn original() -> Option<Arc<[SocketAddr]>> {
    ORIGINAL
        .read()
        .expect("DNS configuration lock poisoned")
        .clone()
}

pub(crate) async fn lookup(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    if host.trim_end_matches('.').eq_ignore_ascii_case("localhost") {
        return Ok(vec![
            SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), port),
            SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), port),
        ]);
    }
    let Some(servers) = original() else {
        return Ok(tokio::net::lookup_host((host, port)).await?.collect());
    };
    Box::pin(lookup_captured(&servers, host, port)).await
}

async fn lookup_captured(servers: &[SocketAddr], host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let lookup = |kind| async move {
        let mut request = basic_query();
        request.queries.push(Query::query(domain_name(host)?, kind));
        let response = exchange_at(servers, request).await?;
        anyhow::ensure!(
            response.metadata.response_code == ResponseCode::NoError,
            "system DNS response {}",
            response.metadata.response_code
        );
        Ok::<_, anyhow::Error>(
            response
                .answers
                .iter()
                .filter_map(|record| match record.data {
                    RData::A(ip) if kind == RecordType::A => {
                        Some(SocketAddr::new(ip.0.into(), port))
                    }
                    RData::AAAA(ip) if kind == RecordType::AAAA => {
                        Some(SocketAddr::new(ip.0.into(), port))
                    }
                    _ => None,
                })
                .collect::<Vec<_>>(),
        )
    };
    let (v4, v6) = tokio::join!(lookup(RecordType::A), lookup(RecordType::AAAA));
    let addresses: Vec<_> = v4
        .as_deref()
        .unwrap_or_default()
        .iter()
        .chain(v6.as_deref().unwrap_or_default())
        .copied()
        .collect();
    if addresses.is_empty() {
        return Err(v4
            .err()
            .or_else(|| v6.err())
            .unwrap_or_else(|| anyhow::anyhow!("no system DNS address for {host}")));
    }
    Ok(addresses)
}

pub(super) fn basic_query() -> Message {
    let mut query = Message::query();
    query.metadata.recursion_desired = true;
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    query.set_edns(edns);
    query
}

pub(super) async fn exchange(request: Message) -> Result<Message> {
    let servers = original().ok_or_else(|| anyhow::anyhow!("TUN system DNS is unavailable"))?;
    exchange_at(&servers, request).await
}

async fn exchange_at(servers: &[SocketAddr], request: Message) -> Result<Message> {
    let mut last = None;
    for &server in servers {
        let endpoint = Endpoint::system(server);
        let connectors = Connectors::default();
        match timeout(
            QUERY_TIMEOUT,
            endpoint.query_at(server, request.clone(), &connectors, None),
        )
        .await
        {
            Ok(Ok((response, _)))
                if matches!(
                    response.metadata.response_code,
                    ResponseCode::NoError | ResponseCode::NXDomain
                ) =>
            {
                return Ok(response);
            }
            Ok(Ok((response, _))) => {
                last = Some(anyhow::anyhow!(
                    "system DNS response {}",
                    response.metadata.response_code
                ))
            }
            Ok(Err(error)) => last = Some(error),
            Err(error) => last = Some(error.into()),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no system DNS found")))
}
