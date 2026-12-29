use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, ensure};
use futures_util::stream::{FuturesUnordered, StreamExt};
use hickory_proto::{
    op::{Message, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};

use crate::protocol::address::Host;

use super::{
    BOOTSTRAP_TIMEOUT, ProxyOutbounds, QUERY_TIMEOUT, State,
    cache::{Answer, Group, Key, Query as CacheQuery, Reply, Work},
    combine,
    config::Selection,
    socket_addresses, system,
    upstream::{Endpoint, ProxyDial, Upstream, domain_name},
};

// Bound full DNS responses separately from address-only entries.
const MAX_CACHED_PACKET: usize = 4096;

impl State {
    pub(super) async fn addresses(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        selection: Option<Selection<'_>>,
        work: Work,
        proxies: Option<ProxyOutbounds>,
    ) -> Result<Vec<SocketAddr>> {
        let name = domain_name(host).with_context(|| format!("invalid DNS name {host:?}"))?;
        if let Some(ips) = self.settings.hosts.get(&name) {
            return Ok(socket_addresses(ips.iter().copied(), port));
        }
        let Some(selection) = selection else {
            return system::lookup(host, port).await;
        };
        let system_addresses = if let [id] = selection.primary.as_ref()
            && matches!(self.settings.upstreams[*id].upstream, Upstream::System)
        {
            let addresses = system::lookup(host, port).await?;
            if selection.fallback.is_none() {
                return Ok(addresses);
            }
            Some(addresses)
        } else {
            None
        };
        let (v4, v6) = tokio::join!(
            self.lookup_selected(
                selection,
                name.clone(),
                RecordType::A,
                work,
                proxies.clone(),
                system_addresses.as_deref()
            ),
            self.lookup_selected(
                selection,
                name,
                RecordType::AAAA,
                work,
                proxies,
                system_addresses.as_deref()
            ),
        );
        combine(v4, v6, port).with_context(|| format!("resolve {host:?} with configured DNS"))
    }

    async fn lookup_selected(
        self: &Arc<Self>,
        selection: Selection<'_>,
        name: Name,
        kind: RecordType,
        work: Work,
        proxies: Option<ProxyOutbounds>,
        system_addresses: Option<&[SocketAddr]>,
    ) -> Result<Arc<[IpAddr]>> {
        let Some(fallback) = selection.fallback else {
            return self
                .lookup(selection.primary.clone(), name, kind, work, proxies)
                .await;
        };
        let addresses = match system_addresses {
            Some(addresses) => addresses
                .iter()
                .map(SocketAddr::ip)
                .filter(|ip| ip.is_ipv4() == (kind == RecordType::A))
                .collect(),
            None => {
                self.lookup(
                    selection.primary.clone(),
                    name.clone(),
                    kind,
                    work,
                    proxies.clone(),
                )
                .await?
            }
        };
        if let Some(backup) = fallback.select_if(|matches| addresses.iter().copied().any(matches)) {
            return self
                .lookup(backup.clone(), name, kind, work, proxies)
                .await
                .context("fallback_nameserver");
        }
        Ok(addresses)
    }

    async fn lookup(
        self: &Arc<Self>,
        ids: Arc<[usize]>,
        name: Name,
        kind: RecordType,
        work: Work,
        proxies: Option<ProxyOutbounds>,
    ) -> Result<Arc<[IpAddr]>> {
        let state = self.clone();
        let key = Key {
            group: Group::Configured(ids.clone()),
            name: name.clone(),
            kind,
            query: CacheQuery::Address,
        };
        let reply = self
            .cache
            .lookup(key, work, ids.len(), move || async move {
                let answer = first_answer(
                    ids.iter()
                        .map(|&id| state.lookup_one(id, name.clone(), kind, proxies.as_ref())),
                    QUERY_TIMEOUT,
                    |answer| !answer.addresses.is_empty(),
                )
                .await?;
                Ok((Reply::Addresses(answer.addresses), answer.ttl))
            })
            .await?;
        Ok(address_reply(reply))
    }

    async fn bootstrap(self: &Arc<Self>, name: Name, kind: RecordType) -> Result<Arc<[IpAddr]>> {
        let state = self.clone();
        let key = Key {
            group: Group::Bootstrap,
            name: name.clone(),
            kind,
            query: CacheQuery::Address,
        };
        let reply =
            self.cache
                .lookup(
                    key,
                    Work::Bootstrap,
                    self.settings.bootstrap.len(),
                    move || async move {
                        let answer = first_answer(
                            state.settings.bootstrap.iter().map(|endpoint| {
                                state.lookup_bootstrap(endpoint, name.clone(), kind)
                            }),
                            BOOTSTRAP_TIMEOUT,
                            |answer| !answer.addresses.is_empty(),
                        )
                        .await?;
                        Ok((Reply::Addresses(answer.addresses), answer.ttl))
                    },
                )
                .await?;
        Ok(address_reply(reply))
    }

    async fn lookup_one(
        self: &Arc<Self>,
        id: usize,
        name: Name,
        kind: RecordType,
        proxies: Option<&ProxyOutbounds>,
    ) -> Result<Answer> {
        let nameserver = &self.settings.upstreams[id];
        let Upstream::Network(endpoint) = &nameserver.upstream else {
            let addresses = system::lookup(&name.to_ascii(), 0)
                .await?
                .into_iter()
                .map(|socket| socket.ip())
                .filter(|ip| ip.is_ipv4() == (kind == RecordType::A))
                .collect();
            return Ok(Answer { addresses, ttl: 0 });
        };
        let via = self.proxy_for(id, proxies, endpoint)?;
        let addresses = self.endpoint_addresses(endpoint).await?;
        endpoint
            .lookup(
                &addresses,
                name,
                kind,
                &self.settings.connectors,
                via.as_deref(),
            )
            .await
    }

    async fn lookup_bootstrap(
        &self,
        endpoint: &Endpoint,
        name: Name,
        kind: RecordType,
    ) -> Result<Answer> {
        let Host::Ip(ip) = endpoint.host else {
            unreachable!("bootstrap endpoint has an IP address");
        };
        endpoint
            .lookup(
                &[SocketAddr::new(ip, endpoint.port)],
                name,
                kind,
                &self.settings.connectors,
                None,
            )
            .await
    }

    async fn endpoint_addresses(self: &Arc<Self>, endpoint: &Endpoint) -> Result<Vec<SocketAddr>> {
        let host = match &endpoint.host {
            Host::Ip(ip) => return Ok(vec![SocketAddr::new(*ip, endpoint.port)]),
            Host::Domain(host) => host,
        };
        let name = domain_name(host)?;
        if let Some(ips) = self.settings.hosts.get(&name) {
            return Ok(socket_addresses(ips.iter().copied(), endpoint.port));
        }
        if self.settings.bootstrap.is_empty() {
            return system::lookup(host, endpoint.port).await;
        }
        let (v4, v6) = tokio::join!(
            self.bootstrap(name.clone(), RecordType::A),
            self.bootstrap(name, RecordType::AAAA),
        );
        combine(v4, v6, endpoint.port).with_context(|| format!("bootstrap DNS host {host:?}"))
    }

    fn proxy_for(
        &self,
        id: usize,
        proxies: Option<&ProxyOutbounds>,
        endpoint: &Endpoint,
    ) -> Result<Option<Arc<dyn ProxyDial>>> {
        let Some(name) = &self.settings.upstreams[id].via else {
            return Ok(None);
        };
        let choose =
            proxies.with_context(|| format!("DNS proxy outbound {name:?} is unavailable"))?;
        choose(
            name,
            endpoint.needs_udp(),
            &crate::protocol::Destination {
                host: endpoint.host.clone(),
                port: endpoint.port,
            },
        )
    }

    pub(super) async fn exchange(
        self: &Arc<Self>,
        selection: Selection<'_>,
        request: Message,
        proxies: Option<ProxyOutbounds>,
    ) -> Result<(Message, u32)> {
        let question = &request.queries[0];
        let fallback = selection
            .fallback
            .filter(|_| matches!(question.query_type(), RecordType::A | RecordType::AAAA));
        let Some(fallback) = fallback else {
            return self
                .exchange_group(selection.primary, request, proxies)
                .await;
        };
        let (reply, age) = self
            .exchange_group(selection.primary, request.clone(), proxies.clone())
            .await?;
        if let Some(backup) = fallback.select_if(|matches| {
            answer_matches(&reply, question, |data| match data {
                RData::A(ip) => matches(ip.0.into()),
                RData::AAAA(ip) => matches(ip.0.into()),
                _ => false,
            })
        }) {
            return self
                .exchange_group(backup, request, proxies)
                .await
                .context("fallback_nameserver");
        }
        Ok((reply, age))
    }

    async fn exchange_group(
        self: &Arc<Self>,
        ids: &Arc<[usize]>,
        request: Message,
        proxies: Option<ProxyOutbounds>,
    ) -> Result<(Message, u32)> {
        let question = request.queries[0].clone();
        let key = Key {
            group: Group::Configured(ids.clone()),
            name: question.name().clone(),
            kind: question.query_type(),
            query: CacheQuery::Wire {
                dnssec: request
                    .edns
                    .as_ref()
                    .is_some_and(|edns| edns.flags().dnssec_ok),
                checking_disabled: request.metadata.checking_disabled,
            },
        };
        let state = self.clone();
        let ids = ids.clone();
        let reply = self
            .cache
            .lookup(key, Work::Target, ids.len(), move || async move {
                let (packet, age) = first_answer(
                    ids.iter()
                        .map(|&id| state.exchange_one(id, request.clone(), proxies.as_ref())),
                    QUERY_TIMEOUT,
                    |(reply, _)| has_answer(reply, &question),
                )
                .await?;
                let ttl = wire_ttl(&packet, &question).saturating_sub(age);
                let mut packet = packet;
                age_records(&mut packet, age);
                Ok((Reply::Wire(Arc::new(packet), Instant::now()), ttl))
            })
            .await?;
        let Reply::Wire(packet, received) = reply else {
            unreachable!("wire queries have a separate cache key");
        };
        Ok((
            (*packet).clone(),
            received.elapsed().as_secs().min(u64::from(u32::MAX)) as u32,
        ))
    }

    async fn exchange_one(
        self: &Arc<Self>,
        id: usize,
        request: Message,
        proxies: Option<&ProxyOutbounds>,
    ) -> Result<(Message, u32)> {
        let nameserver = &self.settings.upstreams[id];
        let (reply, age) = match &nameserver.upstream {
            Upstream::System => (system::exchange(request).await?, 0),
            Upstream::Network(endpoint) => {
                let via = self.proxy_for(id, proxies, endpoint)?;
                let addresses = self.endpoint_addresses(endpoint).await?;
                endpoint
                    .query(
                        &addresses,
                        request,
                        &self.settings.connectors,
                        via.as_deref(),
                    )
                    .await?
            }
        };
        ensure!(
            !reply.metadata.truncation,
            "truncated DNS response from {}",
            nameserver.name
        );
        ensure!(
            matches!(
                reply.metadata.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            ),
            "DNS response {} from {}",
            reply.metadata.response_code,
            nameserver.name
        );
        Ok((reply, age))
    }
}

fn address_reply(reply: Reply) -> Arc<[IpAddr]> {
    let Reply::Addresses(addresses) = reply else {
        unreachable!("address queries have a separate cache key");
    };
    addresses
}

async fn first_answer<T>(
    requests: impl IntoIterator<Item = impl Future<Output = Result<T>>>,
    deadline: Duration,
    positive: impl Fn(&T) -> bool,
) -> Result<T> {
    let mut requests: FuturesUnordered<_> = requests.into_iter().collect();
    let timeout = tokio::time::sleep(deadline);
    tokio::pin!(timeout);
    let mut negative = None;
    let mut error = None;
    loop {
        tokio::select! {
            _ = &mut timeout => {
                error = Some(anyhow!("DNS query timed out"));
                break;
            }
            result = requests.next() => match result {
                Some(Ok(answer)) if positive(&answer) => return Ok(answer),
                Some(Ok(answer)) => { negative.get_or_insert(answer); }
                Some(Err(failure)) => error = Some(failure),
                None => break,
            }
        }
    }
    negative.ok_or_else(|| error.unwrap_or_else(|| anyhow!("no DNS upstream available")))
}

pub(super) fn has_answer(reply: &Message, question: &Query) -> bool {
    answer_matches(reply, question, |_| true)
}

fn answer_matches(
    reply: &Message,
    question: &Query,
    mut matches: impl FnMut(&RData) -> bool,
) -> bool {
    if reply.metadata.response_code != ResponseCode::NoError {
        return false;
    }
    let mut name = question.name();
    for _ in 0..16 {
        let mut alias = None;
        for record in &reply.answers {
            if record.dns_class != DNSClass::IN || &record.name != name {
                continue;
            }
            if (record.data.record_type() == question.query_type()
                || question.query_type() == RecordType::ANY)
                && matches(&record.data)
            {
                return true;
            }
            if let RData::CNAME(target) = &record.data {
                alias = Some(&target.0);
            }
        }
        let Some(next) = alias else { break };
        name = next;
    }
    false
}

fn wire_ttl(reply: &Message, question: &Query) -> u32 {
    if reply
        .to_vec()
        .map_or(true, |bytes| bytes.len() > MAX_CACHED_PACKET)
    {
        return 0;
    }
    let negative = if has_answer(reply, question) {
        u32::MAX
    } else {
        reply
            .authorities
            .iter()
            .filter_map(|record| match &record.data {
                RData::SOA(soa) if record.dns_class == DNSClass::IN => {
                    // A CNAME can lead to a name in a different zone.
                    Some(record.ttl.min(soa.minimum))
                }
                _ => None,
            })
            .min()
            .unwrap_or(0)
    };
    reply
        .answers
        .iter()
        .chain(&reply.authorities)
        .chain(&reply.additionals)
        .map(|record| record.ttl)
        .min()
        .unwrap_or(0)
        .min(negative)
}

pub(super) fn age_records(reply: &mut Message, age: u32) {
    if age != 0 {
        for record in reply
            .answers
            .iter_mut()
            .chain(&mut reply.authorities)
            .chain(&mut reply.additionals)
        {
            record.ttl = record.ttl.saturating_sub(age);
        }
    }
}
