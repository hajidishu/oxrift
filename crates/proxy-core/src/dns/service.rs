use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{
        DNSClass, Name, RData, Record, RecordType,
        rdata::{A, AAAA},
    },
};
use tokio::time::timeout;

use crate::{protocol::address::Host, routing::matcher::normalize_domain};

use super::{FakeIp, QUERY_TIMEOUT, Resolver, system, upstream::Upstream};

pub struct Service {
    resolver: Resolver,
    fake: Option<Arc<FakeIp>>,
}

impl Service {
    pub fn new(resolver: Resolver, fake: Option<Arc<FakeIp>>) -> Self {
        Self { resolver, fake }
    }

    pub async fn answer(&self, bytes: &[u8], udp_limit: Option<usize>) -> Result<Vec<u8>> {
        let request = Message::from_vec(bytes)?;
        ensure!(
            request.metadata.message_type == MessageType::Query
                && request.metadata.op_code == OpCode::Query
                && request.queries.len() == 1
                && request.queries[0].query_class() == DNSClass::IN,
            "unsupported TUN DNS query"
        );
        let mut response = match timeout(QUERY_TIMEOUT, self.response(&request)).await {
            Ok(Ok(response)) => response,
            _ => empty(&request, ResponseCode::ServFail),
        };
        let mut packet = response.to_vec()?;
        if let Some(limit) = udp_limit {
            let requested = usize::from(
                request
                    .edns
                    .as_ref()
                    .map_or(512, |edns| edns.max_payload().max(512)),
            );
            if packet.len() > requested.min(limit) {
                response = empty(&request, response.metadata.response_code);
                response.metadata.truncation = true;
                packet = response.to_vec()?;
            }
        }
        Ok(packet)
    }

    async fn response(&self, client: &Message) -> Result<Message> {
        let question = &client.queries[0];
        let name = question.name();
        let kind = question.query_type();
        let ascii = name.to_ascii();
        let domain = normalize_domain(&ascii);

        if matches!(kind, RecordType::A | RecordType::AAAA)
            && let Some(ips) = self
                .resolver
                .state
                .as_ref()
                .and_then(|state| state.settings.hosts.get(name))
        {
            let mut reply = empty(client, ResponseCode::NoError);
            reply.answers.extend(
                ips.iter()
                    .filter(|ip| ip.is_ipv4() == (kind == RecordType::A))
                    .map(|&ip| address_record(name.clone(), ip, 60)),
            );
            return Ok(reply);
        }

        let dnssec = client
            .edns
            .as_ref()
            .is_some_and(|edns| edns.flags().dnssec_ok);
        let mut query = system::basic_query();
        query.metadata.checking_disabled = client.metadata.checking_disabled;
        if dnssec && let Some(edns) = &mut query.edns {
            edns.set_dnssec_ok(true);
        }
        query.queries.push(question.clone());
        let (mut reply, age) = self.upstream(&domain, query).await?;
        reply.metadata.id = client.metadata.id;
        reply.metadata.recursion_desired = client.metadata.recursion_desired;
        reply.queries.clone_from(&client.queries);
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
        if let Some(fake) = &self.fake
            && !dnssec
            && matches!(kind, RecordType::A | RecordType::AAAA)
            && fake.uses(&domain, kind == RecordType::A)
            && reply.metadata.response_code == ResponseCode::NoError
            && has_address(&reply, name, kind)
        {
            let (address, ttl) = fake.allocate(&domain, kind == RecordType::A)?;
            let mut synthetic = empty(client, ResponseCode::NoError);
            synthetic
                .answers
                .push(address_record(name.clone(), address, ttl));
            return Ok(synthetic);
        }
        Ok(reply)
    }

    async fn upstream(&self, domain: &str, request: Message) -> Result<(Message, u32)> {
        let Some(state) = &self.resolver.state else {
            return Ok((system::exchange(request).await?, 0));
        };
        let settings = &state.settings;
        let id = settings
            .rules
            .iter()
            .find(|(rule, _)| rule.matches(domain))
            .map_or(settings.default, |(_, id)| *id);
        let selected = &settings.upstreams[id];
        let Upstream::Network(endpoint) = &selected.upstream else {
            return Ok((system::exchange(request).await?, 0));
        };
        let via = selected
            .via
            .as_ref()
            .map(|name| {
                self.resolver
                    .proxy
                    .as_ref()
                    .and_then(|outbounds| outbounds.get(name))
                    .map(Arc::as_ref)
                    .with_context(|| format!("DNS outbound {name:?} is unavailable"))
            })
            .transpose()?;
        let addresses = match &endpoint.host {
            Host::Ip(ip) => vec![SocketAddr::new(*ip, endpoint.port)],
            Host::Domain(host) => state.bootstrap(host, endpoint.port).await?,
        };
        let mut last = None;
        for address in addresses {
            match endpoint
                .query_at(address, request.clone(), &settings.connectors, via)
                .await
            {
                Ok(response) => return Ok(response),
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("DNS upstream has no address")))
    }
}

fn empty(request: &Message, code: ResponseCode) -> Message {
    let mut reply = Message::response(request.metadata.id, request.metadata.op_code);
    reply.metadata.recursion_desired = request.metadata.recursion_desired;
    reply.metadata.recursion_available = true;
    reply.metadata.response_code = code;
    reply.queries.clone_from(&request.queries);
    reply
}

fn address_record(name: Name, address: IpAddr, ttl: u32) -> Record {
    let data = match address {
        IpAddr::V4(ip) => RData::A(A(ip)),
        IpAddr::V6(ip) => RData::AAAA(AAAA(ip)),
    };
    Record::from_rdata(name, ttl, data)
}

fn has_address<'a>(reply: &'a Message, mut name: &'a Name, kind: RecordType) -> bool {
    for _ in 0..16 {
        let mut alias = None;
        for record in &reply.answers {
            if record.dns_class != DNSClass::IN || record.name != *name {
                continue;
            }
            match &record.data {
                RData::A(_) if kind == RecordType::A => return true,
                RData::AAAA(_) if kind == RecordType::AAAA => return true,
                RData::CNAME(target) => alias = Some(&target.0),
                _ => {}
            }
        }
        let Some(next) = alias else { break };
        name = next;
    }
    false
}
