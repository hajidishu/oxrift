//! Preview the same decision as a live flow without opening a connection to the target.
use super::*;
use crate::protocol::address::Host;
use proxy_config::{PortSpec, Selector, SniffProtocol};

pub struct Preview {
    pub inbound: String,
    pub source: SocketAddr,
    pub host: String,
    pub port: u16,
    pub network: String,
    pub sniffed: Option<String>,
    pub protocol: Option<SniffProtocol>,
}
#[derive(Default)]
pub struct Trace {
    pub target: String,
    pub rule: Option<usize>,
    pub label: String,
    pub outbound_path: Vec<String>,
    pub action: &'static str,
    pub matched_addresses: Vec<SocketAddr>,
    pub lookups: Vec<Lookup>,
    pub checked: usize,
    pub steps: Vec<(usize, String, &'static str)>,
}
pub struct Lookup {
    pub rule: usize,
    pub nameservers: Vec<String>,
    pub addresses: Vec<SocketAddr>,
    pub error: Option<String>,
}
impl Router {
    pub async fn preview(&self, input: Preview) -> Result<Trace> {
        ensure!(
            matches!(input.network.as_str(), "tcp" | "udp"),
            "expected tcp or udp"
        );
        ensure!(
            input.port != 0
                && !input.host.is_empty()
                && input.host.len() <= 255
                && !input.host.contains(char::is_whitespace),
            "invalid route target"
        );
        let host = match input.host.parse() {
            Ok(ip) => Host::Ip(ip),
            Err(_) => {
                ensure!(!input.host.contains([':', '/']), "expected bare host");
                Host::Domain(input.host)
            }
        };
        let original = Destination {
            host,
            port: input.port,
        };
        ensure!(
            input.sniffed.is_none() || input.protocol.is_some(),
            "sniffed requires protocol"
        );
        let sniffed = input.protocol.map(|protocol| Sniffed {
            protocol,
            domain: input.sniffed,
            outer_name: false,
        });
        let destination = self.sniffed_destination(&original, sniffed.as_ref());
        let target = RouteTarget {
            original: &original,
            destination: &destination,
            sniffed: sniffed.as_ref(),
            ipv4: None,
        };
        let mut trace = Trace::default();
        let choice = self
            .selection(
                &input.inbound,
                input.source,
                &input.network,
                target,
                Some(&mut trace),
            )
            .await?;
        trace.target = destination.to_string();
        trace.rule = choice.rule;
        trace.label = self.rule_label(choice.rule);
        trace.matched_addresses = choice.addresses;
        trace.outbound_path = choice.path.iter().map(ToString::to_string).collect();
        trace.outbound_path.push(
            choice
                .name
                .map_or_else(|| "direct".into(), ToString::to_string),
        );
        trace.action = match choice.outbound.map(|o| &o.protocol) {
            None | Some(RouteOutbound::Direct) => "direct",
            Some(RouteOutbound::Reject) => "reject",
            _ => "proxy",
        };
        Ok(trace)
    }
    pub(super) fn rule_label(&self, index: Option<usize>) -> String {
        match (&self.routes, index) {
            (Some(routes), Some(i)) => routes.label(i),
            _ => "Match".into(),
        }
    }
}

// Keep the original selector vocabulary when regexes and prefixes are compiled.
pub(super) fn describe(s: &Selector) -> String {
    let mut parts = Vec::new();
    let mut field = |key: &str, values: &[String]| {
        if !values.is_empty() {
            parts.push(format!(
                "{key}({}{})",
                values[..values.len().min(4)].join(", "),
                if values.len() > 4 { ", …" } else { "" }
            ));
        }
    };
    field("Domain", &s.domains);
    field("DomainSuffix", &s.domain_suffixes);
    field("DomainKeyword", &s.domain_keywords);
    field("DomainWildcard", &s.domain_wildcards);
    field("DomainRegex", &s.domain_regexes);
    field("IPCIDR", &s.ip_cidrs);
    field("SourceIPCIDR", &s.source_ip_cidrs);
    field("GeoIP", &s.geoip);
    field("SourceGeoIP", &s.source_geoip);
    field("GeoSite", &s.geosite);
    field("RuleSet", &s.rule_set);
    field("Inbound", &s.inbounds);
    field("ProcessName", &s.process_names);
    field("ProcessPath", &s.process_paths);
    field("ProcessNameRegex", &s.process_name_regexes);
    field("ProcessPathRegex", &s.process_path_regexes);
    field("PackageName", &s.package_names);
    field("Interface", &s.interfaces);
    field("NetworkType", &s.network_types);
    field("SSID", &s.wifi_ssids);
    field("User", &s.users);
    field("Network", s.network.as_slice());
    let ports = |ps: &[PortSpec]| {
        ps.iter()
            .take(5)
            .map(|p| match p {
                PortSpec::Port(n) => n.to_string(),
                PortSpec::Range(r) => r.clone(),
            })
            .collect::<Vec<_>>()
    };
    field("DstPort", &ports(&s.destination_ports));
    field("SrcPort", &ports(&s.source_ports));
    for (key, values) in [
        ("UID", &s.uids),
        ("ASN", &s.asn),
        ("SourceASN", &s.source_asn),
    ] {
        field(
            key,
            &values
                .iter()
                .take(5)
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
        );
    }
    field(
        "UserID",
        &s.user_ids
            .iter()
            .take(5)
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
    );
    if let Some(v) = s.ip_version {
        parts.push(format!("IPv{v}"));
    }
    if s.domain_source != proxy_config::DomainSource::Auto {
        parts.push(format!("Source({:?})", s.domain_source));
    }
    if !s.sniffed_protocols.is_empty() {
        parts.push(format!("Protocol({:?})", s.sniffed_protocols));
    }
    for (key, children) in [("AND", &s.and), ("OR", &s.or)] {
        if let Some(children) = children {
            parts.push(format!(
                "{key}({})",
                children.iter().map(describe).collect::<Vec<_>>().join(", ")
            ));
        }
    }
    if let Some(child) = &s.not {
        parts.push(format!("NOT({})", describe(child)));
    }
    let mut label = parts.join(" & ");
    if label.is_empty() {
        return "Match".into();
    }
    if label.len() > 512 {
        label.truncate(label.floor_char_boundary(512));
        label.push('…');
    }
    label
}
