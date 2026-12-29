use crate::routing::{
    geodata::{Category, GeoData, Kind},
    matcher::{IpRange, geo_categories},
};
use anyhow::{Result, ensure};
use hickory_proto::{op::Message, rr::RData};
use std::sync::Arc;

pub(super) struct Filter {
    cidrs: Vec<IpRange>,
    categories: Vec<Arc<Category>>,
    geo: Arc<GeoData>,
}
impl Filter {
    pub fn new(spec: proxy_config::DnsFallbackFilter, geo: &Arc<GeoData>) -> Result<Self> {
        ensure!(
            !spec.ip_cidrs.is_empty() || !spec.geoip.is_empty(),
            "expected ip_cidrs or geoip"
        );
        Ok(Self {
            cidrs: IpRange::list(spec.ip_cidrs)?,
            categories: geo_categories(geo, Kind::Ip, &spec.geoip)?,
            geo: geo.clone(),
        })
    }
    // Reject the complete reply before racing and caching. Never edit signed records.
    pub fn check(&self, reply: &Message) -> Result<()> {
        let geo = self.geo.snapshot();
        for record in reply.answers.iter().chain(&reply.additionals) {
            let ip: std::net::IpAddr = match &record.data {
                RData::A(ip) => ip.0.into(),
                RData::AAAA(ip) => ip.0.into(),
                _ => continue,
            };
            ensure!(
                !self
                    .cidrs
                    .iter()
                    .any(|cidr| cidr.contains(ip) || cidr.contains(ip.to_canonical()))
                    && !self
                        .categories
                        .iter()
                        .any(|key| geo.ip(key, ip.to_canonical())),
                "DNS response blocked by response_filter"
            );
        }
        Ok(())
    }
}
