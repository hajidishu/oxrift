use super::*;
use proxy_config::GroupKind;

pub(super) fn list(router: &Arc<Router>) -> Value {
    Value::Array(
        router
            .outbound_groups()
            .into_iter()
            .map(|g| {
                let kind = match g.kind {
                    GroupKind::Select => "select",
                    GroupKind::UrlTest => "url-test",
                    GroupKind::Fallback => "fallback",
                    GroupKind::LoadBalance => "load-balance",
                };
                json!({"id":g.id,"name":g.name,"type":kind,"members":g.members,
            "selected":g.selected,"udp_selected":g.udp_selected,"resolved":g.resolved})
            })
            .collect(),
    )
}
pub(super) fn health(router: &Arc<Router>) -> Value {
    Value::Array(router.outbound_groups().into_iter().flat_map(|g|{
        g.health.into_iter().map(move |h|json!({"group":g.id,"member":h.member,"alive":h.alive,"delay_ms":h.delay_ms}))
    }).collect())
}
