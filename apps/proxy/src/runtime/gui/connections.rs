use proxy_core::routing::monitor::{Closed, Entry, Monitor};
use serde_json::{Value, json};

pub(super) fn list(monitor: &Monitor, after: u64, closed: bool) -> Value {
    let entries = if closed {
        monitor
            .history(after)
            .iter()
            .map(|record| describe(&record.entry, Some(record)))
            .collect()
    } else {
        monitor
            .list(after, 256)
            .iter()
            .map(|entry| describe(entry, None))
            .collect()
    };
    Value::Array(entries)
}
fn describe(e: &Entry, closed: Option<&Closed>) -> Value {
    let (up, down) = e.bytes();
    let (up_rate, down_rate) = if closed.is_some() { (0, 0) } else { e.rates() };
    let duration = closed.map_or_else(|| e.since.elapsed().as_millis() as u64, |x| x.duration_ms);
    let process_name = e
        .process
        .as_deref()
        .and_then(|path| path.rsplit(['/', '\\']).next());
    json!({
        "id":e.id,"network":e.network,"source":e.source,"target":e.target,"original":e.original,
        "host":e.host,"port":e.port,"peer":e.peer,"sniffed":e.sniffed,
        "inbound":e.inbound,"inbound_protocol":e.inbound_protocol,
        "outbound":e.outbound,"outbound_path":e.outbound_path,"rule":e.rule,"rule_label":e.rule_label,
        "process":e.process,"process_name":process_name,
        "age_ms":duration,"started_ms":e.started_ms,"closed_ms":closed.map(|_|e.started_ms+duration),
        "closed_id":closed.map(|x|x.sequence),
        "upload":up,"download":down,"upload_bytes_per_second":up_rate,"download_bytes_per_second":down_rate
    })
}
