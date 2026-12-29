use anyhow::Result;
use log::{LevelFilter, Log, Metadata, Record};
use proxy_config::LogLevel;

struct Stderr;

impl Log for Stderr {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.target().starts_with("oxrift::") && metadata.level() <= log::max_level()
    }

    fn log(&self, record: &Record<'_>) {
        if self.enabled(record.metadata()) {
            if EVENTS.get().is_some() {
                event(record.level().as_str(), &record.args().to_string());
            } else {
                eprintln!("{} {}", record.level(), record.args());
            }
        }
    }

    fn flush(&self) {}
}

pub fn init(level: LogLevel) -> Result<()> {
    log::set_logger(&Stderr).map_err(|error| anyhow::anyhow!("initialize logging: {error}"))?;
    level_filter(level);
    Ok(())
}
pub(crate) fn level_filter(level: LogLevel) {
    log::set_max_level(match level {
        LogLevel::Error => LevelFilter::Error,
        LogLevel::Warn => LevelFilter::Warn,
        LogLevel::Info => LevelFilter::Info,
        LogLevel::Debug => LevelFilter::Debug,
        LogLevel::Trace => LevelFilter::Trace,
    });
}

use std::{
    collections::VecDeque,
    sync::{Mutex, OnceLock},
};
static EVENTS: OnceLock<Mutex<VecDeque<serde_json::Value>>> = OnceLock::new();
pub fn enable_events() {
    EVENTS.get_or_init(Default::default);
}
pub(crate) fn event(kind: &str, message: &str) {
    if let Some(events) = EVENTS.get() {
        let mut queue = events.lock().expect("event queue");
        if queue.len() >= 256 {
            queue.pop_front();
        }
        let message = &message[..message.floor_char_boundary(2048.min(message.len()))];
        queue.push_back(serde_json::json!({"type":kind,"message":message,"time_ms":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis()}));
    }
}
pub(crate) fn events() -> serde_json::Value {
    let mut queue = EVENTS
        .get_or_init(Default::default)
        .lock()
        .expect("event queue");
    serde_json::Value::Array(queue.drain(..).collect())
}
