use std::{
    any::Any,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use quinn::congestion::{BbrConfig, Controller, ControllerFactory};
use quinn_proto::RttEstimator;

#[derive(Default)]
pub(super) struct BrutalFactory {
    pub(super) initial_rate: u64,
}

impl ControllerFactory for BrutalFactory {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(BrutalController {
            bbr: Arc::new(BbrConfig::default()).build(now, mtu),
            rate: Arc::new(AtomicU64::new(self.initial_rate)),
            mtu,
            rtt: Duration::from_millis(100),
            window: u64::from(mtu) * 10,
            last_sample: now,
            acknowledged: 0,
            lost: 0,
            delivery: 1.0,
        })
    }
}

struct BrutalController {
    bbr: Box<dyn Controller>,
    rate: Arc<AtomicU64>,
    mtu: u16,
    rtt: Duration,
    window: u64,
    last_sample: Instant,
    acknowledged: u64,
    lost: u64,
    delivery: f64,
}

impl BrutalController {
    fn rate(&self) -> u64 {
        self.rate.load(Ordering::Relaxed)
    }

    fn update_window(&mut self, now: Instant, rate: u64) {
        if now.duration_since(self.last_sample) >= Duration::from_millis(250) {
            let sampled = self.acknowledged.saturating_add(self.lost);
            if sampled >= 16 * u64::from(self.mtu) {
                self.delivery = (self.acknowledged as f64 / sampled as f64).max(0.5);
                self.acknowledged = 0;
                self.lost = 0;
                self.last_sample = now;
            }
        }
        self.window = self.target_window(rate);
    }

    fn target_window(&self, rate: u64) -> u64 {
        // Keep one bandwidth-delay product in flight. Quinn's pacer schedules bursts within it.
        let bytes = rate as f64 * self.rtt.as_secs_f64() / self.delivery;
        (bytes as u64).clamp(2 * u64::from(self.mtu), u32::MAX.into())
    }
}

impl Controller for BrutalController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last: u64) {
        if self.rate() == 0 {
            self.bbr.on_sent(now, bytes, last);
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        limited: bool,
        rtt: &RttEstimator,
    ) {
        self.rtt = rtt.get();
        let rate = self.rate();
        if rate == 0 {
            self.bbr.on_ack(now, sent, bytes, limited, rtt);
        } else {
            self.acknowledged = self.acknowledged.saturating_add(bytes);
        }
    }

    fn on_end_acks(&mut self, now: Instant, in_flight: u64, limited: bool, largest: Option<u64>) {
        let rate = self.rate();
        if rate == 0 {
            self.bbr.on_end_acks(now, in_flight, limited, largest);
        } else {
            self.update_window(now, rate);
        }
    }

    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        if self.rate() == 0 {
            self.bbr.on_congestion_event(now, sent, persistent, lost);
        } else {
            self.lost = self.lost.saturating_add(lost);
        }
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu;
        self.bbr.on_mtu_update(mtu);
    }

    fn window(&self) -> u64 {
        let rate = self.rate();
        if rate == 0 {
            self.bbr.window()
        } else {
            // Apply the chosen rate before the next ACK.
            self.window.min(self.target_window(rate))
        }
    }

    fn metrics(&self) -> quinn::congestion::ControllerMetrics {
        let rate = self.rate();
        if rate == 0 {
            self.bbr.metrics()
        } else {
            let mut metrics = self.bbr.metrics();
            metrics.congestion_window = self.window();
            metrics.ssthresh = None;
            metrics.pacing_rate = Some((rate as f64 / self.delivery * 8.0) as u64);
            metrics
        }
    }

    fn initial_window(&self) -> u64 {
        self.bbr.initial_window()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            bbr: self.bbr.clone_box(),
            rate: self.rate.clone(),
            mtu: self.mtu,
            rtt: self.rtt,
            window: self.window,
            last_sample: self.last_sample,
            acknowledged: self.acknowledged,
            lost: self.lost,
            delivery: self.delivery,
        })
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

pub fn set_brutal_rate(connection: &quinn::Connection, rate: u64) {
    if let Ok(controller) = connection
        .congestion_state()
        .into_any()
        .downcast::<BrutalController>()
    {
        controller.rate.store(rate, Ordering::Relaxed);
    }
}
