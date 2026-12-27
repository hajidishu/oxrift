use super::{Shape, Space};
use std::time::Instant;

const MAX_FILL: usize = 730;
pub(super) struct Schedule {
    low: usize,
    high: usize,
    early: u32,
    every: u32,
    small: usize,
    chunk: Space,
    initial: usize,
    first: usize,
    limit: usize,
    step: usize,
    idle: u64,
    write: Space,
    buckets: [usize; 8],
    sequence: [usize; 8],
    first_count: u32,
    percent: usize,
    jitter: usize,
}

impl Schedule {
    pub(super) fn new(profile: Space, chunk: Space, write: Space) -> Self {
        let low = profile.range(7, 0, 24, 160);
        let initial = chunk.range(22, 0, 512, 1460);
        Self {
            low,
            high: (low + profile.range(8, 0, 160, 960)).min(MAX_FILL),
            early: profile.range(9, 0, 2, 8) as u32,
            every: profile.range(10, 0, 2, 11) as u32,
            small: profile.range(11, 0, 96, 768),
            chunk,
            initial,
            first: initial.min(chunk.range(22, 0xf17c, 256, 768)),
            limit: chunk.range(23, 0, 8192, 16383),
            step: chunk.range(24, 0, 1024, 4096).min(2920),
            idle: profile.range(27, 0, 12, 90) as u64,
            write,
            first_count: write.range(29, 0, 4, 8) as u32,
            sequence: std::array::from_fn(|i| write.range(31, i, 360, 1460)),
            buckets: std::array::from_fn(|i| write.range(30, i, 320, 1460)),
            jitter: if write.sample(28, 0, 0) % 3 == 2 {
                write.range(32, 0, 8, 96)
            } else {
                0
            },
            percent: write.range(28, 0x504c, 8, 48),
        }
    }
    fn expand(&self, id: u32, size: usize) -> usize {
        if size >= 1460 {
            return 0;
        }
        let bucket = |label, v| self.buckets[self.write.sample(label, id, v) % 8];
        let target = if id < self.first_count {
            self.sequence[id as usize]
        } else {
            bucket(35, size)
        };
        let mut goal = target + self.write.sample(36, id, 0) % (2 * self.jitter + 1) - self.jitter;
        let shift = (size * self.percent / 100).min(MAX_FILL);
        if self.write.sample(35, id, shift) & 1 == 0 {
            goal += shift;
        } else if goal > shift / 2 {
            goal -= shift / 2;
        }
        while goal < size {
            let next = bucket(37, goal);
            goal = if next > goal { next } else { goal + self.high };
        }
        (goal - size).min(MAX_FILL)
    }
}

impl Shape {
    pub(in crate::protocol::snell) fn payload_limit(
        &self,
        id: u32,
        window: &mut usize,
        last: &mut Option<Instant>,
    ) -> usize {
        let s = &self.sizes;
        if last.is_none_or(|t| t.elapsed().as_secs() > s.idle) {
            *window = s.initial;
        }
        *last = Some(Instant::now());
        let current = *window;
        *window = (current + s.step).min(s.limit);
        let max = match s.chunk.sample(21, 0, 0) % 3 {
            1 => s
                .chunk
                .range(26, s.chunk.sample(38, id, current) % 8, 4096, s.limit),
            2 => {
                let spread = s.chunk.range(25, 0, 16, 192).min(182);
                current + s.chunk.sample(39, id, current) % (spread * 2 + 1) - spread
            }
            _ => current,
        };
        max.clamp(64, if id == 0 { s.first } else { s.limit })
    }

    pub(in crate::protocol::snell) fn padding_len(
        &self,
        id: u32,
        payload: usize,
        prefix: usize,
        first: bool,
    ) -> usize {
        let s = &self.sizes;
        let salt = if first { self.salt_len } else { 0 };
        let mut pad =
            if id < s.early || id.is_multiple_of(s.every) || (1..=s.small).contains(&payload) {
                s.low + self.prefix.sample(34, id, payload) % (s.high - s.low + 1)
            } else {
                0
            };
        let body = if payload == 0 { 0 } else { payload + 16 };
        pad += s.expand(id, salt + prefix + 23 + body + pad);
        if first {
            let min = (body + 39).div_ceil(3).max(192);
            pad = pad.max(
                min.saturating_sub(salt - 16 + prefix)
                    .min(s.high + MAX_FILL),
            );
        }
        pad
    }
}
