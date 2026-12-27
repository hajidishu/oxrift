use super::{DOMAIN, STEP, Shape, Space, mix};

pub(super) enum Pattern {
    Density(usize, usize),
    Ranges(usize, usize, usize),
    Digits(u8),
    Repeating(Space, usize, usize),
}

impl Pattern {
    pub(super) fn new(p: Space, motif: Space) -> Self {
        match p.sample(6, 0, 0) % 4 {
            0 => Self::Density(p.range(12, 0, 24, 41), p.range(13, 0, 58, 76)),
            1 => Self::Ranges(
                p.range(6, 1, 24, 128),
                p.range(6, 2, 16, 96),
                p.range(6, 3, 16, 96),
            ),
            2 => Self::Digits(p.range(6, 4, 0, 9) as u8),
            _ => Self::Repeating(motif, p.range(6, 5, 1, 8), p.range(6, 6, 7, 23)),
        }
    }
}

impl Space {
    fn bytes(self, label: u64, id: u32, out: &mut [u8]) {
        let base = self.0
            ^ label.wrapping_mul(0xa24baed4963ee407)
            ^ u64::from(id)
                .wrapping_mul(DOMAIN)
                .wrapping_add(0xb57de1f3f82cb33f)
            ^ (out.len() as u64)
                .wrapping_mul(0x165667b19e3779f9)
                .wrapping_add(0x0d4cd3e7b14a36d7);
        for (i, dst) in out.chunks_mut(8).enumerate() {
            let word = mix(base.wrapping_add(STEP.wrapping_mul(i as u64 + 1)));
            dst.copy_from_slice(&word.to_le_bytes()[..dst.len()]);
        }
    }
}

// Four-bit selector in the v6 density generator. Higher weights use the
// complement of the corresponding low-weight pattern.
fn pattern(weight: usize, index: usize) -> u8 {
    match weight {
        1 => 1 << (index & 7),
        2 => {
            let (a, b) = match index {
                0..=6 => (0, index + 1),
                7..=12 => (1, index - 5),
                _ => (2, index - 10),
            };
            (1 << a) | (1 << b)
        }
        3 => match index {
            0..=5 => 3 | (4 << index),
            6..=10 => 5 | (8 << (index - 6)),
            11 => 9 | 16,
            _ => 7 << (index - 11),
        },
        4 => match index {
            0..=4 => 7 | (8 << index),
            5..=8 => 11 | (16 << (index - 5)),
            9..=11 => 13 | (32 << (index - 9)),
            _ => 15 << (index - 11),
        },
        _ => !pattern(8 - weight, index),
    }
}

impl Shape {
    pub(in crate::protocol::snell) fn fill(&self, wire: &mut Vec<u8>, id: u32, len: usize) {
        if len == 0 {
            return;
        }
        let start = wire.len();
        wire.resize(start + len, 0);
        let out = &mut wire[start..];
        self.prefix.bytes(0, id, out);
        match self.padding {
            Pattern::Density(low, high) => {
                let percent = low + self.prefix.sample(1, id, 0) % (high - low + 1);
                let weight = ((percent * 8 + 50) / 100).clamp(1, 7);
                for (i, b) in out.iter_mut().enumerate() {
                    let v = b.wrapping_add(i as u8);
                    let index = usize::from((v ^ *b) & 15);
                    *b = pattern(weight, index).rotate_left(u32::from((v ^ (*b >> 4)) & 7));
                }
            }
            Pattern::Ranges(a, b, c) => {
                for (i, x) in out.iter_mut().enumerate() {
                    let n = usize::from(*x) % (a + b + c);
                    *x = if n < a {
                        32 + x.wrapping_add(i as u8) % 95
                    } else if n < a + b {
                        128 + ((*x ^ i as u8) & 63)
                    } else {
                        192 + (x.wrapping_add((7 * i) as u8) & 63)
                    };
                }
            }
            Pattern::Digits(shift) => {
                for (i, x) in out.iter_mut().enumerate() {
                    let lo = ((*x & 15) + shift + (i & 1) as u8) % 10;
                    *x = lo | (x.wrapping_add((((i & 3) + 3) * 16) as u8) & 240);
                }
            }
            Pattern::Repeating(space, scale, period) => {
                let mut block = [0; 32];
                space.bytes(2, id, &mut block);
                for (i, x) in out.iter_mut().enumerate() {
                    let pos = i % period;
                    if pos < period - 3 {
                        *x = ((scale + 3) * i) as u8 ^ block[i % (4 * scale)];
                    } else if pos < period - 1 {
                        *x = 48 + *x % 10;
                    }
                }
            }
        }
    }
}
