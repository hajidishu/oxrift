//! Snell v6 wire profile. All preferences are derived once per configured PSK.
//! The cipher key and record nonces remain per connection and direction.
mod padding;
mod sizes;

use blake2::{Blake2b, Digest, digest::consts::U32};

const STEP: u64 = 0x9e37_79b9_7f4a_7c15;
const DOMAIN: u64 = 0xd6e8_feb8_6659_fd93;

fn mix(x: u64) -> u64 {
    let a = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let b = (a ^ (a >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    b ^ (b >> 31)
}

#[derive(Clone, Copy)]
struct Space(u64);
impl Space {
    fn sample(self, field: u64, seq: u32, arg: usize) -> usize {
        let counter = u64::from(seq)
            .wrapping_mul(0xe7037ed1a0b428db)
            .wrapping_add(0x8f3907f7b2b80c35);
        let value = (arg as u64)
            .wrapping_mul(0x589965cc75374cc3)
            .wrapping_add(0x33a213ec50ffe2e9);
        let bits = mix(counter ^ value ^ self.0 ^ field.wrapping_mul(STEP));
        ((bits >> 32) ^ bits) as u32 as usize
    }
    fn range(self, field: u64, domain: usize, low: usize, high: usize) -> usize {
        low + self.sample(field, 0, domain) % (high - low + 1)
    }
}

pub(super) struct Shape {
    pub salt_len: usize,
    salt: [(usize, u8); 16],
    prefix: Space,
    min_prefix: usize,
    spread: usize,
    swap: Space,
    style: usize,
    rounds: usize,
    stride: usize,
    block: usize,
    offset: usize,
    sizes: sizes::Schedule,
    padding: padding::Pattern,
}

impl Shape {
    pub fn new(secret: &[u8]) -> Self {
        const SEED: [u8; 24] = [
            141, 65, 167, 19, 92, 226, 9, 187, 112, 47, 214, 148, 51, 24, 192, 110, 74, 145, 37,
            253, 184, 3, 119, 172,
        ];
        let digest = Blake2b::<U32>::new()
            .chain_update(SEED)
            .chain_update(secret)
            .finalize();
        let mut words = digest
            .chunks_exact(8)
            .map(|w| u64::from_le_bytes(w.try_into().unwrap()));
        let common = words.next().unwrap()
            ^ words.next().unwrap().wrapping_add(STEP)
            ^ words.next().unwrap().rotate_left(17)
            ^ words.next().unwrap().rotate_right(11);
        let space = |id: u64, base: u64| {
            Space(mix(common
                ^ id.wrapping_mul(DOMAIN)
                ^ base.wrapping_add(0xa0761d6478bd642f)))
        };
        let prefix = space(0, 0x5d9217c083e64ab9);
        let swap = space(16, 0xc9f4260b7d1e835a);
        let params = space(5, 0xb46c2e7d9a1538f1);
        let bounds = |arg, lo, hi| {
            let start = prefix.range(14, arg, lo, hi);
            (start, (start + prefix.range(15, arg, 16, 160)).min(128))
        };
        let (lo, hi) = bounds(0x7053, 16, 96);
        let salt_len = 16 + prefix.range(33, 0x7053, lo, hi);
        let (min_prefix, max_prefix) = bounds(0, 8, 80);
        let scatter = space(3, 0x3e8a91b52740f6cd);
        let shuffle = Space(scatter.0 ^ 0xdaa66d2c7ddf743f);
        let mut indices: Vec<_> = (0..salt_len).collect();
        for r in 0..swap.range(17, 0x51a7, 1, 4) {
            for i in 0..salt_len {
                let shift = shuffle.sample(0, 0x51a7 + r as u32, i) % (salt_len - i);
                indices.swap(i, i + shift);
            }
        }
        let factor = swap.range(18, 0x51a7, 17, 251);
        let salt = std::array::from_fn(|i| {
            (
                indices[i],
                ((factor * i) ^ scatter.sample(2, 0x51a7, i)) as u8,
            )
        });
        Self {
            salt_len,
            salt,
            prefix,
            min_prefix,
            spread: max_prefix - min_prefix + 1,
            swap,
            style: swap.sample(16, 0, 0) % 3,
            rounds: swap.range(17, 0, 1, 3),
            stride: swap.range(18, 0, 2, 13),
            offset: swap.range(19, 0, 0, 15),
            block: swap.range(20, 0, 8, 64),
            sizes: sizes::Schedule::new(
                params,
                space(21, 0x62d0b5e19c4a783f),
                space(28, 0x917b3c48e6a205d4),
            ),
            padding: padding::Pattern::new(params, space(2, 0xa71f0c54d8396e2b)),
        }
    }
    pub fn unpack(&self, data: &[u8]) -> [u8; 16] {
        self.salt.map(|(at, mask)| data[at] ^ mask)
    }
    pub fn pack(&self, output: &mut Vec<u8>, salt: [u8; 16]) {
        let start = output.len();
        self.fill(output, u32::MAX, self.salt_len);
        for ((at, mask), byte) in self.salt.into_iter().zip(salt) {
            output[start + at] = byte ^ mask;
        }
    }
    pub fn prefix_len(&self, id: u32) -> usize {
        self.min_prefix + self.prefix.sample(33, id, 0) % self.spread
    }
    pub fn interleave(&self, id: u32, pad: &mut [u8], payload: &mut [u8]) {
        let count = pad.len().min(payload.len());
        for r in 0..self.rounds {
            if self.style == 1 {
                let pairs = pad
                    .chunks_exact_mut(self.block)
                    .zip(payload.chunks_exact_mut(self.block));
                for (a, b) in pairs.skip(r % 2).step_by(2) {
                    a.swap_with_slice(b);
                }
            } else {
                let step = self.stride + r;
                let extra = if self.style == 2 {
                    self.swap.sample(3, id, r)
                } else {
                    0
                };
                for i in ((self.offset + extra) % step..count).step_by(step) {
                    std::mem::swap(&mut pad[i], &mut payload[i]);
                }
            }
        }
    }
}
