use blake3::{Hasher, hazmat::HasherExt};

// VLESS passes binary contexts to BLAKE3. Compute the context hash separately
// since the safe string-based API cannot represent arbitrary wire bytes.
pub fn key(context: &[u8], material: &[u8]) -> [u8; 32] {
    let words = context_hash(context, 0, true);
    let mut hash = [0; 32];
    for (bytes, word) in hash.chunks_exact_mut(4).zip(words) {
        bytes.copy_from_slice(&word.to_le_bytes());
    }
    *Hasher::new_from_context_key(&hash)
        .update(material)
        .finalize()
        .as_bytes()
}

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const CONTEXT: u32 = 32;
const CHUNK_START: u32 = 1;
const CHUNK_END: u32 = 2;
const PARENT: u32 = 4;
const ROOT: u32 = 8;

fn context_hash(input: &[u8], index: u64, root: bool) -> [u32; 8] {
    let finish = if root { ROOT } else { 0 };
    if input.len() > 1024 {
        let left = (input.len() - 1) / 1024;
        let chunks = 1 << left.ilog2();
        let split = chunks * 1024;
        let mut block = [0; 16];
        block[..8].copy_from_slice(&context_hash(&input[..split], index, false));
        block[8..].copy_from_slice(&context_hash(&input[split..], index + chunks as u64, false));
        return compress(IV, block, 0, 64, CONTEXT | PARENT | finish);
    }
    let mut cv = IV;
    let count = input.len().div_ceil(64).max(1);
    for block_index in 0..count {
        let start = block_index * 64;
        let bytes = &input[start..(start + 64).min(input.len())];
        let mut padded = [0; 64];
        padded[..bytes.len()].copy_from_slice(bytes);
        let block = std::array::from_fn(|i| {
            u32::from_le_bytes(padded[i * 4..i * 4 + 4].try_into().unwrap())
        });
        let mut flags = CONTEXT;
        if block_index == 0 {
            flags |= CHUNK_START;
        }
        if block_index + 1 == count {
            flags |= CHUNK_END | finish;
        }
        cv = compress(cv, block, index, bytes.len() as u32, flags);
    }
    cv
}

fn compress(cv: [u32; 8], mut block: [u32; 16], counter: u64, len: u32, flags: u32) -> [u32; 8] {
    let mut v = [0; 16];
    v[..8].copy_from_slice(&cv);
    v[8..12].copy_from_slice(&IV[..4]);
    v[12..].copy_from_slice(&[counter as u32, (counter >> 32) as u32, len, flags]);
    const PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
    const COLUMNS_AND_DIAGONALS: [[usize; 4]; 8] = [
        [0, 4, 8, 12],
        [1, 5, 9, 13],
        [2, 6, 10, 14],
        [3, 7, 11, 15],
        [0, 5, 10, 15],
        [1, 6, 11, 12],
        [2, 7, 8, 13],
        [3, 4, 9, 14],
    ];
    for round in 0..7 {
        for (word, [a, b, c, d]) in COLUMNS_AND_DIAGONALS.into_iter().enumerate() {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(block[2 * word]);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(12);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(block[2 * word + 1]);
            v[d] = (v[d] ^ v[a]).rotate_right(8);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(7);
        }
        if round < 6 {
            block = std::array::from_fn(|i| block[PERMUTATION[i]]);
        }
    }
    std::array::from_fn(|i| v[i] ^ v[i + 8])
}
