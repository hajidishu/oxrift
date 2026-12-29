use super::{Input, Result, ensure};

// Both encodings use breadth-first edges. A zero introduces the next child,
// a one ends the current node. Index every 32nd node without expanding names.
pub(super) struct Trie {
    edges: Vec<u64>,
    terminal: Vec<u64>,
    labels: Vec<u8>,
    index: Vec<u32>,
    mrs: bool,
}
fn words(input: &mut Input<'_>) -> Result<Vec<u64>> {
    let n = input.count()?;
    ensure!(
        n > 0 && n <= input.rest.len() / 8,
        "invalid trie bitmap length"
    );
    Ok(input
        .take(n * 8)?
        .chunks_exact(8)
        .map(|w| u64::from_be_bytes(w.try_into().unwrap()))
        .collect())
}
fn bit(bits: &[u64], i: usize) -> bool {
    bits[i / 64] & (1 << (i % 64)) != 0
}
impl Trie {
    pub(super) fn read(input: &mut Input<'_>) -> Result<Self> {
        ensure!(
            input.byte()? == u8::from(input.mrs),
            "unknown domain trie encoding"
        );
        let terminal = words(input)?;
        let edges = words(input)?;
        let n = input.count()?;
        ensure!(
            n > 0 && terminal.len() * 64 > n && edges.len() * 64 > 2 * n,
            "incomplete trie bitmap"
        );
        let labels = input.take(n)?.to_vec();
        let mut index = Vec::new();
        let mut pos = 0;
        for node in 0..=n {
            ensure!(pos >= 2 * node && pos <= 2 * n, "unreachable trie node");
            if node % 32 == 0 {
                index.push(pos as u32);
            }
            let first = pos;
            while pos <= 2 * n && !bit(&edges, pos) {
                pos += 1;
            }
            ensure!(
                pos <= 2 * n && pos - node <= n && pos - first <= 256,
                "invalid trie edges"
            );
            pos += 1;
        }
        ensure!(pos == 2 * n + 1, "unused trie labels");
        Ok(Self {
            terminal,
            edges,
            labels,
            index,
            mrs: input.mrs,
        })
    }
    fn start(&self, node: usize) -> usize {
        let mut pos = self.index[node / 32] as usize;
        let mut skip = node % 32;
        while skip > 0 {
            let mut word = self.edges[pos / 64] & (u64::MAX << (pos % 64));
            let count = word.count_ones() as usize;
            if count < skip {
                pos = (pos / 64 + 1) * 64;
                skip -= count;
            } else {
                for _ in 1..skip {
                    word &= word - 1;
                }
                return pos / 64 * 64 + word.trailing_zeros() as usize + 1;
            }
        }
        pos
    }
    pub(super) fn contains(&self, name: &str) -> bool {
        !name.is_empty() && name.len() <= 253 && self.walk(0, name.as_bytes())
    }
    fn walk(&self, mut node: usize, mut name: &[u8]) -> bool {
        loop {
            if name.is_empty() && bit(&self.terminal, node) {
                return true;
            }
            let mut pos = self.start(node);
            let mut next = None;
            while !bit(&self.edges, pos) {
                let edge = pos - node;
                let c = self.labels[edge];
                let child = edge + 1;
                match (self.mrs, c) {
                    (true, b'+') | (false, b'\r') if !name.is_empty() => return true,
                    (false, b'\n') if name.is_empty() || name.last() == Some(&b'.') => return true,
                    (true, b'*') if !name.is_empty() => {
                        let end = name.iter().rposition(|&v| v == b'.').map_or(0, |i| i + 1);
                        if end < name.len() && self.walk(child, &name[..end]) {
                            return true;
                        }
                    }
                    _ if name.last() == Some(&c) => next = Some(child),
                    _ => {}
                }
                pos += 1;
            }
            let Some(child) = next else {
                return false;
            };
            node = child;
            name = &name[..name.len() - 1];
        }
    }
}
