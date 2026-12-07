use super::*;

pub(crate) fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 14_695_981_039_346_656_037;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(1_099_511_628_211);
    }
    hash
}

fn fnv1a64_seed(bytes: &[u8], seed: u64) -> u64 {
    let mut hash: u64 = 14_695_981_039_346_656_037 ^ seed;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(1_099_511_628_211);
    }
    hash
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Bloom {
    bits: Vec<u64>,
    hashes: u32,
}

impl Bloom {
    pub(crate) fn build(items: &[&str]) -> Self {
        let bits = (items.len().saturating_mul(BLOOM_BITS_PER_ENTRY).max(64) + 63) / 64 * 64;
        let hashes = if items.is_empty() {
            1
        } else {
            ((bits as f64 / items.len() as f64) * std::f64::consts::LN_2).round() as u32
        }
        .clamp(1, 30);
        let mut bloom = Self {
            bits: vec![0u64; bits / 64],
            hashes,
        };
        for item in items {
            bloom.insert(item);
        }
        bloom
    }

    fn insert(&mut self, item: &str) {
        let bytes = item.as_bytes();
        let first = fnv1a64(bytes);
        let second = fnv1a64_seed(bytes, 0x9e3779b97f4a7c15);
        let bound = self.bits.len() as u64 * 64;
        for probe in 0..self.hashes as u64 {
            let bit = first.wrapping_add(probe.wrapping_mul(second)) % bound;
            self.bits[bit as usize / 64] |= 1u64 << (bit % 64);
        }
    }

    pub(crate) fn maybe_contains(&self, item: &str) -> bool {
        let bytes = item.as_bytes();
        let first = fnv1a64(bytes);
        let second = fnv1a64_seed(bytes, 0x9e3779b97f4a7c15);
        let bound = self.bits.len() as u64 * 64;
        (0..self.hashes as u64).all(|probe| {
            let bit = first.wrapping_add(probe.wrapping_mul(second)) % bound;
            self.bits[bit as usize / 64] & (1u64 << (bit % 64)) != 0
        })
    }
}
