//! Bloom filter over 64-bit URL keys. "Not here" is certain and saves the
//! disk read for most new URLs; "maybe here" is settled by the store.

pub struct Bloom {
    bits: Vec<u64>,
    mask: u64,
}

const HASHES: u64 = 7;

impl Bloom {
    /// Sized for `n` keys at about 1% false positives (10+ bits per key,
    /// rounded up to a power of two). More keys only cost extra reads.
    pub fn new(n: usize) -> Bloom {
        let bits = (n.max(1_000) * 10).next_power_of_two();
        Bloom {
            bits: vec![0; bits / 64],
            mask: bits as u64 - 1,
        }
    }

    fn slots(&self, key: u64) -> impl Iterator<Item = u64> {
        // Keys are already uniform hashes: derive the second by mixing.
        let step = (key ^ (key >> 32)).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mask = self.mask;
        (0..HASHES).map(move |i| key.wrapping_add(i.wrapping_mul(step)) & mask)
    }

    pub fn insert(&mut self, key: u64) {
        for s in self.slots(key) {
            self.bits[(s / 64) as usize] |= 1 << (s % 64);
        }
    }

    pub fn may_contain(&self, key: u64) -> bool {
        self.slots(key)
            .all(|s| self.bits[(s / 64) as usize] >> (s % 64) & 1 == 1)
    }

    pub fn bytes(&self) -> usize {
        self.bits.len() * 8
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xxhash_rust::xxh3::xxh3_64;

    #[test]
    fn no_false_negatives_and_few_false_positives() {
        let key = |i: u32| xxh3_64(&i.to_le_bytes());
        let mut b = Bloom::new(50_000);
        (0..50_000).for_each(|i| b.insert(key(i)));
        assert!((0..50_000).all(|i| b.may_contain(key(i))));
        let fp = (50_000..150_000).filter(|i| b.may_contain(key(*i))).count();
        assert!(fp < 2_000, "{fp} of 100,000");
        assert!(Bloom::new(10_000_000).bytes() <= 16 << 20);
    }
}
