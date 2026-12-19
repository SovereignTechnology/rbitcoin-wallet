//! The cache of raw blocks: the least recently used go first, by bytes.

use std::collections::{BTreeMap, HashMap, HashSet};

use rbw_chainlink::{BlockHash, RawBlock};

/// What an entry costs beside its block: the keys and links of the two maps, roughly.
const OVERHEAD: usize = 256;

/// Raw blocks by hash, at most `limit` bytes of them. A block's bytes never change under its hash, so no
/// entry is ever wrong, whatever the chain does.
pub(crate) struct BlockCache {
    limit: usize,
    used: usize,
    /// Each block with the number of its last use.
    blocks: HashMap<BlockHash, (RawBlock, u64)>,
    /// The same the other way round: the first is the least recently used.
    by_use: BTreeMap<u64, BlockHash>,
    next_use: u64,
    /// The blocks that are being read from the node: who wants one of them waits for it.
    pub(crate) fetching: HashSet<BlockHash>,
}

fn cost(block: &RawBlock) -> usize {
    block.bytes().len().saturating_add(OVERHEAD)
}

impl BlockCache {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            limit,
            used: 0,
            blocks: HashMap::new(),
            by_use: BTreeMap::new(),
            next_use: 0,
            fetching: HashSet::new(),
        }
    }

    fn stamp(&mut self) -> u64 {
        // 2^64 uses are not made.
        self.next_use = self.next_use.saturating_add(1);
        self.next_use
    }

    pub(crate) fn get(&mut self, hash: &BlockHash) -> Option<RawBlock> {
        let stamp = self.stamp();
        let (block, last) = self.blocks.get_mut(hash)?;
        self.by_use.remove(last);
        self.by_use.insert(stamp, *hash);
        *last = stamp;
        Some(block.clone())
    }

    fn remove(&mut self, hash: &BlockHash) {
        if let Some((block, last)) = self.blocks.remove(hash) {
            self.by_use.remove(&last);
            self.used = self.used.saturating_sub(cost(&block));
        }
    }

    /// Keeps `block`, dropping the least recently used until it fits. One that is larger than the whole
    /// cache is not kept.
    pub(crate) fn insert(&mut self, block: &RawBlock) {
        let hash = *block.hash();
        self.remove(&hash);
        let cost = cost(block);
        if cost > self.limit {
            return;
        }
        while self.used.saturating_add(cost) > self.limit {
            let Some(oldest) = self.by_use.first_key_value().map(|(_, hash)| *hash) else {
                break;
            };
            self.remove(&oldest);
        }
        let stamp = self.stamp();
        self.by_use.insert(stamp, hash);
        self.blocks.insert(hash, (block.clone(), stamp));
        self.used = self.used.saturating_add(cost);
    }

    /// How many bytes are kept, the overhead included.
    pub(crate) fn used(&self) -> usize {
        self.used
    }
}

#[cfg(test)]
mod tests {
    use super::{BlockCache, OVERHEAD};
    use rbw_chainlink::{BlockHash, RawBlock, sha256d};

    fn block(seed: u8, len: usize) -> RawBlock {
        let bytes = vec![seed; len];
        let hash = BlockHash::from_bytes(sha256d(&[&bytes[..80]]));
        RawBlock::unchecked(bytes, &hash).unwrap()
    }

    fn held(cache: &mut BlockCache, blocks: &[&RawBlock]) -> Vec<bool> {
        blocks
            .iter()
            .map(|block| cache.get(block.hash()).as_ref() == Some(*block))
            .collect()
    }

    #[test]
    fn the_least_recently_used_goes_first() {
        let (a, b, c) = (block(1, 100), block(2, 100), block(3, 100));
        let mut cache = BlockCache::new(2 * (100 + OVERHEAD));
        cache.insert(&a);
        cache.insert(&b);
        assert_eq!(held(&mut cache, &[&a, &b]), [true, true]);
        // `a` is used, so `b` goes.
        assert!(cache.get(a.hash()).is_some());
        cache.insert(&c);
        assert_eq!(cache.used(), 2 * (100 + OVERHEAD));
        assert_eq!(held(&mut cache, &[&a, &b, &c]), [true, false, true]);
        assert_eq!(cache.blocks.len(), cache.by_use.len());
    }

    #[test]
    fn the_limit_is_in_bytes() {
        let (small, other, large) = (block(1, 100), block(2, 200), block(3, 900));
        let mut cache = BlockCache::new(1200);
        cache.insert(&small);
        cache.insert(&other);
        assert_eq!(cache.used(), 300 + 2 * OVERHEAD);
        // The large one needs both places.
        cache.insert(&large);
        assert_eq!(
            held(&mut cache, &[&small, &other, &large]),
            [false, false, true]
        );
        assert_eq!(cache.used(), 900 + OVERHEAD);
        // One that fits nowhere is not kept and drops nothing.
        cache.insert(&block(4, 1200));
        assert_eq!(held(&mut cache, &[&large]), [true]);
        // The same block twice is there once.
        cache.insert(&large);
        assert_eq!(cache.used(), 900 + OVERHEAD);
        let mut none = BlockCache::new(0);
        none.insert(&small);
        assert_eq!((none.used(), none.get(small.hash())), (0, None));
    }
}
