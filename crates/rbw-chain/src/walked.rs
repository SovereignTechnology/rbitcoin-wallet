//! The chain that `rbw-chain` has walked (`spec/04` CS-005): the node's active chain from the genesis block on, as far as
//! somebody asked, with the greatest time of each block, which the node's RPC does not know (`spec/04a` CC-102, CC-103).
//! What several wallets ask of the same blocks is read from the node once (CS-008).

use std::collections::HashMap;

use rbw_chainlink::{Ancestor, BlockHash, Header};
use rbw_nodelink::Urgency;

use crate::error::ChainError;
use crate::query::Chain;

/// How often a chain that moves is tried again before it is said to be unsettled.
const TRIES: usize = 10;

/// How many of the last blocks are found by their hash without the node: `RECENT` of `spec/04` section 3. A wallet asks
/// about the blocks near the tip.
const FOUND: usize = 2016;

/// A block of the active chain as it was when it was read.
#[derive(Clone, Copy)]
struct Entry {
    hash: BlockHash,
    /// The greatest time among it and its ancestors.
    max_time: u32,
}

/// The table, by height from the genesis block on. A header is taken into it only when its bytes, which hash to the
/// block's hash, name the last block of the table as its parent. So each block of the table has its ancestors below
/// it, whatever the node's chain did since it was read, and what the table says of a block it holds never changes: its
/// ancestors and its greatest time. Only whether it is still of the node's active chain can, and the table is held
/// against the node again where that matters: [`Walked::extend`].
///
/// It is read when somebody asks and no further than asked, a batch of headers at a time. It is kept in memory: 36 bytes
/// for each block, and some 50 more for each of the last [`FOUND`].
#[derive(Default)]
pub(crate) struct Walked {
    entries: Vec<Entry>,
    /// The heights of the blocks taken last, by hash. One can name a height that was cut since: what the table has there
    /// says whether it still holds the block.
    heights: HashMap<BlockHash, u32>,
}

impl Walked {
    fn height(&self) -> Option<u32> {
        self.entries
            .len()
            .checked_sub(1)
            .and_then(|height| u32::try_from(height).ok())
    }

    fn entry(&self, height: u32) -> Option<&Entry> {
        self.entries.get(usize::try_from(height).ok()?)
    }

    fn push(&mut self, entry: Entry) {
        if let Ok(height) = u32::try_from(self.entries.len()) {
            self.heights.insert(entry.hash, height);
        }
        self.entries.push(entry);
        if self.heights.len() > 2 * FOUND {
            let from = self.entries.len().saturating_sub(FOUND);
            self.heights = (from..self.entries.len())
                .filter_map(|height| {
                    let entry = self.entries.get(height)?;
                    Some((entry.hash, u32::try_from(height).ok()?))
                })
                .collect();
        }
    }

    /// Whether the table has this block at this height.
    fn holds(&self, hash: &BlockHash, height: u32) -> bool {
        self.entry(height).is_some_and(|entry| entry.hash == *hash)
    }

    /// The height of one of the blocks taken last, if the table still holds it.
    fn find(&self, hash: &BlockHash) -> Option<u32> {
        self.heights
            .get(hash)
            .copied()
            .filter(|height| self.holds(hash, *height))
    }

    /// Cuts the table back to what is of the active chain.
    fn cut(&mut self, chain: &Chain, urgency: Urgency) -> Result<(), ChainError> {
        while let (Some(height), Some(last)) = (self.height(), self.entries.last()) {
            if chain.hash_at(height, urgency)? == Some(last.hash) {
                break;
            }
            self.entries.pop();
        }
        Ok(())
    }

    /// Reads on up to a height, or to the tip when it is lower. A table that already reaches the height is first cut back
    /// to what is of the active chain; one that does not is held against it by the parent of the next block read.
    fn extend(&mut self, chain: &Chain, to: u32, urgency: Urgency) -> Result<(), ChainError> {
        if self.height().is_some_and(|height| height >= to) {
            self.cut(chain, urgency)?;
        }
        let batch = u32::try_from(chain.link().limits().batch_max).unwrap_or(u32::MAX);
        let mut tries = TRIES;
        loop {
            let from = self.height().map_or(0, |height| height.saturating_add(1));
            if from > to {
                return Ok(());
            }
            let end = to.saturating_add(1).min(from.saturating_add(batch));
            let hashes: Vec<BlockHash> = chain
                .hashes_at(from..end, urgency)?
                .into_iter()
                .map_while(|hash| hash)
                .collect();
            if hashes.is_empty() {
                return Ok(());
            }
            let before = self.entries.len();
            for header in chain.raw_headers(&hashes, urgency)? {
                let Some(header) = header else { break };
                let last = self.entries.last().copied();
                let parent = last.map_or(BlockHash::from_bytes([0; 32]), |last| last.hash);
                if header.prev != parent {
                    break;
                }
                let max_time = header.time.max(last.map_or(0, |last| last.max_time));
                self.push(Entry {
                    hash: header.hash,
                    max_time,
                });
            }
            // The chain moved between the two questions, or before them.
            if self.entries.len() - before < hashes.len() {
                if tries == 0 {
                    return Err(ChainError::Unsettled);
                }
                tries -= 1;
                self.cut(chain, urgency)?;
            }
        }
    }

    /// The height of a block in the table, which is read on as far as the node's chain has the block; `None` when the table
    /// does not hold it then. A block that is among the last ones of the table costs the node nothing.
    fn place(
        &mut self,
        chain: &Chain,
        block: &BlockHash,
        urgency: Urgency,
    ) -> Result<Option<u32>, ChainError> {
        if let Some(height) = self.find(block) {
            return Ok(Some(height));
        }
        let Some(header) = chain.header(block, urgency)? else {
            return Ok(None);
        };
        let Some(height) = header.height.filter(|_| header.is_active()) else {
            return Ok(None);
        };
        if !self.holds(block, height) {
            self.extend(chain, height, urgency)?;
        }
        Ok(self.holds(block, height).then_some(height))
    }

    /// The ancestors of a block at the heights from `from` on, at most `count` and none above the block
    /// ([`rbw_chainlink::WalletChain::ancestors`]); `None` when the table does not hold the block once it has been read on.
    pub(crate) fn ancestors(
        &mut self,
        chain: &Chain,
        block: &BlockHash,
        from: u32,
        count: u32,
        urgency: Urgency,
    ) -> Result<Option<Vec<Ancestor>>, ChainError> {
        let height = match self.place(chain, block, urgency) {
            Ok(Some(height)) => height,
            // The asker finds its way without the table.
            Ok(None) | Err(ChainError::Unsettled) => return Ok(None),
            Err(error) => return Err(error),
        };
        let end = from.saturating_add(count).min(height.saturating_add(1));
        Ok(Some(
            (from..end)
                .filter_map(|at| self.entry(at))
                .map(|entry| Ancestor {
                    hash: entry.hash,
                    max_time: i64::from(entry.max_time),
                })
                .collect(),
        ))
    }

    /// The greatest time among a block and its ancestors, when the block is among the last ones of the table.
    pub(crate) fn known_max_time(&self, hash: &BlockHash) -> Option<i64> {
        let height = self.find(hash)?;
        self.entry(height).map(|entry| i64::from(entry.max_time))
    }

    /// The greatest time among a block and its ancestors, from its header.
    pub(crate) fn max_time(
        &mut self,
        chain: &Chain,
        header: Header,
        urgency: Urgency,
    ) -> Result<i64, ChainError> {
        // From the block back to the first one that is in the table: itself, when it is on the active chain.
        let mut greatest = 0;
        let mut next = header;
        loop {
            if let Some(height) = next.height.filter(|_| next.is_active())
                && !self.holds(&next.hash, height)
            {
                self.extend(chain, height, urgency)?;
            }
            let entry = next
                .height
                .and_then(|height| self.entry(height))
                .filter(|entry| entry.hash == next.hash);
            if let Some(entry) = entry {
                return Ok(i64::from(greatest.max(entry.max_time)));
            }
            greatest = greatest.max(next.time);
            let Some(prev) = next.prev else {
                return Ok(i64::from(greatest));
            };
            let Some(parent) = chain.header(&prev, urgency)? else {
                return Err(ChainError::Unsettled);
            };
            next = parent;
        }
    }

    /// The first block of the active chain whose height and greatest time are at least these
    /// (`FindEarliestAtLeast`, `core:src/chain.cpp:60-65`).
    pub(crate) fn first_at_least(
        &mut self,
        chain: &Chain,
        min_time: i64,
        min_height: u32,
        urgency: Urgency,
    ) -> Result<Option<BlockHash>, ChainError> {
        let best = chain.best_hash(urgency)?;
        let height = chain
            .header(&best, urgency)?
            .and_then(|header| header.height);
        let Some(height) = height else {
            return Err(ChainError::Unsettled);
        };
        // This reads the table's top, which must be of the active chain.
        self.cut(chain, urgency)?;
        self.extend(chain, height, urgency)?;
        // The chain can have become shorter: what is above its tip was cut.
        let by_time = self
            .entries
            .partition_point(|entry| i64::from(entry.max_time) < min_time);
        let by_height = usize::try_from(min_height).unwrap_or(usize::MAX);
        Ok(self
            .entries
            .get(by_time.max(by_height))
            .map(|entry| entry.hash))
    }
}

#[cfg(test)]
mod tests {
    use super::{Entry, FOUND, Walked};
    use rbw_chainlink::BlockHash;

    fn hash(height: usize) -> BlockHash {
        let mut bytes = [0xab; 32];
        bytes[..8].copy_from_slice(&height.to_le_bytes());
        BlockHash::from_bytes(bytes)
    }

    fn walked(blocks: usize) -> Walked {
        let mut walked = Walked::default();
        for height in 0..blocks {
            walked.push(Entry {
                hash: hash(height),
                max_time: u32::try_from(height).unwrap(),
            });
        }
        walked
    }

    /// The last blocks are found by their hash, and only while the table holds them where it found them.
    #[test]
    fn the_last_blocks_are_found_by_hash() {
        let mut table = walked(3 * FOUND);
        assert!(table.heights.len() <= 2 * FOUND);
        let top = 3 * FOUND - 1;
        assert_eq!(table.find(&hash(top)), u32::try_from(top).ok());
        assert_eq!(table.known_max_time(&hash(top)), i64::try_from(top).ok());
        let oldest = 3 * FOUND - FOUND;
        assert_eq!(table.find(&hash(oldest)), u32::try_from(oldest).ok());
        // Deeper ones are in the table and not found by their hash.
        assert!(table.holds(&hash(5), 5));
        assert_eq!(table.find(&hash(5)), None);
        // One that was cut is not found, nor one that took its place.
        table.entries.pop();
        assert_eq!(table.find(&hash(top)), None);
        table.push(Entry {
            hash: hash(top + 1),
            max_time: 0,
        });
        assert_eq!(table.find(&hash(top)), None);
        assert_eq!(table.find(&hash(top + 1)), u32::try_from(top).ok());
        assert_eq!(table.known_max_time(&hash(top + 1)), Some(0));
        assert_eq!(Walked::default().find(&hash(0)), None);
    }
}
