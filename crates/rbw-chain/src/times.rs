//! The greatest times of the chain's blocks, which the node's RPC does not know (`spec/04a` CC-102, CC-103).

use rbw_chainlink::BlockHash;
use rbw_nodelink::Urgency;

use crate::error::ChainError;
use crate::query::Chain;

/// How often a chain that moves is tried again before it is said to be unsettled.
const TRIES: usize = 10;

/// A block of the active chain as it was when it was read.
#[derive(Clone, Copy)]
struct Entry {
    hash: BlockHash,
    /// The greatest time among it and its ancestors.
    max_time: u32,
}

/// The table, by height from the genesis block on. It is read when somebody asks and no further than asked, a batch of
/// headers at a time, and cut back to where the chain is still the same. It is kept in memory: 36 bytes for each block.
#[derive(Default)]
pub(crate) struct Times {
    entries: Vec<Entry>,
}

impl Times {
    fn height(&self) -> Option<u32> {
        self.entries
            .len()
            .checked_sub(1)
            .and_then(|height| u32::try_from(height).ok())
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

    /// Reads on up to a height, or to the tip when it is lower.
    fn extend(&mut self, chain: &Chain, to: u32, urgency: Urgency) -> Result<(), ChainError> {
        self.cut(chain, urgency)?;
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
                let last = self.entries.last();
                let parent = last.map_or(BlockHash::from_bytes([0; 32]), |last| last.hash);
                if header.prev != parent {
                    break;
                }
                let max_time = header.time.max(last.map_or(0, |last| last.max_time));
                self.entries.push(Entry {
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

    /// The greatest time among a block and its ancestors; `None` when the node does not know the block.
    pub(crate) fn max_time(
        &mut self,
        chain: &Chain,
        hash: &BlockHash,
        urgency: Urgency,
    ) -> Result<Option<i64>, ChainError> {
        let Some(header) = chain.header(hash, urgency)? else {
            return Ok(None);
        };
        if let Some(height) = header.height.filter(|_| header.is_active()) {
            self.extend(chain, height, urgency)?;
        }
        // From the block back to the first one that is in the table: itself, when it is on the active chain.
        let mut greatest = 0;
        let mut next = header;
        loop {
            let entry = next
                .height
                .and_then(|height| usize::try_from(height).ok())
                .and_then(|height| self.entries.get(height))
                .filter(|entry| entry.hash == next.hash);
            if let Some(entry) = entry {
                return Ok(Some(i64::from(greatest.max(entry.max_time))));
            }
            greatest = greatest.max(next.time);
            let Some(prev) = next.prev else {
                return Ok(Some(i64::from(greatest)));
            };
            let Some(parent) = chain.header(&prev, urgency)? else {
                return Err(ChainError::Unsettled);
            };
            if let Some(height) = parent.height.filter(|_| parent.is_active()) {
                self.extend(chain, height, urgency)?;
            }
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
