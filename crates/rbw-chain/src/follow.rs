//! Following the tip: from one look at the node to the next, which blocks left the active chain and which
//! joined it (`spec/04` section 4.2).

use std::collections::{HashMap, VecDeque};

use rbw_nodelink::{LinkError, Urgency};

use crate::error::ChainError;
use crate::hash::BlockHash;
use crate::header::{ChainWork, Header};
use crate::query::Chain;

/// `RECENT` of `spec/04` section 3: how many of the last blocks are remembered.
pub const RECENT: usize = 2016;

/// How often the walk starts over in one [`Follower::sync`] because the chain changed under it.
const WALKS: u32 = 8;

/// After how many headers fetched one at a time the walk asks for many at once (CS-081). A new block or
/// two, which is nearly every walk, needs no more.
const ONE_AT_A_TIME: usize = 2;

/// How many headers are asked for at once.
const AT_ONCE: u32 = 256;

/// A block of the recent chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockRef {
    /// Its hash.
    pub hash: BlockHash,
    /// Its parent's hash; `None` in a genesis block.
    pub prev: Option<BlockHash>,
    /// Its height: one more than its parent's.
    pub height: u32,
    /// The work of the chain up to it.
    pub chain_work: ChainWork,
}

/// What changed. The blocks fit together: each connected block's parent is the one before it, and the
/// first one's is the last block that stayed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TipChange {
    /// The recent chain does not say where the new blocks join the old ones: on the first look, and after
    /// a reorg, or a time without a look, of more blocks than are remembered. Nothing is listed as
    /// disconnected then, and `connected` is the new recent chain, not what joined. A wallet finds its
    /// place with its locator (`spec/04` CS-024).
    pub reset: bool,
    /// The blocks that left the active chain, newest first.
    pub disconnected: Vec<BlockRef>,
    /// The blocks that joined it, oldest first.
    pub connected: Vec<BlockRef>,
    /// The tip before, if there was one.
    pub old_tip: Option<BlockRef>,
}

impl TipChange {
    /// The blocks Core would tell `-blocknotify` about, in order. In its terms: `ActivateBestChain` tells
    /// about the tip after each step it connects (`core:src/validation.cpp:3435`), and a step ends with the
    /// first block that has more work than the tip before it (`core:src/validation.cpp:3263`). So that is
    /// every block that extends the old tip, and of a reorg those blocks of the new branch that have more
    /// work than the old tip had. When there is none, the active chain was cut (`invalidateblock`), and
    /// Core tells about the new tip (`core:src/validation.cpp:3693`). After a [`TipChange::reset`] only the
    /// new tip is known to be new, and on the first look nothing is.
    pub fn notified(&self, tip: &BlockRef) -> Vec<BlockRef> {
        let Some(old) = &self.old_tip else {
            return Vec::new();
        };
        if self.reset {
            return vec![*tip];
        }
        let more_work: Vec<BlockRef> = self
            .connected
            .iter()
            .filter(|block| block.chain_work > old.chain_work)
            .copied()
            .collect();
        if more_work.is_empty() {
            vec![*tip]
        } else {
            more_work
        }
    }
}

/// The last blocks of the active chain, each the parent of the next.
struct Recent {
    max: usize,
    /// Oldest first, heights one apart.
    blocks: VecDeque<BlockRef>,
    heights: HashMap<BlockHash, u32>,
}

impl Recent {
    fn new(max: usize) -> Self {
        Self {
            max: max.max(1),
            blocks: VecDeque::new(),
            heights: HashMap::new(),
        }
    }

    fn tip(&self) -> Option<&BlockRef> {
        self.blocks.back()
    }

    fn push(&mut self, block: BlockRef) {
        self.heights.insert(block.hash, block.height);
        self.blocks.push_back(block);
        while self.blocks.len() > self.max {
            if let Some(oldest) = self.blocks.pop_front() {
                self.heights.remove(&oldest.hash);
            }
        }
    }

    fn pop(&mut self) -> Option<BlockRef> {
        let block = self.blocks.pop_back()?;
        self.heights.remove(&block.hash);
        Some(block)
    }

    fn at(&self, height: u32) -> Option<&BlockRef> {
        let first = self.blocks.front()?.height;
        self.blocks
            .get(usize::try_from(height.checked_sub(first)?).ok()?)
    }
}

/// How a walk ended.
enum Walk {
    /// At a block of the recent chain, if there is one, through these new blocks, newest first.
    Joined(Option<BlockHash>, Vec<BlockRef>),
    /// The node's answers are of more than one chain: start over.
    Again,
}

/// The recent chain and the walk that keeps it at the node's tip.
///
/// Only hashes are trusted: a header hashes to the hash it was asked for by, so the parent it names is its
/// parent ([`Header`]), and a block's place is what follows from that (`spec/04` CS-021). Heights are
/// compared as a check.
pub struct Follower {
    chain: Chain,
    recent: Recent,
}

impl Follower {
    /// One that has not looked yet and will remember `max` blocks ([`RECENT`]).
    pub fn new(chain: Chain, max: usize) -> Self {
        Self {
            chain,
            recent: Recent::new(max),
        }
    }

    /// The tip at the last look.
    pub fn tip(&self) -> Option<&BlockRef> {
        self.recent.tip()
    }

    /// The block of the recent chain at a height.
    pub fn at(&self, height: u32) -> Option<&BlockRef> {
        self.recent.at(height)
    }

    /// The recent chain, oldest first.
    pub fn recent(&self) -> impl Iterator<Item = &BlockRef> {
        self.recent.blocks.iter()
    }

    /// Looks at the node's tip and moves the recent chain there. `None` when the tip is where it was.
    ///
    /// On an error nothing has moved. [`ChainError::Unsettled`] means that the chain changed under every
    /// one of [`WALKS`] attempts; the next look starts afresh.
    pub fn sync(&mut self, urgency: Urgency) -> Result<Option<TipChange>, ChainError> {
        for _ in 0..WALKS {
            let best = self.chain.best_hash(urgency)?;
            if self.recent.tip().is_some_and(|tip| tip.hash == best) {
                return Ok(None);
            }
            if let Walk::Joined(fork, path) = self.walk(best, urgency)? {
                return Ok(Some(self.apply(fork, path)));
            }
        }
        Err(ChainError::Unsettled)
    }

    /// From `best` back to the recent chain, to a genesis block, or as far as blocks are remembered.
    fn walk(&self, best: BlockHash, urgency: Urgency) -> Result<Walk, ChainError> {
        let mut path: Vec<BlockRef> = Vec::new();
        let mut fetched: HashMap<BlockHash, Header> = HashMap::new();
        let mut wanted = best;
        loop {
            // One more than the child's is checked below; this is the parent's side of it.
            let fits = |height: u32| {
                path.last()
                    .is_none_or(|child| height.checked_add(1) == Some(child.height))
            };
            if let Some(height) = self.recent.heights.get(&wanted) {
                return Ok(if fits(*height) {
                    Walk::Joined(Some(wanted), path)
                } else {
                    Walk::Again
                });
            }
            if path.len() >= self.recent.max {
                return Ok(Walk::Joined(None, path));
            }
            if path.len() >= ONE_AT_A_TIME
                && !fetched.contains_key(&wanted)
                && let Some(child) = path.last()
            {
                fetched = self.fetch_below(child.height, urgency)?;
            }
            let header = match fetched.remove(&wanted) {
                Some(header) => header,
                None => match self.chain.header(&wanted, urgency) {
                    Ok(Some(header)) => header,
                    Ok(None) | Err(ChainError::WrongHash(_)) => return Ok(Walk::Again),
                    Err(error) => return Err(error),
                },
            };
            let Some(height) = header.height.filter(|_| header.is_active()) else {
                return Ok(Walk::Again);
            };
            if !fits(height) || header.prev.is_none() != (height == 0) {
                return Ok(Walk::Again);
            }
            path.push(BlockRef {
                hash: wanted,
                prev: header.prev,
                height,
                chain_work: header.chain_work,
            });
            match header.prev {
                Some(prev) => wanted = prev,
                None => return Ok(Walk::Joined(None, path)),
            }
        }
    }

    /// The headers of the [`AT_ONCE`] blocks below `height` that the active chain has now, and none of the
    /// recent chain's heights. They only save the walk its single requests: it takes the ones it comes to
    /// by hash and asks for the others itself.
    fn fetch_below(
        &self,
        height: u32,
        urgency: Urgency,
    ) -> Result<HashMap<BlockHash, Header>, ChainError> {
        let at_once = u32::try_from(self.chain.link().limits().batch_max)
            .unwrap_or(u32::MAX)
            .min(AT_ONCE);
        let known = self
            .recent
            .tip()
            .filter(|tip| tip.height < height)
            .map_or(0, |tip| tip.height);
        let lowest = height.saturating_sub(at_once).max(known);
        let hashes: Vec<BlockHash> = self
            .chain
            .hashes_at(lowest..height, urgency)?
            .into_iter()
            .flatten()
            .collect();
        let mut fetched = HashMap::new();
        for (hash, header) in hashes.iter().zip(self.chain.headers(&hashes, urgency)?) {
            match header {
                Ok(Some(header)) => {
                    fetched.insert(*hash, header);
                }
                Ok(None) | Err(ChainError::WrongHash(_)) => {}
                // An answer of the node inside the batch; the walk meets it again if it needs the block.
                Err(ChainError::Link(LinkError::Node(_))) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(fetched)
    }

    /// Moves the recent chain: back to `fork`, then along `path`, which is newest first.
    fn apply(&mut self, fork: Option<BlockHash>, path: Vec<BlockRef>) -> TipChange {
        let old_tip = self.recent.tip().copied();
        let mut disconnected = Vec::new();
        match fork {
            Some(fork) => {
                while self.recent.tip().is_some_and(|tip| tip.hash != fork) {
                    disconnected.extend(self.recent.pop());
                }
            }
            None => self.recent = Recent::new(self.recent.max),
        }
        let connected: Vec<BlockRef> = path.into_iter().rev().collect();
        for block in &connected {
            self.recent.push(*block);
        }
        TipChange {
            reset: fork.is_none(),
            disconnected,
            connected,
            old_tip,
        }
    }
}

impl std::fmt::Debug for Follower {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Follower")
            .field("tip", &self.recent.tip())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::{BlockRef, Recent, TipChange};
    use crate::hash::BlockHash;

    /// Block `n` of branch `branch`, with `work` behind it.
    fn block(branch: u8, height: u32, work: u8) -> BlockRef {
        let hash = |height: u32| {
            let mut bytes = [branch; 32];
            bytes[..4].copy_from_slice(&height.to_le_bytes());
            BlockHash::from_bytes(bytes)
        };
        let mut chain_work = [0; 32];
        chain_work[31] = work;
        BlockRef {
            hash: hash(height),
            prev: height.checked_sub(1).map(hash),
            height,
            chain_work,
        }
    }

    #[test]
    fn the_recent_chain_forgets_the_oldest() {
        let mut recent = Recent::new(3);
        for height in 5..10 {
            recent.push(block(1, height, 0));
        }
        assert_eq!(recent.blocks.len(), 3);
        assert_eq!(recent.heights.len(), 3);
        assert_eq!(recent.at(6), None);
        assert_eq!(recent.at(7), Some(&block(1, 7, 0)));
        assert_eq!(recent.at(9), recent.tip());
        assert_eq!(recent.at(10), None);
        assert_eq!(recent.pop(), Some(block(1, 9, 0)));
        assert_eq!(recent.tip(), Some(&block(1, 8, 0)));
        assert_eq!(recent.heights.len(), 2);
    }

    /// `core:src/validation.cpp:3263`, `:3435`, `:3693`.
    #[test]
    fn block_notifications_are_cores() {
        let change = |reset, old_tip, connected: &[BlockRef]| TipChange {
            reset,
            disconnected: Vec::new(),
            connected: connected.to_vec(),
            old_tip,
        };
        let old = block(1, 10, 20);
        // The first look: nothing is new.
        let first = block(1, 10, 20);
        assert_eq!(change(true, None, &[first]).notified(&first), []);
        // Three blocks on top: three.
        let three = [block(1, 11, 22), block(1, 12, 24), block(1, 13, 26)];
        assert_eq!(change(false, Some(old), &three).notified(&three[2]), three);
        // A reorg of two to three: the blocks with no more work than the old tip are not told about.
        let branch = [block(2, 9, 18), block(2, 10, 20), block(2, 11, 22)];
        assert_eq!(
            change(false, Some(old), &branch).notified(&branch[2]),
            [branch[2]]
        );
        // A heavier block among them, then more: from that one on.
        let branch = [block(2, 9, 21), block(2, 10, 23)];
        assert_eq!(
            change(false, Some(old), &branch).notified(&branch[1]),
            branch
        );
        // The chain was cut: its new tip, with or without another branch on it.
        let cut = block(1, 8, 16);
        assert_eq!(change(false, Some(old), &[]).notified(&cut), [cut]);
        let other = block(2, 9, 18);
        assert_eq!(change(false, Some(old), &[other]).notified(&other), [other]);
        // Too far to know.
        assert_eq!(
            change(true, Some(old), &three).notified(&three[2]),
            [three[2]]
        );
    }
}
