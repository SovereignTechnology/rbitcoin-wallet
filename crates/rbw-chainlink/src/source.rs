//! The questions.

use crate::block::{Coin, RawBlock, RawTransaction};
use crate::error::QueryError;
use crate::hash::{BlockHash, OutPoint, Txid};
use crate::header::Header;
use crate::wallet::{BlockFilter, Mempool};

/// The node's chain as somebody who may not talk to the node sees it. Every answer is of the moment it was given: two
/// of them can be of two chains, and what must fit together is put together by hash.
pub trait ChainSource: Sync {
    /// The hash of the tip.
    fn best_hash(&self) -> Result<BlockHash, QueryError>;

    /// The hash of the active chain's block at a height; `None` past the tip.
    fn hash_at(&self, height: u32) -> Result<Option<BlockHash>, QueryError>;

    /// The header of a block on the active chain or off it; `None` when the node does not know the block.
    fn header(&self, hash: &BlockHash) -> Result<Option<Header>, QueryError>;

    /// A whole block.
    fn raw_block(&self, hash: &BlockHash) -> Result<RawBlock, QueryError>;

    /// The unspent outputs among these, at most [`crate::COINS_MAX`] of them, each in its place: of the chain or, with
    /// `include_mempool`, of the mempool as well, where an output the mempool spends is not there.
    fn coins(
        &self,
        outputs: &[OutPoint],
        include_mempool: bool,
    ) -> Result<Vec<Option<Coin>>, QueryError>;

    /// A transaction of the mempool or the chain; `None` when the node has none with this txid.
    fn raw_transaction(&self, txid: &Txid) -> Result<Option<RawTransaction>, QueryError>;

    /// The block of the active chain that holds the transaction; `None` when the node knows none.
    fn transaction_block(&self, txid: &Txid) -> Result<Option<BlockHash>, QueryError>;

    /// What is in the mempool; `None` while the node has none to show.
    fn mempool(&self) -> Result<Option<Mempool>, QueryError>;

    /// The transactions among these, at most [`crate::TRANSACTIONS_MAX`] of them, each in its place.
    fn transactions(&self, txids: &[Txid]) -> Result<Vec<Option<RawTransaction>>, QueryError>;

    /// Whether the node makes basic filters of its blocks. It may not be done with all of them.
    fn has_filters(&self) -> Result<bool, QueryError>;

    /// The filters of a block and of those that follow it on the active chain, at most `count` and
    /// [`crate::FILTERS_MAX`]. Only its own when it is not on the active chain, and none when the node does not know it.
    fn filters(&self, first: &BlockHash, count: u32) -> Result<Vec<BlockFilter>, QueryError>;
}
