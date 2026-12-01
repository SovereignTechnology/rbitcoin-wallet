//! The questions.

use crate::block::{Coin, RawBlock, RawTransaction};
use crate::error::QueryError;
use crate::hash::{BlockHash, OutPoint, Txid};
use crate::header::Header;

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
}
