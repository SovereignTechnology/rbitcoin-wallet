//! The questions of [`rbw_chainlink`], answered from the node.

use std::sync::atomic::{AtomicBool, Ordering};

use rbw_chainlink::{
    BlockHash, ChainSource, Coin, Header, OutPoint, QueryError, RawBlock, RawTransaction, Txid,
};
use rbw_nodelink::{LinkError, Urgency};

use crate::error::ChainError;
use crate::network::Network;
use crate::query::Chain;

/// The chain as the processes without a network see it. Nothing is answered before the node is known to be of the
/// right network (`spec/04` CS-002): by the watcher, or by the first question that comes before it has looked.
#[derive(Debug)]
pub(crate) struct Questions {
    chain: Chain,
    network: Network,
    verified: AtomicBool,
}

/// What a process without a network is told. No text of the node is in it: that can repeat what was asked, and goes
/// to a caller in no other way either.
fn told(error: ChainError) -> QueryError {
    if error.is_not_serving() {
        return QueryError::NotServing;
    }
    match error {
        ChainError::WrongNetwork => QueryError::NotServing,
        ChainError::Link(LinkError::Overloaded) => QueryError::Overloaded,
        ChainError::Link(LinkError::Interrupted) => QueryError::Interrupted,
        ChainError::BlockUnknown => QueryError::BlockUnknown,
        ChainError::BlockPruned => QueryError::BlockPruned,
        ChainError::BlockUnavailable => QueryError::BlockUnavailable,
        other => QueryError::Failed(other.to_string()),
    }
}

impl Questions {
    pub(crate) fn new(chain: Chain, network: Network) -> Self {
        Self {
            chain,
            network,
            verified: AtomicBool::new(false),
        }
    }

    /// The watcher's word: the node is of the right network, or is gone, after which another may be there.
    pub(crate) fn set_verified(&self, verified: bool) {
        self.verified.store(verified, Ordering::SeqCst);
    }

    /// Runs one question, after the check of the network.
    fn ask<T>(
        &self,
        question: impl FnOnce(&Chain, Urgency) -> Result<T, ChainError>,
    ) -> Result<T, QueryError> {
        let urgency = Urgency::bulk();
        let checked = || -> Result<T, ChainError> {
            if !self.verified.load(Ordering::SeqCst) {
                if !self.network.is_of(&self.chain, urgency)? {
                    return Err(ChainError::WrongNetwork);
                }
                self.set_verified(true);
            }
            question(&self.chain, urgency)
        };
        checked().map_err(told)
    }
}

impl ChainSource for Questions {
    fn best_hash(&self) -> Result<BlockHash, QueryError> {
        self.ask(|chain, urgency| chain.best_hash(urgency))
    }

    fn hash_at(&self, height: u32) -> Result<Option<BlockHash>, QueryError> {
        self.ask(|chain, urgency| chain.hash_at(height, urgency))
    }

    fn header(&self, hash: &BlockHash) -> Result<Option<Header>, QueryError> {
        self.ask(|chain, urgency| chain.header(hash, urgency))
    }

    fn raw_block(&self, hash: &BlockHash) -> Result<RawBlock, QueryError> {
        self.ask(|chain, urgency| chain.raw_block(hash, urgency))
    }

    fn coins(
        &self,
        outputs: &[OutPoint],
        include_mempool: bool,
    ) -> Result<Vec<Option<Coin>>, QueryError> {
        self.ask(|chain, urgency| chain.coins(outputs, include_mempool, urgency))
    }

    fn raw_transaction(&self, txid: &Txid) -> Result<Option<RawTransaction>, QueryError> {
        self.ask(|chain, urgency| chain.raw_transaction(txid, urgency))
    }

    fn transaction_block(&self, txid: &Txid) -> Result<Option<BlockHash>, QueryError> {
        self.ask(|chain, urgency| chain.transaction_block(txid, urgency))
    }
}
