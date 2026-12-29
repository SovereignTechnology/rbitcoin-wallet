//! The questions of [`rbw_chainlink`], answered from the node.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError, TryLockError};
use std::thread;
use std::time::{Duration, Instant};

use rbw_chainlink::{
    Ancestor, BlockFilter, BlockHash, Broadcast, ChainSource, ChainState, Coin, FeeEstimate,
    Header, Mempool, MempoolEntry, OutPoint, Policy, QueryError, RawBlock, RawTransaction, Txid,
    WAIT_MAX, WalletChain, limit,
};
use rbw_nodelink::{LinkError, Urgency};

use crate::error::ChainError;
use crate::network::Network;
use crate::query::Chain;
use crate::walked::Walked;

/// The chain as the processes without a network see it. Nothing is answered before the node is known to be of the
/// right network (`spec/04` CS-002): by the watcher, or by the first question that comes before it has looked.
///
/// How long a question may take is the asker's to say ([`limit`]). One with a deadline is somebody's who waits: it goes
/// first and has the reserved connection (`spec/04` CS-080). One without is a rescan's, or of the thread that follows the
/// chain: it is tried again for as long as the node is overloaded, and gives way to the others (CS-045).
///
/// The chain it has walked is one for all who ask, and so is the cache of raw blocks ([`Chain::raw_block`]): what several
/// wallets ask of the same blocks costs the node what one wallet's questions do (`spec/04` CS-005, CS-008). Who reads
/// further on in the walked chain holds it meanwhile, and the others wait for what it reads, each no longer than it may.
pub(crate) struct Questions {
    chain: Chain,
    network: Network,
    verified: AtomicBool,
    board: Mutex<Board>,
    changed: Condvar,
    walked: Mutex<Walked>,
}

/// What those see who wait for a tip.
#[derive(Default)]
struct Board {
    /// The tip the watcher is at.
    tip: Option<BlockHash>,
    /// The process is being stopped: nobody waits any more.
    closed: bool,
}

/// How often one who has a deadline looks whether the walked chain is free.
const WALKED_PAUSE: Duration = Duration::from_millis(5);

impl fmt::Debug for Questions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Questions").finish_non_exhaustive()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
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
        ChainError::Link(LinkError::TimedOut) => QueryError::Late,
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
            board: Mutex::default(),
            changed: Condvar::new(),
            walked: Mutex::default(),
        }
    }

    /// The watcher's word: the node is of the right network, or is gone, after which another may be there.
    pub(crate) fn set_verified(&self, verified: bool) {
        self.verified.store(verified, Ordering::SeqCst);
    }

    /// The watcher's word: the tip it is at.
    pub(crate) fn set_tip(&self, tip: BlockHash) {
        lock(&self.board).tip = Some(tip);
        self.changed.notify_all();
    }

    /// Nobody waits any more, now and from now on.
    pub(crate) fn close(&self) {
        lock(&self.board).closed = true;
        self.changed.notify_all();
    }

    /// Runs one question, after the check of the network.
    fn ask<T>(
        &self,
        question: impl FnOnce(&Chain, Urgency) -> Result<T, ChainError>,
    ) -> Result<T, QueryError> {
        let urgency = limit::deadline().map_or_else(Urgency::bulk, Urgency::barrier);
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

    /// The walked chain, once nobody else reads on in it, or not in time.
    fn walked(&self) -> Result<MutexGuard<'_, Walked>, ChainError> {
        let Some(deadline) = limit::deadline() else {
            return Ok(lock(&self.walked));
        };
        loop {
            match self.walked.try_lock() {
                Ok(walked) => return Ok(walked),
                Err(TryLockError::Poisoned(error)) => return Ok(error.into_inner()),
                Err(TryLockError::WouldBlock) if Instant::now() >= deadline => {
                    return Err(LinkError::TimedOut.into());
                }
                Err(TryLockError::WouldBlock) => thread::sleep(WALKED_PAUSE),
            }
        }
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

    fn mempool(&self) -> Result<Option<Mempool>, QueryError> {
        self.ask(|chain, urgency| chain.mempool(urgency))
    }

    fn transactions(&self, txids: &[Txid]) -> Result<Vec<Option<RawTransaction>>, QueryError> {
        self.ask(|chain, urgency| chain.raw_transactions(txids, urgency))
    }

    fn has_filters(&self) -> Result<bool, QueryError> {
        self.ask(|chain, urgency| chain.has_filters(urgency))
    }

    fn filters(&self, first: &BlockHash, count: u32) -> Result<Vec<BlockFilter>, QueryError> {
        self.ask(|chain, urgency| chain.filters(first, count, urgency))
    }
}

impl WalletChain for Questions {
    fn wait_for_tip(&self, known: &BlockHash, wait: Duration) -> Result<(), QueryError> {
        let board = lock(&self.board);
        // Not locked while it waits. A tip that comes back within the wait is no news to a caller that looks itself.
        let _ = self
            .changed
            .wait_timeout_while(board, wait.min(WAIT_MAX), |board| {
                !board.closed && board.tip.is_none_or(|tip| tip == *known)
            })
            .unwrap_or_else(PoisonError::into_inner);
        Ok(())
    }

    fn state(&self) -> Result<ChainState, QueryError> {
        let info = self.ask(|chain, urgency| chain.info(urgency))?;
        Ok(ChainState {
            blocks: info.blocks,
            headers: info.headers,
            initial_download: info.initial_download,
            pruned: info.pruned,
            prune_height: info.prune_height,
        })
    }

    fn max_time(&self, hash: &BlockHash) -> Result<Option<i64>, QueryError> {
        self.ask(|chain, urgency| {
            if let Some(time) = self.walked()?.known_max_time(hash) {
                return Ok(Some(time));
            }
            // Asked without the walked chain held: a block deep down, which a rescan asks about, is no other's.
            let Some(header) = chain.header(hash, urgency)? else {
                return Ok(None);
            };
            self.walked()?.max_time(chain, header, urgency).map(Some)
        })
    }

    fn first_at_least(
        &self,
        min_time: i64,
        min_height: u32,
    ) -> Result<Option<BlockHash>, QueryError> {
        self.ask(|chain, urgency| {
            self.walked()?
                .first_at_least(chain, min_time, min_height, urgency)
        })
    }

    fn ancestors(
        &self,
        block: &BlockHash,
        from: u32,
        count: u32,
    ) -> Result<Option<Vec<Ancestor>>, QueryError> {
        self.ask(|chain, urgency| self.walked()?.ancestors(chain, block, from, count, urgency))
    }

    fn mempool_entries(&self, txids: &[Txid]) -> Result<Vec<Option<MempoolEntry>>, QueryError> {
        self.ask(|chain, urgency| chain.mempool_entries(txids, urgency))
    }

    fn mempool_cluster(&self, txid: &Txid) -> Result<Option<Vec<Txid>>, QueryError> {
        self.ask(|chain, urgency| chain.mempool_cluster(txid, urgency))
    }

    fn spenders(&self, outputs: &[OutPoint]) -> Result<Vec<Option<Txid>>, QueryError> {
        self.ask(|chain, urgency| chain.spenders(outputs, urgency))
    }

    fn policy(&self) -> Result<Policy, QueryError> {
        self.ask(|chain, urgency| chain.policy(urgency))
    }

    fn fee_estimate(&self, target: u32, conservative: bool) -> Result<FeeEstimate, QueryError> {
        self.ask(|chain, urgency| chain.fee_estimate(target, conservative, urgency))
    }

    fn broadcast(
        &self,
        transaction: &RawTransaction,
        any_fee: bool,
    ) -> Result<Broadcast, QueryError> {
        self.ask(|chain, urgency| chain.broadcast(transaction, any_fee, urgency))
    }
}
