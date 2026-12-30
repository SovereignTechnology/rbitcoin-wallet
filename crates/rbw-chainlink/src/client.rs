//! The asker's end.

use std::io;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use rbw_worker::{Call, CallError, Client, Pending, Reply};

use crate::block::{Coin, RawBlock, RawTransaction};
use crate::error::QueryError;
use crate::hash::{BlockHash, OutPoint, Txid};
use crate::header::Header;
use crate::limit::{self, Stop};
use crate::query::Query;
use crate::source::ChainSource;
use crate::wallet::{
    ANCESTORS_MAX, Ancestor, BlockFilter, Broadcast, ChainState, FILTERS_MAX, FeeEstimate, Mempool,
    MempoolEntry, Policy, WAIT_MAX, WalletChain,
};
use crate::wallet_query::WalletQuery;
use crate::wire::Reader;

/// How much longer than a question's deadline the answer is waited for: `rbw-chain` knows the deadline, and says itself
/// what came of the question by then.
const GRACE: Duration = Duration::from_millis(500);

/// How often a question that can be called off looks whether it was.
const LOOK: Duration = Duration::from_millis(100);

/// Asks over a socket. Any thread asks, and waits for its own answer as long as [`limit`] says; a clone is the same
/// connection.
#[derive(Debug, Clone)]
pub struct ChainClient {
    client: Client,
    /// What nobody said anything of takes as long as it takes.
    at_length: bool,
}

impl ChainClient {
    /// Takes the connection and starts the thread that reads from it.
    pub fn new(stream: UnixStream) -> io::Result<Self> {
        Ok(Self {
            client: Client::new(stream)?,
            at_length: false,
        })
    }

    /// For an asker that holds nothing others wait for: a question of which [`limit`] was told nothing takes as long as it
    /// takes.
    #[must_use]
    pub fn at_length(self) -> Self {
        Self {
            at_length: true,
            ..self
        }
    }

    /// Ends the connection: whoever waits is told that `rbw-chain` has stopped.
    pub fn close(&self) {
        self.client.close();
    }

    fn ask<T>(
        &self,
        query: &Query,
        read: impl FnOnce(&mut Reader<'_>) -> Option<T>,
    ) -> Result<T, QueryError> {
        self.exchange(query.name(), query.operands(), read)
    }

    fn ask_wallet<T>(
        &self,
        query: &WalletQuery,
        read: impl FnOnce(&mut Reader<'_>) -> Option<T>,
    ) -> Result<T, QueryError> {
        self.exchange(query.name(), query.operands(), read)
    }

    fn exchange<T>(
        &self,
        name: &str,
        operands: Vec<u8>,
        read: impl FnOnce(&mut Reader<'_>) -> Option<T>,
    ) -> Result<T, QueryError> {
        let deadline = if self.at_length && limit::is_usual() {
            None
        } else {
            limit::deadline()
        };
        let call = Call {
            method: name.into(),
            user: Vec::new(),
            peer: None,
            wallet: None,
            file: None,
            params: [&limit::to_bytes(deadline)[..], &operands].concat(),
        };
        drop(operands);
        let answer = match self.reply(&call, deadline)? {
            Reply::Result(answer) => answer,
            // What a handler that panicked is answered.
            Reply::Error { .. } => {
                return Err(QueryError::Failed("rbw-chain failed to answer".to_owned()));
            }
        };
        let mut reader = Reader::new(&answer);
        match reader.u8() {
            Some(0) => read(&mut reader).and_then(|value| reader.end(value)),
            Some(number) => return Err(read_error(number, reader)),
            None => None,
        }
        .ok_or_else(QueryError::malformed)
    }

    /// Asks, and waits for as long as the thread's [`limit`] says.
    fn reply(&self, call: &Call, deadline: Option<Instant>) -> Result<Reply, QueryError> {
        let stop = limit::stop();
        let is_stopped = || stop.as_ref().is_some_and(Stop::is_set);
        if is_stopped() {
            return Err(QueryError::Interrupted);
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(QueryError::Late);
        }
        // `rbw-chain` does not read on while all of its threads are busy.
        let called_off = stop.as_ref().map(|_| &is_stopped as &dyn Fn() -> bool);
        let begun = self.client.begin_while(call, deadline, called_off);
        let pending = begun.map_err(|error| match error {
            CallError::NotTaken if is_stopped() => QueryError::Interrupted,
            error => failed(error),
        })?;
        match (deadline, &stop) {
            (None, None) => pending.wait().map_err(failed),
            (None, stop) => wait(&pending, None, stop.as_ref()),
            (Some(deadline), stop) => wait(&pending, deadline.checked_add(GRACE), stop.as_ref()),
        }
    }
}

/// Waits for the reply until then, or until the asker is told to stop. A reply that comes later is for nobody.
fn wait(
    pending: &Pending,
    until: Option<Instant>,
    stop: Option<&Stop>,
) -> Result<Reply, QueryError> {
    loop {
        let left = until.map_or(LOOK, |until| {
            until.saturating_duration_since(Instant::now())
        });
        let time = if stop.is_some() { left.min(LOOK) } else { left };
        if let Some(reply) = pending.wait_for(time) {
            return reply.map_err(failed);
        }
        if stop.is_some_and(Stop::is_set) {
            return Err(QueryError::Interrupted);
        }
        if left.is_zero() {
            return Err(QueryError::Late);
        }
    }
}

fn failed(error: CallError) -> QueryError {
    match error {
        CallError::Gone => QueryError::gone(),
        CallError::NotTaken => QueryError::Late,
        CallError::TooLong => QueryError::Failed(error.to_string()),
    }
}

/// Whether a list can be the ancestors of `block` that were asked for: no more than `count`, the block itself last if it is
/// among them, and a list that is shorter ends with it.
fn ancestors_fit(ancestors: &[Ancestor], block: &BlockHash, count: u32) -> bool {
    let at = ancestors
        .iter()
        .position(|ancestor| ancestor.hash == *block);
    let len = ancestors.len();
    u32::try_from(len).is_ok_and(|len| len <= count)
        && at.is_none_or(|at| at + 1 == len)
        && (at.is_some() || len == 0 || u32::try_from(len) == Ok(count))
}

fn read_error(number: u8, rest: Reader<'_>) -> QueryError {
    QueryError::read(number, rest).unwrap_or_else(QueryError::malformed)
}

impl ChainSource for ChainClient {
    fn best_hash(&self) -> Result<BlockHash, QueryError> {
        self.ask(&Query::BestHash, |reader| reader.block_hash())
    }

    fn hash_at(&self, height: u32) -> Result<Option<BlockHash>, QueryError> {
        self.ask(&Query::HashAt(height), |reader| {
            reader.option(Reader::block_hash)
        })
    }

    fn header(&self, hash: &BlockHash) -> Result<Option<Header>, QueryError> {
        self.ask(&Query::Header(*hash), |reader| {
            let header = reader.option(Reader::header)?;
            let fits = header
                .as_ref()
                .is_none_or(|header| header.hash == *hash && header.is_consistent());
            fits.then_some(header)
        })
    }

    fn raw_block(&self, hash: &BlockHash) -> Result<RawBlock, QueryError> {
        self.ask(&Query::RawBlock(*hash), |reader| {
            RawBlock::checked(reader.rest().to_vec(), hash)
        })
    }

    fn coins(
        &self,
        outputs: &[OutPoint],
        include_mempool: bool,
    ) -> Result<Vec<Option<Coin>>, QueryError> {
        let query = Query::Coins {
            outputs: outputs.to_vec(),
            include_mempool,
        };
        self.ask(&query, |reader| {
            outputs
                .iter()
                .map(|_| reader.option(Reader::coin))
                .collect()
        })
    }

    fn raw_transaction(&self, txid: &Txid) -> Result<Option<RawTransaction>, QueryError> {
        self.ask(&Query::RawTransaction(*txid), |reader| {
            reader.option(|reader| RawTransaction::checked(reader.rest().to_vec(), txid))
        })
    }

    fn transaction_block(&self, txid: &Txid) -> Result<Option<BlockHash>, QueryError> {
        self.ask(&Query::TransactionBlock(*txid), |reader| {
            reader.option(Reader::block_hash)
        })
    }

    fn mempool(&self) -> Result<Option<Mempool>, QueryError> {
        self.ask(&Query::Mempool, |reader| reader.option(Reader::mempool))
    }

    fn transactions(&self, txids: &[Txid]) -> Result<Vec<Option<RawTransaction>>, QueryError> {
        self.ask(&Query::Transactions(txids.to_vec()), |reader| {
            txids
                .iter()
                .map(|txid| {
                    let transaction = reader.option(Reader::transaction)?;
                    let fits = transaction.as_ref().is_none_or(|it| it.txid() == txid);
                    fits.then_some(transaction)
                })
                .collect()
        })
    }

    fn has_filters(&self) -> Result<bool, QueryError> {
        self.ask(&Query::HasFilters, |reader| reader.flag())
    }

    fn filters(&self, first: &BlockHash, count: u32) -> Result<Vec<BlockFilter>, QueryError> {
        let count = count.min(FILTERS_MAX);
        let query = Query::Filters {
            first: *first,
            count,
        };
        self.ask(&query, |reader| {
            let filters = reader.filters()?;
            let fits = u32::try_from(filters.len()).is_ok_and(|len| len <= count)
                && filters.first().is_none_or(|row| row.block == *first);
            fits.then_some(filters)
        })
    }
}

impl WalletChain for ChainClient {
    fn wait_for_tip(&self, known: &BlockHash, wait: Duration) -> Result<(), QueryError> {
        let query = WalletQuery::WaitForTip {
            known: *known,
            millis: u32::try_from(wait.min(WAIT_MAX).as_millis()).unwrap_or(u32::MAX),
        };
        self.ask_wallet(&query, |_| Some(()))
    }

    fn state(&self) -> Result<ChainState, QueryError> {
        self.ask_wallet(&WalletQuery::State, |reader| reader.chain_state())
    }

    fn max_time(&self, hash: &BlockHash) -> Result<Option<i64>, QueryError> {
        self.ask_wallet(&WalletQuery::MaxTime(*hash), |reader| {
            reader.option(Reader::i64)
        })
    }

    fn first_at_least(
        &self,
        min_time: i64,
        min_height: u32,
    ) -> Result<Option<BlockHash>, QueryError> {
        let query = WalletQuery::FirstAtLeast {
            min_time,
            min_height,
        };
        self.ask_wallet(&query, |reader| reader.option(Reader::block_hash))
    }

    fn ancestors(
        &self,
        block: &BlockHash,
        from: u32,
        count: u32,
    ) -> Result<Option<Vec<Ancestor>>, QueryError> {
        let count = count.min(ANCESTORS_MAX);
        let query = WalletQuery::Ancestors {
            block: *block,
            from,
            count,
        };
        self.ask_wallet(&query, |reader| {
            let ancestors = reader.option(Reader::ancestors)?;
            let fits = ancestors
                .as_deref()
                .is_none_or(|ancestors| ancestors_fit(ancestors, block, count));
            fits.then_some(ancestors)
        })
    }

    fn mempool_entries(&self, txids: &[Txid]) -> Result<Vec<Option<MempoolEntry>>, QueryError> {
        self.ask_wallet(&WalletQuery::MempoolEntries(txids.to_vec()), |reader| {
            txids
                .iter()
                .map(|_| reader.option(Reader::mempool_entry))
                .collect()
        })
    }

    fn mempool_cluster(&self, txid: &Txid) -> Result<Option<Vec<Txid>>, QueryError> {
        self.ask_wallet(&WalletQuery::MempoolCluster(*txid), |reader| {
            reader.option(Reader::txids)
        })
    }

    fn spenders(&self, outputs: &[OutPoint]) -> Result<Vec<Option<Txid>>, QueryError> {
        self.ask_wallet(&WalletQuery::Spenders(outputs.to_vec()), |reader| {
            outputs
                .iter()
                .map(|_| reader.option(Reader::txid))
                .collect()
        })
    }

    fn policy(&self) -> Result<Policy, QueryError> {
        self.ask_wallet(&WalletQuery::Policy, |reader| reader.policy())
    }

    fn fee_estimate(&self, target: u32, conservative: bool) -> Result<FeeEstimate, QueryError> {
        let query = WalletQuery::FeeEstimate {
            target,
            conservative,
        };
        self.ask_wallet(&query, |reader| reader.fee_estimate())
    }

    fn broadcast(
        &self,
        transaction: &RawTransaction,
        any_fee: bool,
    ) -> Result<Broadcast, QueryError> {
        let query = WalletQuery::Broadcast {
            transaction: transaction.clone(),
            any_fee,
        };
        self.ask_wallet(&query, |reader| reader.broadcast())
    }
}
