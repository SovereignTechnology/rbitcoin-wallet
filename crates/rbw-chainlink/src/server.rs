//! `rbw-chain`'s end.

use std::num::NonZeroUsize;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use rbw_rpc_model::RpcError;
use rbw_worker::{Call, Handler, ServeError, serve};

use crate::error::QueryError;
use crate::limit::{self, Asked};
use crate::query::Query;
use crate::source::ChainSource;
use crate::wallet::WalletChain;
use crate::wallet_query::WalletQuery;
use crate::wire::{
    put_ancestors, put_broadcast, put_chain_state, put_coin, put_fee_estimate, put_filters,
    put_hash, put_header, put_i64, put_mempool, put_mempool_entry, put_option, put_policy,
    put_transaction, put_txid, put_txids,
};

fn no_question() -> QueryError {
    // An asker of this build sends nothing else, and what does is told so.
    QueryError::Failed("not a question".to_owned())
}

/// Runs one question under the limit that stands in front of its operands (`limit::to_bytes`), which holds for what the
/// source asks the node in its turn. One that nobody waits for any more is not begun.
fn within(
    call: &Call,
    run: impl FnOnce(&[u8]) -> Result<Vec<u8>, QueryError>,
) -> Result<Vec<u8>, RpcError> {
    let answer = match limit::read(&call.params) {
        None => Err(no_question()),
        Some((Asked::TooLate, _)) => Err(QueryError::Late),
        Some((Asked::By(deadline), operands)) => limit::by(deadline, || run(operands)),
        Some((Asked::AtLength, operands)) => limit::at_length(|| run(operands)),
    };
    Ok(answer.unwrap_or_else(|error| error.to_bytes()))
}

struct Answers<'a, S>(&'a S);

impl<S: ChainSource> Handler for Answers<'_, S> {
    fn call(&self, call: &Call) -> Result<Vec<u8>, RpcError> {
        within(call, |operands| match Query::read(&call.method, operands) {
            Some(query) => answer(self.0, &query),
            None => Err(no_question()),
        })
    }
}

struct WalletAnswers<'a, S>(&'a S);

impl<S: WalletChain> Handler for WalletAnswers<'_, S> {
    fn call(&self, call: &Call) -> Result<Vec<u8>, RpcError> {
        within(call, |operands| {
            if let Some(query) = Query::read(&call.method, operands) {
                answer(self.0, &query)
            } else if let Some(query) = WalletQuery::read(&call.method, operands) {
                wallet_answer(self.0, &query)
            } else {
                Err(no_question())
            }
        })
    }
}

fn wallet_answer(source: &impl WalletChain, query: &WalletQuery) -> Result<Vec<u8>, QueryError> {
    let mut out = vec![0];
    match query {
        WalletQuery::WaitForTip { known, millis } => {
            source.wait_for_tip(known, Duration::from_millis(u64::from(*millis)))?;
        }
        WalletQuery::State => put_chain_state(&mut out, &source.state()?),
        WalletQuery::MaxTime(hash) => {
            put_option(&mut out, source.max_time(hash)?.as_ref(), put_i64);
        }
        WalletQuery::FirstAtLeast {
            min_time,
            min_height,
        } => {
            let first = source.first_at_least(*min_time, *min_height)?;
            put_option(&mut out, first.as_ref(), put_hash);
        }
        WalletQuery::Ancestors { block, from, count } => {
            let ancestors = source.ancestors(block, *from, *count)?;
            put_option(&mut out, ancestors.as_ref(), |out, ancestors| {
                put_ancestors(out, ancestors);
            });
        }
        WalletQuery::MempoolEntries(txids) => {
            for entry in source.mempool_entries(txids)? {
                put_option(&mut out, entry.as_ref(), put_mempool_entry);
            }
        }
        WalletQuery::MempoolCluster(txid) => {
            let cluster = source.mempool_cluster(txid)?;
            put_option(&mut out, cluster.as_ref(), |out, txids| {
                put_txids(out, txids);
            });
        }
        WalletQuery::Spenders(outputs) => {
            for spender in source.spenders(outputs)? {
                put_option(&mut out, spender.as_ref(), put_txid);
            }
        }
        WalletQuery::Policy => put_policy(&mut out, &source.policy()?),
        WalletQuery::FeeEstimate {
            target,
            conservative,
        } => put_fee_estimate(&mut out, &source.fee_estimate(*target, *conservative)?),
        WalletQuery::Broadcast {
            transaction,
            any_fee,
        } => put_broadcast(&mut out, &source.broadcast(transaction, *any_fee)?),
    }
    Ok(out)
}

fn answer(source: &impl ChainSource, query: &Query) -> Result<Vec<u8>, QueryError> {
    let mut out = vec![0];
    match query {
        Query::BestHash => put_hash(&mut out, &source.best_hash()?),
        Query::HashAt(height) => put_option(&mut out, source.hash_at(*height)?.as_ref(), put_hash),
        Query::Header(hash) => put_option(&mut out, source.header(hash)?.as_ref(), put_header),
        Query::RawBlock(hash) => out.extend_from_slice(source.raw_block(hash)?.bytes()),
        Query::Coins {
            outputs,
            include_mempool,
        } => {
            for coin in source.coins(outputs, *include_mempool)? {
                put_option(&mut out, coin.as_ref(), put_coin);
            }
        }
        Query::RawTransaction(txid) => {
            let transaction = source.raw_transaction(txid)?;
            put_option(&mut out, transaction.as_ref(), |out, transaction| {
                out.extend_from_slice(transaction.bytes());
            });
        }
        Query::TransactionBlock(txid) => {
            put_option(&mut out, source.transaction_block(txid)?.as_ref(), put_hash);
        }
        Query::Mempool => put_option(&mut out, source.mempool()?.as_ref(), put_mempool),
        Query::Transactions(txids) => {
            for transaction in source.transactions(txids)? {
                put_option(&mut out, transaction.as_ref(), put_transaction);
            }
        }
        Query::HasFilters => out.push(u8::from(source.has_filters()?)),
        Query::Filters { first, count } => {
            put_filters(&mut out, &source.filters(first, *count)?);
        }
    }
    Ok(out)
}

/// Answers the questions that come over `stream` from `source`, on `threads` threads, until the asker closes it or
/// the reading side is shut down, and returns once the questions in progress are answered.
pub fn serve_queries(
    stream: &UnixStream,
    threads: NonZeroUsize,
    source: &impl ChainSource,
) -> Result<(), ServeError> {
    serve(stream, threads, &Answers(source))
}

/// [`serve_queries`] for a wallet process, which may ask more.
pub fn serve_wallet_queries(
    stream: &UnixStream,
    threads: NonZeroUsize,
    source: &impl WalletChain,
) -> Result<(), ServeError> {
    serve(stream, threads, &WalletAnswers(source))
}
