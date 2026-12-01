//! `rbw-chain`'s end.

use std::num::NonZeroUsize;
use std::os::unix::net::UnixStream;

use rbw_rpc_model::RpcError;
use rbw_worker::{Call, Handler, ServeError, serve};

use crate::error::QueryError;
use crate::query::Query;
use crate::source::ChainSource;
use crate::wire::{put_coin, put_hash, put_header, put_option};

struct Answers<'a, S>(&'a S);

impl<S: ChainSource> Handler for Answers<'_, S> {
    fn call(&self, call: &Call) -> Result<Vec<u8>, RpcError> {
        // An asker of this build sends nothing else, and what does is told so.
        let answer = match Query::read(&call.method, &call.params) {
            Some(query) => answer(self.0, &query),
            None => Err(QueryError::Failed("not a question".to_owned())),
        };
        Ok(answer.unwrap_or_else(|error| error.to_bytes()))
    }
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
