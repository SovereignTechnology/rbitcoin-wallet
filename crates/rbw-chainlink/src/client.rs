//! The asker's end.

use std::io;
use std::os::unix::net::UnixStream;

use rbw_worker::{Call, CallError, Client, Reply};

use crate::block::{Coin, RawBlock, RawTransaction};
use crate::error::QueryError;
use crate::hash::{BlockHash, OutPoint, Txid};
use crate::header::Header;
use crate::query::Query;
use crate::source::ChainSource;
use crate::wire::Reader;

/// Asks over a socket. Any thread asks, and waits for its own answer, for as long as it takes; a clone is the same
/// connection.
#[derive(Debug, Clone)]
pub struct ChainClient {
    client: Client,
}

impl ChainClient {
    /// Takes the connection and starts the thread that reads from it.
    pub fn new(stream: UnixStream) -> io::Result<Self> {
        Ok(Self {
            client: Client::new(stream)?,
        })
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
        let call = Call {
            method: query.name().into(),
            user: Vec::new(),
            peer: None,
            wallet: None,
            params: query.operands(),
        };
        let answer = match self.client.call(&call) {
            Ok(Reply::Result(answer)) => answer,
            // What a handler that panicked is answered.
            Ok(Reply::Error { .. }) => {
                return Err(QueryError::Failed("rbw-chain failed to answer".to_owned()));
            }
            Err(CallError::Gone) => return Err(QueryError::gone()),
            Err(error @ CallError::TooLong) => return Err(QueryError::Failed(error.to_string())),
        };
        let mut reader = Reader::new(&answer);
        match reader.u8() {
            Some(0) => read(&mut reader).and_then(|value| reader.end(value)),
            Some(number) => return Err(read_error(number, reader)),
            None => None,
        }
        .ok_or_else(QueryError::malformed)
    }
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
}
