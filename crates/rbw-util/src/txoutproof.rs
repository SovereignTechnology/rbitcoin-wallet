//! `gettxoutproof` and `verifytxoutproof` (`core:src/rpc/txoutproof.cpp`).
//!
//! Core asks its UTXO set which block a transaction is in, and its transaction index when none of the outputs is
//! unspent. The node's `gettxout` is the first of these, and its `getrawtransaction` knows every transaction, so the
//! index is asked only when the operator has `-txindex`, and what Core does not find is not found here.

use std::collections::BTreeSet;

use rbw_chainlink::{BlockHash, COINS_MAX, ChainSource, OutPoint, QueryError, RawBlock, Txid};
use rbw_coreutil::hex_str;
use rbw_json::Value;
use rbw_rpc_model::{RpcError, RpcErrorCode};
use rbw_rpc_util::{get_error, parse_hash, parse_hex};

use crate::merkleblock::MerkleBlock;
use crate::rpc::Util;

fn error(code: RpcErrorCode, message: &str) -> RpcError {
    RpcError::new(code, message)
}

/// What the caller is told when the node cannot be asked: the words the edge has for a call it hands to the node
/// (`spec/01` section 8).
fn query_error(query: QueryError) -> RpcError {
    match query {
        QueryError::NotServing => error(RpcErrorCode::InWarmup, "Waiting for the node"),
        QueryError::Overloaded => error(RpcErrorCode::InternalError, "Work queue depth exceeded"),
        QueryError::Interrupted => error(RpcErrorCode::ClientNotConnected, "Shutting down"),
        QueryError::BlockUnknown => error(RpcErrorCode::InvalidAddressOrKey, "Block not found"),
        // `CheckBlockDataAvailability` (`core:src/rpc/blockchain.cpp:711-724`).
        QueryError::BlockPruned => {
            error(RpcErrorCode::MiscError, "Block not available (pruned data)")
        }
        QueryError::BlockUnavailable => error(
            RpcErrorCode::MiscError,
            "Block not available (not fully downloaded)",
        ),
        QueryError::Failed(text) => error(RpcErrorCode::MiscError, &text),
    }
}

impl<C: ChainSource> Util<C> {
    /// `gettxoutproof` (`core:src/rpc/txoutproof.cpp:56-131`).
    pub(crate) fn get_tx_out_proof(&self, params: &Value) -> Result<Value, RpcError> {
        // `std::set<Txid>`: in the order of the bytes.
        let mut asked = BTreeSet::new();
        let txids = params.at(0);
        if txids.is_empty() {
            return Err(error(
                RpcErrorCode::InvalidParameter,
                "Parameter 'txids' cannot be empty",
            ));
        }
        for index in 0..txids.len() {
            let txid = txids.at(index);
            if !asked.insert(parse_hash(txid, "txid")?) {
                let text = txid.get_str().map_err(get_error)?;
                let message = format!("Invalid parameter, duplicated txid: {text}");
                return Err(error(RpcErrorCode::InvalidParameter, &message));
            }
        }
        let hash = match params.at(1) {
            hash if hash.is_null() => self.block_of(&asked)?,
            hash => BlockHash::from_bytes(parse_hash(hash, "blockhash")?),
        };
        let block = self.chain.raw_block(&hash).map_err(query_error)?;
        proof(&block, &asked)
    }

    /// The block that holds one of the transactions.
    fn block_of(&self, asked: &BTreeSet<[u8; 32]>) -> Result<BlockHash, RpcError> {
        for txid in asked {
            if let Some(hash) = self.block_by_coin(&Txid::from_bytes(*txid))? {
                return Ok(hash);
            }
        }
        // `GetTransaction` without a block and without the mempool (`core:src/node/transaction.cpp:148-158`): the
        // index, if there is one, and the first transaction alone.
        let found = match asked.first().filter(|_| self.tx_index) {
            Some(txid) => self
                .chain
                .transaction_block(&Txid::from_bytes(*txid))
                .map_err(query_error)?,
            None => None,
        };
        found.ok_or_else(|| {
            error(
                RpcErrorCode::InvalidAddressOrKey,
                "Transaction not yet in block",
            )
        })
    }

    /// `AccessByTxid` (`core:src/coins.cpp:418-427`) and the block at the height of what it finds: the block of a
    /// transaction with an unspent output.
    fn block_by_coin(&self, txid: &Txid) -> Result<Option<BlockHash>, RpcError> {
        let transaction = self.chain.raw_transaction(txid).map_err(query_error)?;
        let Some(transaction) = transaction else {
            return Ok(None);
        };
        let outputs: Vec<OutPoint> = (0..transaction.output_count())
            .map(|vout| OutPoint { txid: *txid, vout })
            .collect();
        for some in outputs.chunks(COINS_MAX) {
            let coins = self.chain.coins(some, false).map_err(query_error)?;
            if coins.iter().any(Option::is_some) {
                return self.chain.transaction_block(txid).map_err(query_error);
            }
        }
        Ok(None)
    }

    /// `verifytxoutproof` (`core:src/rpc/txoutproof.cpp:150-183`).
    pub(crate) fn verify_tx_out_proof(&self, params: &Value) -> Result<Value, RpcError> {
        let proof = params.at(0).get_str_bytes().unwrap_or_default();
        let proof = parse_hex(proof, "proof")?;
        // What a stream throws is a `std::exception` (`core:src/rpc/server.cpp:891-893`).
        let proof = MerkleBlock::from_bytes(&proof)
            .map_err(|failure| error(RpcErrorCode::MiscError, failure.text()))?;

        let mut result = Value::array();
        let (root, matches) = proof.tree().extract_matches();
        if root != proof.merkle_root() {
            return Ok(result);
        }
        let header = self.chain.header(&proof.hash()).map_err(query_error)?;
        let header = header
            .filter(|header| header.is_active() && header.tx_count != 0)
            .ok_or_else(|| {
                error(
                    RpcErrorCode::InvalidAddressOrKey,
                    "Block not found in chain",
                )
            })?;
        if header.tx_count == proof.tree().transactions() {
            for (_, txid) in matches {
                let _ = result.push(Value::str(txid.to_hex()));
            }
        }
        Ok(result)
    }
}

fn proof(block: &RawBlock, asked: &BTreeSet<[u8; 32]>) -> Result<Value, RpcError> {
    // `ReadBlock` failed (`core:src/rpc/txoutproof.cpp:110-112`).
    let unreadable = || error(RpcErrorCode::InternalError, "Can't read block from disk");
    let is_asked = |txid: &Txid| asked.contains(txid.as_bytes());
    let txids = block.txids().ok_or_else(unreadable)?;
    let proof = MerkleBlock::new(block.header(), &txids, is_asked).ok_or_else(unreadable)?;
    if txids.iter().filter(|txid| is_asked(txid)).count() != asked.len() {
        return Err(error(
            RpcErrorCode::InvalidAddressOrKey,
            "Not all transactions found in specified or retrieved block",
        ));
    }
    Ok(Value::str(hex_str(&proof.to_bytes())))
}
