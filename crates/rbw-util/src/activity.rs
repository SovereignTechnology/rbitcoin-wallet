//! `getdescriptoractivity` (`core:src/rpc/blockchain.cpp:2761-2984`), and what blocks have to do with scripts, which
//! `scanblocks` asks too.
//!
//! Core has the outputs that a block's transactions spend on disk, next to the block. The node gives them in no form that
//! can be checked, so the transactions that made them are asked for, by txid.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use rbw_chainlink::{
    BlockHash, BlockTransaction, ChainSource, OutPoint, RawTransaction, TRANSACTIONS_MAX, Txid,
};
use rbw_descriptor::FlatSigningProvider;
use rbw_json::Value;
use rbw_keys::transaction::decode_tx;
use rbw_keys::{Script, TxOut};
use rbw_rpc_model::{RpcError, RpcErrorCode, value_from_amount};
use rbw_rpc_util::{
    eval_descriptor_string_or_object, parse_hash, put, script_to_value, type_error,
};

use crate::rpc::{Util, boolean, query_error};

/// How many transactions of the chain are asked for at once. One can have 4 MB, and the answer is held as a whole.
const PARENTS_MAX: usize = 20;

fn error(code: RpcErrorCode, message: &str) -> RpcError {
    RpcError::new(code, message)
}

/// The scripts that are looked for.
pub(crate) type Scripts = HashSet<Vec<u8>>;

/// Where something happened: the block and its height, or the mempool.
type Place<'a> = Option<(&'a BlockHash, u32)>;

/// The outputs that are known with a script that is looked for.
type Found = HashMap<OutPoint, TxOut>;

/// Puts the outputs of a transaction among these into `found`, if their scripts are looked for.
fn note_outputs(
    txid: Txid,
    outputs: &[TxOut],
    spent: &BTreeSet<OutPoint>,
    scripts: &Scripts,
    found: &mut Found,
) {
    for (vout, output) in (0..).zip(outputs) {
        let outpoint = OutPoint { txid, vout };
        if spent.contains(&outpoint) && scripts.contains(output.script_pub_key.as_bytes()) {
            found.insert(outpoint, output.clone());
        }
    }
}

/// The outputs that the transactions of a block spend.
fn spent_in(transactions: &[BlockTransaction<'_>]) -> BTreeSet<OutPoint> {
    transactions
        .iter()
        .filter(|transaction| !transaction.is_coinbase())
        .flat_map(|transaction| &transaction.spends)
        .copied()
        .collect()
}

/// An event, up to where its transaction is named.
fn event(kind: &str, output: &TxOut, place: Place<'_>) -> Value {
    let mut event = Value::object();
    put(&mut event, "type", Value::str(kind));
    put(&mut event, "amount", value_from_amount(output.value));
    if let Some((hash, height)) = place {
        put(&mut event, "blockhash", Value::str(hash.to_hex()));
        put(&mut event, "height", Value::uint(height.into()));
    }
    event
}

impl<C: ChainSource> Util<C> {
    /// The scripts of the scan objects of an argument.
    pub(crate) fn scripts_of(&self, objects: &Value) -> Result<Scripts, RpcError> {
        let mut scripts = Scripts::new();
        for object in objects.get_array().map_err(type_error)?.values() {
            self.interruption_point()?;
            let mut provider = FlatSigningProvider::new();
            let expanded =
                eval_descriptor_string_or_object(object, &mut provider, false, self.params())?;
            scripts.extend(expanded.iter().map(|script| script.as_bytes().to_vec()));
        }
        Ok(scripts)
    }

    /// Puts those of the outputs into `found` whose scripts are looked for. `false` when a transaction is not there.
    fn find_spent(
        &self,
        spent: &BTreeSet<OutPoint>,
        scripts: &Scripts,
        found: &mut Found,
    ) -> Result<bool, RpcError> {
        let parents: BTreeSet<Txid> = spent.iter().map(|outpoint| outpoint.txid).collect();
        let parents: Vec<Txid> = parents.into_iter().collect();
        let mut complete = true;
        for txids in parents.chunks(PARENTS_MAX) {
            self.interruption_point()?;
            let raw = self.chain.transactions(txids).map_err(query_error)?;
            for (txid, raw) in txids.iter().zip(raw) {
                match raw.and_then(|raw| decode_tx(raw.bytes(), false, true)) {
                    Some(parent) => note_outputs(*txid, &parent.outputs, spent, scripts, found),
                    None => complete = false,
                }
            }
        }
        Ok(complete)
    }

    /// The outputs with a script that is looked for among those that the transactions of a block spend.
    fn find_spent_in_block(
        &self,
        transactions: &[BlockTransaction<'_>],
        scripts: &Scripts,
    ) -> Result<Found, RpcError> {
        let mut spent = spent_in(transactions);
        let mut found = Found::new();
        // Those of this block are at hand.
        for transaction in transactions {
            for (vout, output) in (0..).zip(&transaction.outputs) {
                let txid = transaction.txid;
                let outpoint = OutPoint { txid, vout };
                if spent.remove(&outpoint) && scripts.contains(output.script) {
                    let output = TxOut {
                        value: output.value,
                        script_pub_key: Script::from(output.script),
                    };
                    found.insert(outpoint, output);
                }
            }
        }
        if self.find_spent(&spent, scripts, &mut found)? {
            return Ok(found);
        }
        // `GetUndoChecked` (`core:src/rpc/blockchain.cpp:770-772`).
        Err(error(
            RpcErrorCode::MiscError,
            "Can't read undo data from disk",
        ))
    }

    /// `CheckBlockFilterMatches` (`core:src/rpc/blockchain.cpp:2543-2566`): whether one of the scripts is in the block.
    pub(crate) fn block_has_scripts(
        &self,
        hash: &BlockHash,
        scripts: &Scripts,
    ) -> Result<bool, RpcError> {
        let block = self.chain.raw_block(hash).map_err(query_error)?;
        let transactions = block.transactions().ok_or_else(unreadable)?;
        let received = transactions
            .iter()
            .flat_map(|transaction| &transaction.outputs)
            .any(|output| scripts.contains(output.script));
        Ok(received || !self.find_spent_in_block(&transactions, scripts)?.is_empty())
    }

    /// `AddSpend`.
    fn spend(
        &self,
        of: &OutPoint,
        output: &TxOut,
        by: Txid,
        index: usize,
        place: Place<'_>,
    ) -> Value {
        let script = script_to_value(&output.script_pub_key, true, self.params());
        let index = u64::try_from(index).unwrap_or(u64::MAX);
        let mut event = event("spend", output, place);
        put(&mut event, "spend_txid", Value::str(by.to_hex()));
        put(&mut event, "spend_vin", Value::uint(index));
        put(&mut event, "prevout_txid", Value::str(of.txid.to_hex()));
        put(&mut event, "prevout_vout", Value::uint(of.vout.into()));
        put(&mut event, "prevout_spk", script);
        event
    }

    /// `AddReceive`.
    fn receive(&self, txid: Txid, vout: usize, output: &TxOut, place: Place<'_>) -> Value {
        let script = script_to_value(&output.script_pub_key, true, self.params());
        let vout = u64::try_from(vout).unwrap_or(u64::MAX);
        let mut event = event("receive", output, place);
        put(&mut event, "txid", Value::str(txid.to_hex()));
        put(&mut event, "vout", Value::uint(vout));
        put(&mut event, "output_spk", script);
        event
    }

    fn activity_in_block(
        &self,
        hash: &BlockHash,
        height: u32,
        scripts: &Scripts,
        activity: &mut Value,
    ) -> Result<(), RpcError> {
        let place = Some((hash, height));
        let block = self.chain.raw_block(hash).map_err(query_error)?;
        let transactions = block.transactions().ok_or_else(unreadable)?;
        let found = self.find_spent_in_block(&transactions, scripts)?;
        for transaction in &transactions {
            for (index, spent) in transaction.spends.iter().enumerate() {
                if let Some(output) = found.get(spent) {
                    let event = self.spend(spent, output, transaction.txid, index, place);
                    let _ = activity.push(event);
                }
            }
            for (vout, output) in transaction.outputs.iter().enumerate() {
                if scripts.contains(output.script) {
                    let output = TxOut {
                        value: output.value,
                        script_pub_key: Script::from(output.script),
                    };
                    let _ = activity.push(self.receive(transaction.txid, vout, &output, place));
                }
            }
        }
        Ok(())
    }

    /// What these transactions of the mempool do.
    fn activity_of(
        &self,
        transactions: Vec<RawTransaction>,
        scripts: &Scripts,
        activity: &mut Value,
    ) -> Result<(), RpcError> {
        let transactions: Vec<_> = transactions
            .into_iter()
            .filter_map(|raw| Some((*raw.txid(), decode_tx(raw.bytes(), false, true)?)))
            .collect();
        let outpoint = |prevout: &rbw_keys::OutPoint| OutPoint {
            txid: Txid::from_bytes(prevout.txid.0),
            vout: prevout.index,
        };
        let spent = transactions
            .iter()
            .flat_map(|(_, transaction)| &transaction.inputs)
            .map(|input| outpoint(&input.prevout))
            .collect();
        let mut found = Found::new();
        // What is not there any more has left the mempool since it was listed, and so has its child.
        self.find_spent(&spent, scripts, &mut found)?;
        for (txid, transaction) in &transactions {
            for (index, input) in transaction.inputs.iter().enumerate() {
                let spent = outpoint(&input.prevout);
                if let Some(output) = found.get(&spent) {
                    let _ = activity.push(self.spend(&spent, output, *txid, index, None));
                }
            }
            for (vout, output) in transaction.outputs.iter().enumerate() {
                if scripts.contains(output.script_pub_key.as_bytes()) {
                    let _ = activity.push(self.receive(*txid, vout, output, None));
                }
            }
        }
        Ok(())
    }

    /// `getdescriptoractivity`. The transactions of the mempool come in the node's order.
    pub(crate) fn get_descriptor_activity(&self, params: &Value) -> Result<Value, RpcError> {
        let mut blocks = BTreeMap::new();
        for value in params.at(0).get_array().map_err(type_error)?.values() {
            let hash = BlockHash::from_bytes(parse_hash(value, "blockhash")?);
            let header = self.chain.header(&hash).map_err(query_error)?;
            let header = header
                .ok_or_else(|| error(RpcErrorCode::InvalidAddressOrKey, "Block not found"))?;
            let height = header.height.filter(|_| header.is_active());
            let height = height.ok_or_else(|| {
                error(RpcErrorCode::InvalidParameter, "Block is not in main chain")
            })?;
            // A set ordered by height: the first of two stays.
            blocks.entry(height).or_insert(hash);
        }
        let scripts = self.scripts_of(params.at(1))?;
        let include_mempool = boolean(params, 2)?.unwrap_or(true);

        let mut activity = Value::array();
        for (height, hash) in &blocks {
            self.interruption_point()?;
            self.activity_in_block(hash, *height, &scripts, &mut activity)?;
        }
        if include_mempool && !scripts.is_empty() {
            let mempool = self.chain.mempool().map_err(query_error)?;
            let txids = mempool.map(|mempool| mempool.txids).unwrap_or_default();
            for txids in txids.chunks(TRANSACTIONS_MAX) {
                self.interruption_point()?;
                let transactions = self.chain.transactions(txids).map_err(query_error)?;
                let transactions = transactions.into_iter().flatten().collect();
                self.activity_of(transactions, &scripts, &mut activity)?;
            }
        }
        let mut result = Value::object();
        put(&mut result, "activity", activity);
        Ok(result)
    }
}

/// A block that is none. Its hash was found to be right, so the node has no such.
fn unreadable() -> RpcError {
    error(RpcErrorCode::MiscError, "Can't read block from disk")
}
