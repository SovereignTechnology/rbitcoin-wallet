//! `combinerawtransaction` and `signrawtransactionwithkey` (`core:src/rpc/rawtransaction.cpp:611-712`, `:716-817`).

use std::collections::{BTreeMap, BTreeSet};

use rbw_chainlink::{COINS_MAX, ChainSource};
use rbw_descriptor::{DummySigningProvider, FlatSigningProvider};
use rbw_json::Value;
use rbw_keys::key_io::decode_secret;
use rbw_keys::sighash::SIGHASH_ALL;
use rbw_keys::signature_data::SignatureData;
use rbw_keys::transaction::{decode_hex_tx, decode_tx, encode_hex_tx};
use rbw_keys::{OutPoint, Script, Transaction, TxOut, Txid};
use rbw_rpc_model::{RpcError, RpcErrorCode};
use rbw_rpc_util::{get_error, parse_prevouts, sign_transaction_to_json, type_error};
use rbw_sign::{
    Coins, SignOptions, TransactionSignatureCreator, data_from_transaction, produce_signature,
    update_input,
};

use crate::rpc::{Util, query_error, text};

fn error(code: RpcErrorCode, message: &str) -> RpcError {
    RpcError::new(code, message)
}

/// The id of a transaction whose scripts and witnesses have been removed.
fn bare_txid(transaction: &Transaction) -> Txid {
    let mut bare = transaction.clone();
    for input in &mut bare.inputs {
        input.script_sig = Script::new();
        input.witness.clear();
    }
    bare.txid()
}

/// What the inputs spend.
fn spent_by(transaction: &Transaction) -> BTreeSet<OutPoint> {
    transaction
        .inputs
        .iter()
        .map(|input| input.prevout)
        .collect()
}

impl<C: ChainSource> Util<C> {
    /// The unspent outputs among these, of the chain alone.
    fn chain_coins(&self, out_points: &[OutPoint]) -> Result<Coins, RpcError> {
        let mut found = Coins::new();
        for some in out_points.chunks(COINS_MAX) {
            let asked: Vec<rbw_chainlink::OutPoint> = some
                .iter()
                .map(|out_point| rbw_chainlink::OutPoint {
                    txid: rbw_chainlink::Txid::from_bytes(out_point.txid.0),
                    vout: out_point.index,
                })
                .collect();
            let coins = self.chain.coins(&asked, false).map_err(query_error)?;
            for (out_point, coin) in some.iter().zip(coins) {
                if let Some(coin) = coin {
                    let output = TxOut {
                        value: coin.value,
                        script_pub_key: Script::from(coin.script),
                    };
                    found.insert(*out_point, output);
                }
            }
        }
        Ok(found)
    }

    /// `FindCoins` (`core:src/node/coin.cpp:12-26`): the outputs that there are among these, of the chain or of the mempool. An output that
    /// the mempool spends is there, as in `CCoinsViewMemPool::GetCoin` (`core:src/txmempool.cpp:790-811`): the transaction
    /// may be to replace the one that does. The node's `gettxout` has no such answer for the mempool's own outputs, so
    /// their transactions are asked for.
    pub(crate) fn find_coins(&self, wanted: BTreeSet<OutPoint>) -> Result<Coins, RpcError> {
        let out_points: Vec<OutPoint> = wanted.into_iter().collect();
        let mut coins = self.chain_coins(&out_points)?;
        let mut missing: BTreeMap<Txid, Vec<OutPoint>> = BTreeMap::new();
        for out_point in out_points {
            if !coins.contains_key(&out_point) {
                missing.entry(out_point.txid).or_default().push(out_point);
            }
        }
        let mut connected = Vec::new();
        for (txid, out_points) in missing {
            self.interruption_point()?;
            let txid = rbw_chainlink::Txid::from_bytes(txid.0);
            let block = self.chain.transaction_block(&txid).map_err(query_error)?;
            if block.is_some() {
                connected.extend(out_points);
                continue;
            }
            let transaction = self.chain.raw_transaction(&txid).map_err(query_error)?;
            let Some(transaction) = transaction.and_then(|raw| decode_tx(raw.bytes(), false, true))
            else {
                continue;
            };
            for out_point in out_points {
                let output = usize::try_from(out_point.index)
                    .ok()
                    .and_then(|index| transaction.outputs.get(index));
                if let Some(output) = output {
                    coins.insert(out_point, output.clone());
                }
            }
        }
        // Spent, or in a block that came since the first question.
        coins.extend(self.chain_coins(&connected)?);
        Ok(coins)
    }

    /// `signrawtransactionwithkey` (`core:src/rpc/rawtransaction.cpp:716-817`).
    pub(crate) fn sign_raw_transaction_with_key(&self, params: &Value) -> Result<Value, RpcError> {
        let mut transaction = decode_hex_tx(text(params, 0)?, false, true).ok_or_else(|| {
            error(
                RpcErrorCode::DeserializationError,
                "TX decode failed. Make sure the tx has at least one input.",
            )
        })?;
        let mut keystore = FlatSigningProvider::default();
        for key in params.at(1).get_array().map_err(type_error)?.values() {
            let key = key.get_str_bytes().map_err(type_error)?;
            let key = decode_secret(key, self.params())
                .ok_or_else(|| error(RpcErrorCode::InvalidAddressOrKey, "Invalid private key"))?;
            let pub_key = key.pub_key();
            let id = pub_key.id();
            keystore.pub_keys.entry(id).or_insert(pub_key);
            keystore.keys.entry(id).or_insert(key);
        }
        let mut coins = self.find_coins(spent_by(&transaction))?;
        parse_prevouts(params.at(2), Some(&mut keystore), &mut coins)?;
        sign_transaction_to_json(&mut transaction, &keystore, &coins, params.at(3))
    }

    /// `combinerawtransaction` (`core:src/rpc/rawtransaction.cpp:611-712`).
    pub(crate) fn combine_raw_transaction(&self, params: &Value) -> Result<Value, RpcError> {
        let texts = params.at(0).get_array().map_err(type_error)?.values();
        if texts.len() < 2 {
            return Err(error(
                RpcErrorCode::DeserializationError,
                "Missing transactions. At least two transactions required.",
            ));
        }
        let mut variants = Vec::new();
        for (index, hex) in texts.iter().enumerate() {
            let hex = hex.get_str().map_err(get_error)?;
            variants.push(decode_hex_tx(hex, false, true).ok_or_else(|| {
                let message = format!(
                    "TX decode failed for tx {index}. Make sure the tx has at least one input."
                );
                error(RpcErrorCode::DeserializationError, &message)
            })?);
        }
        let mut merged = variants.first().cloned().unwrap_or_default();
        let first_txid = bare_txid(&merged);
        for (number, variant) in (1usize..).zip(&variants) {
            if bare_txid(variant) != first_txid {
                let message =
                    format!("Transaction number {number} not compatible with first transaction");
                return Err(error(RpcErrorCode::InvalidParameter, &message));
            }
        }

        let coins = self.find_coins(spent_by(&merged))?;
        for index in 0..merged.inputs.len() {
            let coin = merged
                .inputs
                .get(index)
                .and_then(|input| coins.get(&input.prevout))
                .ok_or_else(|| {
                    error(
                        RpcErrorCode::VerifyError,
                        "Input not found or already spent",
                    )
                })?;
            let mut data = SignatureData::default();
            for variant in &variants {
                if let Some(of_variant) = data_from_transaction(variant, index, coin) {
                    data.merge(of_variant);
                }
            }
            let options = SignOptions::new(i32::from(SIGHASH_ALL));
            let creator =
                TransactionSignatureCreator::new(&merged, index, coin.value, None, options);
            // Whether the input is complete is not asked.
            let _ = produce_signature(
                &DummySigningProvider,
                &creator,
                &coin.script_pub_key,
                &mut data,
            );
            if let Some(input) = merged.inputs.get_mut(index) {
                update_input(input, &data);
            }
        }
        Ok(Value::str(encode_hex_tx(&merged)))
    }
}
