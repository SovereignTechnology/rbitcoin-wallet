//! The RPCs of PSBTs that need no wallet (`core:src/rpc/rawtransaction.cpp:1074-2168`).

mod decode;

use std::collections::BTreeSet;

use rbw_chainlink::ChainSource;
use rbw_coreutil::hex_str;
use rbw_descriptor::{FlatSigningProvider, HidingSigningProvider};
use rbw_json::Value;
use rbw_keys::transaction::{decode_hex_tx, decode_tx, encode_hex_tx};
use rbw_keys::{OutPoint, Script, Transaction, Txid};
use rbw_psbt::{
    PartiallySignedTransaction, PsbtError, PsbtInputAnalysis, PsbtVersion, combine_psbts,
    precompute_psbt_data, remove_unnecessary_transactions,
};
use rbw_rpc_model::{RpcError, RpcErrorCode, value_from_amount};
use rbw_rpc_util::{
    decode_psbt, encode_psbt, eval_descriptor_string_or_object, get_error, parse_sighash_string,
    psbt_error, put, type_error,
};
use rbw_sign::{
    PsbtFillOptions, PsbtInputSigner, finalize_and_extract_psbt, is_segwit_output,
    psbt_input_signed_and_verified, sign_psbt_input, update_psbt_output,
};
use rustix::rand::{GetRandomFlags, getrandom};

use crate::rpc::{Util, boolean, query_error, text};

fn error(code: RpcErrorCode, message: impl Into<Vec<u8>>) -> RpcError {
    RpcError::new(code, message)
}

fn invalid_parameter(message: impl Into<Vec<u8>>) -> RpcError {
    error(RpcErrorCode::InvalidParameter, message)
}

/// What cannot be, or fails for no reason of the caller's.
fn internal() -> RpcError {
    error(RpcErrorCode::MiscError, "Internal bug detected")
}

/// The PSBTs of an argument.
fn decode_all(values: &Value) -> Result<Vec<PartiallySignedTransaction>, RpcError> {
    values
        .values()
        .iter()
        .map(|value| decode_psbt(value.get_str().map_err(get_error)?))
        .collect()
}

/// The argument `psbt_version`.
fn version(value: &Value) -> Result<PsbtVersion, RpcError> {
    if value.is_null() {
        return Ok(PsbtVersion::V2);
    }
    let number = value.get_int::<u32>().map_err(get_error)?;
    PsbtVersion::from_number(number)
        .ok_or_else(|| invalid_parameter("The PSBT version can only be 2 or 0"))
}

/// Random bytes; false if there are none.
fn fill_random(bytes: &mut [u8]) -> bool {
    getrandom(&mut *bytes, GetRandomFlags::empty()) == Ok(bytes.len())
}

/// A random number below `bound`, which is not 0.
fn random_below(bound: u64) -> Option<u64> {
    // The largest multiple of `bound` that fits is where the numbers end that are taken.
    let end = u64::MAX - u64::MAX % bound;
    loop {
        let mut bytes = [0; 8];
        if !fill_random(&mut bytes) {
            return None;
        }
        let number = u64::from_le_bytes(bytes);
        if number < end {
            return Some(number % bound);
        }
    }
}

/// `std::shuffle` with `FastRandomContext`. `None` when there are no random numbers; Core ends then.
fn shuffle<T>(items: &mut [T]) -> Option<()> {
    for index in (1..items.len()).rev() {
        let bound = u64::try_from(index).ok()?.checked_add(1)?;
        items.swap(index, usize::try_from(random_below(bound)?).ok()?);
    }
    Some(())
}

/// `combinepsbt` (`core:src/rpc/rawtransaction.cpp:1640-1664`).
pub(crate) fn combine_psbt(params: &Value) -> Result<Value, RpcError> {
    let texts = params.at(0).get_array().map_err(type_error)?;
    if texts.is_empty() {
        return Err(invalid_parameter("Parameter 'txs' cannot be empty"));
    }
    let merged = combine_psbts(&decode_all(texts)?)
        .ok_or_else(|| invalid_parameter("PSBTs not compatible (different transactions)"))?;
    encode_psbt(&merged)
}

/// `finalizepsbt` (`core:src/rpc/rawtransaction.cpp:1693-1724`).
pub(crate) fn finalize_psbt(params: &Value) -> Result<Value, RpcError> {
    let mut psbt = decode_psbt(text(params, 0)?)?;
    let extract = boolean(params, 1)?.unwrap_or(true);
    let transaction = finalize_and_extract_psbt(&mut psbt);
    let mut result = Value::object();
    match &transaction {
        Some(transaction) if extract => {
            put(&mut result, "hex", Value::str(encode_hex_tx(transaction)));
        }
        _ => put(&mut result, "psbt", encode_psbt(&psbt)?),
    }
    put(&mut result, "complete", Value::bool(transaction.is_some()));
    Ok(result)
}

/// `converttopsbt` (`core:src/rpc/rawtransaction.cpp:1802-1840`).
pub(crate) fn convert_to_psbt(params: &Value) -> Result<Value, RpcError> {
    let permit_signatures = boolean(params, 1)?.unwrap_or(false);
    let witness = boolean(params, 2)?;
    let failed = |message: &str| error(RpcErrorCode::DeserializationError, message);
    let mut transaction = decode_hex_tx(
        text(params, 0)?,
        witness != Some(true),
        witness.unwrap_or(true),
    )
    .ok_or_else(|| failed("TX decode failed"))?;
    for input in &mut transaction.inputs {
        if !(input.script_sig.is_empty() && input.witness.is_empty()) && !permit_signatures {
            return Err(failed(
                "Inputs must not have scriptSigs and scriptWitnesses",
            ));
        }
        input.script_sig = Script::new();
        input.witness.clear();
    }
    let version = version(params.at(3))?;
    encode_psbt(&PartiallySignedTransaction::new(&transaction, version))
}

/// `joinpsbts` (`core:src/rpc/rawtransaction.cpp:1909-1970`).
pub(crate) fn join_psbts(params: &Value) -> Result<Value, RpcError> {
    let texts = params.at(0).get_array().map_err(type_error)?;
    if texts.len() <= 1 {
        return Err(invalid_parameter(
            "At least two PSBTs are required to join PSBTs.",
        ));
    }
    let mut transaction = Transaction {
        version: 1,
        lock_time: u32::MAX,
        ..Transaction::default()
    };
    let mut psbts = Vec::with_capacity(texts.len());
    for value in texts.values() {
        let psbt = decode_psbt(value.get_str().map_err(get_error)?)?;
        if psbt.version() != PsbtVersion::V0 {
            return Err(invalid_parameter(
                "joinpsbts only operates on version 0 PSBTs",
            ));
        }
        transaction.version = transaction.version.max(psbt.tx_version);
        let lock_time = psbt.fallback_locktime.unwrap_or(0);
        transaction.lock_time = transaction.lock_time.min(lock_time);
        psbts.push(psbt);
    }
    let mut merged = PartiallySignedTransaction::new(&transaction, PsbtVersion::V0);
    for psbt in psbts {
        for input in &psbt.inputs {
            if !merged.add_input(input.clone()) {
                let OutPoint { txid, index } = input.out_point();
                return Err(invalid_parameter(format!(
                    "Input {txid}:{index} exists in multiple PSBTs"
                )));
            }
        }
        for output in &psbt.outputs {
            let _ = merged.add_output(output.clone());
        }
        merged.merge_global_xpubs(&psbt);
        merged.proprietary.extend(psbt.proprietary);
        for (key, value) in psbt.unknown {
            merged.unknown.entry(key).or_insert(value);
        }
    }
    shuffle(&mut merged.inputs)
        .and_then(|()| shuffle(&mut merged.outputs))
        .ok_or_else(internal)?;
    encode_psbt(&merged)
}

fn analysis_of_input(input: &PsbtInputAnalysis) -> Value {
    let key_ids = |ids: &[rbw_keys::KeyId]| {
        let mut list = Value::array();
        let _ = list.push_all(ids.iter().map(|id| Value::str(hex_str(&id.0))));
        list
    };
    let mut out = Value::object();
    put(&mut out, "has_utxo", Value::bool(input.has_utxo));
    put(&mut out, "is_final", Value::bool(input.is_final));
    put(&mut out, "next", Value::str(input.next.name()));
    let mut missing = Value::object();
    if !input.missing_pub_keys.is_empty() {
        put(&mut missing, "pubkeys", key_ids(&input.missing_pub_keys));
    }
    if input.missing_redeem_script != [0; 20] {
        let script = hex_str(&input.missing_redeem_script);
        put(&mut missing, "redeemscript", Value::str(script));
    }
    if input.missing_witness_script != [0; 32] {
        let script = hex_str(&input.missing_witness_script);
        put(&mut missing, "witnessscript", Value::str(script));
    }
    if !input.missing_sigs.is_empty() {
        put(&mut missing, "signatures", key_ids(&input.missing_sigs));
    }
    if !missing.is_empty() {
        put(&mut out, "missing", missing);
    }
    out
}

/// `analyzepsbt` (`core:src/rpc/rawtransaction.cpp:2013-2080`). The size is estimated with Core's default of
/// `-bytespersigop`.
pub(crate) fn analyze_psbt(params: &Value) -> Result<Value, RpcError> {
    let psbt = decode_psbt(text(params, 0)?)?;
    let analysis = rbw_psbt::analyze_psbt(psbt, &PsbtInputSigner::default());
    let mut result = Value::object();
    let mut inputs = Value::array();
    let _ = inputs.push_all(analysis.inputs.iter().map(analysis_of_input));
    if !inputs.is_empty() {
        put(&mut result, "inputs", inputs);
    }
    if let Some(size) = analysis.estimated_vsize {
        let size = i64::try_from(size).unwrap_or(i64::MAX);
        put(&mut result, "estimated_vsize", Value::int(size));
        // `CFeeRate::GetFeePerK`: rounded down, and 0 for no size.
        let fee = i128::from(analysis.fee.unwrap_or(0)).saturating_mul(1000);
        let rate = fee.checked_div_euclid(size.into()).unwrap_or(0);
        let rate = i64::try_from(rate).map_err(|_| internal())?;
        put(&mut result, "estimated_feerate", value_from_amount(rate));
    }
    if let Some(fee) = analysis.fee {
        put(&mut result, "fee", value_from_amount(fee));
    }
    put(&mut result, "next", Value::str(analysis.next.name()));
    if !analysis.error.is_empty() {
        put(&mut result, "error", Value::str(analysis.error));
    }
    Ok(result)
}

/// What `ProcessPSBT` is told beside the PSBT.
struct Processing {
    hide_secret: bool,
    hide_origin: bool,
    sighash_type: Option<i32>,
    finalize: bool,
}

impl<C: ChainSource> Util<C> {
    /// `createpsbt` (`core:src/rpc/rawtransaction.cpp:1747-1771`).
    pub(crate) fn create_psbt(&self, params: &Value) -> Result<Value, RpcError> {
        let transaction = self.construct(params)?;
        let version = version(params.at(5))?;
        encode_psbt(&PartiallySignedTransaction::new(&transaction, version))
    }

    /// `decodepsbt` (`core:src/rpc/rawtransaction.cpp:1119-1620`).
    pub(crate) fn decode_psbt(&self, params: &Value) -> Result<Value, RpcError> {
        let psbt = decode_psbt(text(params, 0)?)?;
        Ok(decode::psbt_to_value(&psbt, self.params()))
    }

    /// The previous transaction, of the index if the operator has Core's `-txindex`, or of the mempool.
    fn previous_transaction(&self, txid: &Txid) -> Result<Option<Transaction>, RpcError> {
        let txid = rbw_chainlink::Txid::from_bytes(txid.0);
        if !self.tx_index {
            let block = self.chain.transaction_block(&txid).map_err(query_error)?;
            if block.is_some() {
                return Ok(None);
            }
        }
        let raw = self.chain.raw_transaction(&txid).map_err(query_error)?;
        Ok(raw.and_then(|raw| decode_tx(raw.bytes(), false, true)))
    }

    /// `ProcessPSBT` (`core:src/rpc/rawtransaction.cpp:154-238`): puts into a PSBT what the index, the mempool, the chain
    /// and the descriptors know of it, and signs as far as `provider` has keys and `how` does not hide them.
    fn process_psbt(
        &self,
        psbt: &str,
        provider: &FlatSigningProvider,
        how: &Processing,
    ) -> Result<PartiallySignedTransaction, RpcError> {
        let mut psbt = decode_psbt(psbt)?;
        let provider = HidingSigningProvider::new(provider, how.hide_secret, how.hide_origin);
        let mut wanted = BTreeSet::new();
        for input in &mut psbt.inputs {
            if input.non_witness_utxo.is_some() {
                continue;
            }
            self.interruption_point()?;
            input.non_witness_utxo = self.previous_transaction(&input.prev_txid)?.map(Into::into);
            if input.non_witness_utxo.is_none() {
                wanted.insert(input.out_point());
            }
        }
        if !wanted.is_empty() {
            let coins = self.find_coins(wanted)?;
            for input in &mut psbt.inputs {
                if input.non_witness_utxo.is_none()
                    && let Some(coin) = coins.get(&input.out_point())
                    && is_segwit_output(&provider, &coin.script_pub_key)
                {
                    input.witness_utxo = coin.clone();
                }
            }
        }

        let data = precompute_psbt_data(&psbt).ok_or_else(|| psbt_error(PsbtError::InvalidTx))?;
        let random = |bytes: &mut [u8; 32]| fill_random(bytes);
        let options = PsbtFillOptions {
            sighash_type: how.sighash_type,
            finalize: how.finalize,
            random: Some(&random),
            ..PsbtFillOptions::default()
        };
        for index in 0..psbt.inputs.len() {
            if psbt.inputs.get(index).is_some_and(|it| it.is_signed()) {
                continue;
            }
            let signed = sign_psbt_input(&provider, &mut psbt, index, Some(&data), &options, None);
            // "Only error for mismatching sighash types as it is critical that the sighash to sign with matches".
            if signed == Err(PsbtError::SighashMismatch) {
                return Err(psbt_error(PsbtError::SighashMismatch));
            }
        }
        for index in 0..psbt.outputs.len() {
            update_psbt_output(&provider, &mut psbt, index);
        }
        remove_unnecessary_transactions(&mut psbt);
        Ok(psbt)
    }

    /// What the descriptors of an argument know.
    fn descriptors(
        &self,
        descriptors: &Value,
        expand_private: bool,
    ) -> Result<FlatSigningProvider, RpcError> {
        let mut provider = FlatSigningProvider::new();
        for object in descriptors.get_array().map_err(type_error)?.values() {
            self.interruption_point()?;
            eval_descriptor_string_or_object(object, &mut provider, expand_private, self.params())?;
        }
        Ok(provider)
    }

    /// `utxoupdatepsbt` (`core:src/rpc/rawtransaction.cpp:1864-1887`).
    pub(crate) fn utxo_update_psbt(&self, params: &Value) -> Result<Value, RpcError> {
        let provider = match params.at(1) {
            descriptors if descriptors.is_null() => FlatSigningProvider::new(),
            descriptors => self.descriptors(descriptors, false)?,
        };
        let how = Processing {
            hide_secret: true,
            hide_origin: false,
            sighash_type: None,
            finalize: false,
        };
        encode_psbt(&self.process_psbt(text(params, 0)?, &provider, &how)?)
    }

    /// `descriptorprocesspsbt` (`core:src/rpc/rawtransaction.cpp:2121-2167`).
    pub(crate) fn descriptor_process_psbt(&self, params: &Value) -> Result<Value, RpcError> {
        let provider = self.descriptors(params.at(1), true)?;
        let how = Processing {
            hide_secret: false,
            sighash_type: parse_sighash_string(params.at(2))?,
            hide_origin: !boolean(params, 3)?.unwrap_or(true),
            finalize: boolean(params, 4)?.unwrap_or(true),
        };
        let mut psbt = self.process_psbt(text(params, 0)?, &provider, &how)?;
        let data = precompute_psbt_data(&psbt).ok_or_else(internal)?;
        let complete = (0..psbt.inputs.len())
            .all(|index| psbt_input_signed_and_verified(&psbt, index, Some(&data)));
        let mut result = Value::object();
        put(&mut result, "psbt", encode_psbt(&psbt)?);
        put(&mut result, "complete", Value::bool(complete));
        if complete {
            let transaction = finalize_and_extract_psbt(&mut psbt).ok_or_else(internal)?;
            put(&mut result, "hex", Value::str(encode_hex_tx(&transaction)));
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn shuffling_keeps_everything_and_changes_the_order() {
        let mut items: Vec<u32> = (0..100).collect();
        shuffle(&mut items).unwrap();
        // One order in 100!.
        assert!(!items.is_sorted());
        items.sort_unstable();
        assert!(items.into_iter().eq(0..100));
        shuffle::<u32>(&mut []).unwrap();
        shuffle(&mut [1]).unwrap();
        // All orders of three come up: that one is missing after 1000 has a chance of 10^-78.
        let seen: BTreeSet<[u8; 3]> = (0..1000)
            .map(|_| {
                let mut items = [1, 2, 3];
                shuffle(&mut items).unwrap();
                items
            })
            .collect();
        assert_eq!(seen.len(), 6);
    }
}
