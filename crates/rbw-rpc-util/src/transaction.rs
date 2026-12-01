//! Transactions from arguments: `core:src/rpc/rawtransaction_util.cpp`.

use std::collections::BTreeSet;

use rbw_json::Value;
use rbw_keys::destination::{Destination, is_valid_destination, script_for_destination};
use rbw_keys::key_io::decode_destination;
use rbw_keys::opcode::OP_RETURN;
use rbw_keys::transaction::{MAX_SEQUENCE_NONFINAL, SEQUENCE_FINAL};
use rbw_keys::{AddressParams, OutPoint, Script, Transaction, TxIn, TxOut, Txid};
use rbw_rpc_model::{RpcError, RpcErrorCode, amount_from_value};

use crate::args::{get_error, parse_hash_member, parse_hex, type_error};

/// `MAX_BIP125_RBF_SEQUENCE` (`core:src/util/rbf.h:12`).
pub const MAX_BIP125_RBF_SEQUENCE: u32 = 0xffff_fffd;

/// `TX_MIN_STANDARD_VERSION` and `TX_MAX_STANDARD_VERSION` (`core:src/policy/policy.h:151-152`).
const STANDARD_VERSIONS: std::ops::RangeInclusive<u32> = 1..=3;

/// What an output pays to, and its amount in satoshis.
pub type Output = (Destination, i64);

fn invalid(message: impl Into<Vec<u8>>) -> RpcError {
    RpcError::new(RpcErrorCode::InvalidParameter, message)
}

/// A message that ends in what the client sent.
fn about(text: &str, name: &[u8]) -> Vec<u8> {
    [text.as_bytes(), name].concat()
}

/// `SignalsOptInRBF` (`core:src/util/rbf.cpp:11-19`): whether an input says that the transaction may be replaced.
pub fn signals_opt_in_rbf(transaction: &Transaction) -> bool {
    transaction
        .inputs
        .iter()
        .any(|input| input.sequence <= MAX_BIP125_RBF_SEQUENCE)
}

/// `AddInputs` (`core:src/rpc/rawtransaction_util.cpp:35-82`): appends an input for each object of `inputs`, which may
/// be null. `rbf` and the transaction's lock time choose the sequence number of one that has none of its own.
pub fn add_inputs(
    transaction: &mut Transaction,
    inputs: &Value,
    rbf: Option<bool>,
) -> Result<(), RpcError> {
    if inputs.is_null() {
        return Ok(());
    }
    for input in inputs.get_array().map_err(type_error)?.values() {
        let input = input.get_obj().map_err(type_error)?;
        let txid = Txid(parse_hash_member(input, "txid")?);
        let vout = input.find_value("vout");
        if !vout.is_num() {
            return Err(invalid("Invalid parameter, missing vout key"));
        }
        let vout = vout.get_int::<i32>().map_err(get_error)?;
        let index = u32::try_from(vout)
            .map_err(|_| invalid("Invalid parameter, vout cannot be negative"))?;
        let mut sequence = if rbf.unwrap_or(true) {
            MAX_BIP125_RBF_SEQUENCE
        } else if transaction.lock_time != 0 {
            MAX_SEQUENCE_NONFINAL
        } else {
            SEQUENCE_FINAL
        };
        // What is no number is passed over.
        let own = input.find_value("sequence");
        if own.is_num() {
            let own = own.get_int::<i64>().map_err(get_error)?;
            sequence = u32::try_from(own)
                .map_err(|_| invalid("Invalid parameter, sequence number is out of range"))?;
        }
        transaction.inputs.push(TxIn {
            prevout: OutPoint { txid, index },
            script_sig: Script::new(),
            sequence,
            witness: Vec::new(),
        });
    }
    Ok(())
}

/// `NormalizeOutputs` (`core:src/rpc/rawtransaction_util.cpp:84-109`): an object of outputs as it is, and an array of
/// objects with one member each as one object with all of them. Both keep duplicates.
pub fn normalize_outputs(outputs: &Value) -> Result<Value, RpcError> {
    if outputs.is_null() {
        return Err(invalid(
            "Invalid parameter, output argument must be non-null",
        ));
    }
    if outputs.is_object() {
        return Ok(outputs.clone());
    }
    let mut all = Value::object();
    for output in outputs.get_array().map_err(type_error)?.values() {
        if !output.is_object() {
            return Err(invalid(
                "Invalid parameter, key-value pair not an object as expected",
            ));
        }
        if output.len() != 1 {
            return Err(invalid(
                "Invalid parameter, key-value pair must contain exactly one key",
            ));
        }
        all.push_kvs(output.clone()).map_err(type_error)?;
    }
    Ok(all)
}

/// `ParseOutputs` (`core:src/rpc/rawtransaction_util.cpp:111-145`): the outputs of a normalized object, each an address
/// and an amount, or `data` and the bytes of an `OP_RETURN` output. No two pay to the same destination.
pub fn parse_outputs(outputs: &Value, params: &AddressParams) -> Result<Vec<Output>, RpcError> {
    let mut destinations = BTreeSet::new();
    let mut parsed = Vec::with_capacity(outputs.len());
    let mut has_data = false;
    let keys = outputs.get_keys().map_err(type_error)?;
    for (name, value) in keys.iter().zip(outputs.values()) {
        if name == b"data" {
            if has_data {
                return Err(invalid("Invalid parameter, duplicate key: data"));
            }
            has_data = true;
            // `getValStr`: the text of a number is hexadecimal digits too.
            let data = parse_hex(value.val_bytes(), "Data")?;
            let script = Script::new().op(OP_RETURN).data(&data);
            parsed.push((Destination::None(script), 0));
            continue;
        }
        let destination = decode_destination(name, params).unwrap_or_default();
        let amount = amount_from_value(value)?;
        if !is_valid_destination(&destination) {
            return Err(RpcError::new(
                RpcErrorCode::InvalidAddressOrKey,
                about("Invalid Bitcoin address: ", name),
            ));
        }
        if !destinations.insert(destination.clone()) {
            return Err(invalid(about(
                "Invalid parameter, duplicated address: ",
                name,
            )));
        }
        parsed.push((destination, amount));
    }
    Ok(parsed)
}

/// `AddOutputs` (`core:src/rpc/rawtransaction_util.cpp:147-159`).
pub fn add_outputs(
    transaction: &mut Transaction,
    outputs: &Value,
    params: &AddressParams,
) -> Result<(), RpcError> {
    let outputs = normalize_outputs(outputs)?;
    for (destination, value) in parse_outputs(&outputs, params)? {
        transaction.outputs.push(TxOut {
            value,
            script_pub_key: script_for_destination(&destination),
        });
    }
    Ok(())
}

/// `ConstructTransaction` (`core:src/rpc/rawtransaction_util.cpp:161-185`): an unsigned transaction from the arguments of
/// `createrawtransaction` and `createpsbt`.
pub fn construct_transaction(
    inputs: &Value,
    outputs: &Value,
    lock_time: &Value,
    rbf: Option<bool>,
    version: u32,
    params: &AddressParams,
) -> Result<Transaction, RpcError> {
    let mut transaction = Transaction::default();
    if !lock_time.is_null() {
        let lock_time = lock_time.get_int::<i64>().map_err(get_error)?;
        transaction.lock_time = u32::try_from(lock_time)
            .map_err(|_| invalid("Invalid parameter, locktime out of range"))?;
    }
    if !STANDARD_VERSIONS.contains(&version) {
        return Err(invalid(format!(
            "Invalid parameter, version out of range({}~{})",
            STANDARD_VERSIONS.start(),
            STANDARD_VERSIONS.end()
        )));
    }
    transaction.version = version;
    add_inputs(&mut transaction, inputs, rbf)?;
    add_outputs(&mut transaction, outputs, params)?;
    if rbf == Some(true) && !transaction.inputs.is_empty() && !signals_opt_in_rbf(&transaction) {
        return Err(invalid(
            "Invalid parameter combination: Sequence number(s) contradict replaceable option",
        ));
    }
    Ok(transaction)
}
