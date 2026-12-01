//! What `signrawtransactionwithkey` and `signrawtransactionwithwallet` share: the rest of
//! `core:src/rpc/rawtransaction_util.cpp`.

use std::collections::BTreeMap;

use rbw_coreutil::hex_str;
use rbw_descriptor::{FlatSigningProvider, ScriptId};
use rbw_json::{VType, Value};
use rbw_keys::amount::{COIN, MAX_MONEY};
use rbw_keys::destination::{Destination, script_for_destination};
use rbw_keys::opcode::{OP_PUSHDATA4, op_name};
use rbw_keys::script::script_num_from_bytes;
use rbw_keys::sighash::{SIGHASH_DEFAULT, sighash_from_str};
use rbw_keys::transaction::encode_hex_tx;
use rbw_keys::{OutPoint, Script, Transaction, TxIn, TxOut, Txid};
use rbw_rpc_model::{RpcError, RpcErrorCode, amount_from_value};
use rbw_sign::{Coins, InputError, SignOptions, sign_transaction};

use crate::args::{get_error, parse_hash_member, parse_hex, type_error};
use crate::put;

fn error(code: RpcErrorCode, message: &str) -> RpcError {
    RpcError::new(code, message)
}

/// `RPCTypeCheckObj` (`core:src/rpc/util.cpp:61-86`) for the types that are asked for here, not strict. The members in the
/// order of their names, as Core's map has them.
fn check_members(
    object: &Value,
    members: &[(&str, VType)],
    allow_null: bool,
) -> Result<(), RpcError> {
    for (name, expected) in members {
        let value = object.find_value(name);
        if value.is_null() {
            if allow_null {
                continue;
            }
            let message = format!("Missing {name}");
            return Err(RpcError::new(RpcErrorCode::TypeError, message));
        }
        if value.vtype() != *expected {
            let message = format!(
                "JSON value of type {} for field {name} is not of expected type {}",
                value.vtype().name(),
                expected.name()
            );
            return Err(RpcError::new(RpcErrorCode::TypeError, message));
        }
    }
    Ok(())
}

/// `ParseHexV` (`core:src/rpc/util.cpp:135-143`) as a script. What is no string has an empty text there.
fn parse_script(value: &Value, name: &str) -> Result<Script, RpcError> {
    let text = value.get_str_bytes().unwrap_or_default();
    parse_hex(text, name).map(Script::from)
}

/// `ScriptToAsmStr` (`core:src/core_io.cpp:359-402`) without the decoding of hash types.
pub fn script_to_asm(script: &Script) -> String {
    let mut words = Vec::new();
    let mut ops = script.ops();
    while !ops.is_at_end() {
        let Some((opcode, data)) = ops.get_op() else {
            words.push("[error]".into());
            break;
        };
        words.push(match script_num_from_bytes(data, false) {
            _ if opcode > OP_PUSHDATA4 => op_name(opcode).into(),
            Ok(number) => number.to_string(),
            Err(_) => hex_str(data),
        });
    }
    words.join(" ")
}

/// The scripts of a previous output that is P2SH or P2WSH, put into the keystore (the second half of `ParsePrevouts`).
fn add_prevout_scripts(
    prevout: &Value,
    script_pub_key: &Script,
    keystore: &mut FlatSigningProvider,
) -> Result<(), RpcError> {
    check_members(
        prevout,
        &[("redeemScript", VType::Str), ("witnessScript", VType::Str)],
        true,
    )?;
    let redeem = prevout.find_value("redeemScript");
    let witness = prevout.find_value("witnessScript");
    let invalid = |message| error(RpcErrorCode::InvalidParameter, message);
    let script = if !witness.is_null() {
        parse_script(witness, "witnessScript")?
    } else if !redeem.is_null() {
        parse_script(redeem, "redeemScript")?
    } else {
        return Err(invalid("Missing redeemScript/witnessScript"));
    };
    let wrapped = script_for_destination(&Destination::WitnessV0ScriptHash(script.witness_id()));
    for script in [&script, &wrapped] {
        keystore
            .scripts
            .entry(ScriptId::of(script))
            .or_insert_with(|| script.clone());
    }
    // "they should either be the same (for backwards compat), or the redeemScript should be the encoded form of the
    // witnessScript (ie, for p2sh-p2wsh)"
    if !witness.is_null()
        && !redeem.is_null()
        && witness != redeem
        && parse_script(redeem, "redeemScript")? != wrapped
    {
        return Err(invalid("redeemScript does not correspond to witnessScript"));
    }
    let matches = if script_pub_key.is_pay_to_script_hash() {
        [&script, &wrapped].into_iter().any(|script| {
            *script_pub_key == script_for_destination(&Destination::ScriptHash(script.id()))
        })
    } else {
        *script_pub_key == wrapped
    };
    if !matches {
        return Err(invalid(
            "redeemScript/witnessScript does not match scriptPubKey",
        ));
    }
    Ok(())
}

/// `ParsePrevouts` (`core:src/rpc/rawtransaction_util.cpp:204-323`): the previous outputs of the argument `prevtxs`, which may
/// be null, put into `coins`, where they take the place of what is there. With a keystore, the scripts of the outputs that
/// are P2SH or P2WSH have to be given, and are put into it.
pub fn parse_prevouts(
    prevouts: &Value,
    mut keystore: Option<&mut FlatSigningProvider>,
    coins: &mut Coins,
) -> Result<(), RpcError> {
    if prevouts.is_null() {
        return Ok(());
    }
    let invalid = |message| error(RpcErrorCode::DeserializationError, message);
    for prevout in prevouts.get_array().map_err(type_error)?.values() {
        if !prevout.is_object() {
            return Err(invalid(
                "expected object with {\"txid'\",\"vout\",\"scriptPubKey\"}",
            ));
        }
        check_members(
            prevout,
            &[
                ("scriptPubKey", VType::Str),
                ("txid", VType::Str),
                ("vout", VType::Num),
            ],
            false,
        )?;
        let txid = Txid(parse_hash_member(prevout, "txid")?);
        let index = prevout
            .find_value("vout")
            .get_int::<i32>()
            .map_err(get_error)?;
        let index = u32::try_from(index).map_err(|_| invalid("vout cannot be negative"))?;
        let out_point = OutPoint { txid, index };
        let script_pub_key = parse_script(prevout.find_value("scriptPubKey"), "scriptPubKey")?;
        if let Some(known) = coins.get(&out_point)
            && !known.is_null()
            && known.script_pub_key != script_pub_key
        {
            return Err(invalid(&format!(
                "Previous output scriptPubKey mismatch:\n{}\nvs:\n{}",
                script_to_asm(&known.script_pub_key),
                script_to_asm(&script_pub_key)
            )));
        }
        let value = if prevout.exists("amount") {
            amount_from_value(prevout.find_value("amount"))?
        } else {
            MAX_MONEY
        };
        let scripts_needed = script_pub_key.is_pay_to_script_hash()
            || script_pub_key.is_pay_to_witness_script_hash();
        let output = TxOut {
            value,
            script_pub_key: script_pub_key.clone(),
        };
        coins.insert(out_point, output);
        if let Some(keystore) = keystore.as_deref_mut()
            && scripts_needed
        {
            add_prevout_scripts(prevout, &script_pub_key, keystore)?;
        }
    }
    Ok(())
}

/// `ParseSighashString` (`core:src/rpc/util.cpp:362-372`).
pub fn parse_sighash_string(value: &Value) -> Result<Option<i32>, RpcError> {
    if value.is_null() {
        return Ok(None);
    }
    let name = value.get_str().map_err(get_error)?;
    match sighash_from_str(name) {
        Ok(sighash) => Ok(Some(i32::from(sighash))),
        Err(message) => Err(RpcError::new(RpcErrorCode::InvalidParameter, message)),
    }
}

/// `TxInErrorToJSON` (`core:src/rpc/rawtransaction_util.cpp:188-202`).
fn input_error_to_json(input: &TxIn, message: &str) -> Value {
    let mut entry = Value::object();
    put(
        &mut entry,
        "txid",
        Value::str(input.prevout.txid.to_string()),
    );
    put(&mut entry, "vout", Value::uint(input.prevout.index.into()));
    let mut witness = Value::array();
    let _ = witness.push_all(
        input
            .witness
            .iter()
            .map(|element| Value::str(hex_str(element))),
    );
    put(&mut entry, "witness", witness);
    let script_sig = hex_str(input.script_sig.as_bytes());
    put(&mut entry, "scriptSig", Value::str(script_sig));
    put(&mut entry, "sequence", Value::uint(input.sequence.into()));
    put(&mut entry, "error", Value::str(message));
    entry
}

/// `CTxOut::ToString` (`core:src/primitives/transaction.cpp:61-64`).
fn output_text(output: &TxOut) -> String {
    let mut script = hex_str(output.script_pub_key.as_bytes());
    script.truncate(30);
    format!(
        "CTxOut(nValue={}.{:08}, scriptPubKey={script})",
        output.value / COIN,
        output.value % COIN
    )
}

/// `SignTransactionResultToJSON` (`core:src/rpc/rawtransaction_util.cpp:339-359`).
pub fn sign_transaction_result_to_json(
    transaction: &Transaction,
    complete: bool,
    coins: &Coins,
    input_errors: &BTreeMap<usize, InputError>,
) -> Result<Value, RpcError> {
    let mut errors = Value::array();
    for (index, input_error) in input_errors {
        let Some(input) = transaction.inputs.get(*index) else {
            continue;
        };
        if *input_error == InputError::MissingAmount {
            let output = coins.get(&input.prevout).map(output_text);
            let message = format!("Missing amount for {}", output.unwrap_or_default());
            return Err(RpcError::new(RpcErrorCode::TypeError, message));
        }
        let _ = errors.push(input_error_to_json(input, &input_error.to_string()));
    }
    let mut result = Value::object();
    put(&mut result, "hex", Value::str(encode_hex_tx(transaction)));
    put(&mut result, "complete", Value::bool(complete));
    if !errors.is_empty() {
        put(&mut result, "errors", errors);
    }
    Ok(result)
}

/// `SignTransaction` (`core:src/rpc/rawtransaction_util.cpp:325-337`): signs with the keys of `keystore` and the hash type of
/// the argument, `DEFAULT` if it is null.
pub fn sign_transaction_to_json(
    transaction: &mut Transaction,
    keystore: &FlatSigningProvider,
    coins: &Coins,
    sighash: &Value,
) -> Result<Value, RpcError> {
    let sighash = parse_sighash_string(sighash)?.unwrap_or(i32::from(SIGHASH_DEFAULT));
    let mut errors = BTreeMap::new();
    let options = SignOptions::new(sighash);
    let complete = sign_transaction(transaction, keystore, coins, options, &mut errors);
    sign_transaction_result_to_json(transaction, complete, coins, &errors)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use rbw_keys::opcode::{OP_CHECKLOCKTIMEVERIFY, OP_CHECKMULTISIG};
    use rbw_script::ScriptError;

    use super::*;

    /// The part of `script_GetScriptAsm` without hash types (`core:src/test/script_tests.cpp:1470-1471`,
    /// `:1486-1493`: a hash type at the end is shown like all else), and ours.
    #[test]
    fn asm() {
        let der = [0x30, 0x45, 0x02, 0x20, 0x01, 0x01];
        for (script, text) in [
            (Script::new(), ""),
            (
                Script::new().op(OP_CHECKLOCKTIMEVERIFY),
                "OP_CHECKLOCKTIMEVERIFY",
            ),
            (Script::new().data(&der), "304502200101"),
            (Script::new().int(0).int(1).int(16).int(-1), "0 1 16 -1"),
            (
                Script::new().data(&[0xff, 0xff, 0xff, 0xff]).data(&[0x80]),
                "-2147483647 0",
            ),
            (Script::new().data(&[1, 2, 3, 4, 5]), "0102030405"),
            (Script::from([0x4c, 0x01, 0x11].as_slice()), "17"),
            (
                Script::from([0xae, 0x02, 0x01].as_slice()),
                "OP_CHECKMULTISIG [error]",
            ),
            (Script::new().op(0xff), "OP_INVALIDOPCODE"),
            (Script::new().op(0xfe), "OP_UNKNOWN"),
        ] {
            assert_eq!(script_to_asm(&script), text);
        }
        assert_eq!(OP_CHECKMULTISIG, 0xae);
    }

    /// `ParseSighashString` (`core:src/rpc/util.cpp:362-372`).
    #[test]
    fn sighash_names() {
        assert_eq!(parse_sighash_string(&Value::default()), Ok(None));
        let parse = |name: &str| parse_sighash_string(&Value::str(name));
        assert_eq!(parse("DEFAULT"), Ok(Some(0)));
        assert_eq!(parse("SINGLE|ANYONECANPAY"), Ok(Some(0x83)));
        for name in ["", "all", "ALL ", "ANYONECANPAY"] {
            let message = format!("'{name}' is not a valid sighash parameter.");
            let expected = RpcError::new(RpcErrorCode::InvalidParameter, message);
            assert_eq!(parse(name), Err(expected));
        }
        assert!(parse_sighash_string(&Value::int(1)).is_err());
    }

    /// The order of the errors is that of the inputs; a missing amount is an error of the whole.
    #[test]
    fn results() {
        let mut transaction = Transaction {
            inputs: vec![TxIn::default(); 3],
            ..Transaction::default()
        };
        transaction.inputs[2].prevout.index = 5;
        let script = InputError::Script(ScriptError::EvalFalse);
        let mut errors = BTreeMap::from([(2, script), (0, InputError::NotFound)]);
        let coins = Coins::new();
        let result = sign_transaction_result_to_json(&transaction, false, &coins, &errors).unwrap();
        let listed = result.find_value("errors");
        assert_eq!(listed.len(), 2);
        let first = listed.at(0).find_value("error").get_str().unwrap();
        assert_eq!(first, "Input not found or already spent");
        assert_eq!(listed.at(1).find_value("vout").write(), b"5");
        assert_eq!(result.find_value("complete").write(), b"false");

        errors.insert(1, InputError::MissingAmount);
        let refused = sign_transaction_result_to_json(&transaction, false, &coins, &errors);
        let refused = refused.unwrap_err();
        assert_eq!(refused.code, RpcErrorCode::TypeError);
        assert!(refused.message.starts_with(b"Missing amount for "));

        let complete =
            sign_transaction_result_to_json(&transaction, true, &coins, &BTreeMap::new());
        assert!(!complete.unwrap().exists("errors"));
    }
}
