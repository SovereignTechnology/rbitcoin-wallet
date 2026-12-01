//! Scripts and transactions as JSON (`core:src/core_io.cpp`).

use rbw_coreutil::hex_str;
use rbw_descriptor::{FlatSigningProvider, infer_descriptor};
use rbw_json::Value;
use rbw_keys::ecdsa_der::is_valid_signature_encoding;
use rbw_keys::key_io::encode_destination;
use rbw_keys::opcode::{OP_PUSHDATA4, op_name};
use rbw_keys::script::script_num_from_bytes;
use rbw_keys::solver::{TxoutType, solve};
use rbw_keys::{AddressParams, Script, Transaction, TxIn, TxOut, extract_destination};
use rbw_rpc_model::value_from_amount;

use crate::put;

/// A number of bytes.
fn size(bytes: usize) -> Value {
    Value::uint(u64::try_from(bytes).unwrap_or(u64::MAX))
}

/// `SighashToStr` (`core:src/core_io.cpp:341-350`): empty for a number that has no name.
pub fn sighash_to_str(sighash: i32) -> &'static str {
    u8::try_from(sighash)
        .ok()
        .and_then(sighash_name)
        .unwrap_or_default()
}

/// `mapSigHashTypes` (`core:src/core_io.cpp:332-339`).
fn sighash_name(byte: u8) -> Option<&'static str> {
    match byte {
        1 => Some("ALL"),
        0x81 => Some("ALL|ANYONECANPAY"),
        2 => Some("NONE"),
        0x82 => Some("NONE|ANYONECANPAY"),
        3 => Some("SINGLE"),
        0x83 => Some("SINGLE|ANYONECANPAY"),
        _ => None,
    }
}

/// `ScriptToAsmStr` (`core:src/core_io.cpp:359-402`). `CheckSignatureEncoding` with `SCRIPT_VERIFY_STRICTENC` is the form of
/// the signature and that its last byte has a name.
pub fn script_to_asm(script: &Script, decode_sighash: bool) -> String {
    let decode_sighash = decode_sighash && !script.is_unspendable();
    let mut words = Vec::new();
    let mut ops = script.ops();
    while !ops.is_at_end() {
        let Some((opcode, data)) = ops.get_op() else {
            words.push("[error]".to_owned());
            break;
        };
        words.push(if opcode > OP_PUSHDATA4 {
            op_name(opcode).to_owned()
        } else if let Ok(number) = script_num_from_bytes(data, false) {
            number.to_string()
        } else {
            match data.split_last() {
                Some((last, rest)) if decode_sighash && is_valid_signature_encoding(data) => {
                    match sighash_name(*last) {
                        Some(name) => format!("{}[{name}]", hex_str(rest)),
                        None => hex_str(data),
                    }
                }
                _ => hex_str(data),
            }
        });
    }
    words.join(" ")
}

/// `ScriptToUniv` (`core:src/core_io.cpp:411-430`) with the hex, and if asked for with the address and the descriptor.
pub fn script_to_value(
    script: &Script,
    include_address: bool,
    params: &'static AddressParams,
) -> Value {
    let mut out = Value::object();
    put(&mut out, "asm", Value::str(script_to_asm(script, false)));
    if include_address {
        let descriptor = infer_descriptor(script, &FlatSigningProvider::new(), params);
        let descriptor = descriptor.to_string();
        put(&mut out, "desc", Value::str(descriptor.expose()));
    }
    put(&mut out, "hex", Value::str(hex_str(script.as_bytes())));
    let (kind, _) = solve(script);
    let (found, destination) = extract_destination(script);
    if include_address && found && kind != TxoutType::PubKey {
        let address = encode_destination(&destination, params);
        put(&mut out, "address", Value::str(address));
    }
    put(&mut out, "type", Value::str(kind.name()));
    out
}

fn input_to_value(input: &TxIn, coinbase: bool) -> Value {
    let mut out = Value::object();
    if coinbase {
        let script = hex_str(input.script_sig.as_bytes());
        put(&mut out, "coinbase", Value::str(script));
    } else {
        let prevout = &input.prevout;
        put(&mut out, "txid", Value::str(prevout.txid.to_string()));
        put(&mut out, "vout", Value::uint(prevout.index.into()));
        let mut script = Value::object();
        let asm = script_to_asm(&input.script_sig, true);
        put(&mut script, "asm", Value::str(asm));
        let hex = hex_str(input.script_sig.as_bytes());
        put(&mut script, "hex", Value::str(hex));
        put(&mut out, "scriptSig", script);
    }
    if !input.witness.is_empty() {
        let mut stack = Value::array();
        let _ = stack.push_all(input.witness.iter().map(|item| Value::str(hex_str(item))));
        put(&mut out, "txinwitness", stack);
    }
    put(&mut out, "sequence", Value::uint(input.sequence.into()));
    out
}

/// `TxToUniv` (`core:src/core_io.cpp:432-536`) without undo data, a block or the hex. `is_change` is `is_change_func`.
pub fn tx_to_value(
    tx: &Transaction,
    params: &'static AddressParams,
    is_change: &dyn Fn(&TxOut) -> bool,
) -> Value {
    let mut entry = Value::object();
    let total = tx.total_size();
    let weight = tx
        .to_bytes_without_witness()
        .len()
        .saturating_mul(3)
        .saturating_add(total);
    put(&mut entry, "txid", Value::str(tx.txid().to_string()));
    put(&mut entry, "hash", Value::str(tx.wtxid().to_string()));
    put(&mut entry, "version", Value::uint(tx.version.into()));
    put(&mut entry, "size", size(total));
    put(&mut entry, "vsize", size(weight.div_ceil(4)));
    put(&mut entry, "weight", size(weight));
    put(&mut entry, "locktime", Value::uint(tx.lock_time.into()));
    let mut inputs = Value::array();
    let coinbase = tx.is_coin_base();
    let _ = inputs.push_all(tx.inputs.iter().map(|it| input_to_value(it, coinbase)));
    put(&mut entry, "vin", inputs);
    let mut outputs = Value::array();
    for (index, output) in (0u32..).zip(&tx.outputs) {
        let mut out = Value::object();
        put(&mut out, "value", value_from_amount(output.value));
        put(&mut out, "n", Value::uint(index.into()));
        let script = script_to_value(&output.script_pub_key, true, params);
        put(&mut out, "scriptPubKey", script);
        if is_change(output) {
            put(&mut out, "ischange", Value::bool(true));
        }
        let _ = outputs.push(out);
    }
    put(&mut entry, "vout", outputs);
    entry
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The kinds of words of `script_tests.cpp`'s `script_FormatScript` and `script_asm` cases.
    #[test]
    fn asm() {
        for (script, decode, text) in [
            (&[][..], true, ""),
            (&[0x00, 0x51, 0x4f][..], true, "0 1 -1"),
            (&[0x04, 1, 0, 0, 0x80][..], true, "-1"),
            (&[0x05, 1, 2, 3, 4, 5][..], true, "0102030405"),
            (
                &[0x76, 0xa9, 0xff][..],
                true,
                "OP_DUP OP_HASH160 OP_INVALIDOPCODE",
            ),
            (&[0x51, 0x4c][..], true, "1 [error]"),
        ] {
            assert_eq!(script_to_asm(&Script::from(script), decode), text);
        }
    }

    #[test]
    fn asm_of_a_signature() {
        let mut signature = vec![0x30, 6, 2, 1, 1, 2, 1, 1];
        signature.push(0x81);
        let mut script = vec![9];
        script.extend_from_slice(&signature);
        let scripts = Script::from(&script[..]);
        assert_eq!(
            script_to_asm(&scripts, true),
            "3006020101020101[ALL|ANYONECANPAY]"
        );
        assert_eq!(script_to_asm(&scripts, false), "300602010102010181");
        script[9] = 4;
        assert_eq!(
            script_to_asm(&Script::from(&script[..]), true),
            "300602010102010104"
        );
    }
}
