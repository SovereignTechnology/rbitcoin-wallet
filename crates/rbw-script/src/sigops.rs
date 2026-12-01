//! How many signature checks a transaction counts for: `GetSigOpCount` (`core:src/script/script.cpp:159-205`),
//! `CountWitnessSigOps` (`core:src/script/interpreter.cpp:2132-2176`) and `GetTransactionSigOpCost`
//! (`core:src/consensus/tx_verify.cpp:118-168`).
//!
//! The numbers are read from the scripts; nothing is run. Core's are 32 bits wide and cannot overflow on what fits into a
//! block; here they stop at their largest value.

use std::collections::BTreeMap;

use rbw_keys::opcode::{
    OP_1, OP_16, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_CHECKSIG, OP_CHECKSIGVERIFY,
    OP_INVALIDOPCODE,
};
use rbw_keys::script::{MAX_PUBKEYS_PER_MULTISIG, decode_op_n};
use rbw_keys::{OutPoint, Script, Transaction, TxOut};

use crate::flags::VerifyFlags;

/// `WITNESS_SCALE_FACTOR` (`core:src/consensus/consensus.h:21`).
pub const WITNESS_SCALE_FACTOR: i64 = 4;

/// `GetSigOpCount(bool)` (`core:src/script/script.cpp:159-181`): the signature checks in a script, up to where it cannot be
/// read. A multisig counts 20, or, when `accurate`, as many as the number before its opcode says.
pub fn sig_op_count(script: &Script, accurate: bool) -> i64 {
    let mut count: i64 = 0;
    let mut last = OP_INVALIDOPCODE;
    let mut ops = script.ops();
    while let Some((opcode, _)) = ops.get_op() {
        let more = match opcode {
            OP_CHECKSIG | OP_CHECKSIGVERIFY => 1,
            OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY => {
                let keys = (OP_1..=OP_16).contains(&last).then(|| decode_op_n(last));
                match keys.flatten().filter(|_| accurate) {
                    Some(keys) => i64::from(keys),
                    None => i64::from(MAX_PUBKEYS_PER_MULTISIG),
                }
            }
            _ => 0,
        };
        count = count.saturating_add(more);
        last = opcode;
    }
    count
}

/// `GetSigOpCount(const CScript&)` (`core:src/script/script.cpp:183-205`): the accurate count of a scriptPubKey that this
/// scriptSig spends, which for P2SH is that of the redeem script.
pub fn spent_sig_op_count(script_pub_key: &Script, script_sig: &Script) -> i64 {
    if !script_pub_key.is_pay_to_script_hash() {
        return sig_op_count(script_pub_key, true);
    }
    let mut ops = script_sig.ops();
    let mut last: &[u8] = &[];
    while !ops.is_at_end() {
        match ops.get_op() {
            Some((opcode, data)) if opcode <= OP_16 => last = data,
            _ => return 0,
        }
    }
    sig_op_count(&Script::from(last), true)
}

/// `WitnessSigOps` (`core:src/script/interpreter.cpp:2132-2147`).
fn witness_sig_ops(version: u8, program: &[u8], witness: &[Vec<u8>]) -> i64 {
    match (version, program.len(), witness.last()) {
        (0, 20, _) => 1,
        (0, 32, Some(script)) => sig_op_count(&Script::from(script.as_slice()), true),
        _ => 0,
    }
}

/// `CountWitnessSigOps` (`core:src/script/interpreter.cpp:2149-2176`). Core asserts that `WITNESS` comes with `P2SH`; here
/// the count is made without it, too.
pub fn count_witness_sig_ops(
    script_sig: &Script,
    script_pub_key: &Script,
    witness: &[Vec<u8>],
    flags: VerifyFlags,
) -> i64 {
    if !flags.any(VerifyFlags::WITNESS) {
        return 0;
    }
    if let Some((version, program)) = script_pub_key.witness_program() {
        return witness_sig_ops(version, program, witness);
    }
    if script_pub_key.is_pay_to_script_hash() && script_sig.is_push_only() {
        let mut ops = script_sig.ops();
        let mut last: &[u8] = &[];
        while let Some((_, data)) = ops.get_op() {
            last = data;
        }
        if let Some((version, program)) = Script::from(last).witness_program() {
            return witness_sig_ops(version, program, witness);
        }
    }
    0
}

/// `GetTransactionSigOpCost` (`core:src/consensus/tx_verify.cpp:149-168`). `coins` are the outputs that the transaction
/// spends. `None`, where Core asserts, when one is not among them.
pub fn transaction_sig_op_cost(
    transaction: &Transaction,
    coins: &BTreeMap<OutPoint, TxOut>,
    flags: VerifyFlags,
) -> Option<i64> {
    let script_sigs = transaction.inputs.iter().map(|input| &input.script_sig);
    let outputs = transaction
        .outputs
        .iter()
        .map(|output| &output.script_pub_key);
    let scaled = |count: i64| count.saturating_mul(WITNESS_SCALE_FACTOR);
    let mut cost = script_sigs.chain(outputs).fold(0, |sum: i64, script| {
        sum.saturating_add(scaled(sig_op_count(script, false)))
    });
    if transaction.is_coin_base() {
        return Some(cost);
    }
    for input in &transaction.inputs {
        let spent = coins.get(&input.prevout).filter(|coin| !coin.is_null())?;
        let script = &spent.script_pub_key;
        if flags.any(VerifyFlags::P2SH) && script.is_pay_to_script_hash() {
            cost = cost.saturating_add(scaled(spent_sig_op_count(script, &input.script_sig)));
        }
        let of_witness = count_witness_sig_ops(&input.script_sig, script, &input.witness, flags);
        cost = cost.saturating_add(of_witness);
    }
    Some(cost)
}
