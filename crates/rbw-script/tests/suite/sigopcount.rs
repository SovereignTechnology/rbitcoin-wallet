//! `core:src/test/sigopcount_tests.cpp`.

use std::collections::BTreeMap;

use rbw_keys::opcode::{OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_CHECKSIG, OP_ENDIF, OP_IF};
use rbw_keys::script::MAX_PUBKEYS_PER_MULTISIG;
use rbw_keys::{OutPoint, PubKey, Script, Transaction};
use rbw_script::{
    ScriptError, VerifyFlags, WITNESS_SCALE_FACTOR, count_witness_sig_ops, sig_op_count,
    spent_sig_op_count, transaction_sig_op_cost,
};

use crate::rng::Rng;
use crate::support::{
    crediting, multisig, p2sh, p2wpkh, p2wsh, random_key, spending, verify_input,
};

/// `GetSigOpCount` (`core:src/test/sigopcount_tests.cpp:31-65`).
#[test]
fn get_sig_op_count() {
    let empty = Script::new();
    assert_eq!(sig_op_count(&empty, false), 0);
    assert_eq!(sig_op_count(&empty, true), 0);

    let dummy = [0; 20];
    let script = Script::new()
        .int(1)
        .data(&dummy)
        .data(&dummy)
        .int(2)
        .op(OP_CHECKMULTISIG);
    assert_eq!(sig_op_count(&script, true), 2);
    let script = script.op(OP_IF).op(OP_CHECKSIG).op(OP_ENDIF);
    assert_eq!(sig_op_count(&script, true), 3);
    assert_eq!(sig_op_count(&script, false), 21);
    let script_sig = Script::new().int(0).data(script.as_bytes());
    assert_eq!(spent_sig_op_count(&p2sh(&script), &script_sig), 3);

    let mut rng = Rng::new(8);
    let keys: Vec<PubKey> = (0..3)
        .map(|_| random_key(&mut rng, true).pub_key())
        .collect();
    let script = multisig(1, &keys);
    assert_eq!(sig_op_count(&script, true), 3);
    assert_eq!(sig_op_count(&script, false), 20);
    assert_eq!(sig_op_count(&p2sh(&script), true), 0);
    assert_eq!(sig_op_count(&p2sh(&script), false), 0);
    let script_sig = Script::new()
        .int(1)
        .data(&dummy)
        .data(&dummy)
        .data(script.as_bytes());
    assert_eq!(spent_sig_op_count(&p2sh(&script), &script_sig), 3);

    // Ours: a script that cannot be read counts up to there, and a scriptSig that does more than push counts nothing.
    let cut = Script::new().op(OP_CHECKSIG).op(2).op(OP_CHECKSIG);
    assert_eq!(sig_op_count(&cut, true), 1);
    let script_sig = script_sig.op(OP_CHECKSIG);
    assert_eq!(spent_sig_op_count(&p2sh(&script), &script_sig), 0);
    assert_eq!(spent_sig_op_count(&script, &script_sig), 3);
}

/// The cost of the first transaction, which spends the second.
fn cost(spending: &Transaction, credit: &Transaction, flags: VerifyFlags) -> i64 {
    let out_point = OutPoint {
        txid: credit.txid(),
        index: 0,
    };
    let coins = BTreeMap::from([(out_point, credit.outputs[0].clone())]);
    transaction_sig_op_cost(spending, &coins, flags).unwrap()
}

/// The numbers of `GetTxSigOpCost` (`core:src/test/sigopcount_tests.cpp:113-230`).
#[test]
fn tx_sig_op_costs() {
    let flags = VerifyFlags::WITNESS | VerifyFlags::P2SH;
    let public = random_key(&mut Rng::new(9), true).pub_key();
    let script = Script::new()
        .int(1)
        .data(public.as_bytes())
        .data(public.as_bytes())
        .int(2)
        .op(OP_CHECKMULTISIGVERIFY);
    let empty = Script::new();
    let zeros = Script::new().int(0).int(0);
    let in_witness = [vec![], vec![], script.as_bytes().to_vec()];
    let of = |script_pub_key: &Script, script_sig: &Script, witness: &[Vec<u8>], flags| {
        let mut credit = crediting(script_pub_key, 1);
        credit.inputs[0].script_sig = Script::new();
        cost(&spending(script_sig, witness, &credit), &credit, flags)
    };

    // "Multisig script (legacy counting)"
    assert_eq!(of(&script, &zeros, &[], flags), 0);
    let credit = crediting(&script, 1);
    let expected = i64::from(MAX_PUBKEYS_PER_MULTISIG) * WITNESS_SCALE_FACTOR;
    assert_eq!(cost(&credit, &credit, flags), expected);

    // "Multisig nested in P2SH"
    let script_sig = zeros.clone().data(script.as_bytes());
    let output = p2sh(&script);
    assert_eq!(
        of(&output, &script_sig, &[], flags),
        2 * WITNESS_SCALE_FACTOR
    );
    assert_eq!(of(&output, &script_sig, &[], VerifyFlags::NONE), 0);

    // "P2WPKH witness program"
    let program = p2wpkh(&public);
    let two = [vec![], vec![]];
    assert_eq!(of(&program, &empty, &two, flags), 1);
    assert_eq!(of(&program, &empty, &two, VerifyFlags::P2SH), 0);
    let mut later = program.as_bytes().to_vec();
    later[0] = 0x51;
    assert_eq!(of(&Script::from(later), &empty, &two, flags), 0);
    let credit = crediting(&program, 1);
    let mut coin_base = spending(&empty, &two, &credit);
    coin_base.inputs[0].prevout = OutPoint::default();
    assert_eq!(cost(&coin_base, &credit, flags), 0);

    // "P2WPKH nested in P2SH"
    let script_sig = Script::new().data(program.as_bytes());
    assert_eq!(of(&p2sh(&program), &script_sig, &two, flags), 1);

    // "P2WSH witness program", and nested in P2SH
    let program = p2wsh(&script);
    assert_eq!(of(&program, &empty, &in_witness, flags), 2);
    assert_eq!(of(&program, &empty, &in_witness, VerifyFlags::P2SH), 0);
    let script_sig = Script::new().data(program.as_bytes());
    assert_eq!(of(&p2sh(&program), &script_sig, &in_witness, flags), 2);

    // Ours: an output that is not known, where Core asserts; a witness program without a witness; and one whose scriptSig
    // does more than push.
    let credit = crediting(&program, 1);
    let unknown = transaction_sig_op_cost(&spending(&empty, &[], &credit), &BTreeMap::new(), flags);
    assert_eq!(unknown, None);
    assert_eq!(of(&program, &empty, &[], flags), 0);
    let script_sig = Script::new().op(OP_CHECKSIG).data(program.as_bytes());
    let count = count_witness_sig_ops(&script_sig, &p2sh(&program), &in_witness, flags);
    assert_eq!(count, 0);
}

/// The error of `VerifyWithFlag` (`core:src/test/sigopcount_tests.cpp:72-80`).
fn error(script_pub_key: &Script, script_sig: &Script, witness: &[Vec<u8>]) -> ScriptError {
    let transaction = spending(script_sig, witness, &crediting(script_pub_key, 1));
    let flags = VerifyFlags::WITNESS | VerifyFlags::P2SH;
    verify_input(&transaction, script_pub_key, 1, flags).unwrap_err()
}

#[test]
fn get_tx_sig_op_cost() {
    let public = random_key(&mut Rng::new(7), true).pub_key();
    let script = Script::new()
        .int(1)
        .data(public.as_bytes())
        .data(public.as_bytes())
        .int(2)
        .op(OP_CHECKMULTISIGVERIFY);
    let empty = Script::new();
    let zeros = Script::new().int(0).int(0);
    let in_witness = [vec![], vec![], script.as_bytes().to_vec()];
    let failed = ScriptError::CheckMultiSigVerify;

    // Bare, in P2SH, in P2WSH, in P2WSH in P2SH.
    assert_eq!(error(&script, &zeros, &[]), failed);
    let script_sig = zeros.clone().data(script.as_bytes());
    assert_eq!(error(&p2sh(&script), &script_sig, &[]), failed);
    let program = p2wsh(&script);
    assert_eq!(error(&program, &empty, &in_witness), failed);
    let script_sig = Script::new().data(program.as_bytes());
    assert_eq!(error(&p2sh(&program), &script_sig, &in_witness), failed);

    // P2WPKH, and in P2SH.
    let program = p2wpkh(&public);
    let failed = ScriptError::EqualVerify;
    assert_eq!(error(&program, &empty, &[vec![], vec![]]), failed);
    let script_sig = Script::new().data(program.as_bytes());
    let output = p2sh(&program);
    assert_eq!(error(&output, &script_sig, &[vec![], vec![]]), failed);
}
