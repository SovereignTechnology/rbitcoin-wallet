//! `core:src/test/sigopcount_tests.cpp`: only the scripts that `GetTxSigOpCost` runs (`:126-230`). The counts are not ported.

use rbw_keys::Script;
use rbw_keys::opcode::OP_CHECKMULTISIGVERIFY;
use rbw_script::{ScriptError, VerifyFlags};

use crate::rng::Rng;
use crate::support::{crediting, p2sh, p2wpkh, p2wsh, random_key, spending, verify_input};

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
