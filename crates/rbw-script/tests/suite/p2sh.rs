//! `core:src/test/script_p2sh_tests.cpp`: `norecurse`, `is`, `switchover`, and the end of `sign` with signatures made here.
//! `set` and `ValidateInputsStandardness` are about other code.

use rbw_keys::opcode::{
    OP_CHECKSIG, OP_EQUAL, OP_EQUALVERIFY, OP_HASH160, OP_INVALIDOPCODE, OP_NOP, OP_PUSHDATA1,
    OP_PUSHDATA2, OP_PUSHDATA4,
};
use rbw_keys::sighash::SIGHASH_ALL;
use rbw_keys::{OutPoint, Script, Transaction, TxIn, TxOut};
use rbw_script::{BaseSignatureChecker, ScriptError, VerifyFlags, verify_script};

use crate::rng::Rng;
use crate::support::{p2pkh, p2sh, random_key, sign_legacy, verify_input};

/// `Verify` (`core:src/test/script_p2sh_tests.cpp:39-55`). No script here has a signature.
fn verify(script_sig: &Script, script_pub_key: &Script, strict: bool) -> Result<(), ScriptError> {
    let flags = if strict {
        VerifyFlags::P2SH
    } else {
        VerifyFlags::NONE
    };
    verify_script(
        script_sig,
        script_pub_key,
        &[],
        flags,
        &BaseSignatureChecker,
    )
}

/// `core:src/test/script_p2sh_tests.cpp:60-132`: 8 outputs, each spent with the scriptSigs of all.
#[test]
fn sign() {
    let mut rng = Rng::new(6);
    let keys: Vec<_> = (0..3).map(|_| random_key(&mut rng, true)).collect();
    let public: Vec<_> = keys.iter().map(|key| key.pub_key()).collect();
    let p2pk = |i: usize| Script::new().data(public[i].as_bytes()).op(OP_CHECKSIG);
    let standard = [
        (p2pk(0), 0, None),
        (p2pkh(&public[1]), 1, Some(&public[1])),
        (p2pk(1), 1, None),
        (p2pkh(&public[2]), 2, Some(&public[2])),
    ];
    let mut spends: Vec<(Script, Transaction)> = Vec::new();
    for in_p2sh in [true, false] {
        for (script, signer, public) in &standard {
            let mut transaction = Transaction {
                inputs: vec![TxIn {
                    prevout: OutPoint {
                        index: u32::try_from(spends.len()).unwrap(),
                        ..OutPoint::default()
                    },
                    ..TxIn::default()
                }],
                outputs: vec![TxOut {
                    value: 1,
                    script_pub_key: Script::new(),
                }],
                ..Transaction::default()
            };
            let signature = sign_legacy(&keys[*signer], script, &transaction, 0, SIGHASH_ALL);
            let mut script_sig = Script::new().data(&signature);
            if let Some(public) = public {
                script_sig = script_sig.data(public.as_bytes());
            }
            let output = if in_p2sh {
                script_sig = script_sig.data(script.as_bytes());
                p2sh(script)
            } else {
                script.clone()
            };
            transaction.inputs[0].script_sig = script_sig;
            spends.push((output, transaction));
        }
    }
    assert_eq!(spends.len(), 8);
    let flags = VerifyFlags::P2SH | VerifyFlags::STRICTENC;
    for (i, (output, transaction)) in spends.iter().enumerate() {
        for (j, (_, other)) in spends.iter().enumerate() {
            let mut transaction = transaction.clone();
            transaction.inputs[0].script_sig = other.inputs[0].script_sig.clone();
            let result = verify_input(&transaction, output, 100_000_000, flags);
            assert_eq!(result.is_ok(), i == j, "{i} {j}");
        }
    }
}

#[test]
fn norecurse() {
    let invalid = Script::new().op(OP_INVALIDOPCODE).op(OP_INVALIDOPCODE);
    let outer = p2sh(&invalid);
    let script_sig = Script::new().data(invalid.as_bytes());
    assert_eq!(
        verify(&script_sig, &outer, true),
        Err(ScriptError::BadOpcode)
    );
    // Only the outer P2SH is special.
    let outer_twice = p2sh(&outer);
    let script_sig = Script::new()
        .data(invalid.as_bytes())
        .data(outer.as_bytes());
    assert_eq!(verify(&script_sig, &outer_twice, true), Ok(()));
}

#[test]
fn is() {
    let dummy = [0u8; 20];
    let with = |start: &[u8]| {
        let mut bytes = start.to_vec();
        bytes.extend_from_slice(&dummy);
        bytes.push(OP_EQUAL);
        Script::from(bytes)
    };
    let script = Script::new().op(OP_HASH160).data(&dummy).op(OP_EQUAL);
    assert!(script.is_pay_to_script_hash());
    assert!(with(&[OP_HASH160, 20]).is_pay_to_script_hash());
    for start in [
        &[OP_HASH160, OP_PUSHDATA1, 20][..],
        &[OP_HASH160, OP_PUSHDATA2, 20, 0],
        &[OP_HASH160, OP_PUSHDATA4, 20, 0, 0, 0],
    ] {
        assert!(!with(start).is_pay_to_script_hash());
    }
    for script in [
        Script::new(),
        Script::new()
            .op(OP_HASH160)
            .data(&dummy)
            .data(&dummy)
            .op(OP_EQUAL),
        Script::new().op(OP_NOP).data(&dummy).op(OP_EQUAL),
        Script::new().op(OP_HASH160).data(&dummy).op(OP_CHECKSIG),
    ] {
        assert!(!script.is_pay_to_script_hash());
    }
}

#[test]
fn switchover() {
    let invalid = Script::new().int(11).int(12).op(OP_EQUALVERIFY);
    let script_sig = Script::new().data(invalid.as_bytes());
    let output = p2sh(&invalid);
    assert_eq!(verify(&script_sig, &output, false), Ok(()));
    assert_eq!(
        verify(&script_sig, &output, true),
        Err(ScriptError::EqualVerify)
    );
}
