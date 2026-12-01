//! `core:src/test/multisig_tests.cpp`: `multisig_verify`. `multisig_IsStandard` and `multisig_Sign` are about other code.

use rbw_keys::{Script, Transaction, TxIn, TxOut};
use rbw_script::{ScriptError, VerifyFlags};

use crate::rng::Rng;
use crate::support::{error_of, multisig, random_key, sign_multisig, verify_input};

#[test]
fn multisig_verify() {
    let flags = VerifyFlags::P2SH | VerifyFlags::STRICTENC;
    let mut rng = Rng::new(5);
    let keys: Vec<_> = (0..4).map(|_| random_key(&mut rng, true)).collect();
    let public: Vec<_> = keys.iter().map(|key| key.pub_key()).collect();
    let transaction = Transaction {
        inputs: vec![TxIn::default()],
        outputs: vec![TxOut {
            value: 1,
            script_pub_key: Script::new(),
        }],
        ..Transaction::default()
    };
    let verify = |script: &Script, script_sig: Script| {
        let mut transaction = transaction.clone();
        transaction.inputs[0].script_sig = script_sig;
        error_of(verify_input(&transaction, script, 0, flags))
    };
    let signed = |script: &Script, signers: &[usize]| {
        let signers: Vec<_> = signers.iter().map(|i| &keys[*i]).collect();
        verify(script, sign_multisig(script, &signers, &transaction))
    };

    // a AND b
    let a_and_b = multisig(2, &public[..2]);
    assert_eq!(signed(&a_and_b, &[0, 1]), ScriptError::Ok);
    for i in 0..4 {
        assert_eq!(signed(&a_and_b, &[i]), ScriptError::InvalidStackOperation);
        assert_eq!(signed(&a_and_b, &[1, i]), ScriptError::EvalFalse);
    }

    // a OR b
    let a_or_b = multisig(1, &public[..2]);
    for i in 0..4 {
        let expected = if i < 2 {
            ScriptError::Ok
        } else {
            ScriptError::EvalFalse
        };
        assert_eq!(signed(&a_or_b, &[i]), expected, "{i}");
    }
    assert_eq!(
        verify(&a_or_b, Script::new().int(0).int(1)),
        ScriptError::SigDer
    );

    // Two of three.
    let escrow = multisig(2, &public[..3]);
    for i in 0..4 {
        for j in 0..4 {
            let expected = if i < j && j < 3 {
                ScriptError::Ok
            } else {
                ScriptError::EvalFalse
            };
            assert_eq!(signed(&escrow, &[i, j]), expected, "{i} {j}");
        }
    }
}
