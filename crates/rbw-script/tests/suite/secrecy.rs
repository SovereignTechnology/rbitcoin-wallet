//! Nothing the crate can print by itself holds a script, a hash, a signature or a transaction.

use std::fmt::Debug;

use rbw_coreutil::hex_str;
use rbw_keys::sighash::PrecomputedTransactionData;
use rbw_keys::{OutPoint, Script, Transaction, TxIn, TxOut, Txid};
use rbw_script::{
    Annex, BaseSignatureChecker, DeferringSignatureChecker, ExecutionData, ScriptError, SigVersion,
    TransactionSignatureChecker, VerifyFlags, verify_script,
};

/// Bytes that are not found in a length, an index or a name.
fn secret() -> [u8; 32] {
    let mut value = 0x9du8;
    [(); 32].map(|()| {
        value = value.wrapping_mul(5).wrapping_add(29) | 0x80;
        value
    })
}

/// No form of `Debug` shows two bytes of the secret in a row, as hexadecimal digits or as a list of numbers.
fn hidden_by<T: Debug>(value: &T, what: &str) {
    for text in [
        format!("{value:?}"),
        format!("{value:#?}"),
        format!("{value:x?}"),
        format!("{:?}", Some(value)),
    ] {
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        for window in secret().windows(2) {
            let hexadecimal = hex_str(window);
            for needle in [
                hexadecimal.to_uppercase(),
                hexadecimal,
                format!("{}, {}", window[0], window[1]),
                format!("{:x}, {:x}", window[0], window[1]),
            ] {
                assert!(!text.contains(&needle), "{what} shows a part of it");
            }
        }
    }
}

#[test]
fn debug_is_redacted() {
    let secret = secret();
    let transaction = Transaction {
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: Txid(secret),
                index: 0,
            },
            script_sig: Script::new().data(&secret),
            witness: vec![secret.to_vec()],
            ..TxIn::default()
        }],
        outputs: vec![TxOut {
            value: 1,
            script_pub_key: Script::new().data(&secret),
        }],
        ..Transaction::default()
    };
    let data = PrecomputedTransactionData::new(&transaction, Vec::new(), true).unwrap();
    let checker = TransactionSignatureChecker::new(&transaction, 0, 1, Some(&data));
    hidden_by(&checker, "TransactionSignatureChecker");
    let deferring = DeferringSignatureChecker::new(&checker);
    hidden_by(&deferring, "DeferringSignatureChecker");
    let annex = Annex::Present(secret);
    hidden_by(&annex, "Annex");
    assert_eq!(format!("{annex:?}"), "Present(<redacted>)");
    assert_eq!(format!("{:?}", Annex::Absent), "Absent");
    let execution = ExecutionData {
        tapleaf_hash: Some(secret),
        code_separator_position: Some(5),
        annex,
        validation_weight_left: Some(6),
    };
    hidden_by(&execution, "ExecutionData");
    assert_eq!(format!("{execution:?}"), "ExecutionData(<redacted>)");
}

/// An error says which rule, and nothing of what broke it.
#[test]
fn errors_have_no_parts() {
    let secret = secret();
    let pushed = Script::new().data(&secret).int(0);
    let result = verify_script(
        &pushed,
        &Script::new(),
        &[secret.to_vec()],
        VerifyFlags::STANDARD,
        &BaseSignatureChecker,
    );
    assert_eq!(result, Err(ScriptError::EvalFalse));
    hidden_by(&result, "a result");
    assert_eq!(size_of::<ScriptError>(), 1);
    for error in ScriptError::ALL {
        hidden_by(error, "an error");
        hidden_by(&error.text(), "an error's text");
    }
    hidden_by(&SigVersion::Tapscript, "SigVersion");
    hidden_by(&BaseSignatureChecker, "BaseSignatureChecker");
    hidden_by(&VerifyFlags::from_bits(u64::MAX), "VerifyFlags");
}
