//! `SignTransaction` and its errors.

use std::collections::BTreeMap;

use rbw_descriptor::FlatSigningProvider;
use rbw_keys::amount::MAX_MONEY;
use rbw_keys::sighash::{SIGHASH_ALL, SIGHASH_ANYONECANPAY, SIGHASH_SINGLE};
use rbw_keys::solver::script_for_multisig;
use rbw_keys::{Key, OutPoint, Script, Transaction, TxOut};
use rbw_script::ScriptError;
use rbw_sign::{
    Coins, InputError, SignOptions, data_from_transaction, is_segwit_output, sign_transaction,
};

use crate::common::{coins, funding, keys, spending, verify};
use crate::support::{p2pkh, p2sh, p2wpkh, p2wsh};

/// A provider with these private keys and their public keys.
fn provider(keys: &[Key]) -> FlatSigningProvider {
    let mut provider = FlatSigningProvider::new();
    for key in keys {
        let pub_key = key.pub_key();
        provider.pub_keys.insert(pub_key.id(), pub_key);
        provider.keys.insert(pub_key.id(), key.clone());
    }
    provider
}

fn sign(
    transaction: &mut Transaction,
    provider: &FlatSigningProvider,
    coins: &Coins,
    hash_type: u8,
) -> BTreeMap<usize, InputError> {
    let mut errors = BTreeMap::new();
    let options = SignOptions::new(i32::from(hash_type));
    let complete = sign_transaction(transaction, provider, coins, options, &mut errors);
    assert_eq!(complete, errors.is_empty());
    errors
}

/// The texts of `core:src/script/sign.cpp:1054`, `:1070`, `:1076-1084`.
#[test]
fn texts() {
    for (error, text) in [
        (InputError::NotFound, "Input not found or already spent"),
        (InputError::MissingAmount, "Missing amount"),
        (
            InputError::Script(ScriptError::InvalidStackOperation),
            "Unable to sign input, invalid stack size (possibly missing key)",
        ),
        (
            InputError::Script(ScriptError::SigNullFail),
            "CHECK(MULTI)SIG failing with non-zero signature (possibly need more signatures)",
        ),
        (
            InputError::Script(ScriptError::EvalFalse),
            "Script evaluated without error but finished with a false/empty top stack element",
        ),
        (
            InputError::Script(ScriptError::UnsatisfiedLockTime),
            "Locktime requirement not satisfied",
        ),
    ] {
        assert_eq!(error.to_string(), text);
    }
}

#[test]
fn errors() {
    let keys = keys::<3>(0x696e);
    let provider = provider(&keys[..1]);
    let own = keys[0].pub_key();
    let both = [own, keys[1].pub_key()];
    let scripts = [
        p2pkh(&own),
        p2pkh(&keys[1].pub_key()),
        script_for_multisig(2, &both),
        p2wpkh(&keys[2].pub_key()),
        p2sh(&p2pkh(&own)),
        p2wsh(&p2pkh(&own)),
    ];
    let funding = funding(&scripts, 1000);
    let mut coins = coins(&funding);
    let mut transaction = spending(&funding, &[0, 1, 2, 3, 4, 5, 6, 7]);
    // One that is not there, and one that is spent.
    let spent = transaction.inputs[7].prevout;
    coins.insert(spent, TxOut::default());
    let errors = sign(&mut transaction, &provider, &coins, SIGHASH_ALL);
    let missing_key = InputError::Script(ScriptError::InvalidStackOperation);
    let expected = BTreeMap::from([
        (1, missing_key),
        // The signature that is there, and an empty one.
        (2, InputError::Script(ScriptError::SigNullFail)),
        (3, InputError::Script(ScriptError::WitnessProgramMismatch)),
        (4, missing_key),
        (
            5,
            InputError::Script(ScriptError::WitnessProgramWitnessEmpty),
        ),
        (6, InputError::NotFound),
        (7, InputError::NotFound),
    ]);
    for index in 0..8 {
        assert_eq!(errors.get(&index), expected.get(&index), "{index}");
    }
    assert!(transaction.inputs[6].script_sig.is_empty());

    // With the other key as well, what was signed is used, and the errors of before go.
    let mut errors = errors;
    let other = super::inputs::provider(&keys[1..]);
    let options = SignOptions::new(i32::from(SIGHASH_ALL));
    assert!(!sign_transaction(
        &mut transaction,
        &other,
        &coins,
        options,
        &mut errors
    ));
    assert_eq!(errors.keys().copied().collect::<Vec<_>>(), [4, 5, 6, 7]);
    // The signatures commit to all eight inputs, so the transaction is verified whole; the input that spends nothing
    // known gets an empty output to stand for it.
    let mut all = coins.clone();
    all.insert(transaction.inputs[6].prevout, TxOut::default());
    assert_eq!(verify(&transaction, &all)[..4], [Ok(()); 4]);
}

/// A witness signs the amount. `signrawtransactionwithkey` gives an output of `MAX_MONEY` when it is not told the amount
/// (`core:src/script/sign.cpp:1067-1071`).
#[test]
fn missing_amount() {
    let keys = keys::<1>(0x616d);
    let provider = provider(&keys);
    let script = p2wpkh(&keys[0].pub_key());
    let legacy = p2pkh(&keys[0].pub_key());
    let funding = funding(&[script, legacy], MAX_MONEY);
    let mut transaction = spending(&funding, &[0, 1]);
    let errors = sign(&mut transaction, &provider, &coins(&funding), SIGHASH_ALL);
    assert_eq!(errors, BTreeMap::from([(0, InputError::MissingAmount)]));
    // It is signed all the same.
    assert_eq!(transaction.inputs[0].witness.len(), 2);
}

/// "Only sign SIGHASH_SINGLE if there's a corresponding output" (`core:src/script/sign.cpp:1060-1063`).
#[test]
fn single() {
    let keys = keys::<1>(0x7369);
    let provider = provider(&keys);
    let script = p2pkh(&keys[0].pub_key());
    let funding = funding(&[script.clone(), script], 1000);
    for hash_type in [SIGHASH_SINGLE, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY] {
        let mut transaction = spending(&funding, &[0, 1]);
        assert_eq!(transaction.outputs.len(), 1);
        let errors = sign(&mut transaction, &provider, &coins(&funding), hash_type);
        let missing = InputError::Script(ScriptError::InvalidStackOperation);
        assert_eq!(errors, BTreeMap::from([(1, missing)]));
        assert!(transaction.inputs[1].script_sig.is_empty());
        let script_sig = transaction.inputs[0].script_sig.as_bytes();
        let size = usize::from(script_sig[0]);
        assert_eq!(script_sig[size], hash_type);
    }
}

/// Without the outputs of all inputs no taproot signature is made; the others are.
#[test]
fn taproot_needs_all_outputs() {
    let keys = keys::<1>(0x7461);
    let provider = provider(&keys);
    let key = rbw_keys::XOnlyPubKey::from_pub_key(&keys[0].pub_key()).unwrap();
    let taproot = Script::new().int(1).data(&key.0);
    let funding = funding(&[taproot, p2wpkh(&keys[0].pub_key())], 1000);
    let mut transaction = spending(&funding, &[0, 1, 2]);
    let errors = sign(&mut transaction, &provider, &coins(&funding), 0);
    assert_eq!(
        errors,
        BTreeMap::from([
            (
                0,
                InputError::Script(ScriptError::WitnessProgramWitnessEmpty)
            ),
            (2, InputError::NotFound),
        ])
    );
    assert_eq!(transaction.inputs[1].witness.len(), 2);
    transaction.inputs.truncate(2);
    let errors = sign(&mut transaction, &provider, &coins(&funding), 0);
    assert!(errors.is_empty());
    assert_eq!(verify(&transaction, &coins(&funding)), [Ok(()), Ok(())]);
}

/// `core:src/script/sign.cpp:1006-1023`.
#[test]
fn segwit_outputs() {
    let keys = keys::<1>(0x7365);
    let mut provider = provider(&keys);
    let nested = p2wpkh(&keys[0].pub_key());
    let plain = p2pkh(&keys[0].pub_key());
    for script in [
        nested.clone(),
        p2wsh(&plain),
        Script::new().int(1).data(&[1; 32]),
        Script::new().int(16).data(&[1; 2]),
    ] {
        assert!(is_segwit_output(&provider, &script));
    }
    for script in [plain.clone(), p2sh(&plain), p2sh(&nested), Script::new()] {
        assert!(!is_segwit_output(&provider, &script));
    }
    for script in [&plain, &nested] {
        let id = rbw_descriptor::ScriptId::of(script);
        provider.scripts.insert(id, script.clone());
    }
    assert!(is_segwit_output(&provider, &p2sh(&nested)));
    assert!(!is_segwit_output(&provider, &p2sh(&plain)));
}

/// What is not there: where Core asserts.
#[test]
fn out_of_range() {
    let transaction = Transaction::default();
    assert!(data_from_transaction(&transaction, 0, &TxOut::default()).is_none());
    let mut transaction = transaction;
    let errors = sign(&mut transaction, &provider(&[]), &Coins::new(), 0);
    assert!(errors.is_empty());
    let null = OutPoint::default();
    transaction.inputs.push(rbw_keys::TxIn {
        prevout: null,
        ..rbw_keys::TxIn::default()
    });
    let errors = sign(&mut transaction, &provider(&[]), &Coins::new(), 0);
    assert_eq!(errors, BTreeMap::from([(0, InputError::NotFound)]));
}
