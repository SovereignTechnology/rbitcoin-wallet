//! The dummy creators, and the sizes that come of them.

use rbw_descriptor::{DummySigningProvider, FlatSigningProvider};
use rbw_keys::ecdsa_der;
use rbw_keys::signature_data::SignatureData;
use rbw_keys::{Key, PubKey, Script, Transaction, TxIn, XOnlyPubKey};
use rbw_script::{SigVersion, SignatureChecker};
use rbw_sign::{
    DUMMY_MAXIMUM_SIGNATURE_CREATOR, DUMMY_SIGNATURE_CREATOR, DummySignatureChecker,
    DummySignatureCreator, MuSig2Key, SignatureCreator, TaprootSpend, produce_signature,
    transaction_weight, virtual_transaction_size,
};

use crate::common::{descriptor, expand, keys};
use rbw_coreutil::hex_str;

/// `core:src/script/sign.cpp:963-977`.
#[test]
fn signatures() {
    let [key]: [Key; 1] = keys(1);
    let pub_key = key.pub_key();
    let data = SignatureData::default();
    for (creator, size) in [
        (&DUMMY_SIGNATURE_CREATOR, 71),
        (&DUMMY_MAXIMUM_SIGNATURE_CREATOR, 72),
    ] {
        let signature = creator
            .create_sig(
                &DummySigningProvider,
                &pub_key.id(),
                &Script::new(),
                SigVersion::Base,
            )
            .unwrap();
        assert_eq!(signature.len(), size);
        assert_eq!(signature.last(), Some(&1));
        assert!(ecdsa_der::is_valid_signature_encoding(&signature));
        let x_only = XOnlyPubKey::from_pub_key(&pub_key).unwrap();
        let spend = TaprootSpend::KeyPath { merkle_root: None };
        let schnorr = creator.create_schnorr_sig(&DummySigningProvider, &x_only, spend);
        assert_eq!(schnorr, Some(vec![0; 64]));
        let musig = MuSig2Key {
            aggregate: &pub_key,
            script_pub_key: &pub_key,
            tweaks: &[],
            spend,
        };
        let nonce = creator.create_musig2_nonce(&DummySigningProvider, &musig, &pub_key, &data);
        assert_eq!(nonce, Some(vec![0; 66]));
        let partial =
            creator.create_musig2_partial_sig(&DummySigningProvider, &musig, &pub_key, &data);
        let mut one = [0; 32];
        one[0] = 1;
        assert_eq!(partial, Some(one));
        let aggregate = creator.create_musig2_aggregate_sig(&musig, &[], &data);
        assert_eq!(aggregate, Some(vec![0; 64]));
    }
    let checker = DummySignatureChecker;
    let ecdsa = |signature: &[u8]| {
        checker.check_ecdsa_signature(signature, &[], &Script::new(), SigVersion::Base)
    };
    assert!(ecdsa(&[0]) && !ecdsa(&[]));
    assert!(checker.check_lock_time(-1) && checker.check_sequence(i64::MAX));
}

/// The scriptSig and the witness that a descriptor's script gets, without private keys.
fn estimate(text: &str, creator: &DummySignatureCreator) -> (Script, Vec<Vec<u8>>) {
    let (parsed, _) = descriptor(text);
    let (script, provider) = expand(&parsed, &FlatSigningProvider::new(), 0);
    assert!(provider.keys.is_empty());
    let mut data = SignatureData::default();
    assert!(
        produce_signature(&provider, creator, &script, &mut data),
        "{text}"
    );
    (data.script_sig, data.script_witness)
}

/// The sizes of inputs, against what each is made of.
#[test]
fn sizes() {
    let [a, b, c]: [Key; 3] = keys(2);
    let hex = |key: &Key| hex_str(key.pub_key().as_bytes());
    let (a, b, c) = (hex(&a), hex(&b), hex(&c));
    for (creator, signature) in [
        (&DUMMY_SIGNATURE_CREATOR, 71),
        (&DUMMY_MAXIMUM_SIGNATURE_CREATOR, 72),
    ] {
        let sizes = |text: &str| {
            let (script_sig, witness) = estimate(text, creator);
            let elements: Vec<usize> = witness.iter().map(Vec::len).collect();
            (script_sig.len(), elements)
        };
        assert_eq!(sizes(&format!("pk({a})")), (1 + signature, vec![]));
        assert_eq!(sizes(&format!("pkh({a})")), (1 + signature + 34, vec![]));
        assert_eq!(sizes(&format!("wpkh({a})")), (0, vec![signature, 33]));
        assert_eq!(sizes(&format!("sh(wpkh({a}))")), (23, vec![signature, 33]));
        let multi = format!("multi(2,{a},{b},{c})");
        let script = 3 + 3 * 34;
        // OP_0, the signatures, and the script with OP_PUSHDATA1.
        let legacy = 1 + 2 * (1 + signature) + 2 + script;
        assert_eq!(sizes(&format!("sh({multi})")), (legacy, vec![]));
        let witness = vec![0, signature, signature, script];
        assert_eq!(sizes(&format!("wsh({multi})")), (0, witness.clone()));
        assert_eq!(sizes(&format!("sh(wsh({multi}))")), (35, witness));
        assert_eq!(sizes(&format!("tr({a})")), (0, vec![64]));
        assert_eq!(sizes(&format!("rawtr({a})")), (0, vec![64]));
        // A key path is always there for a dummy.
        assert_eq!(sizes(&format!("tr({a},pk({b}))")), (0, vec![64]));
    }
}

/// Nothing is signed for what is not known.
#[test]
fn unknown() {
    let [key]: [Key; 1] = keys(3);
    for text in ["pkh(KEY)", "wpkh(KEY)", "sh(pk(KEY))", "wsh(pk(KEY))"] {
        let text = text.replace("KEY", &hex_str(key.pub_key().as_bytes()));
        let (parsed, _) = descriptor(&text);
        let (script, _) = expand(&parsed, &FlatSigningProvider::new(), 0);
        let mut data = SignatureData::default();
        let signed = produce_signature(
            &DummySigningProvider,
            &DUMMY_SIGNATURE_CREATOR,
            &script,
            &mut data,
        );
        assert!(!signed, "{text}");
        assert!(!data.complete);
        assert!(data.script_sig.is_empty());
    }
}

/// The key need not be a point, and what is complete stays.
#[test]
fn complete() {
    let pub_key = PubKey::from_slice(&[2; 33]);
    let script = rbw_keys::solver::script_for_raw_pub_key(&pub_key);
    let mut data = SignatureData::default();
    let creator = &DUMMY_SIGNATURE_CREATOR;
    assert!(produce_signature(
        &DummySigningProvider,
        creator,
        &script,
        &mut data
    ));
    assert!(data.complete);
    // What is complete stays.
    let before = data.script_sig.clone();
    let other = Script::new().int(1);
    assert!(produce_signature(
        &DummySigningProvider,
        creator,
        &other,
        &mut data
    ));
    assert!(data.script_sig == before);
}

/// `core:src/policy/policy.cpp:390-403`.
#[test]
fn weights() {
    for (weight, sig_ops, bytes, expected) in [
        (0, 0, 0, 0),
        (1, 0, 0, 1),
        (4, 0, 0, 1),
        (5, 0, 0, 2),
        (400, 4, 20, 100),
        (400, 20, 20, 100),
        (400, 21, 20, 105),
        (i64::MAX, 1, 20, i64::MAX / 4),
        (4, i64::MAX, u32::MAX, i64::MAX / 4),
    ] {
        let size = virtual_transaction_size(weight, sig_ops, bytes);
        assert_eq!(size, expected, "{weight} {sig_ops} {bytes}");
    }
    let mut transaction = Transaction {
        inputs: vec![TxIn::default()],
        ..Transaction::default()
    };
    let bare = i64::try_from(transaction.to_bytes().len()).unwrap();
    assert_eq!(transaction_weight(&transaction), 4 * bare);
    transaction.inputs[0].witness = vec![vec![7; 10]];
    // The marker, the flag, the number of elements, and one of 10 bytes.
    assert_eq!(transaction_weight(&transaction), 4 * bare + 2 + 1 + 11);
}
