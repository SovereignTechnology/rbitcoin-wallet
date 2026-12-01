//! Nothing the crate prints by itself holds a key, a script or a signature: no `Debug` and no error text.

use std::collections::BTreeMap;
use std::fmt::Debug;

use rbw_coreutil::hex_str;
use rbw_keys::musig::Tweak;
use rbw_keys::{Key, XOnlyPubKey};
use rbw_psbt::precompute_psbt_data;
use rbw_sign::{
    DUMMY_SIGNATURE_CREATOR, DummySignatureChecker, InputError, MuSig2Key, PsbtFillOptions,
    PsbtInputSigner, SignOptions, TaprootSpend, TransactionSignatureCreator, sign_transaction,
};

use crate::common::{coins, funding, keys, spending};
use crate::kinds::all_kinds;
use crate::support::p2pkh;

fn shown(value: &impl Debug) -> String {
    format!("{value:?} {value:#?}")
}

#[test]
fn debug_is_redacted() {
    let [key]: [Key; 1] = keys(0x73ec);
    let pub_key = key.pub_key();
    let x_only = XOnlyPubKey::from_pub_key(&pub_key).unwrap();
    let hash = [0xab; 32];
    let key_path = TaprootSpend::KeyPath {
        merkle_root: Some(&hash),
    };
    let script_path = TaprootSpend::ScriptPath { leaf_hash: &hash };
    let tweak = Tweak {
        tweak: hash,
        x_only: true,
    };
    let musig = MuSig2Key {
        aggregate: &pub_key,
        script_pub_key: &pub_key,
        tweaks: &[tweak],
        spend: key_path,
    };
    let funding = funding(&[p2pkh(&pub_key)], 1234);
    let transaction = spending(&funding, &[0]);
    let options = SignOptions::new(1);
    let creator = TransactionSignatureCreator::new(&transaction, 0, 1234, None, options);
    let random = |_: &mut [u8; 32]| false;
    let with_random = PsbtFillOptions {
        random: Some(&random),
        ..PsbtFillOptions::default()
    };
    let all = [
        shown(&key_path),
        shown(&script_path),
        shown(&musig),
        shown(&creator),
        shown(&options),
        shown(&with_random),
        shown(&DUMMY_SIGNATURE_CREATOR),
        shown(&DummySignatureChecker),
        shown(&PsbtInputSigner::default()),
    ];
    let needles = [
        hex_str(key.expose_secret()),
        hex_str(pub_key.as_bytes()),
        hex_str(&x_only.0),
        hex_str(&hash),
        hex_str(&pub_key.id().0),
        String::from("171, 171"),
        String::from("ab, ab"),
        String::from("1234"),
        hex_str(&transaction.inputs[0].prevout.txid.0),
    ];
    for text in &all {
        for needle in &needles {
            assert!(!text.contains(needle.as_str()), "{text}");
            assert!(!text.contains(&needle[..4]) || needle == "1234", "{text}");
        }
    }
}

/// The errors of inputs and of PSBTs are numbers and constant texts.
#[test]
fn errors_hold_nothing() {
    let (mut transaction, _, provider) = all_kinds(&["wpkh($0)", "tr($0)", "sh(multi(2,$0,$1))"]);
    let spent = coins(&funding(&[], 0));
    let mut errors: BTreeMap<usize, InputError> = BTreeMap::new();
    let options = SignOptions::new(0);
    assert!(!sign_transaction(
        &mut transaction,
        &provider,
        &spent,
        options,
        &mut errors
    ));
    let text = format!("{errors:?}");
    assert_eq!(text, "{0: NotFound, 1: NotFound, 2: NotFound}");
    let psbt = rbw_psbt::PartiallySignedTransaction::new(&transaction, rbw_psbt::PsbtVersion::V2);
    assert!(precompute_psbt_data(&psbt).is_some());
}
