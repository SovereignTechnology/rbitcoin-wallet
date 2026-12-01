//! Every kind of script that is signed: the signatures verify, they are the same each time, and they are not there without
//! the key.

use std::collections::BTreeMap;

use rbw_coreutil::hex_str;
use rbw_descriptor::{FlatSigningProvider, HidingSigningProvider};
use rbw_keys::key_io::encode_secret;
use rbw_keys::params::REGTEST;
use rbw_keys::sighash::SIGHASH_DEFAULT;
use rbw_keys::{Key, Transaction};
use rbw_psbt::{PartiallySignedTransaction, PsbtError, PsbtVersion, precompute_psbt_data};
use rbw_sign::{
    Coins, InputError, PsbtFillOptions, SignOptions, finalize_and_extract_psbt, sign_psbt_input,
    sign_transaction,
};

use crate::common::{coins, descriptor, expand, funding, keys, spending, verify};
use crate::rng::Rng;
use crate::support::random_key;

/// Descriptors of every kind, with private keys in the place of `$0`, `$1`, `$2` and `$U`, an uncompressed one.
pub const KINDS: &[&str] = &[
    "pk($0)",
    "pk($U)",
    "pkh($0)",
    "pkh($U)",
    "wpkh($0)",
    "sh(wpkh($0))",
    "sh(pk($0))",
    "sh(pkh($U))",
    "wsh(pk($0))",
    "wsh(pkh($0))",
    "sh(wsh(pk($0)))",
    "sh(wsh(pkh($0)))",
    "multi(1,$0)",
    "multi(2,$0,$1,$2)",
    "sh(multi(2,$0,$U))",
    "sh(sortedmulti(2,$0,$1,$2))",
    "wsh(multi(3,$0,$1,$2))",
    "sh(wsh(multi(1,$0,$1,$2)))",
    "tr($0)",
    "rawtr($0)",
    "tr($0,pk($1))",
    "tr($0,{pk($1),pk($2)})",
];

/// The kinds that are spent with a script: the internal key has no private key.
pub const LEAVES: &[&str] = &[
    "tr($H,pk($0))",
    "tr($H,{pk($0),pk($1)})",
    "tr($H,{{pk($0),pk($1)},pk($2)})",
];

/// Miniscripts whose conditions are met by signatures alone, of P2WSH and of leaves.
pub const MINISCRIPTS: &[&str] = &[
    "wsh(and_v(v:pk($0),pk($1)))",
    "wsh(or_d(pk($0),pkh($1)))",
    "wsh(or_i(and_v(v:pkh($0),pkh($1)),pk($2)))",
    "wsh(thresh(2,pk($0),s:pk($1),s:pk($2)))",
    "wsh(and_v(v:multi(2,$0,$1,$2),pk($0)))",
    "sh(wsh(andor(pk($0),pk($1),pk($2))))",
    "tr($H,and_v(v:pk($0),pk($1)))",
    "tr($H,multi_a(2,$0,$1,$2))",
    "tr($H,sortedmulti_a(1,$0,$1))",
    "tr($H,{pk($0),and_v(v:pkh($1),pk($2))})",
    "tr($H,or_d(pk($0),pkh($1)))",
];

const H: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

/// A descriptor's text with private keys, or with public ones.
pub fn with_keys(text: &str, private: bool) -> String {
    let keys: [Key; 3] = keys(0x6b69_6e64);
    let uncompressed = random_key(&mut Rng::new(0x756e), false);
    let written = |key: &Key| {
        if private {
            encode_secret(key, &REGTEST).expose().to_owned()
        } else {
            hex_str(key.pub_key().as_bytes())
        }
    };
    let mut text = text.replace("$H", H).replace("$U", &written(&uncompressed));
    for (number, key) in keys.iter().enumerate() {
        text = text.replace(&format!("${number}"), &written(key));
    }
    text
}

/// A transaction that spends one output of each kind, the outputs, and all private keys.
pub fn all_kinds(texts: &[&str]) -> (Transaction, Coins, FlatSigningProvider) {
    let mut provider = FlatSigningProvider::new();
    let mut scripts = Vec::new();
    for text in texts {
        let (parsed, keys) = descriptor(&with_keys(text, true));
        let (script, known) = expand(&parsed, &keys, 0);
        provider.merge(known);
        scripts.push(script);
    }
    let funding = funding(&scripts, 50_000);
    let indexes: Vec<u32> = (0..u32::try_from(scripts.len()).unwrap()).collect();
    (spending(&funding, &indexes), coins(&funding), provider)
}

fn texts() -> Vec<&'static str> {
    KINDS
        .iter()
        .chain(LEAVES)
        .chain(MINISCRIPTS)
        .copied()
        .collect()
}

#[test]
fn all_at_once() {
    let texts = texts();
    let (unsigned, coins, provider) = all_kinds(&texts);
    let mut transaction = unsigned.clone();
    let mut errors = BTreeMap::new();
    let options = SignOptions::new(i32::from(SIGHASH_DEFAULT));
    let complete = sign_transaction(&mut transaction, &provider, &coins, options, &mut errors);
    assert!(complete, "{errors:?}");
    for (text, verified) in texts.iter().zip(verify(&transaction, &coins)) {
        assert_eq!(verified, Ok(()), "{text}");
    }

    // The same again, and what is signed stays as it is.
    let mut again = unsigned.clone();
    assert!(sign_transaction(
        &mut again,
        &provider,
        &coins,
        options,
        &mut errors
    ));
    assert!(again == transaction);
    let nobody = FlatSigningProvider::new();
    assert!(sign_transaction(
        &mut again,
        &nobody,
        &coins,
        options,
        &mut errors
    ));
    assert!(again == transaction);

    // Another output: no signature is right any more, and no input is taken for signed.
    again.outputs[0].value += 1;
    assert!(!sign_transaction(
        &mut again,
        &nobody,
        &coins,
        options,
        &mut errors
    ));
    assert_eq!(errors.len(), texts.len());
}

/// Each kind by itself, with all of its private keys and without.
#[test]
fn one_by_one() {
    for text in texts() {
        let (mut transaction, coins, provider) = all_kinds(&[text]);
        let options = SignOptions::new(i32::from(SIGHASH_DEFAULT));
        let mut errors = BTreeMap::new();
        let hidden = HidingSigningProvider::new(&provider, true, false);
        assert!(
            !sign_transaction(&mut transaction, &hidden, &coins, options, &mut errors),
            "{text}"
        );
        assert!(matches!(errors.get(&0), Some(InputError::Script(_))));
        assert!(
            sign_transaction(&mut transaction, &provider, &coins, options, &mut errors),
            "{text}"
        );
        assert!(errors.is_empty());
        assert_eq!(verify(&transaction, &coins), [Ok(())], "{text}");
        let elements = transaction.inputs[0].witness.len();
        if LEAVES.contains(&text) {
            assert_eq!(elements, 3, "{text}");
        } else if KINDS.contains(&text) && text.contains("tr(") {
            assert_eq!(elements, 1, "{text}");
        }
    }
}

/// Through a PSBT, in both versions: the transaction that comes out is the same.
#[test]
fn through_psbts() {
    for text in texts() {
        let (mut transaction, coins, provider) = all_kinds(&[text]);
        let unsigned = transaction.clone();
        let options = SignOptions::new(i32::from(SIGHASH_DEFAULT));
        assert!(sign_transaction(
            &mut transaction,
            &provider,
            &coins,
            options,
            &mut BTreeMap::new()
        ));
        let output = &coins[&unsigned.inputs[0].prevout];
        for version in [PsbtVersion::V0, PsbtVersion::V2] {
            let mut psbt = PartiallySignedTransaction::new(&unsigned, version);
            psbt.inputs[0].witness_utxo = output.clone();
            let data = precompute_psbt_data(&psbt).unwrap();
            let options = PsbtFillOptions {
                finalize: false,
                ..PsbtFillOptions::default()
            };
            let signed = sign_psbt_input(&provider, &mut psbt, 0, Some(&data), &options, None);
            // A legacy signature is not made for an amount that nobody can check.
            let legacy = transaction.inputs[0].witness.is_empty();
            if legacy {
                assert_eq!(signed, Err(PsbtError::Incomplete), "{text}");
                assert!(psbt.inputs[0].partial_sigs.is_empty());
                let script = std::slice::from_ref(&output.script_pub_key);
                let previous = funding(script, output.value);
                assert!(previous.txid() == unsigned.inputs[0].prevout.txid);
                psbt.inputs[0].witness_utxo = rbw_keys::TxOut::default();
                psbt.inputs[0].non_witness_utxo = Some(previous.into());
                let data = precompute_psbt_data(&psbt).unwrap();
                let signed = sign_psbt_input(&provider, &mut psbt, 0, Some(&data), &options, None);
                assert_eq!(signed, Ok(()), "{text}");
            } else {
                assert_eq!(signed, Ok(()), "{text}");
            }
            // Not final, and through its bytes.
            assert!(!psbt.inputs[0].is_signed());
            let bytes = psbt.to_bytes().unwrap();
            let mut psbt = rbw_psbt::decode_raw_psbt(&bytes).unwrap();
            let extracted = finalize_and_extract_psbt(&mut psbt).unwrap();
            assert!(extracted == transaction, "{text}");
            assert_eq!(verify(&extracted, &coins), [Ok(())], "{text}");
        }
    }
}
