//! Scripts that are no templates: when they are satisfied (`core:src/script/sign.cpp:403-556`). The language itself is tested in
//! `rbw-miniscript`; every other kind of signing has miniscripts among its kinds.

use rbw_coreutil::hex_str;
use rbw_descriptor::FlatSigningProvider;
use rbw_keys::hash::{hash160, ripemd160, sha256};
use rbw_keys::key_io::encode_secret;
use rbw_keys::params::REGTEST;
use rbw_keys::sighash::PrecomputedTransactionData;
use rbw_keys::signature_data::SignatureData;
use rbw_keys::{Key, Script, TxOut};
use rbw_sign::{
    DUMMY_SIGNATURE_CREATOR, SignOptions, TransactionSignatureCreator, produce_signature,
};

use crate::common::{coins, descriptor, expand, funding, keys, spending, verify};

const H: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
const PREIMAGE: [u8; 32] = [7; 32];

/// Both kinds of scripts with a miniscript, and which of its keys `$0` and `$1` are private.
fn both(miniscript: &str, private: [bool; 2]) -> Vec<(Script, FlatSigningProvider)> {
    let keys: [Key; 2] = keys(0x6d69_6e69);
    ["wsh(%)", "tr($H,%)"]
        .into_iter()
        .map(|outer| {
            let mut text = outer.replace('%', miniscript).replace("$H", H);
            for ((number, key), private) in keys.iter().enumerate().zip(private) {
                let written = if private {
                    encode_secret(key, &REGTEST).expose().to_owned()
                } else {
                    hex_str(key.pub_key().as_bytes())
                };
                text = text.replace(&format!("${number}"), &written);
            }
            let (parsed, known) = descriptor(&text);
            expand(&parsed, &known, 0)
        })
        .collect()
}

/// Whether an output is signed, in a transaction with this lock time and sequence number, with what is in `data`.
fn signed(
    (script, provider): &(Script, FlatSigningProvider),
    (lock_time, sequence): (u32, u32),
    data: &mut SignatureData,
) -> bool {
    let funding = funding(std::slice::from_ref(script), 1000);
    let mut transaction = spending(&funding, &[0]);
    transaction.version = 2;
    transaction.lock_time = lock_time;
    transaction.inputs[0].sequence = sequence;
    let spent: Vec<TxOut> = funding.outputs.clone();
    let cache = PrecomputedTransactionData::new(&transaction, spent, true).unwrap();
    let options = SignOptions::new(0);
    let creator = TransactionSignatureCreator::new(&transaction, 0, 1000, Some(&cache), options);
    let complete = produce_signature(provider, &creator, script, data);
    rbw_sign::update_input(&mut transaction.inputs[0], data);
    if complete {
        assert_eq!(verify(&transaction, &coins(&funding)), [Ok(())]);
    }
    complete
}

#[test]
fn time_locks() {
    const FINAL: u32 = u32::MAX;
    for (miniscript, met, not_met) in [
        (
            "and_v(v:pk($0),older(144))",
            vec![(0, 144), (0, 145)],
            vec![(0, 143), (0, FINAL)],
        ),
        (
            "and_v(v:pk($0),after(500))",
            vec![(500, 0), (501, 1)],
            vec![(499, 0), (500, FINAL), (500_000_500, 0)],
        ),
    ] {
        for output in both(miniscript, [true, false]) {
            for when in met.clone() {
                assert!(signed(&output, when, &mut SignatureData::default()));
            }
            for when in not_met.clone() {
                let mut data = SignatureData::default();
                assert!(!signed(&output, when, &mut data));
                // The signature is made all the same.
                let made = data.signatures.len() + data.taproot_script_sigs.len();
                assert_eq!(made, 1);
            }
        }
    }
}

/// The branch without the time lock is taken when its key is there, and the other one when not.
#[test]
fn branches() {
    let miniscript = "or_d(pk($0),and_v(v:pkh($1),older(10)))";
    for (private, sequence, elements) in [
        ([true, false], 0, Some(1)),
        ([true, true], 10, Some(1)),
        ([false, true], 10, Some(3)),
        ([false, true], 9, None),
        ([false, false], 10, None),
    ] {
        for (output, rest) in both(miniscript, private).into_iter().zip([1, 2]) {
            let mut data = SignatureData::default();
            let complete = signed(&output, (0, sequence), &mut data);
            assert_eq!(complete, elements.is_some());
            if let Some(elements) = elements {
                // Then the script, and in a taproot output the control block.
                assert_eq!(data.script_witness.len(), elements + rest);
            }
        }
    }
}

#[test]
fn hash_locks() {
    let double = sha256(&sha256(&PREIMAGE));
    for (miniscript, fill) in [
        (
            format!("and_v(v:pk($0),sha256({}))", hex_str(&sha256(&PREIMAGE))),
            (|data| {
                let hash = sha256(&PREIMAGE);
                data.sha256_preimages.insert(hash, PREIMAGE.to_vec());
            }) as fn(&mut SignatureData),
        ),
        (
            format!("and_v(v:pk($0),hash256({}))", hex_str(&double)),
            |data| {
                let hash = sha256(&sha256(&PREIMAGE));
                data.hash256_preimages.insert(hash, PREIMAGE.to_vec());
            },
        ),
        (
            format!(
                "and_v(v:pk($0),ripemd160({}))",
                hex_str(&ripemd160(&PREIMAGE))
            ),
            |data| {
                let hash = ripemd160(&PREIMAGE);
                data.ripemd160_preimages.insert(hash, PREIMAGE.to_vec());
            },
        ),
        (
            format!("and_v(v:pk($0),hash160({}))", hex_str(&hash160(&PREIMAGE))),
            |data| {
                let hash = hash160(&PREIMAGE);
                data.hash160_preimages.insert(hash, PREIMAGE.to_vec());
            },
        ),
    ] {
        for output in both(&miniscript, [true, false]) {
            let mut data = SignatureData::default();
            assert!(!signed(&output, (0, 0), &mut data));
            fill(&mut data);
            assert!(signed(&output, (0, 0), &mut data));
            assert!(data.script_witness.contains(&PREIMAGE.to_vec()));
        }
    }
}

/// What is missing is noted: the hash of a key nobody knows, and the key that cannot sign.
#[test]
fn what_is_missing() {
    let [known, unknown]: [Key; 2] = keys(0x6d69_7373);
    let script = {
        let text = format!(
            "wsh(and_v(v:pkh({}),pk({})))",
            hex_str(unknown.pub_key().as_bytes()),
            hex_str(known.pub_key().as_bytes())
        );
        let (parsed, keys) = descriptor(&text);
        expand(&parsed, &keys, 0)
    };
    let mut data = SignatureData::default();
    assert!(!signed(&script, (0, 0), &mut data));
    let ids = [unknown.pub_key().id(), known.pub_key().id()];
    assert!(ids.iter().all(|id| data.missing_sigs.contains(id)));
    assert!(data.missing_pub_keys.is_empty());

    // Without the key itself the script cannot be read.
    let (script, mut provider) = script;
    provider.pub_keys.remove(&unknown.pub_key().id());
    let mut data = SignatureData::default();
    assert!(!signed(&(script, provider), (0, 0), &mut data));
    assert!(data.missing_pub_keys == [unknown.pub_key().id()]);
}

/// A size can be had without private keys, and whatever the time locks.
#[test]
fn sizes() {
    for (script, provider) in both("and_v(v:pk($0),older(144))", [false, false])
        .into_iter()
        .take(1)
    {
        let mut data = SignatureData::default();
        assert!(produce_signature(
            &provider,
            &DUMMY_SIGNATURE_CREATOR,
            &script,
            &mut data
        ));
        assert_eq!(data.script_witness.len(), 2);
        assert_eq!(data.script_witness[0].len(), 71);
    }
}
