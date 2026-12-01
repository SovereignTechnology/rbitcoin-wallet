//! Nothing the crate can print by itself holds key material, a script or an amount of input: no `Debug` and no error text,
//! but for the one that is Core's.

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::panic::catch_unwind;

use rbw_coreutil::hex_str;
use rbw_keys::key_io::encode_ext_pub_key;
use rbw_keys::params::MAIN;
use rbw_keys::signature_data::{SigPair, SignatureData};
use rbw_keys::taproot_builder::{ControlBlock, LeafScript};
use rbw_keys::{ExtKey, Key, KeyOriginInfo, PubKey, Transaction, TxIn, TxOut, Txid, XOnlyPubKey};
use rbw_psbt::{
    DecodeError, GlobalXpub, MapKind, ParseError, PartiallySignedTransaction, PsbtInputAnalysis,
    PsbtProprietary, PsbtVersion, SerializeError, TapTree, analyze_psbt, decode_raw_psbt,
    precompute_psbt_data,
};

use crate::analysis::Told;
use crate::canonical::{join, maps};

/// What must not be seen: pieces of the values in the forms a formatter would write them in.
struct Needles(BTreeSet<String>);

impl Needles {
    fn new() -> Self {
        Self(BTreeSet::new())
    }

    /// Four bytes in a row as hexadecimal digits, and two as a list of numbers where both are above any length or index.
    fn bytes(mut self, bytes: &[u8]) -> Self {
        for window in bytes.windows(4) {
            let text = hex_str(window);
            self.0.insert(text.to_uppercase());
            self.0.insert(text);
        }
        for window in bytes.windows(2) {
            if window.iter().all(|&byte| byte >= 0x80) {
                self.0.insert(format!("{}, {}", window[0], window[1]));
                self.0
                    .insert(format!("{:02x}, {:02x}", window[0], window[1]));
            }
        }
        self
    }

    /// Eight characters in a row.
    fn text(mut self, text: &str) -> Self {
        assert!(text.len() >= 8);
        for start in 0..=text.len() - 8 {
            self.0.insert(text[start..start + 8].to_owned());
        }
        self
    }

    fn absent_from(&self, text: &str, what: &str) {
        // `{:#?}` writes one number a line.
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        for needle in &self.0 {
            assert!(!text.contains(needle.as_str()), "{what} shows a part");
        }
    }

    fn hidden_by<T: Debug>(&self, value: &T, what: &str) {
        self.absent_from(&format!("{value:?}"), what);
        self.absent_from(&format!("{value:#?}"), what);
        self.absent_from(&format!("{value:x?}"), what);
        self.absent_from(&format!("{:?}", Some(value)), what);
    }
}

/// Bytes without small numbers, so that a length or a count is never taken for one of them. Those of one seed are not
/// those of another.
fn secret(seed: u8, len: usize) -> Vec<u8> {
    let mut value = seed;
    (0..len)
        .map(|_| {
            value = value.wrapping_mul(5).wrapping_add(29) | 0x80;
            value
        })
        .collect()
}

fn secret_array<const N: usize>(seed: u8) -> [u8; N] {
    secret(seed, N).try_into().unwrap()
}

fn public(seed: u8) -> PubKey {
    Key::from_slice(&secret(seed, 32), true).unwrap().pub_key()
}

/// A PSBT with a secret in every field, and the needles for all of them.
fn material(version: PsbtVersion) -> (PartiallySignedTransaction, Needles) {
    let key = public(0x91);
    let other = public(0x93);
    let x_only = XOnlyPubKey::from_pub_key(&key).unwrap();
    let data = secret(0x9d, 40);
    let origin = KeyOriginInfo {
        fingerprint: secret_array(0xa1),
        path: vec![u32::from_le_bytes(secret_array(0xa3)); 2],
    };
    let mut signature = Key::from_slice(&secret(0x91, 32), true)
        .unwrap()
        .sign(&secret_array(0x95))
        .unwrap();
    signature.push(1);
    let mut xpub = ExtKey::from_seed(&secret(0x97, 32)).unwrap().neuter();
    xpub.version = [4, 0x88, 0xb2, 0x1e];

    let previous = Transaction {
        inputs: vec![TxIn {
            script_sig: data.clone().into(),
            ..TxIn::default()
        }],
        outputs: vec![TxOut {
            value: 5000,
            script_pub_key: data.clone().into(),
        }],
        ..Transaction::default()
    };
    let mut transaction = Transaction::default();
    transaction.inputs.push(TxIn::default());
    transaction.inputs[0].prevout.txid = previous.txid();
    transaction.inputs[0].prevout.index = 0;
    transaction.outputs = previous.outputs.clone();

    let mut psbt = PartiallySignedTransaction::new(&transaction, version);
    let proprietary = PsbtProprietary {
        subtype: 1,
        identifier: data.clone(),
        key: [&[0xfc, 40][..], &data, &[1]].concat(),
        value: data.clone(),
    };
    let unknown_key = [&[0x77][..], &data].concat();
    psbt.unknown.insert(unknown_key.clone(), data.clone());
    psbt.proprietary.insert(proprietary.clone());
    psbt.xpubs.insert(
        origin.clone(),
        [GlobalXpub::new(xpub.clone()).unwrap()].into(),
    );

    let input = &mut psbt.inputs[0];
    input.non_witness_utxo = Some(std::sync::Arc::new(previous.clone()));
    input.witness_utxo = previous.outputs[0].clone();
    input.redeem_script = data.clone().into();
    input.witness_script = data.clone().into();
    input.hd_keypaths.insert(key, origin.clone());
    input.partial_sigs.insert(
        key.id(),
        SigPair {
            pub_key: key,
            signature: signature.clone(),
        },
    );
    input
        .ripemd160_preimages
        .insert(secret_array(0xa5), data.clone());
    input
        .sha256_preimages
        .insert(secret_array(0xa7), data.clone());
    input
        .hash160_preimages
        .insert(secret_array(0xa9), data.clone());
    input
        .hash256_preimages
        .insert(secret_array(0xab), data.clone());
    input.tap_key_sig = secret(0xad, 64);
    input
        .tap_script_sigs
        .insert((x_only, secret_array(0xaf)), secret(0xb1, 64));
    input.tap_scripts.insert(
        (LeafScript(data.clone()), 0xc0),
        [ControlBlock(secret(0xb3, 33))].into(),
    );
    input
        .tap_bip32_paths
        .insert(x_only, ([secret_array(0xb5)].into(), origin.clone()));
    input.tap_internal_key = x_only;
    input.tap_merkle_root = secret_array(0xb7);
    input.musig2_participants.insert(key, vec![other]);
    input
        .musig2_pub_nonces
        .entry((key, secret_array(0xb9)))
        .or_default()
        .insert(other, secret(0xbb, 66));
    input
        .musig2_partial_sigs
        .entry((key, secret_array(0xb9)))
        .or_default()
        .insert(other, secret_array(0xbd));
    input.unknown.insert(unknown_key.clone(), data.clone());
    input.proprietary.insert(proprietary.clone());

    let output = &mut psbt.outputs[0];
    output.redeem_script = data.clone().into();
    output.witness_script = data.clone().into();
    output.hd_keypaths.insert(key, origin.clone());
    output.tap_internal_key = x_only;
    output.tap_tree = TapTree::new(vec![(0, 0xc0, LeafScript(data.clone()))]).unwrap();
    output
        .tap_bip32_paths
        .insert(x_only, ([secret_array(0xb5)].into(), origin.clone()));
    output.musig2_participants.insert(key, vec![other]);
    output.unknown.insert(unknown_key, data.clone());
    output.proprietary.insert(proprietary);

    let mut needles = Needles::new()
        .bytes(key.as_bytes())
        .bytes(other.as_bytes())
        .bytes(&key.id().0)
        .bytes(&data)
        .bytes(&origin.fingerprint)
        .bytes(&signature)
        .bytes(&xpub.chain_code.0)
        .bytes(xpub.pub_key.as_bytes())
        .text(encode_ext_pub_key(&xpub, &MAIN).unwrap().expose());
    for path in &origin.path {
        needles.0.insert(path.to_string());
        needles.0.insert(format!("{path:x}"));
    }
    for seed in (0xa5..=0xbd).step_by(2) {
        needles = needles.bytes(&secret(seed, 20));
    }
    (psbt, needles)
}

#[test]
fn the_needles_are_found_where_there_is_something() {
    let (psbt, needles) = material(PsbtVersion::V2);
    let input = &psbt.inputs[0];
    let data = secret(0x9d, 40);
    for text in [
        format!("{data:?}"),
        format!("{data:#?}"),
        format!("{data:x?}"),
        hex_str(&data),
        hex_str(input.tap_key_sig.as_slice()).to_uppercase(),
        hex_str(&input.tap_merkle_root),
        hex_str(public(0x91).as_bytes()),
        hex_str(&psbt.to_bytes().unwrap()),
        psbt.xpubs
            .keys()
            .next()
            .unwrap()
            .path
            .first()
            .unwrap()
            .to_string(),
    ] {
        assert!(
            catch_unwind(|| needles.absent_from(&text, "this")).is_err(),
            "the check is blind"
        );
    }
}

#[test]
fn debug() {
    for version in [PsbtVersion::V0, PsbtVersion::V2] {
        let (psbt, needles) = material(version);
        needles.hidden_by(&psbt, "PartiallySignedTransaction");
        needles.hidden_by(&psbt.inputs, "PsbtInput");
        needles.hidden_by(&psbt.outputs, "PsbtOutput");
        needles.hidden_by(&psbt.proprietary, "PsbtProprietary");
        needles.hidden_by(&psbt.xpubs, "GlobalXpub and KeyOriginInfo");
        needles.hidden_by(&psbt.outputs[0].tap_tree, "TapTree");
        needles.hidden_by(&psbt.inputs[0].partial_sigs, "SigPair");
        needles.hidden_by(
            &psbt.inputs[0].tap_scripts.values().collect::<Vec<_>>(),
            "ControlBlock",
        );
        needles.hidden_by(&psbt.unsigned_tx(), "Transaction");
        needles.hidden_by(&precompute_psbt_data(&psbt), "PrecomputedTransactionData");
        needles.hidden_by(&decode_raw_psbt(&psbt.to_bytes().unwrap()), "a result");

        let mut data = SignatureData::default();
        psbt.inputs[0].fill_signature_data(&mut data);
        psbt.outputs[0].fill_signature_data(&mut data);
        needles.hidden_by(&data, "SignatureData");
        needles.hidden_by(&data.tr_spend_data, "TaprootSpendData");
        needles.hidden_by(&data.tr_builder, "TaprootBuilder");
        assert!(data.tr_builder.is_some());

        needles.hidden_by(
            &PsbtInputAnalysis {
                missing_pub_keys: vec![public(0x91).id()],
                missing_redeem_script: secret_array(0xa5),
                missing_witness_script: secret_array(0xa7),
                ..PsbtInputAnalysis::default()
            },
            "PsbtInputAnalysis",
        );
        needles.hidden_by(&analyze_psbt(psbt, &Told::default()), "PsbtAnalysis");
    }
    // Names, and not derived from the fields.
    let (psbt, _) = material(PsbtVersion::V2);
    assert_eq!(
        format!("{psbt:?}"),
        "PartiallySignedTransaction(version 2, 1 inputs, 1 outputs, <redacted>)"
    );
    assert_eq!(
        format!("{:?} {:?}", psbt.inputs[0], psbt.outputs[0]),
        "PsbtInput(<redacted>) PsbtOutput(<redacted>)"
    );
}

/// The errors for a PSBT with each of its values and keys cut, lengthened and changed.
#[test]
fn error_texts() {
    let mut texts = BTreeSet::new();
    let mut duplicates = 0;
    for version in [PsbtVersion::V0, PsbtVersion::V2] {
        let (psbt, needles) = material(version);
        let whole = maps(&psbt.to_bytes().unwrap());
        for (map, records) in whole.iter().enumerate() {
            for record in 0..records.len() {
                let mut changes = Vec::new();
                let (key, value) = &records[record];
                for value in cut_and_changed(value) {
                    changes.push((key.clone(), value));
                }
                for key in cut_and_changed(key) {
                    if !key.is_empty() {
                        changes.push((key, value.clone()));
                    }
                }
                for changed in changes {
                    let mut all = whole.clone();
                    all[map][record] = changed;
                    let Err(error) = decode_raw_psbt(&join(&all)) else {
                        continue;
                    };
                    texts.insert(format!("{error:?} {error:#?}"));
                    match error {
                        DecodeError::Parse(ParseError::DuplicateKey { .. }) => duplicates += 1,
                        other => {
                            texts.insert(other.to_string());
                        }
                    }
                }
                // The same record twice: the text has the key, as Core's has, and nothing of the value.
                let mut all = whole.clone();
                all[map].push((key.clone(), secret(0xc1, 30)));
                let error = decode_raw_psbt(&join(&all)).unwrap_err();
                let name = match map {
                    0 => "global",
                    1 => "input",
                    _ => "output",
                };
                assert_eq!(
                    error.to_string(),
                    format!(
                        "Duplicate Key, {name} key \"{}\" already provided: iostream error",
                        hex_str(key)
                    )
                );
                texts.insert(format!("{error:?} {error:#?}"));
            }
        }
        // Where the PSBT stops early, the text is about the key or value that is not all there.
        let bytes = psbt.to_bytes().unwrap();
        for len in 0..bytes.len() {
            let error = decode_raw_psbt(&bytes[..len]).unwrap_err();
            texts.insert(format!("{error:?} {error:#?} {error}"));
        }
        // They are the same whatever the keys are, so there are few of them.
        assert!(texts.len() < 200, "{}", texts.len());
        for text in &texts {
            needles.absent_from(text, text);
        }
    }
    assert!(texts.len() > 20 && duplicates < 10);
}

fn cut_and_changed(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut all = vec![
        Vec::new(),
        [bytes, &secret(0xc3, 1)].concat(),
        [bytes, &secret(0xc3, 32)].concat(),
    ];
    if let Some((_, start)) = bytes.split_last() {
        all.push(start.to_vec());
        all.push(bytes[1..].to_vec());
        for at in 0..bytes.len() {
            let mut changed = bytes.to_vec();
            changed[at] ^= 0x41;
            all.push(changed);
        }
    }
    all
}

#[test]
fn errors_by_hand() {
    let (_, needles) = material(PsbtVersion::V2);
    let error = ParseError::DuplicateKey {
        map: MapKind::Global,
        key: secret(0x9d, 40),
    };
    needles.hidden_by(&error, "ParseError");
    needles.hidden_by(&DecodeError::Parse(error), "DecodeError");

    // What cannot be written.
    let mut psbt = PartiallySignedTransaction::new(&Transaction::default(), PsbtVersion::V2);
    psbt.outputs = material(PsbtVersion::V2).0.outputs;
    psbt.outputs[0]
        .hd_keypaths
        .insert(PubKey::default(), KeyOriginInfo::default());
    let error = psbt.to_bytes().unwrap_err();
    assert_eq!(error, SerializeError::InvalidPubKey);
    needles.hidden_by(&error, "SerializeError");
    needles.absent_from(&error.to_string(), "SerializeError");

    // A transaction's identifier is no secret, and no needle.
    needles.absent_from(&Txid([0x55; 32]).to_string(), "Txid");
}
