//! `core:src/test/psbt_tests.cpp`: `update_psbt_output_*`. The other cases are in `rbw-psbt`.

use rbw_coreutil::hex_str;
use rbw_keys::destination::{Destination, script_for_destination};
use rbw_keys::hash::sha256;
use rbw_keys::solver::script_for_raw_pub_key;
use rbw_keys::{Key, PubKey, Script, Transaction, TxIn, TxOut, XOnlyPubKey};
use rbw_psbt::{PartiallySignedTransaction, PsbtOutput, PsbtVersion};
use rbw_sign::update_psbt_output;

use crate::common::{descriptor, expand, keys};
use crate::support::p2wpkh;
use rbw_descriptor::FlatSigningProvider;

/// `PSBTOutputTest` (`core:src/test/psbt_tests.cpp:230-261`).
struct OutputTest {
    pub_key: PubKey,
    provider: FlatSigningProvider,
    script: Script,
}

impl OutputTest {
    fn new(text: &str) -> Self {
        let [key]: [Key; 1] = keys(0x6f75_7470);
        let pub_key = key.pub_key();
        let (parsed, _) = descriptor(&text.replace("<KEY>", &hex_str(pub_key.as_bytes())));
        let (script, mut provider) = expand(&parsed, &FlatSigningProvider::new(), 0);
        provider.keys.insert(pub_key.id(), key);
        Self {
            pub_key,
            provider,
            script,
        }
    }

    fn update(&self, has_input: bool, version: PsbtVersion) -> PsbtOutput {
        let transaction = Transaction {
            inputs: vec![TxIn::default(); usize::from(has_input)],
            outputs: vec![TxOut {
                value: 0,
                script_pub_key: self.script.clone(),
            }],
            ..Transaction::default()
        };
        let mut psbt = PartiallySignedTransaction::new(&transaction, version);
        update_psbt_output(&self.provider, &mut psbt, 0);
        // Ours: nothing is signed, and one that is not there changes nothing.
        let before = psbt.to_bytes().unwrap();
        update_psbt_output(&self.provider, &mut psbt, 1);
        assert!(psbt.to_bytes().unwrap() == before);
        psbt.outputs.remove(0)
    }

    /// With and without an input, in both versions.
    fn all(&self) -> Vec<PsbtOutput> {
        [PsbtVersion::V0, PsbtVersion::V2]
            .into_iter()
            .flat_map(|version| [false, true].map(|has_input| self.update(has_input, version)))
            .collect()
    }
}

#[test]
fn update_psbt_output_keypaths() {
    for text in ["pkh(<KEY>)", "wpkh(<KEY>)"] {
        let test = OutputTest::new(text);
        for output in test.all() {
            assert!(output.hd_keypaths.contains_key(&test.pub_key));
            assert!(output.redeem_script.is_empty());
            assert!(output.witness_script.is_empty());
        }
    }
}

#[test]
fn update_psbt_output_redeem_script() {
    let test = OutputTest::new("sh(wpkh(<KEY>))");
    for output in test.all() {
        assert!(output.redeem_script == p2wpkh(&test.pub_key));
        assert!(output.hd_keypaths.contains_key(&test.pub_key));
    }
}

#[test]
fn update_psbt_output_witness_script() {
    let test = OutputTest::new("wsh(pk(<KEY>))");
    for output in test.all() {
        assert!(output.witness_script == script_for_raw_pub_key(&test.pub_key));
        assert!(output.hd_keypaths.contains_key(&test.pub_key));
    }
}

#[test]
fn update_psbt_output_miniscript_timelock() {
    let test = OutputTest::new("wsh(and_v(v:pk(<KEY>),older(144)))");
    for output in test.all() {
        let hash = sha256(output.witness_script.as_bytes());
        assert!(script_for_destination(&Destination::WitnessV0ScriptHash(hash)) == test.script);
        assert!(output.hd_keypaths.contains_key(&test.pub_key));
    }
}

#[test]
fn update_psbt_output_taproot() {
    let test = OutputTest::new("rawtr(<KEY>)");
    let key = XOnlyPubKey::from_pub_key(&test.pub_key).unwrap();
    for output in test.all() {
        assert!(output.tap_bip32_paths.contains_key(&key));
        assert!(output.hd_keypaths.is_empty());
    }
}

/// Ours: a tree comes out with its internal key, its leaves and its keys.
#[test]
fn update_psbt_output_tree() {
    let [internal, leaf]: [Key; 2] = keys(0x7472_6565);
    let hex_of = |key: &Key| hex_str(key.pub_key().as_bytes());
    let text = format!("tr({},pk({}))", hex_of(&internal), hex_of(&leaf));
    let (parsed, _) = descriptor(&text);
    let (script, provider) = expand(&parsed, &FlatSigningProvider::new(), 0);
    let transaction = Transaction {
        inputs: vec![TxIn::default()],
        outputs: vec![TxOut {
            value: 5,
            script_pub_key: script,
        }],
        ..Transaction::default()
    };
    let mut psbt = PartiallySignedTransaction::new(&transaction, PsbtVersion::V2);
    update_psbt_output(&provider, &mut psbt, 0);
    let output = &psbt.outputs[0];
    let x_only = |key: &Key| XOnlyPubKey::from_pub_key(&key.pub_key()).unwrap();
    assert!(output.tap_internal_key == x_only(&internal));
    assert!(!output.tap_tree.is_empty());
    let (leaves, _) = &output.tap_bip32_paths[&x_only(&leaf)];
    assert_eq!(leaves.len(), 1);
    let (leaves, _) = &output.tap_bip32_paths[&x_only(&internal)];
    assert!(leaves.is_empty());
}
