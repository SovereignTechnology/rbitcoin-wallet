//! `test/functional/data/rpc_psbt.json`, the parts that sign and finalize (`core:test/functional/rpc_psbt.py:1164-1189`). The
//! rest is in `rbw-psbt`.

use rbw_keys::params::REGTEST;
use rbw_keys::sighash::SIGHASH_ALL;
use rbw_keys::transaction::encode_hex_tx;
use rbw_psbt::{PartiallySignedTransaction, PsbtError, decode_base64_psbt};
use rbw_sign::{PsbtFillOptions, finalize_and_extract_psbt, finalize_psbt};

use crate::common::MiniWallet;
use crate::vectors::{elements, load, text};

fn decode(base64: &str) -> PartiallySignedTransaction {
    decode_base64_psbt(base64).unwrap()
}

/// A wallet after `wallet_importprivkey` (`core:test/functional/test_framework/util.py:722-729`) of each key.
fn wallet<'a>(keys: impl IntoIterator<Item = &'a str>) -> MiniWallet {
    let mut wallet = MiniWallet::default();
    for key in keys {
        wallet.import(&format!("combo({key})"), &REGTEST, 0..1);
    }
    wallet
}

/// "Signer tests": `walletprocesspsbt` with `ALL`, byte for byte.
#[test]
fn signer() {
    let vectors = load("rpc_psbt.json");
    let cases = elements(vectors.find_value("signer"));
    assert_eq!(cases.len(), 6);
    let options = PsbtFillOptions {
        sighash_type: Some(i32::from(SIGHASH_ALL)),
        ..PsbtFillOptions::default()
    };
    for (number, case) in cases.iter().enumerate() {
        let keys: Vec<&str> = elements(case.find_value("privkeys"))
            .iter()
            .map(text)
            .collect();
        let mut psbt = decode(text(case.find_value("psbt")));
        let complete = wallet(keys.iter().copied())
            .fill(&mut psbt, &options)
            .unwrap();
        let expected = text(case.find_value("result"));
        assert_eq!(psbt.to_base64().unwrap(), expected, "{number}");

        // The keys in the other order make the same PSBT, and so does a second time.
        let mut other = decode(text(case.find_value("psbt")));
        let wallet = wallet(keys.iter().rev().copied());
        for _ in 0..2 {
            assert_eq!(wallet.fill(&mut other, &options), Ok(complete), "{number}");
            assert_eq!(other.to_base64().unwrap(), expected, "{number}");
        }
    }
}

/// Without private keys nothing is signed, and another hash type than the PSBT's is refused.
#[test]
fn signer_refuses() {
    let vectors = load("rpc_psbt.json");
    let case = vectors.find_value("signer").at(0);
    let keys: Vec<&str> = elements(case.find_value("privkeys"))
        .iter()
        .map(text)
        .collect();
    let wallet = wallet(keys);
    let mut psbt = decode(text(case.find_value("psbt")));
    let options = PsbtFillOptions {
        sign: false,
        ..PsbtFillOptions::default()
    };
    assert_eq!(wallet.fill(&mut psbt, &options), Ok(false));
    assert!(
        psbt.inputs
            .iter()
            .all(|input| input.partial_sigs.is_empty())
    );

    let mut psbt = decode(text(case.find_value("psbt")));
    assert_eq!(psbt.inputs[0].sighash_type, Some(1));
    let options = PsbtFillOptions {
        sighash_type: Some(0x81),
        ..PsbtFillOptions::default()
    };
    let refused = wallet.fill(&mut psbt, &options);
    assert_eq!(refused, Err(PsbtError::SighashMismatch));
}

/// "Finalizer test" and "Extractor test": `finalizepsbt`.
#[test]
fn finalizer_and_extractor() {
    let vectors = load("rpc_psbt.json");
    let [finalizer] = elements(vectors.find_value("finalizer")) else {
        panic!("one case");
    };
    let mut psbt = decode(text(finalizer.find_value("finalize")));
    assert!(finalize_psbt(&mut psbt));
    let result = text(finalizer.find_value("result"));
    assert_eq!(psbt.to_base64().unwrap(), result);
    // A second time changes nothing.
    assert!(finalize_psbt(&mut psbt));
    assert_eq!(psbt.to_base64().unwrap(), result);

    let [extractor] = elements(vectors.find_value("extractor")) else {
        panic!("one case");
    };
    let mut psbt = decode(text(extractor.find_value("extract")));
    let transaction = finalize_and_extract_psbt(&mut psbt).unwrap();
    let result = text(extractor.find_value("result"));
    assert_eq!(encode_hex_tx(&transaction), result);
    // From what is not finalized yet as well.
    let mut psbt = decode(text(finalizer.find_value("finalize")));
    let transaction = finalize_and_extract_psbt(&mut psbt).unwrap();
    assert_eq!(encode_hex_tx(&transaction), result);
}

/// What is not signed by all cannot be finalized, and stays as it is.
#[test]
fn not_complete() {
    let vectors = load("rpc_psbt.json");
    for case in elements(vectors.find_value("signer")) {
        let base64 = text(case.find_value("result"));
        let mut psbt = decode(base64);
        let before = psbt.to_base64().unwrap();
        if finalize_psbt(&mut psbt) {
            continue;
        }
        let unsigned = psbt.inputs.iter().any(|input| !input.is_signed());
        assert!(unsigned);
        assert!(finalize_and_extract_psbt(&mut psbt).is_none());
        if psbt.inputs.iter().all(|input| !input.is_signed()) {
            assert_eq!(psbt.to_base64().unwrap(), before);
        }
    }
}
