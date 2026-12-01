//! `AnalyzePSBT` with the real signer: the PSBTs of `core:test/functional/rpc_psbt.py:1350-1372`, and an input of each kind
//! from the updater to the extractor.

use rbw_descriptor::{FlatSigningProvider, HidingSigningProvider};
use rbw_keys::script::Script;
use rbw_psbt::{
    PartiallySignedTransaction, PsbtAnalysis, PsbtRole, PsbtVersion, analyze_psbt,
    decode_base64_psbt, precompute_psbt_data,
};
use rbw_sign::{
    PsbtFillOptions, PsbtInputSigner, finalize_and_extract_psbt, finalize_psbt, sign_psbt_input,
    transaction_weight, virtual_transaction_size,
};

use crate::common::keys;
use crate::kinds::{KINDS, LEAVES, all_kinds};
use crate::support::{p2sh, p2wpkh};

fn analyze(psbt: &PartiallySignedTransaction) -> PsbtAnalysis {
    analyze_psbt(psbt.clone(), &PsbtInputSigner::default())
}

#[test]
fn cores_psbts() {
    for (base64, next, error) in [
        (
            "cHNidP8BAJoCAAAAAljoeiG1ba8MI76OcHBFbDNvfLqlyHV5JPVFiHuyq911AAAAAAD/////g40EJ9DsZQpoqka7CwmK6kQiwHGyyng1Kgd5WdB86h0BAAAAAP////8CcKrwCAAAAAAWAEHYXCtx0AYLCcmIauuBXlCZHdoSTQDh9QUAAAAAFv8/wADXYP/7//////8JxOh0LR2HAI8AAAAAAAEBIADC6wsAAAAAF2oUt/X69ELjeX2nTof+fZ10l+OyAokDAQcJAwEHEAABAACAAAEBIADC6wsAAAAAF2oUt/X69ELjeX2nTof+fZ10l+OyAokDAQcJAwEHENkMak8AAAAA",
            PsbtRole::Creator,
            "PSBT is not valid. Input 0 spends unspendable output",
        ),
        (
            "cHNidP8BAHECAAAAAfA00BFgAm6tp86RowwH6BMImQNL5zXUcTT97XoLGz0BAAAAAAD/////AgD5ApUAAAAAFgAUKNw0x8HRctAgmvoevm4u1SbN7XL87QKVAAAAABYAFPck4gF7iL4NL4wtfRAKgQbghiTUAAAAAAABAR8AgIFq49AHABYAFJUDtxf2PHo641HEOBOAIvFMNTr2AAAA",
            PsbtRole::Creator,
            "PSBT is not valid. Input 0 has invalid value",
        ),
        (
            "cHNidP8BAHECAAAAAZYezcxdnbXoQCmrD79t/LzDgtUo9ERqixk8wgioAobrAAAAAAD9////AlDDAAAAAAAAFgAUy/UxxZuzZswcmFnN/E9DGSiHLUsuGPUFAAAAABYAFLsH5o0R38wXx+X2cCosTMCZnQ4baAAAAAABAR8A4fUFAAAAABYAFOBI2h5thf3+Lflb2LGCsVSZwsltIgIC/i4dtVARCRWtROG0HHoGcaVklzJUcwo5homgGkSNAnJHMEQCIGx7zKcMIGr7cEES9BR4Kdt/pzPTK3fKWcGyCJXb7MVnAiALOBgqlMH4GbC1HDh/HmylmO54fyEy4lKde7/BT/PWxwEBAwQBAAAAIgYC/i4dtVARCRWtROG0HHoGcaVklzJUcwo5homgGkSNAnIYDwVpQ1QAAIABAACAAAAAgAAAAAAAAAAAAAAiAgL+CIiB59NSCssOJRGiMYQK1chahgAaaJpIXE41Cyir+xgPBWlDVAAAgAEAAIAAAACAAQAAAAAAAAAA",
            PsbtRole::Finalizer,
            "",
        ),
        (
            "cHNidP8BAHECAAAAAfA00BFgAm6tp86RowwH6BMImQNL5zXUcTT97XoLGz0BAAAAAAD/////AgCAgWrj0AcAFgAUKNw0x8HRctAgmvoevm4u1SbN7XL87QKVAAAAABYAFPck4gF7iL4NL4wtfRAKgQbghiTUAAAAAAABAR8A8gUqAQAAABYAFJUDtxf2PHo641HEOBOAIvFMNTr2AAAA",
            PsbtRole::Creator,
            "PSBT is not valid. Output amount invalid",
        ),
    ] {
        let analysis = analyze(&decode_base64_psbt(base64).unwrap());
        assert_eq!(analysis.next, next);
        assert_eq!(analysis.error, error);
    }
}

/// `core:test/functional/rpc_psbt.py:1318-1347`: an input of P2SH-P2WPKH and an output of P2SH, 134 virtual bytes.
#[test]
fn cores_size() {
    let [own, other] = keys(0x616e);
    let nested = p2wpkh(&own.pub_key());
    let script = p2sh(&nested);
    let funding = crate::common::funding(&[script], 700_000_000);
    let mut transaction = crate::common::spending(&funding, &[0]);
    transaction.outputs[0].value = 699_900_000;
    transaction.outputs[0].script_pub_key = p2sh(&p2wpkh(&other.pub_key()));
    let mut psbt = PartiallySignedTransaction::new(&transaction, PsbtVersion::V2);
    let analysis = analyze(&psbt);
    assert!(!analysis.inputs[0].has_utxo && !analysis.inputs[0].is_final);
    assert_eq!(analysis.inputs[0].next, PsbtRole::Updater);
    assert_eq!(analysis.next, PsbtRole::Updater);
    assert_eq!(analysis.estimated_vsize, None);

    // "After update with wallet, only needs signing"
    let mut provider = FlatSigningProvider::new();
    let pub_key = own.pub_key();
    provider.pub_keys.insert(pub_key.id(), pub_key);
    let origin = rbw_keys::KeyOriginInfo::default();
    provider.origins.insert(pub_key.id(), (pub_key, origin));
    let id = rbw_descriptor::ScriptId::of(&nested);
    provider.scripts.insert(id, nested);
    provider.keys.insert(pub_key.id(), own);
    psbt.inputs[0].non_witness_utxo = Some(funding.into());
    let data = precompute_psbt_data(&psbt).unwrap();
    let options = PsbtFillOptions::default();
    let hidden = HidingSigningProvider::new(&provider, true, false);
    sign_psbt_input(&hidden, &mut psbt, 0, Some(&data), &options, None).unwrap_err();
    let analysis = analyze(&psbt);
    assert!(analysis.inputs[0].has_utxo && !analysis.inputs[0].is_final);
    assert_eq!(analysis.inputs[0].next, PsbtRole::Signer);
    assert_eq!(analysis.next, PsbtRole::Signer);
    assert!(analysis.inputs[0].missing_sigs == [pub_key.id()]);
    assert_eq!(analysis.fee, Some(100_000));
    assert_eq!(analysis.estimated_vsize, Some(134));

    // "After signing and finalizing, needs extracting"
    sign_psbt_input(&provider, &mut psbt, 0, Some(&data), &options, None).unwrap();
    let analysis = analyze(&psbt);
    assert!(analysis.inputs[0].has_utxo && analysis.inputs[0].is_final);
    assert_eq!(analysis.next, PsbtRole::Extractor);
    let transaction = finalize_and_extract_psbt(&mut psbt).unwrap();
    let size = virtual_transaction_size(transaction_weight(&transaction), 0, 0);
    // A signature can be shorter than the estimate.
    assert!((133..=134).contains(&size));
}

#[test]
fn every_kind() {
    for text in KINDS.iter().chain(LEAVES) {
        let (unsigned, coins, provider) = all_kinds(&[text]);
        let output = &coins[&unsigned.inputs[0].prevout];
        let previous =
            crate::common::funding(std::slice::from_ref(&output.script_pub_key), output.value);
        let mut psbt = PartiallySignedTransaction::new(&unsigned, PsbtVersion::V2);
        assert_eq!(analyze(&psbt).next, PsbtRole::Updater, "{text}");
        psbt.inputs[0].non_witness_utxo = Some(previous.into());
        let data = precompute_psbt_data(&psbt).unwrap();
        let mut options = PsbtFillOptions {
            finalize: false,
            ..PsbtFillOptions::default()
        };
        let hidden = HidingSigningProvider::new(&provider, true, false);
        sign_psbt_input(&hidden, &mut psbt, 0, Some(&data), &options, None).unwrap_err();
        let analysis = analyze(&psbt);
        assert_eq!(analysis.fee, Some(output.value - 1), "{text}");
        let taproot = text.contains("tr(");
        // For taproot nothing is noted as missing.
        let next = if taproot {
            PsbtRole::Updater
        } else {
            PsbtRole::Signer
        };
        assert_eq!(analysis.next, next, "{text}");
        let estimated = analysis.estimated_vsize.unwrap();

        sign_psbt_input(&provider, &mut psbt, 0, Some(&data), &options, None).unwrap();
        assert_eq!(analyze(&psbt).next, PsbtRole::Finalizer, "{text}");
        assert!(finalize_psbt(&mut psbt), "{text}");
        let analysis = analyze(&psbt);
        assert_eq!(analysis.next, PsbtRole::Extractor, "{text}");
        assert!(analysis.inputs[0].is_final, "{text}");
        let transaction = finalize_and_extract_psbt(&mut psbt).unwrap();
        // The legacy multisigs have many signature checks, which the size of the analysis counts.
        let size = virtual_transaction_size(transaction_weight(&transaction), 0, 0);
        let size = usize::try_from(size).unwrap();
        if !text.contains("multi") && !LEAVES.contains(text) {
            assert!(
                (size..=size + 2).contains(&estimated),
                "{text} {size} {estimated}"
            );
        }
        options.finalize = true;
        // What is final is not signed again.
        let before = psbt.to_bytes().unwrap();
        let hidden = HidingSigningProvider::new(&provider, true, true);
        sign_psbt_input(&hidden, &mut psbt, 0, Some(&data), &options, None).unwrap();
        assert!(psbt.to_bytes().unwrap() == before, "{text}");
    }
}

/// A bare multisig has 20 signature checks of 4 each for each `OP_CHECKMULTISIG`: they weigh more than its bytes.
#[test]
fn signature_checks() {
    let (unsigned, coins, provider) = all_kinds(&["multi(1,$0)"]);
    let output = &coins[&unsigned.inputs[0].prevout];
    let previous =
        crate::common::funding(std::slice::from_ref(&output.script_pub_key), output.value);
    let mut transaction = unsigned;
    // An output with two of them.
    transaction.outputs[0].script_pub_key = Script::new().op(0xae).op(0xae);
    let mut psbt = PartiallySignedTransaction::new(&transaction, PsbtVersion::V2);
    psbt.inputs[0].non_witness_utxo = Some(previous.into());
    let data = precompute_psbt_data(&psbt).unwrap();
    let options = PsbtFillOptions::default();
    let hidden = HidingSigningProvider::new(&provider, true, false);
    sign_psbt_input(&hidden, &mut psbt, 0, Some(&data), &options, None).unwrap_err();
    let of = |bytes_per_sig_op| {
        let signer = PsbtInputSigner { bytes_per_sig_op };
        analyze_psbt(psbt.clone(), &signer).estimated_vsize.unwrap()
    };
    assert_eq!(of(20), 2 * 20 * 20);
    assert_eq!(of(100), 2 * 20 * 100);
    assert!(of(0) < 200);
}
