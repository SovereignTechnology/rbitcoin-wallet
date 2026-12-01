//! `AnalyzePSBT`. The four PSBTs are those of `core:test/functional/rpc_psbt.py:1352-1368`. What signs is a stand-in, so what
//! it says is a part of the test.

use std::cell::RefCell;

use rbw_keys::amount::MAX_MONEY;
use rbw_keys::sighash::PrecomputedTransactionData;
use rbw_keys::signature_data::SignatureData;
use rbw_keys::{KeyId, OutPoint, Script, Transaction, TxIn, TxOut, Txid};
use rbw_psbt::{
    InputSigner, PartiallySignedTransaction, PsbtAnalysis, PsbtError, PsbtInputAnalysis, PsbtRole,
    PsbtVersion, analyze_psbt, decode_base64_psbt,
};

use crate::bytes::transaction;

/// What the signer says of one input.
#[derive(Clone, Default)]
pub struct Says {
    /// Whether it is signed and the signatures are right.
    verified: bool,
    /// Whether it can be made final.
    signs: bool,
    /// Whether dummy signatures make it final.
    estimates: bool,
    /// What is missing otherwise.
    missing: SignatureData,
}

/// What `virtual_size` was called with.
type Asked = (Transaction, Vec<(OutPoint, TxOut)>);

/// A signer that says what it was told, and nothing of an input it was told nothing of.
#[derive(Default)]
pub struct Told {
    inputs: Vec<Says>,
    /// The calls for dummy signatures.
    dummies: RefCell<Vec<usize>>,
    /// What the size was asked for.
    sized: RefCell<Option<Asked>>,
}

impl Told {
    fn new(inputs: Vec<Says>) -> Self {
        Self {
            inputs,
            ..Self::default()
        }
    }

    fn says(&self, index: usize) -> Says {
        self.inputs.get(index).cloned().unwrap_or_default()
    }
}

impl InputSigner for Told {
    fn signed_and_verified(
        &self,
        _: &PartiallySignedTransaction,
        index: usize,
        _: &PrecomputedTransactionData,
    ) -> bool {
        self.says(index).verified
    }

    fn sign(
        &self,
        psbt: &mut PartiallySignedTransaction,
        index: usize,
        data: Option<&PrecomputedTransactionData>,
        missing: &mut SignatureData,
    ) -> Result<(), PsbtError> {
        let says = self.says(index);
        if data.is_none() {
            self.dummies.borrow_mut().push(index);
        }
        if says.signs || (data.is_none() && says.estimates) {
            psbt.inputs[index].final_script_witness = vec![vec![9; index]];
            return Ok(());
        }
        *missing = says.missing;
        Err(PsbtError::Incomplete)
    }

    fn virtual_size(&self, transaction: &Transaction, spent: &[(OutPoint, TxOut)]) -> usize {
        *self.sized.borrow_mut() = Some((transaction.clone(), spent.to_vec()));
        100 + spent.len()
    }
}

/// An analysis that is an error has nothing else (`core:src/node/psbt.h:38-46`).
fn assert_invalid(analysis: &PsbtAnalysis, error: &str) {
    let expected = PsbtAnalysis {
        estimated_vsize: None,
        fee: None,
        inputs: Vec::new(),
        next: PsbtRole::Creator,
        error: String::from(error),
    };
    assert_eq!(*analysis, expected);
}

fn analyze(base64: &str, signer: &Told) -> PsbtAnalysis {
    analyze_psbt(decode_base64_psbt(base64).unwrap(), signer)
}

#[test]
fn cores_psbts() {
    // "PSBT spending unspendable outputs should have error message and Creator as next"
    let analysis = analyze(
        "cHNidP8BAJoCAAAAAljoeiG1ba8MI76OcHBFbDNvfLqlyHV5JPVFiHuyq911AAAAAAD/////g40EJ9DsZQpoqka7CwmK6kQiwHGyyng1Kgd5WdB86h0BAAAAAP////8CcKrwCAAAAAAWAEHYXCtx0AYLCcmIauuBXlCZHdoSTQDh9QUAAAAAFv8/wADXYP/7//////8JxOh0LR2HAI8AAAAAAAEBIADC6wsAAAAAF2oUt/X69ELjeX2nTof+fZ10l+OyAokDAQcJAwEHEAABAACAAAEBIADC6wsAAAAAF2oUt/X69ELjeX2nTof+fZ10l+OyAokDAQcJAwEHENkMak8AAAAA",
        &Told::default(),
    );
    assert_invalid(
        &analysis,
        "PSBT is not valid. Input 0 spends unspendable output",
    );

    // "PSBT with invalid values should have error message and Creator as next"
    let analysis = analyze(
        "cHNidP8BAHECAAAAAfA00BFgAm6tp86RowwH6BMImQNL5zXUcTT97XoLGz0BAAAAAAD/////AgD5ApUAAAAAFgAUKNw0x8HRctAgmvoevm4u1SbN7XL87QKVAAAAABYAFPck4gF7iL4NL4wtfRAKgQbghiTUAAAAAAABAR8AgIFq49AHABYAFJUDtxf2PHo641HEOBOAIvFMNTr2AAAA",
        &Told::default(),
    );
    assert_invalid(&analysis, "PSBT is not valid. Input 0 has invalid value");

    // "PSBT with signed, but not finalized, inputs should have Finalizer as next". That it can be signed is told.
    let signs = Says {
        signs: true,
        ..Says::default()
    };
    let analysis = analyze(
        "cHNidP8BAHECAAAAAZYezcxdnbXoQCmrD79t/LzDgtUo9ERqixk8wgioAobrAAAAAAD9////AlDDAAAAAAAAFgAUy/UxxZuzZswcmFnN/E9DGSiHLUsuGPUFAAAAABYAFLsH5o0R38wXx+X2cCosTMCZnQ4baAAAAAABAR8A4fUFAAAAABYAFOBI2h5thf3+Lflb2LGCsVSZwsltIgIC/i4dtVARCRWtROG0HHoGcaVklzJUcwo5homgGkSNAnJHMEQCIGx7zKcMIGr7cEES9BR4Kdt/pzPTK3fKWcGyCJXb7MVnAiALOBgqlMH4GbC1HDh/HmylmO54fyEy4lKde7/BT/PWxwEBAwQBAAAAIgYC/i4dtVARCRWtROG0HHoGcaVklzJUcwo5homgGkSNAnIYDwVpQ1QAAIABAACAAAAAgAAAAAAAAAAAAAAiAgL+CIiB59NSCssOJRGiMYQK1chahgAaaJpIXE41Cyir+xgPBWlDVAAAgAEAAIAAAACAAQAAAAAAAAAA",
        &Told::new(vec![signs]),
    );
    assert_eq!(analysis.next, PsbtRole::Finalizer);

    // "Output amount invalid"
    let analysis = analyze(
        "cHNidP8BAHECAAAAAfA00BFgAm6tp86RowwH6BMImQNL5zXUcTT97XoLGz0BAAAAAAD/////AgCAgWrj0AcAFgAUKNw0x8HRctAgmvoevm4u1SbN7XL87QKVAAAAABYAFPck4gF7iL4NL4wtfRAKgQbghiTUAAAAAAABAR8A8gUqAQAAABYAFJUDtxf2PHo641HEOBOAIvFMNTr2AAAA",
        &Told::default(),
    );
    assert_invalid(&analysis, "PSBT is not valid. Output amount invalid");
}

/// A PSBT with inputs that spend these amounts, where there is one, and outputs of these.
fn psbt(inputs: &[Option<i64>], outputs: &[i64]) -> PartiallySignedTransaction {
    let transaction = Transaction {
        inputs: (0u8..)
            .zip(inputs)
            .map(|(byte, _)| TxIn {
                prevout: OutPoint {
                    txid: Txid([byte; 32]),
                    index: 0,
                },
                ..TxIn::default()
            })
            .collect(),
        outputs: outputs
            .iter()
            .map(|value| TxOut {
                value: *value,
                script_pub_key: Script::new(),
            })
            .collect(),
        ..Transaction::default()
    };
    let mut psbt = PartiallySignedTransaction::new(&transaction, PsbtVersion::V2);
    for (input, value) in psbt.inputs.iter_mut().zip(inputs) {
        if let Some(value) = value {
            input.witness_utxo = TxOut {
                value: *value,
                script_pub_key: vec![0x51].into(),
            };
        }
    }
    psbt
}

#[test]
fn nothing_to_spend() {
    let signer = Told::default();
    let analysis = analyze_psbt(psbt(&[], &[]), &signer);
    assert_eq!(analysis.next, PsbtRole::Extractor);
    assert_eq!(analysis.fee, Some(0));
    assert_eq!(analysis.estimated_vsize, Some(100));
    assert!(analysis.inputs.is_empty() && analysis.error.is_empty());
}

#[test]
fn no_transaction() {
    let mut psbt = psbt(&[Some(1), Some(1)], &[]);
    psbt.inputs[0].time_locktime = Some(500_000_000);
    psbt.inputs[1].height_locktime = Some(1);
    assert_invalid(
        &analyze_psbt(psbt, &Told::default()),
        "PSBT cannot be made into a valid transaction",
    );
}

#[test]
fn amounts() {
    let analyze = |inputs: &[Option<i64>], outputs: &[i64]| {
        analyze_psbt(psbt(inputs, outputs), &Told::default())
    };
    let invalid = |inputs: &[Option<i64>], index: usize| {
        assert_invalid(
            &analyze(inputs, &[]),
            &format!("PSBT is not valid. Input {index} has invalid value"),
        );
    };
    // -1 with a script that is not empty is the null output still: it is not known.
    let analysis = analyze(&[Some(-1)], &[]);
    assert!(analysis.error.is_empty() && !analysis.inputs[0].has_utxo);
    invalid(&[Some(-2)], 0);
    invalid(&[Some(i64::MIN)], 0);
    invalid(&[Some(i64::MAX)], 0);
    invalid(&[Some(MAX_MONEY + 1)], 0);
    invalid(&[Some(MAX_MONEY), None, Some(1)], 2);
    assert!(
        analyze(&[Some(MAX_MONEY), None, Some(0)], &[])
            .error
            .is_empty()
    );

    let outputs = "PSBT is not valid. Output amount invalid";
    for amounts in [
        &[-1][..],
        &[i64::MIN],
        &[i64::MAX],
        &[MAX_MONEY, 1],
        &[MAX_MONEY, 1, -1],
        &[1, i64::MAX],
    ] {
        assert_invalid(&analyze(&[Some(1)], amounts), outputs);
        // They are not looked at when an input is not known (`core:src/node/psbt.cpp:107`).
        assert!(analyze(&[Some(1), None], amounts).error.is_empty());
    }
    // More is spent than is there. That is said, and is no error.
    assert_eq!(analyze(&[Some(1), Some(2)], &[1, 1]).fee, Some(1));
    assert_eq!(analyze(&[Some(1)], &[MAX_MONEY]).fee, Some(1 - MAX_MONEY));
    assert_eq!(analyze(&[None], &[1]).fee, None);
}

#[test]
fn previous_transactions() {
    let mut psbt = psbt(&[None], &[]);
    let previous = transaction();
    psbt.inputs[0].non_witness_utxo = Some(std::sync::Arc::new(previous.clone()));
    let run = |psbt: &PartiallySignedTransaction| analyze_psbt(psbt.clone(), &Told::default());
    // Another transaction is not the one that is spent.
    let analysis = run(&psbt);
    assert!(analysis.error.is_empty() && !analysis.inputs[0].has_utxo);
    assert_eq!(analysis.next, PsbtRole::Updater);
    // An output it does not have, whichever transaction it is.
    psbt.inputs[0].prev_out = 1;
    let error = "PSBT is not valid. Input 0 specifies invalid prevout";
    assert_invalid(&run(&psbt), error);
    psbt.inputs[0].prev_txid = previous.txid();
    assert_invalid(&run(&psbt), error);
    psbt.inputs[0].prev_out = 0;
    assert!(run(&psbt).inputs[0].has_utxo);
    assert_eq!(run(&psbt).fee, Some(1000));
}

/// What each input needs next, and that the first of the roles is the answer.
#[test]
fn roles() {
    let signed = Says {
        verified: true,
        ..Says::default()
    };
    let signs = Says {
        signs: true,
        ..Says::default()
    };
    let missing = |change: fn(&mut SignatureData)| {
        let mut missing = SignatureData::default();
        change(&mut missing);
        Says {
            missing,
            ..Says::default()
        }
    };
    let signature = missing(|data| data.missing_sigs = vec![KeyId([1; 20])]);
    let not_signer: [Says; 4] = [
        Says::default(),
        missing(|data| {
            data.missing_sigs = vec![KeyId([1; 20])];
            data.missing_pub_keys = vec![KeyId([2; 20])];
        }),
        missing(|data| {
            data.missing_sigs = vec![KeyId([1; 20])];
            data.missing_redeem_script = [3; 20];
        }),
        missing(|data| {
            data.missing_sigs = vec![KeyId([1; 20])];
            data.missing_witness_script = [4; 32];
        }),
    ];
    let one = |says: &Says| {
        let analysis = analyze_psbt(psbt(&[Some(5)], &[]), &Told::new(vec![says.clone()]));
        assert_eq!(analysis.next, analysis.inputs[0].next);
        analysis.inputs[0].clone()
    };
    let is = |analysis: &PsbtInputAnalysis, next: PsbtRole, is_final: bool| {
        assert!(analysis.has_utxo);
        assert_eq!((analysis.next, analysis.is_final), (next, is_final));
    };
    is(&one(&signed), PsbtRole::Extractor, true);
    is(&one(&signs), PsbtRole::Finalizer, false);
    is(&one(&signature), PsbtRole::Signer, false);
    assert_eq!(one(&signature).missing_sigs, [KeyId([1; 20])]);
    for says in &not_signer {
        is(&one(says), PsbtRole::Updater, false);
        assert_eq!(one(says).missing_pub_keys, says.missing.missing_pub_keys);
        assert_eq!(
            one(says).missing_redeem_script,
            says.missing.missing_redeem_script
        );
        assert_eq!(
            one(says).missing_witness_script,
            says.missing.missing_witness_script
        );
    }

    // An input that is signed and not known is not final, and needs an update (`core:src/node/psbt.cpp:57-60`, `:94-96`).
    let analysis = analyze_psbt(psbt(&[None], &[]), &Told::new(vec![signed.clone()]));
    let input = &analysis.inputs[0];
    assert!(!input.has_utxo && !input.is_final);
    assert_eq!(analysis.next, PsbtRole::Updater);
    // But if it can be signed, finalizing is next, in Core too.
    let analysis = analyze_psbt(psbt(&[None], &[]), &Told::new(vec![signs.clone()]));
    assert_eq!(analysis.next, PsbtRole::Finalizer);

    let both = |first: &Says, second: &Says| {
        let signer = Told::new(vec![first.clone(), second.clone()]);
        analyze_psbt(psbt(&[Some(1), Some(1)], &[]), &signer).next
    };
    assert_eq!(both(&signed, &signed), PsbtRole::Extractor);
    assert_eq!(both(&signed, &signs), PsbtRole::Finalizer);
    assert_eq!(both(&signature, &signs), PsbtRole::Signer);
    assert_eq!(both(&signature, &not_signer[1]), PsbtRole::Updater);
}

/// The size is that of the transaction with dummy signatures, if every input can have them.
#[test]
fn estimates() {
    let estimates = Says {
        estimates: true,
        ..Says::default()
    };
    let signer = Told::new(vec![estimates.clone(), estimates.clone()]);
    let made = psbt(&[Some(3), Some(4)], &[5]);
    let analysis = analyze_psbt(made.clone(), &signer);
    assert_eq!(analysis.estimated_vsize, Some(102));
    assert_eq!(analysis.fee, Some(2));
    assert_eq!(*signer.dummies.borrow(), [0, 1]);
    let (transaction, spent) = signer.sized.take().unwrap();
    let mut expected = made.unsigned_tx().unwrap();
    expected.inputs[0].witness = vec![Vec::new()];
    expected.inputs[1].witness = vec![vec![9]];
    assert!(transaction == expected);
    let outputs: Vec<(OutPoint, TxOut)> = made
        .inputs
        .iter()
        .map(|input| (input.out_point(), input.witness_utxo.clone()))
        .collect();
    assert!(spent == outputs);

    // One that cannot have them, and the ones after it are not tried.
    let signer = Told::new(vec![Says::default(), estimates.clone()]);
    let analysis = analyze_psbt(made, &signer);
    assert_eq!(analysis.estimated_vsize, None);
    assert_eq!(analysis.fee, Some(2));
    assert_eq!(*signer.dummies.borrow(), [0]);
    assert!(signer.sized.take().is_none());

    // Nor is there a size when an input is not known.
    let signer = Told::new(vec![estimates.clone(), estimates]);
    let analysis = analyze_psbt(psbt(&[None, Some(1)], &[]), &signer);
    assert_eq!((analysis.estimated_vsize, analysis.fee), (None, None));
    assert!(signer.dummies.borrow().is_empty());
}

#[test]
fn names() {
    let names = [
        PsbtRole::Creator,
        PsbtRole::Updater,
        PsbtRole::Signer,
        PsbtRole::Finalizer,
        PsbtRole::Extractor,
    ]
    .map(PsbtRole::name);
    assert_eq!(
        names,
        ["creator", "updater", "signer", "finalizer", "extractor"]
    );
}
