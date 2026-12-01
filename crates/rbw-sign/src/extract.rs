//! What an input that is signed in part holds: `DataFromTransaction` (`core:src/script/sign.cpp:819-916`).

use std::cell::RefCell;
use std::collections::BTreeMap;

use rbw_keys::signature_data::{SigPair, SignatureData};
use rbw_keys::solver::{TxoutType, solve};
use rbw_keys::{KeyId, PubKey, Script, Transaction, TxOut, XOnlyPubKey};
use rbw_script::{
    BaseSignatureChecker, DeferringSignatureChecker, ExecutionData, ScriptError, SigVersion,
    SignatureChecker, TransactionSignatureChecker, VerifyFlags, eval_script, verify_script,
};

/// `SignatureExtractorChecker` (`core:src/script/sign.cpp:820-837`): keeps the ECDSA signatures that are right.
struct SignatureExtractorChecker<'a> {
    checker: DeferringSignatureChecker<'a>,
    signatures: RefCell<BTreeMap<KeyId, SigPair>>,
}

impl SignatureChecker for SignatureExtractorChecker<'_> {
    fn check_ecdsa_signature(
        &self,
        signature: &[u8],
        pub_key: &[u8],
        script_code: &Script,
        sig_version: SigVersion,
    ) -> bool {
        if !self
            .checker
            .check_ecdsa_signature(signature, pub_key, script_code, sig_version)
        {
            return false;
        }
        let pub_key = PubKey::from_slice(pub_key);
        self.signatures
            .borrow_mut()
            .entry(pub_key.id())
            .or_insert_with(|| SigPair {
                pub_key,
                signature: signature.to_vec(),
            });
        true
    }

    fn check_schnorr_signature(
        &self,
        signature: &[u8],
        pub_key: &XOnlyPubKey,
        sig_version: SigVersion,
        execution_data: &ExecutionData,
    ) -> Result<(), Option<ScriptError>> {
        self.checker
            .check_schnorr_signature(signature, pub_key, sig_version, execution_data)
    }

    fn check_lock_time(&self, lock_time: i64) -> bool {
        self.checker.check_lock_time(lock_time)
    }

    fn check_sequence(&self, sequence: i64) -> bool {
        self.checker.check_sequence(sequence)
    }
}

/// `Stacks` (`core:src/script/sign.cpp:839-849`), of the scriptSig: what it pushes, up to where it fails.
fn script_sig_stack(script_sig: &Script) -> Vec<Vec<u8>> {
    let mut stack = Vec::new();
    // The result is not asked for.
    let _ = eval_script(
        &mut stack,
        script_sig,
        VerifyFlags::STRICTENC,
        &BaseSignatureChecker,
        SigVersion::Base,
        &mut ExecutionData::default(),
    );
    stack
}

/// `DataFromTransaction` (`core:src/script/sign.cpp:852-916`): the scripts and the signatures in an input that spends
/// `output`, complete or not. "Please do not extend this, use PSBT instead": no taproot data comes from an input that is
/// not complete, and neither does a signature from a script that is not a multisig. `None`, where Core asserts, when
/// there is no such input.
pub fn data_from_transaction(
    transaction: &Transaction,
    input_index: usize,
    output: &TxOut,
) -> Option<SignatureData> {
    let input = transaction.inputs.get(input_index)?;
    let mut data = SignatureData {
        script_sig: input.script_sig.clone(),
        script_witness: input.witness.clone(),
        ..SignatureData::default()
    };
    let checker = TransactionSignatureChecker::new(transaction, input_index, output.value, None);
    let extractor = SignatureExtractorChecker {
        checker: DeferringSignatureChecker::new(&checker),
        signatures: RefCell::default(),
    };
    let verified = verify_script(
        &data.script_sig,
        &output.script_pub_key,
        &data.script_witness,
        VerifyFlags::STANDARD,
        &extractor,
    );
    if verified.is_ok() {
        data.complete = true;
        data.signatures = extractor.signatures.into_inner();
        return Some(data);
    }

    let mut stack = script_sig_stack(&data.script_sig);
    let mut sig_version = SigVersion::Base;
    let mut script = output.script_pub_key.clone();
    let (mut kind, mut solutions) = solve(&script);
    if kind == TxoutType::ScriptHash
        && let Some(redeem_script) = stack.pop_if(|script| !script.is_empty())
    {
        script = Script::from(redeem_script);
        data.redeem_script = script.clone();
        (kind, solutions) = solve(&script);
    }
    if kind == TxoutType::WitnessV0ScriptHash {
        let mut witness = data.script_witness.clone();
        if let Some(witness_script) = witness.pop_if(|script| !script.is_empty()) {
            script = Script::from(witness_script);
            data.witness_script = script.clone();
            (kind, solutions) = solve(&script);
            stack = witness;
            sig_version = SigVersion::WitnessV0;
        }
    }
    if kind == TxoutType::Multisig {
        // The number of signatures, the keys, and their number.
        let keys = solutions
            .split_first()
            .and_then(|(_, rest)| rest.split_last())
            .map(|(_, keys)| keys)
            .unwrap_or_default();
        let mut keys = keys.iter();
        for signature in &stack {
            // The signatures are in the order of the keys. A signature that fits no key uses none up.
            let mut rest = keys.clone();
            let found = rest.any(|key| {
                let id = PubKey::from_slice(key).id();
                let known = extractor.signatures.borrow().contains_key(&id);
                known || extractor.check_ecdsa_signature(signature, key, &script, sig_version)
            });
            if found {
                keys = rest;
            }
        }
    }
    data.signatures = extractor.signatures.into_inner();
    Some(data)
}
