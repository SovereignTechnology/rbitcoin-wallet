//! Signing and finalizing PSBTs: `core:src/psbt.cpp:552-836`.
//!
//! This is here and not in `rbw-psbt` because it needs the signing providers and the interpreter. `rbw-psbt` is the model
//! and depends on `rbw-keys` alone, so that what only reads PSBTs links nothing that signs; this crate depends on it.

use std::collections::BTreeMap;
use std::fmt;

use rbw_descriptor::{DummySigningProvider, SigningProvider};
use rbw_keys::musig::RandomSource;
use rbw_keys::sighash::{PrecomputedTransactionData, SIGHASH_ALL, SIGHASH_DEFAULT};
use rbw_keys::signature_data::SignatureData;
use rbw_keys::{OutPoint, Transaction, TxIn, TxOut};
use rbw_psbt::{
    InputSigner, PartiallySignedTransaction, PsbtError, PsbtInput, precompute_psbt_data,
};
use rbw_script::{
    TransactionSignatureChecker, VerifyFlags, transaction_sig_op_cost, verify_script,
};

use crate::creator::{
    DUMMY_SIGNATURE_CREATOR, SignOptions, SignatureCreator, TransactionSignatureCreator,
};
use crate::produce::produce_signature;
use crate::size::{DEFAULT_BYTES_PER_SIG_OP, transaction_weight, virtual_transaction_size};

/// `PSBTFillOptions` (`core:src/common/types.h:31-51`).
#[derive(Clone, Copy)]
pub struct PsbtFillOptions<'a> {
    /// Whether to sign. [`sign_psbt_input`] does not look at it: who fills a PSBT gives it a provider that hides the
    /// private keys.
    pub sign: bool,
    /// The hash type to sign with, if the PSBT names none.
    pub sighash_type: Option<i32>,
    /// Whether to make the final script and witness if that is possible.
    pub finalize: bool,
    /// Whether to fill in where keys come from. As `sign`, by the provider.
    pub bip32_derivs: bool,
    /// See [`SignOptions::random`]. Not in Core's.
    pub random: Option<RandomSource<'a>>,
}

impl Default for PsbtFillOptions<'_> {
    fn default() -> Self {
        Self {
            sign: true,
            sighash_type: None,
            finalize: true,
            bip32_derivs: true,
            random: None,
        }
    }
}

impl fmt::Debug for PsbtFillOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PsbtFillOptions")
            .field("sign", &self.sign)
            .field("sighash_type", &self.sighash_type)
            .field("finalize", &self.finalize)
            .field("bip32_derivs", &self.bip32_derivs)
            .field("random", &self.random.is_some())
            .finish()
    }
}

/// Whether the final script and witness of an input spend this output.
fn verified(
    input: &PsbtInput,
    utxo: &TxOut,
    transaction: &Transaction,
    index: usize,
    data: Option<&PrecomputedTransactionData>,
) -> bool {
    verify_script(
        &input.final_script_sig,
        &utxo.script_pub_key,
        &input.final_script_witness,
        VerifyFlags::STANDARD,
        &TransactionSignatureChecker::new(transaction, index, utxo.value, data),
    )
    .is_ok()
}

/// `PSBTInputSignedAndVerified` (`core:src/psbt.cpp:552-584`): whether the final script and witness of an input spend its
/// output. False, where Core asserts, when there is no such input. `PSBTInputSigned`, which verifies nothing, is
/// [`PsbtInput::is_signed`].
pub fn psbt_input_signed_and_verified(
    psbt: &PartiallySignedTransaction,
    index: usize,
    data: Option<&PrecomputedTransactionData>,
) -> bool {
    let Some(input) = psbt.inputs.get(index) else {
        return false;
    };
    let Some(utxo) = input.utxo() else {
        return false;
    };
    psbt.unsigned_tx()
        .is_some_and(|transaction| verified(input, utxo, &transaction, index, data))
}

/// `UpdatePSBTOutput` (`core:src/psbt.cpp:597-620`): puts the scripts, keys and trees that the provider knows of an output
/// into it. No signature gets there, whatever the provider has. Nothing happens where Core throws, for an output that is
/// not there.
pub fn update_psbt_output(
    provider: &dyn SigningProvider,
    psbt: &mut PartiallySignedTransaction,
    index: usize,
) {
    // Core makes the transaction and reads the output there.
    if psbt.unsigned_tx().is_none() {
        return;
    }
    let Some(output) = psbt.outputs.get_mut(index) else {
        return;
    };
    let mut data = SignatureData::default();
    output.fill_signature_data(&mut data);
    // "Construct a would-be spend of this output, to update sigdata with."
    let transaction = Transaction {
        inputs: vec![TxIn::default()],
        ..Transaction::default()
    };
    let options = SignOptions::new(i32::from(SIGHASH_ALL));
    let creator = TransactionSignatureCreator::new(&transaction, 0, output.amount, None, options);
    let _ = produce_signature(provider, &creator, &output.script, &mut data);
    output.from_signature_data(&data);
}

/// Whether all signatures that are there are of this hash type (`core:src/psbt.cpp:704-722`). Core reads the last byte of
/// an empty ECDSA signature, which is none; here such a signature has another hash type.
fn has_only(input: &PsbtInput, sighash: i32) -> bool {
    let schnorr = || {
        let key_sig = Some(&input.tap_key_sig).filter(|signature| !signature.is_empty());
        key_sig.into_iter().chain(input.tap_script_sigs.values())
    };
    if sighash == i32::from(SIGHASH_DEFAULT) {
        return schnorr().all(|signature| signature.len() == 64);
    }
    let is_of = |signature: &[u8]| {
        signature
            .last()
            .is_some_and(|last| i32::from(*last) == sighash)
    };
    schnorr().all(|signature| signature.len() == 65 && is_of(signature))
        && input
            .partial_sigs
            .values()
            .all(|pair| is_of(&pair.signature))
}

/// `SignPSBTInput` after the transaction has been made (`core:src/psbt.cpp:652-757`).
fn sign_input(
    provider: &dyn SigningProvider,
    input: &mut PsbtInput,
    (transaction, index): (&Transaction, usize),
    data: Option<&PrecomputedTransactionData>,
    options: &PsbtFillOptions<'_>,
    missing: Option<&mut SignatureData>,
) -> Result<(), PsbtError> {
    let utxo = input.utxo().cloned().ok_or(PsbtError::MissingInputs)?;
    if verified(input, &utxo, transaction, index, data) {
        return Ok(());
    }
    let mut signatures = SignatureData::default();
    input.fill_signature_data(&mut signatures);
    // "When we're taking our information from a witness UTXO, we can't verify it is actually data from the output being
    // spent." A witness signature signs it.
    let needs_witness = input.non_witness_utxo.is_none();

    let is_taproot = utxo.script_pub_key.is_pay_to_taproot();
    let default = i32::from(SIGHASH_DEFAULT);
    let all = i32::from(SIGHASH_ALL);
    let usual = if is_taproot { default } else { all };
    let sighash = options.sighash_type.unwrap_or(usual);
    if input.sighash_type.is_some_and(|own| own != sighash) {
        return Err(PsbtError::SighashMismatch);
    }
    // Not `SIGHASH_DEFAULT`, which signs as `SIGHASH_ALL` where there is no taproot.
    if sighash != default && (is_taproot || sighash != all) {
        input.sighash_type = Some(sighash);
    }
    if !has_only(input, sighash) {
        return Err(PsbtError::SighashMismatch);
    }

    signatures.witness = false;
    let sign_options = SignOptions {
        sighash_type: sighash,
        random: options.random,
    };
    let creator;
    let creator: &dyn SignatureCreator = match data {
        None => &DUMMY_SIGNATURE_CREATOR,
        Some(_) => {
            creator = TransactionSignatureCreator::new(
                transaction,
                index,
                utxo.value,
                data,
                sign_options,
            );
            &creator
        }
    };
    let complete = produce_signature(provider, creator, &utxo.script_pub_key, &mut signatures);
    if needs_witness && !signatures.witness {
        return Err(PsbtError::Incomplete);
    }
    // Without the final script and witness, the signatures are kept.
    if !options.finalize {
        signatures.complete = false;
    }
    input.from_signature_data(&signatures);
    if signatures.witness {
        // The previous transaction stays: whether it can go depends on all inputs
        // ([`rbw_psbt::remove_unnecessary_transactions`]).
        input.witness_utxo = utxo;
    }
    if let Some(missing) = missing {
        missing.missing_pub_keys = signatures.missing_pub_keys;
        missing.missing_sigs = signatures.missing_sigs;
        missing.missing_redeem_script = signatures.missing_redeem_script;
        missing.missing_witness_script = signatures.missing_witness_script;
    }
    if complete {
        Ok(())
    } else {
        Err(PsbtError::Incomplete)
    }
}

/// `SignPSBTInput` (`core:src/psbt.cpp:643-758`): signs an input with the keys of `provider`, fills in what the provider
/// knows, and finalizes the input if it can and `options` say so. `data` is that of [`precompute_psbt_data`]; without it
/// the signatures are dummies, for an estimate of the size.
///
/// What is missing goes into `missing`, but only when Core gets that far: not for an output that is not known, a hash type
/// that does not match, or a witness signature that was needed and not made. `MISSING_INPUTS` for an input that is not
/// there, where Core throws.
pub fn sign_psbt_input(
    provider: &dyn SigningProvider,
    psbt: &mut PartiallySignedTransaction,
    index: usize,
    data: Option<&PrecomputedTransactionData>,
    options: &PsbtFillOptions<'_>,
    missing: Option<&mut SignatureData>,
) -> Result<(), PsbtError> {
    let transaction = psbt.unsigned_tx();
    let input = psbt.inputs.get_mut(index).ok_or(PsbtError::MissingInputs)?;
    let transaction = transaction.ok_or(PsbtError::InvalidTx)?;
    sign_input(
        provider,
        input,
        (&transaction, index),
        data,
        options,
        missing,
    )
}

/// `FinalizePSBT` (`core:src/psbt.cpp:797-816`): makes the final script and witness of each input whose signatures suffice.
/// Whether all inputs have theirs.
pub fn finalize_psbt(psbt: &mut PartiallySignedTransaction) -> bool {
    let (Some(transaction), Some(data)) = (psbt.unsigned_tx(), precompute_psbt_data(psbt)) else {
        return false;
    };
    let mut complete = true;
    // Signing changes nothing that the transaction is made of.
    for (index, input) in psbt.inputs.iter_mut().enumerate() {
        let options = PsbtFillOptions {
            sighash_type: input.sighash_type,
            ..PsbtFillOptions::default()
        };
        let signed = sign_input(
            &DummySigningProvider,
            input,
            (&transaction, index),
            Some(&data),
            &options,
            None,
        );
        complete &= signed.is_ok();
    }
    complete
}

/// `FinalizeAndExtractPSBT` (`core:src/psbt.cpp:818-836`): the signed transaction, if all inputs can be finalized. The PSBT
/// is finalized as far as it goes either way.
pub fn finalize_and_extract_psbt(psbt: &mut PartiallySignedTransaction) -> Option<Transaction> {
    if !finalize_psbt(psbt) {
        return None;
    }
    psbt.tx_with_final_scripts()
}

/// What [`rbw_psbt::analyze_psbt`] calls.
#[derive(Debug, Clone, Copy)]
pub struct PsbtInputSigner {
    /// `nBytesPerSigOp`: the node's `-bytespersigop`.
    pub bytes_per_sig_op: u32,
}

impl Default for PsbtInputSigner {
    fn default() -> Self {
        Self {
            bytes_per_sig_op: DEFAULT_BYTES_PER_SIG_OP,
        }
    }
}

impl InputSigner for PsbtInputSigner {
    fn signed_and_verified(
        &self,
        psbt: &PartiallySignedTransaction,
        index: usize,
        data: &PrecomputedTransactionData,
    ) -> bool {
        psbt_input_signed_and_verified(psbt, index, Some(data))
    }

    fn sign(
        &self,
        psbt: &mut PartiallySignedTransaction,
        index: usize,
        data: Option<&PrecomputedTransactionData>,
        missing: &mut SignatureData,
    ) -> Result<(), PsbtError> {
        sign_psbt_input(
            &DummySigningProvider,
            psbt,
            index,
            data,
            &PsbtFillOptions::default(),
            Some(missing),
        )
    }

    /// `core:src/node/psbt.cpp:148`. Core asserts that all outputs are among `spent`, and they are.
    fn virtual_size(&self, transaction: &Transaction, spent: &[(OutPoint, TxOut)]) -> usize {
        let coins: BTreeMap<OutPoint, TxOut> = spent.iter().cloned().collect();
        let cost = transaction_sig_op_cost(transaction, &coins, VerifyFlags::STANDARD).unwrap_or(0);
        let weight = transaction_weight(transaction);
        let size = virtual_transaction_size(weight, cost, self.bytes_per_sig_op);
        usize::try_from(size).unwrap_or(usize::MAX)
    }
}
