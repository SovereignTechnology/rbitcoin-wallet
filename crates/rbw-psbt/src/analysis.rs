//! The roles of BIP174, and `AnalyzePSBT` (`core:src/node/psbt.cpp:16-159`) up to what signs.

use rbw_keys::amount::money_range;
use rbw_keys::sighash::PrecomputedTransactionData;
use rbw_keys::signature_data::SignatureData;
use rbw_keys::{KeyId, OutPoint, Transaction, TxOut};

use crate::error::PsbtError;
use crate::fields::redacted_debug;
use crate::psbt::{PartiallySignedTransaction, precompute_psbt_data};

/// `PSBTRole` (`core:src/psbt.h:1622-1628`), in Core's order: the one that has to act first is the least.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PsbtRole {
    /// Makes the transaction.
    Creator,
    /// Adds what is known.
    Updater,
    /// Signs.
    Signer,
    /// Makes the final scripts.
    Finalizer,
    /// Takes the transaction out.
    Extractor,
}

impl PsbtRole {
    /// `PSBTRoleName` (`core:src/psbt.cpp:851-860`).
    pub fn name(self) -> &'static str {
        match self {
            Self::Creator => "creator",
            Self::Updater => "updater",
            Self::Signer => "signer",
            Self::Finalizer => "finalizer",
            Self::Extractor => "extractor",
        }
    }
}

/// What `AnalyzePSBT` calls that needs the script interpreter or a signing provider. Neither is here: `PsbtInputSigner` of
/// the crate `rbw-sign` implements this.
pub trait InputSigner {
    /// `PSBTInputSignedAndVerified` (`core:src/psbt.cpp:552-584`).
    fn signed_and_verified(
        &self,
        psbt: &PartiallySignedTransaction,
        index: usize,
        data: &PrecomputedTransactionData,
    ) -> bool;

    /// `SignPSBTInput` (`core:src/psbt.cpp:643-758`) without keys (`DUMMY_SIGNING_PROVIDER`) and with the default options,
    /// which finalize. Without `data`, the signatures are dummies. What is missing goes into `missing`. Core fills that in
    /// only when it has got to the end: not for an input that is not known, a hash type that does not match, or a witness
    /// signature that was needed and not made.
    fn sign(
        &self,
        psbt: &mut PartiallySignedTransaction,
        index: usize,
        data: Option<&PrecomputedTransactionData>,
        missing: &mut SignatureData,
    ) -> Result<(), PsbtError>;

    /// `GetVirtualTransactionSize` with `GetTransactionSigOpCost` and the node's `nBytesPerSigOp`
    /// (`core:src/node/psbt.cpp:148`). `spent` are the outputs the inputs spend.
    fn virtual_size(&self, transaction: &Transaction, spent: &[(OutPoint, TxOut)]) -> usize;
}

/// `PSBTInputAnalysis` (`core:src/node/psbt.h:16-25`).
#[derive(Clone, PartialEq, Eq)]
pub struct PsbtInputAnalysis {
    /// Whether the output that is spent is known.
    pub has_utxo: bool,
    /// Whether nothing is missing, signatures included.
    pub is_final: bool,
    /// Who has to act next.
    pub next: PsbtRole,
    /// The keys whose origin is missing.
    pub missing_pub_keys: Vec<KeyId>,
    /// The keys whose signatures are missing.
    pub missing_sigs: Vec<KeyId>,
    /// The identifier of the missing redeem script, zero if none is missing.
    pub missing_redeem_script: [u8; 20],
    /// The hash of the missing witness script, zero if none is missing.
    pub missing_witness_script: [u8; 32],
}

redacted_debug!(PsbtInputAnalysis => "PsbtInputAnalysis");

impl Default for PsbtInputAnalysis {
    /// What `resize` makes: everything zero (`core:src/node/psbt.cpp:32`).
    fn default() -> Self {
        Self {
            has_utxo: false,
            is_final: false,
            next: PsbtRole::Creator,
            missing_pub_keys: Vec::new(),
            missing_sigs: Vec::new(),
            missing_redeem_script: [0; 20],
            missing_witness_script: [0; 32],
        }
    }
}

/// `PSBTAnalysis` (`core:src/node/psbt.h:30-47`). Core's `estimated_feerate` is `CFeeRate(fee, estimated_vsize)` and there
/// whenever `estimated_vsize` is; it is not a field here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsbtAnalysis {
    /// The size the transaction will have.
    pub estimated_vsize: Option<usize>,
    /// The fee. Negative when more is spent than is there.
    pub fee: Option<i64>,
    /// The inputs. None for a PSBT that is not valid.
    pub inputs: Vec<PsbtInputAnalysis>,
    /// Who has to act next.
    pub next: PsbtRole,
    /// What is wrong, or empty.
    pub error: String,
}

impl PsbtAnalysis {
    /// `SetInvalid` (`core:src/node/psbt.h:38-46`).
    fn invalid(error: String) -> Self {
        Self {
            estimated_vsize: None,
            fee: None,
            inputs: Vec::new(),
            next: PsbtRole::Creator,
            error,
        }
    }
}

/// `AnalyzePSBT` (`core:src/node/psbt.cpp:16-159`): where the PSBT is in the signing workflow. The caller's PSBT is not
/// changed; `signer` fills in a copy.
pub fn analyze_psbt(
    mut psbt: PartiallySignedTransaction,
    signer: &impl InputSigner,
) -> PsbtAnalysis {
    let (Some(transaction), Some(data)) = (psbt.unsigned_tx(), precompute_psbt_data(&psbt)) else {
        return PsbtAnalysis::invalid(String::from("PSBT cannot be made into a valid transaction"));
    };

    let mut amount_in: i64 = 0;
    let mut all_known = true;
    let mut inputs = Vec::new();
    for index in 0..psbt.inputs.len() {
        match analyze_input(&mut psbt, index, &data, signer, &mut amount_in) {
            Ok(input) => {
                all_known &= input.has_utxo;
                inputs.push(input);
            }
            Err(error) => {
                return PsbtAnalysis::invalid(format!("PSBT is not valid. Input {index} {error}"));
            }
        }
    }

    // "Calculate next role for PSBT by grabbing minimum PSBTInput next role."
    let next = inputs
        .iter()
        .map(|input| input.next)
        .min()
        .unwrap_or(PsbtRole::Extractor);
    let mut analysis = PsbtAnalysis {
        estimated_vsize: None,
        fee: None,
        inputs,
        next,
        error: String::new(),
    };
    if all_known {
        let Some(amount_out) = output_amount(&psbt) else {
            return PsbtAnalysis::invalid(String::from("PSBT is not valid. Output amount invalid"));
        };
        // Both are amounts, so their difference is in range.
        analysis.fee = Some(amount_in.saturating_sub(amount_out));
        analysis.estimated_vsize = estimate_size(&mut psbt, transaction, signer);
    }
    analysis
}

/// One round of the first loop (`core:src/node/psbt.cpp:37-97`). An error is the end of Core's text.
fn analyze_input(
    psbt: &mut PartiallySignedTransaction,
    index: usize,
    data: &PrecomputedTransactionData,
    signer: &impl InputSigner,
    amount_in: &mut i64,
) -> Result<PsbtInputAnalysis, &'static str> {
    let mut analysis = PsbtInputAnalysis {
        next: PsbtRole::Extractor,
        ..PsbtInputAnalysis::default()
    };
    // No output is the null output, as in Core.
    let mut utxo = TxOut::default();
    if let Some(input) = psbt.inputs.get(index) {
        if let Some(found) = input.utxo() {
            // The sum of two amounts does not overflow.
            let sum = amount_in.saturating_add(found.value);
            if !money_range(found.value) || !money_range(sum) {
                return Err("has invalid value");
            }
            *amount_in = sum;
            analysis.has_utxo = true;
            utxo = found.clone();
        } else {
            let invalid_prevout = input.non_witness_utxo.as_ref().is_some_and(|transaction| {
                !usize::try_from(input.prev_out)
                    .is_ok_and(|prev_out| prev_out < transaction.outputs.len())
            });
            if invalid_prevout {
                return Err("specifies invalid prevout");
            }
            analysis.next = PsbtRole::Updater;
        }
    }
    if !utxo.is_null() && utxo.script_pub_key.is_unspendable() {
        return Err("spends unspendable output");
    }

    if signer.signed_and_verified(psbt, index, data) {
        analysis.is_final = !utxo.is_null();
        return Ok(analysis);
    }
    let mut missing = SignatureData::default();
    if signer.sign(psbt, index, Some(data), &mut missing).is_ok() {
        analysis.next = PsbtRole::Finalizer;
        return Ok(analysis);
    }
    // "If we are only missing signatures and nothing else, then next is signer."
    let only_signatures = missing.missing_pub_keys.is_empty()
        && missing.missing_redeem_script == [0; 20]
        && missing.missing_witness_script == [0; 32]
        && !missing.missing_sigs.is_empty();
    analysis.next = if only_signatures {
        PsbtRole::Signer
    } else {
        PsbtRole::Updater
    };
    analysis.missing_pub_keys = missing.missing_pub_keys;
    analysis.missing_sigs = missing.missing_sigs;
    analysis.missing_redeem_script = missing.missing_redeem_script;
    analysis.missing_witness_script = missing.missing_witness_script;
    Ok(analysis)
}

/// The sum of the outputs, if each and every partial sum is an amount (`core:src/node/psbt.cpp:108-120`).
fn output_amount(psbt: &PartiallySignedTransaction) -> Option<i64> {
    psbt.outputs.iter().try_fold(0i64, |sum, output| {
        if !money_range(output.amount) {
            return None;
        }
        Some(sum.saturating_add(output.amount)).filter(|sum| money_range(*sum))
    })
}

/// "Estimate the size" (`core:src/node/psbt.cpp:126-149`): the size with dummy signatures, if they can be made for all.
fn estimate_size(
    psbt: &mut PartiallySignedTransaction,
    mut transaction: Transaction,
    signer: &impl InputSigner,
) -> Option<usize> {
    let mut spent = Vec::new();
    for (index, txin) in transaction.inputs.iter_mut().enumerate() {
        signer
            .sign(psbt, index, None, &mut SignatureData::default())
            .ok()?;
        let input = psbt.inputs.get(index)?;
        txin.script_sig = input.final_script_sig.clone();
        txin.witness = input.final_script_witness.clone();
        spent.push((input.out_point(), input.utxo()?.clone()));
    }
    Some(signer.virtual_size(&transaction, &spent))
}
