//! `PartiallySignedTransaction` (`core:src/psbt.h:1237-1620`) and what works on whole PSBTs.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use rbw_keys::sighash::{PrecomputedTransactionData, SIGHASH_ANYONECANPAY};
use rbw_keys::transaction::SEQUENCE_FINAL;
use rbw_keys::{KeyOriginInfo, OutPoint, Transaction, TxIn, TxOut, Txid};

use crate::fields::{
    GlobalXpub, ProprietaryRecords, PsbtVersion, TxModifiable, UnknownRecords, insert_missing,
    insert_missing_proprietary,
};
use crate::input::PsbtInput;
use crate::output::PsbtOutput;

/// A partially signed transaction: `PartiallySignedTransaction` (`core:src/psbt.h:1237-1620`).
///
/// `Debug` shows the version and how many inputs and outputs there are.
#[derive(Clone, PartialEq, Eq)]
pub struct PartiallySignedTransaction {
    /// Core keeps whether a version was given, too. That a version 0 was given is not written again and changes nothing
    /// (`core:src/psbt.h:1318`).
    pub(crate) version: PsbtVersion,

    /// Extended public keys, by where they come from. The serialization has it the other way round.
    pub xpubs: BTreeMap<KeyOriginInfo, BTreeSet<GlobalXpub>>,
    /// What may be changed. Version 2.
    pub tx_modifiable: Option<TxModifiable>,
    /// The inputs.
    pub inputs: Vec<PsbtInput>,
    /// The outputs.
    pub outputs: Vec<PsbtOutput>,
    /// The records this version does not know.
    pub unknown: UnknownRecords,
    /// The proprietary records.
    pub proprietary: ProprietaryRecords,
    /// The transaction's version.
    pub tx_version: u32,
    /// The lock time, if no input requires one.
    pub fallback_locktime: Option<u32>,
}

impl fmt::Debug for PartiallySignedTransaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PartiallySignedTransaction(version {}, {} inputs, {} outputs, <redacted>)",
            self.version.number(),
            self.inputs.len(),
            self.outputs.len()
        )
    }
}

/// The lock times that the inputs looked at so far allow.
#[derive(Clone, Copy)]
struct LockTimes {
    time: Option<u32>,
    height: Option<u32>,
}

impl LockTimes {
    /// One round of the loops in `ComputeTimeLock` and `AddInput` (`core:src/psbt.cpp:91-109`, `:206-223`). False when the
    /// input cannot be in a transaction with the ones before.
    fn require(&mut self, input: &PsbtInput) -> bool {
        match (input.time_locktime, input.height_locktime) {
            (Some(_), None) => {
                // "Transaction can no longer have a height locktime."
                self.height = None;
                if self.time.is_none() {
                    return false;
                }
            }
            (None, Some(_)) => {
                // "Transaction can no longer have a time locktime."
                self.time = None;
                if self.height.is_none() {
                    return false;
                }
            }
            (None, None) | (Some(_), Some(_)) => {}
        }
        if let (Some(time), Some(required)) = (self.time, input.time_locktime) {
            self.time = Some(time.max(required));
        }
        if let (Some(height), Some(required)) = (self.height, input.height_locktime) {
            self.height = Some(height.max(required));
        }
        true
    }

    /// The height if one is required, else the time, else neither.
    fn choose(self) -> Option<u32> {
        let required = |lock: Option<u32>| lock.filter(|lock| *lock > 0);
        required(self.height).or(required(self.time))
    }
}

impl PartiallySignedTransaction {
    /// A PSBT for a transaction (`core:src/psbt.cpp:21-35`). The transaction's input scripts and witnesses are left out.
    ///
    /// Core's version is 2 when none is given; here the caller names it.
    pub fn new(transaction: &Transaction, version: PsbtVersion) -> Self {
        Self {
            version,
            xpubs: BTreeMap::new(),
            tx_modifiable: None,
            inputs: transaction
                .inputs
                .iter()
                .map(|input| {
                    let OutPoint { txid, index } = input.prevout;
                    PsbtInput::new(version, txid, index, Some(input.sequence))
                })
                .collect(),
            outputs: transaction
                .outputs
                .iter()
                .map(|output| PsbtOutput::new(version, output.value, output.script_pub_key.clone()))
                .collect(),
            unknown: BTreeMap::new(),
            proprietary: BTreeSet::new(),
            tx_version: transaction.version,
            fallback_locktime: Some(transaction.lock_time),
        }
    }

    /// `GetVersion` (`core:src/psbt.cpp:885-891`).
    pub fn version(&self) -> PsbtVersion {
        self.version
    }

    /// This PSBT in version 0, for a program that knows no other, or reads version 2 wrongly. It is of the same transaction. What
    /// only version 2 has is left out: what may be changed, and which lock time an input requires, of which the one that comes
    /// out of them stays. `None` when none does.
    ///
    /// Core has nothing like it.
    pub fn to_version_0(&self) -> Option<Self> {
        let lock_time = self.compute_time_lock()?;
        let mut psbt = self.clone();
        psbt.version = PsbtVersion::V0;
        psbt.tx_modifiable = None;
        psbt.fallback_locktime = Some(lock_time);
        psbt.inputs.iter_mut().for_each(PsbtInput::make_version_0);
        for output in &mut psbt.outputs {
            output.set_version(PsbtVersion::V0);
        }
        Some(psbt)
    }

    /// The way back: this PSBT gets the version of another one of the same transaction, and what only version 2 has as it is
    /// there. Whether it is of the same transaction is the caller's to know.
    pub fn take_version_of(&mut self, other: &Self) {
        self.version = other.version;
        self.tx_modifiable = other.tx_modifiable;
        self.fallback_locktime = other.fallback_locktime;
        for (input, from) in self.inputs.iter_mut().zip(&other.inputs) {
            input.take_version_of(from);
        }
        for output in &mut self.outputs {
            output.set_version(other.version);
        }
    }

    /// `ComputeTimeLock` (`core:src/psbt.cpp:86-118`): the transaction's lock time. `None` when one input requires a time and
    /// another a height. That cannot be in version 0, whose inputs require nothing.
    pub fn compute_time_lock(&self) -> Option<u32> {
        let mut locks = LockTimes {
            time: Some(0),
            height: Some(0),
        };
        if self.version >= PsbtVersion::V2 {
            for input in &self.inputs {
                if !locks.require(input) {
                    return None;
                }
            }
        }
        locks.choose().or(Some(self.fallback_locktime.unwrap_or(0)))
    }

    /// `GetUnsignedTx` (`core:src/psbt.cpp:120-144`): the transaction without scripts and witnesses. `None` when the inputs'
    /// lock times do not go together. An input without a sequence number has the final one.
    pub fn unsigned_tx(&self) -> Option<Transaction> {
        let lock_time = self.compute_time_lock()?;
        Some(Transaction {
            version: self.tx_version,
            inputs: self
                .inputs
                .iter()
                .map(|input| TxIn {
                    prevout: input.out_point(),
                    sequence: input.sequence.unwrap_or(SEQUENCE_FINAL),
                    ..TxIn::default()
                })
                .collect(),
            outputs: self
                .outputs
                .iter()
                .map(|output| TxOut {
                    value: output.amount,
                    script_pub_key: output.script.clone(),
                })
                .collect(),
            lock_time,
        })
    }

    /// `GetUniqueID` (`core:src/psbt.cpp:146-159`): the identifier of the unsigned transaction, in version 2 of the one
    /// whose sequence numbers are 0.
    pub fn unique_id(&self) -> Option<Txid> {
        let mut transaction = self.unsigned_tx()?;
        if self.version >= PsbtVersion::V2 {
            for input in &mut transaction.inputs {
                input.sequence = 0;
            }
        }
        Some(transaction.txid())
    }

    /// `Merge` (`core:src/psbt.cpp:37-74`): takes what is missing here. False, with nothing taken, when `other` is another
    /// transaction or version, and when one of the two is not a transaction.
    #[must_use]
    pub fn merge(&mut self, other: &Self) -> bool {
        let (Some(id), Some(other_id)) = (self.unique_id(), other.unique_id()) else {
            return false;
        };
        if id != other_id || self.version != other.version {
            return false;
        }
        // The same transaction has as many inputs and outputs.
        for (input, other) in self.inputs.iter_mut().zip(&other.inputs) {
            input.merge(other);
        }
        for (output, other) in self.outputs.iter_mut().zip(&other.outputs) {
            output.merge(other);
        }
        self.merge_global_xpubs(other);
        self.fallback_locktime = self.fallback_locktime.or(other.fallback_locktime);
        // "Set m_tx_modifiable only if either PSBT had it set."
        if self.tx_modifiable.is_some() || other.tx_modifiable.is_some() {
            let own = self.tx_modifiable.unwrap_or_default();
            let other = other.tx_modifiable.unwrap_or_default();
            self.tx_modifiable = Some(own.merged(other));
        }
        insert_missing_proprietary(&mut self.proprietary, &other.proprietary);
        insert_missing(&mut self.unknown, &other.unknown);
        true
    }

    /// `MergeGlobalXPubs` (`core:src/psbt.cpp:76-84`): takes the extended public keys that are not here under any origin.
    pub fn merge_global_xpubs(&mut self, other: &Self) {
        // Core looks through all origins for each key. The result is the same.
        let mut known: BTreeSet<GlobalXpub> = self.xpubs.values().flatten().cloned().collect();
        for (origin, xpubs) in &other.xpubs {
            for xpub in xpubs {
                if known.insert(xpub.clone()) {
                    self.xpubs
                        .entry(origin.clone())
                        .or_default()
                        .insert(xpub.clone());
                }
            }
        }
    }

    /// `AddInput` (`core:src/psbt.cpp:161-242`). False, with nothing added, when the input is for another version or is
    /// there already; in version 2 also when the PSBT does not say that inputs may be added, when the lock times do not go
    /// together, and when the lock time would change under an input that has signatures.
    ///
    /// In version 0 the input comes without its signatures and final scripts.
    #[must_use]
    pub fn add_input(&mut self, mut input: PsbtInput) -> bool {
        let out_point = input.out_point();
        if input.version() != self.version
            || self.inputs.iter().any(|own| own.out_point() == out_point)
        {
            return false;
        }
        if self.version < PsbtVersion::V2 {
            input.partial_sigs.clear();
            input.final_script_sig = rbw_keys::Script::new();
            input.final_script_witness.clear();
            self.inputs.push(input);
            return true;
        }
        if !self.may_add(TxModifiable::INPUTS) {
            return false;
        }
        // "For now, we only do this if the new input has a required time lock."
        if input.time_locktime.is_some() || input.height_locktime.is_some() {
            let Some(old) = self.compute_time_lock() else {
                return false;
            };
            let mut locks = LockTimes {
                time: input.time_locktime,
                height: input.height_locktime,
            };
            if !self.inputs.iter().all(|own| locks.require(own)) {
                return false;
            }
            let new = locks
                .choose()
                .unwrap_or(self.fallback_locktime.unwrap_or(0));
            if old != new && self.inputs.iter().any(PsbtInput::has_signatures) {
                return false;
            }
        }
        self.inputs.push(input);
        true
    }

    /// `AddOutput` (`core:src/psbt.cpp:244-265`). False, with nothing added, when the output is for another version, and in
    /// version 2 when the PSBT does not say that outputs may be added.
    #[must_use]
    pub fn add_output(&mut self, output: PsbtOutput) -> bool {
        if output.version() != self.version
            || (self.version >= PsbtVersion::V2 && !self.may_add(TxModifiable::OUTPUTS))
        {
            return false;
        }
        self.outputs.push(output);
        true
    }

    fn may_add(&self, flag: u8) -> bool {
        self.tx_modifiable.is_some_and(|flags| flags.has(flag))
    }

    /// The transaction with the final scripts and witnesses that are here: the second half of `FinalizeAndExtractPSBT`
    /// (`core:src/psbt.cpp:826-835`).
    ///
    /// It checks nothing. "It's not safe to extract a PSBT that isn't finalized, and there's no easy way to check whether a
    /// PSBT is finalized without finalizing it, so we just do this": Core calls `FinalizePSBT` first, and only if that
    /// returns true gets here. So does every caller of this.
    pub fn tx_with_final_scripts(&self) -> Option<Transaction> {
        let mut transaction = self.unsigned_tx()?;
        for (txin, input) in transaction.inputs.iter_mut().zip(&self.inputs) {
            txin.script_sig = input.final_script_sig.clone();
            txin.witness = input.final_script_witness.clone();
        }
        Some(transaction)
    }
}

/// `CombinePSBTs` (`core:src/psbt.cpp:838-849`): all of them merged into the first. `None` when one does not merge, and,
/// where Core's behaviour is undefined, for no PSBT at all.
pub fn combine_psbts(psbts: &[PartiallySignedTransaction]) -> Option<PartiallySignedTransaction> {
    let (first, others) = psbts.split_first()?;
    let mut combined = first.clone();
    for other in others {
        if !combined.merge(other) {
            return None;
        }
    }
    Some(combined)
}

/// `CountPSBTUnsignedInputs` (`core:src/psbt.cpp:586-595`).
pub fn count_unsigned_inputs(psbt: &PartiallySignedTransaction) -> usize {
    psbt.inputs
        .iter()
        .filter(|input| !input.is_signed())
        .count()
}

/// `RemoveUnnecessaryTransactions` (`core:src/psbt.cpp:760-795`): drops the previous transactions if no input needs one:
/// every input spends a witness program of version 1 or above, known by its output, and none names a hash type with
/// `SIGHASH_ANYONECANPAY`.
pub fn remove_unnecessary_transactions(psbt: &mut PartiallySignedTransaction) {
    let needs_one = |input: &PsbtInput| {
        let version = input
            .witness_utxo
            .script_pub_key
            .witness_program()
            .map(|(version, _)| version);
        input.witness_utxo.is_null()
            || version.is_none_or(|version| version == 0)
            || input
                .sighash_type
                .is_some_and(|sighash_type| sighash_type & i32::from(SIGHASH_ANYONECANPAY) != 0)
    };
    if psbt.inputs.iter().any(needs_one) {
        return;
    }
    for input in &mut psbt.inputs {
        input.non_witness_utxo = None;
    }
}

/// `PrecomputePSBTData` (`core:src/psbt.cpp:622-641`): what signing and verifying need of the whole transaction. The spent
/// outputs are part of it only if all are known. `None` when the PSBT is not a transaction.
pub fn precompute_psbt_data(
    psbt: &PartiallySignedTransaction,
) -> Option<PrecomputedTransactionData> {
    let transaction = psbt.unsigned_tx()?;
    let spent: Option<Vec<TxOut>> = psbt
        .inputs
        .iter()
        .map(|input| input.utxo().cloned())
        .collect();
    PrecomputedTransactionData::new(&transaction, spent.unwrap_or_default(), true)
}
