//! `PSBTInput` (`core:src/psbt.h:280-935`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rbw_keys::hash::hash160;
use rbw_keys::signature_data::{
    MuSig2Participants, MuSig2Shares, Preimages, SigPair, SignatureData, TapKeyOrigins,
    TapScriptSigs,
};
use rbw_keys::taproot_builder::{ControlBlock, LeafScripts};
use rbw_keys::transaction::SEQUENCE_FINAL;
use rbw_keys::{
    KeyId, KeyOriginInfo, OutPoint, PubKey, Script, Transaction, TxOut, Txid, XOnlyPubKey,
};

use crate::fields::{
    ProprietaryRecords, PsbtVersion, UnknownRecords, insert_missing, insert_missing_proprietary,
    redacted_debug,
};

/// What a PSBT says about one input: `PSBTInput` (`core:src/psbt.h:280-935`).
///
/// Fields that Core has as objects with a null value have it here too: an output whose amount is -1, an empty script,
/// witness stack or signature, a key or root of zeros. A null field is not written.
///
/// Two are equal when all their fields are (`core:src/psbt.h:357`). Core compares the previous transaction by its pointer,
/// this type by its content. Proprietary records are equal when their keys are.
#[derive(Clone, PartialEq, Eq)]
pub struct PsbtInput {
    version: PsbtVersion,

    /// The transaction whose output is spent. Shared, as merging copies it.
    pub non_witness_utxo: Option<Arc<Transaction>>,
    /// The output that is spent, or the null output.
    pub witness_utxo: TxOut,
    /// The redeem script.
    pub redeem_script: Script,
    /// The witness script.
    pub witness_script: Script,
    /// The complete input script.
    pub final_script_sig: Script,
    /// The complete witness stack.
    pub final_script_witness: Vec<Vec<u8>>,
    /// Keys and where they come from.
    pub hd_keypaths: BTreeMap<PubKey, KeyOriginInfo>,
    /// Signatures, by the hash of their key. That order is the order in which they are written.
    pub partial_sigs: BTreeMap<KeyId, SigPair>,
    /// RIPEMD-160 preimages.
    pub ripemd160_preimages: Preimages<20>,
    /// SHA-256 preimages.
    pub sha256_preimages: Preimages<32>,
    /// RIPEMD-160 of SHA-256 preimages.
    pub hash160_preimages: Preimages<20>,
    /// Double SHA-256 preimages.
    pub hash256_preimages: Preimages<32>,

    /// The transaction that is spent. Written in version 2.
    pub prev_txid: Txid,
    /// The output of it that is spent. Written in version 2.
    pub prev_out: u32,
    /// The sequence number. Written in version 2.
    pub sequence: Option<u32>,
    /// The lock time this input requires, as a time. Written in version 2.
    pub time_locktime: Option<u32>,
    /// The lock time this input requires, as a height. Written in version 2.
    pub height_locktime: Option<u32>,

    /// The signature of a key path spend.
    pub tap_key_sig: Vec<u8>,
    /// The signatures of script path spends, by key and leaf hash.
    pub tap_script_sigs: TapScriptSigs,
    /// Leaf scripts and their control blocks.
    pub tap_scripts: LeafScripts,
    /// Taproot keys, the hashes of the leaves they are in, and where they come from.
    pub tap_bip32_paths: TapKeyOrigins,
    /// The internal key.
    pub tap_internal_key: XOnlyPubKey,
    /// The Merkle root of the script tree.
    pub tap_merkle_root: [u8; 32],

    /// The participants of MuSig2 aggregate keys.
    pub musig2_participants: MuSig2Participants,
    /// MuSig2 public nonces.
    pub musig2_pub_nonces: MuSig2Shares<Vec<u8>>,
    /// MuSig2 partial signatures.
    pub musig2_partial_sigs: MuSig2Shares<[u8; 32]>,

    /// The records this version does not know.
    pub unknown: UnknownRecords,
    /// The proprietary records.
    pub proprietary: ProprietaryRecords,
    /// The signature hash type. Any number: it is read as a signed one, and nothing checks it.
    pub sighash_type: Option<i32>,
}

impl PsbtInput {
    /// An input of a PSBT of that version, with nothing known but what it spends (`core:src/psbt.h:339-346`).
    pub fn new(
        version: PsbtVersion,
        prev_txid: Txid,
        prev_out: u32,
        sequence: Option<u32>,
    ) -> Self {
        Self {
            version,
            non_witness_utxo: None,
            witness_utxo: TxOut::default(),
            redeem_script: Script::new(),
            witness_script: Script::new(),
            final_script_sig: Script::new(),
            final_script_witness: Vec::new(),
            hd_keypaths: BTreeMap::new(),
            partial_sigs: BTreeMap::new(),
            ripemd160_preimages: BTreeMap::new(),
            sha256_preimages: BTreeMap::new(),
            hash160_preimages: BTreeMap::new(),
            hash256_preimages: BTreeMap::new(),
            prev_txid,
            prev_out,
            sequence,
            time_locktime: None,
            height_locktime: None,
            tap_key_sig: Vec::new(),
            tap_script_sigs: BTreeMap::new(),
            tap_scripts: BTreeMap::new(),
            tap_bip32_paths: BTreeMap::new(),
            tap_internal_key: XOnlyPubKey::default(),
            tap_merkle_root: [0; 32],
            musig2_participants: BTreeMap::new(),
            musig2_pub_nonces: BTreeMap::new(),
            musig2_partial_sigs: BTreeMap::new(),
            unknown: BTreeMap::new(),
            proprietary: BTreeSet::new(),
            sighash_type: None,
        }
    }

    /// `GetVersion` (`core:src/psbt.h:328`): the version of the PSBT this is for.
    pub fn version(&self) -> PsbtVersion {
        self.version
    }

    /// Its part of [`crate::PartiallySignedTransaction::to_version_0`].
    pub(crate) fn make_version_0(&mut self) {
        self.version = PsbtVersion::V0;
        self.sequence = Some(self.sequence.unwrap_or(SEQUENCE_FINAL));
        self.time_locktime = None;
        self.height_locktime = None;
    }

    /// Its part of [`crate::PartiallySignedTransaction::take_version_of`].
    pub(crate) fn take_version_of(&mut self, other: &Self) {
        self.version = other.version;
        self.sequence = other.sequence;
        self.time_locktime = other.time_locktime;
        self.height_locktime = other.height_locktime;
    }

    /// `GetOutPoint` (`core:src/psbt.cpp:285-288`).
    pub fn out_point(&self) -> OutPoint {
        OutPoint {
            txid: self.prev_txid,
            index: self.prev_out,
        }
    }

    /// `GetUTXO` (`core:src/psbt.cpp:267-283`): the output that is spent. `None` when it is not known, and when the
    /// transaction that is there is another one or has no such output. The output can be the null one.
    ///
    /// Core has the transaction's hash at hand; here it is computed, at the cost of hashing the transaction.
    pub fn utxo(&self) -> Option<&TxOut> {
        if let Some(transaction) = &self.non_witness_utxo {
            let output = transaction
                .outputs
                .get(usize::try_from(self.prev_out).ok()?)?;
            (transaction.txid() == self.prev_txid).then_some(output)
        } else {
            (!self.witness_utxo.is_null()).then_some(&self.witness_utxo)
        }
    }

    /// `HasSignatures` (`core:src/psbt.cpp:469-477`).
    pub fn has_signatures(&self) -> bool {
        self.is_signed()
            || !self.partial_sigs.is_empty()
            || !self.tap_key_sig.is_empty()
            || !self.tap_script_sigs.is_empty()
            || !self.musig2_partial_sigs.is_empty()
    }

    /// `PSBTInputSigned` (`core:src/psbt.cpp:547-550`): whether a final script or witness is there. It is not verified.
    pub fn is_signed(&self) -> bool {
        !self.final_script_sig.is_empty() || !self.final_script_witness.is_empty()
    }

    /// `FillSignatureData` (`core:src/psbt.cpp:290-352`): puts what is here into `data`. When a final script or witness is
    /// here, or `data` was complete before, nothing but that.
    pub fn fill_signature_data(&self, data: &mut SignatureData) {
        if !self.final_script_sig.is_empty() {
            data.script_sig = self.final_script_sig.clone();
            data.complete = true;
        }
        if !self.final_script_witness.is_empty() {
            data.script_witness = self.final_script_witness.clone();
            data.complete = true;
        }
        if data.complete {
            return;
        }

        insert_missing(&mut data.signatures, &self.partial_sigs);
        if !self.redeem_script.is_empty() {
            data.redeem_script = self.redeem_script.clone();
        }
        if !self.witness_script.is_empty() {
            data.witness_script = self.witness_script.clone();
        }
        fill_key_paths(data, &self.hd_keypaths);
        if !self.tap_key_sig.is_empty() {
            data.taproot_key_path_sig = self.tap_key_sig.clone();
        }
        insert_missing(&mut data.taproot_script_sigs, &self.tap_script_sigs);
        if !self.tap_internal_key.is_null() {
            data.tr_spend_data.internal_key = self.tap_internal_key;
        }
        if self.tap_merkle_root != [0; 32] {
            data.tr_spend_data.merkle_root = self.tap_merkle_root;
        }
        insert_missing(&mut data.tr_spend_data.scripts, &self.tap_scripts);
        fill_tap_key_paths(data, &self.tap_bip32_paths);
        insert_missing(&mut data.ripemd160_preimages, &self.ripemd160_preimages);
        insert_missing(&mut data.sha256_preimages, &self.sha256_preimages);
        insert_missing(&mut data.hash160_preimages, &self.hash160_preimages);
        insert_missing(&mut data.hash256_preimages, &self.hash256_preimages);
        insert_missing(&mut data.musig2_pub_keys, &self.musig2_participants);
        insert_missing_shares(&mut data.musig2_pub_nonces, &self.musig2_pub_nonces);
        insert_missing_shares(&mut data.musig2_partial_sigs, &self.musig2_partial_sigs);
    }

    /// `FromSignatureData` (`core:src/psbt.cpp:354-418`): takes what is in `data`. When that is complete, only the final
    /// script and witness; the signatures, key paths and scripts are dropped, and the taproot fields are not.
    pub fn from_signature_data(&mut self, data: &SignatureData) {
        if data.complete {
            self.partial_sigs.clear();
            self.hd_keypaths.clear();
            self.redeem_script = Script::new();
            self.witness_script = Script::new();
            if !data.script_sig.is_empty() {
                self.final_script_sig = data.script_sig.clone();
            }
            if !data.script_witness.is_empty() {
                self.final_script_witness = data.script_witness.clone();
            }
            return;
        }

        insert_missing(&mut self.partial_sigs, &data.signatures);
        take_if_empty(&mut self.redeem_script, &data.redeem_script);
        take_if_empty(&mut self.witness_script, &data.witness_script);
        take_key_paths(&mut self.hd_keypaths, data);
        if !data.taproot_key_path_sig.is_empty() {
            self.tap_key_sig = data.taproot_key_path_sig.clone();
        }
        insert_missing(&mut self.tap_script_sigs, &data.taproot_script_sigs);
        if !data.tr_spend_data.internal_key.is_null() {
            self.tap_internal_key = data.tr_spend_data.internal_key;
        }
        if data.tr_spend_data.merkle_root != [0; 32] {
            self.tap_merkle_root = data.tr_spend_data.merkle_root;
        }
        insert_missing(&mut self.tap_scripts, &data.tr_spend_data.scripts);
        insert_missing(&mut self.tap_bip32_paths, &data.taproot_misc_pub_keys);
        insert_missing(&mut self.musig2_participants, &data.musig2_pub_keys);
        insert_missing_shares(&mut self.musig2_pub_nonces, &data.musig2_pub_nonces);
        insert_missing_shares(&mut self.musig2_partial_sigs, &data.musig2_partial_sigs);
        insert_missing(&mut self.ripemd160_preimages, &data.ripemd160_preimages);
        insert_missing(&mut self.sha256_preimages, &data.sha256_preimages);
        insert_missing(&mut self.hash160_preimages, &data.hash160_preimages);
        insert_missing(&mut self.hash256_preimages, &data.hash256_preimages);
    }

    /// `Merge` (`core:src/psbt.cpp:420-467`): takes what is missing here. Nothing checks that the two are the same input;
    /// [`crate::PartiallySignedTransaction::merge`] does.
    pub fn merge(&mut self, other: &Self) {
        if self.non_witness_utxo.is_none() {
            self.non_witness_utxo.clone_from(&other.non_witness_utxo);
        }
        if self.witness_utxo.is_null() && !other.witness_utxo.is_null() {
            self.witness_utxo = other.witness_utxo.clone();
        }

        insert_missing(&mut self.partial_sigs, &other.partial_sigs);
        insert_missing(&mut self.ripemd160_preimages, &other.ripemd160_preimages);
        insert_missing(&mut self.sha256_preimages, &other.sha256_preimages);
        insert_missing(&mut self.hash160_preimages, &other.hash160_preimages);
        insert_missing(&mut self.hash256_preimages, &other.hash256_preimages);
        insert_missing(&mut self.hd_keypaths, &other.hd_keypaths);
        insert_missing_proprietary(&mut self.proprietary, &other.proprietary);
        insert_missing(&mut self.unknown, &other.unknown);
        insert_missing(&mut self.tap_script_sigs, &other.tap_script_sigs);
        // "Merge by control block, the serialized key (BIP 371), to avoid duplicate keys. Keep the leaf script already
        // present."
        let mut seen: BTreeSet<ControlBlock> =
            self.tap_scripts.values().flatten().cloned().collect();
        for (leaf, control_blocks) in &other.tap_scripts {
            for control_block in control_blocks {
                if seen.insert(control_block.clone()) {
                    self.tap_scripts
                        .entry(leaf.clone())
                        .or_default()
                        .insert(control_block.clone());
                }
            }
        }
        insert_missing(&mut self.tap_bip32_paths, &other.tap_bip32_paths);

        take_if_empty(&mut self.redeem_script, &other.redeem_script);
        take_if_empty(&mut self.witness_script, &other.witness_script);
        take_if_empty(&mut self.final_script_sig, &other.final_script_sig);
        if self.final_script_witness.is_empty() {
            self.final_script_witness
                .clone_from(&other.final_script_witness);
        }
        if self.tap_key_sig.is_empty() {
            self.tap_key_sig.clone_from(&other.tap_key_sig);
        }
        if self.tap_internal_key.is_null() {
            self.tap_internal_key = other.tap_internal_key;
        }
        if self.tap_merkle_root == [0; 32] {
            self.tap_merkle_root = other.tap_merkle_root;
        }
        insert_missing(&mut self.musig2_participants, &other.musig2_participants);
        insert_missing_shares(&mut self.musig2_pub_nonces, &other.musig2_pub_nonces);
        insert_missing_shares(&mut self.musig2_partial_sigs, &other.musig2_partial_sigs);
        self.sighash_type = self.sighash_type.or(other.sighash_type);
        self.sequence = self.sequence.or(other.sequence);
        self.time_locktime = self.time_locktime.or(other.time_locktime);
        self.height_locktime = self.height_locktime.or(other.height_locktime);
    }
}

redacted_debug!(PsbtInput => "PsbtInput");

/// `misc_pubkeys.emplace` for each key with a path (`core:src/psbt.cpp:311-313`, `:487-489`).
pub(crate) fn fill_key_paths(
    data: &mut SignatureData,
    hd_keypaths: &BTreeMap<PubKey, KeyOriginInfo>,
) {
    for (key, origin) in hd_keypaths {
        data.misc_pub_keys
            .entry(key.id())
            .or_insert_with(|| (*key, origin.clone()));
    }
}

/// `taproot_misc_pubkeys` and `tap_pubkeys` (`core:src/psbt.cpp:329-332`, `:503-506`). The hash is that of the 32 bytes.
pub(crate) fn fill_tap_key_paths(data: &mut SignatureData, tap_bip32_paths: &TapKeyOrigins) {
    insert_missing(&mut data.taproot_misc_pub_keys, tap_bip32_paths);
    for key in tap_bip32_paths.keys() {
        data.tap_pub_keys
            .entry(KeyId(hash160(&key.0)))
            .or_insert(*key);
    }
}

/// `hd_keypaths.emplace(entry.second)` (`core:src/psbt.cpp:378-380`, `:518-520`).
pub(crate) fn take_key_paths(
    hd_keypaths: &mut BTreeMap<PubKey, KeyOriginInfo>,
    data: &SignatureData,
) {
    for (key, origin) in data.misc_pub_keys.values() {
        if !hd_keypaths.contains_key(key) {
            hd_keypaths.insert(*key, origin.clone());
        }
    }
}

/// Takes a script if there is none.
pub(crate) fn take_if_empty(script: &mut Script, other: &Script) {
    if script.is_empty() {
        script.clone_from(other);
    }
}

/// Merges by aggregate key and leaf, then by participant (`core:src/psbt.cpp:457-462`). Core makes an entry for an
/// aggregate key with no participant too, which no PSBT that was read has.
fn insert_missing_shares<T: Clone>(shares: &mut MuSig2Shares<T>, other: &MuSig2Shares<T>) {
    for (key, by_participant) in other {
        insert_missing(shares.entry(*key).or_default(), by_participant);
    }
}
