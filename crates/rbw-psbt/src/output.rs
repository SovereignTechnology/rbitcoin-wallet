//! `PSBTOutput` (`core:src/psbt.h:937-1235`).

use std::collections::{BTreeMap, BTreeSet};

use rbw_keys::signature_data::{MuSig2Participants, SignatureData, TapKeyOrigins};
use rbw_keys::{KeyOriginInfo, PubKey, Script, XOnlyPubKey};

use crate::fields::{
    ProprietaryRecords, PsbtVersion, TapTree, UnknownRecords, insert_missing,
    insert_missing_proprietary, redacted_debug,
};
use crate::input::{fill_key_paths, fill_tap_key_paths, take_if_empty, take_key_paths};

/// What a PSBT says about one output: `PSBTOutput` (`core:src/psbt.h:937-1235`). Null fields are as in
/// [`crate::PsbtInput`].
#[derive(Clone, PartialEq, Eq)]
pub struct PsbtOutput {
    version: PsbtVersion,

    /// The redeem script.
    pub redeem_script: Script,
    /// The witness script.
    pub witness_script: Script,
    /// Keys and where they come from.
    pub hd_keypaths: BTreeMap<PubKey, KeyOriginInfo>,

    /// The internal key.
    pub tap_internal_key: XOnlyPubKey,
    /// The script tree.
    pub tap_tree: TapTree,
    /// Taproot keys, the hashes of the leaves they are in, and where they come from.
    pub tap_bip32_paths: TapKeyOrigins,
    /// The participants of MuSig2 aggregate keys.
    pub musig2_participants: MuSig2Participants,

    /// The records this version does not know.
    pub unknown: UnknownRecords,
    /// The proprietary records.
    pub proprietary: ProprietaryRecords,

    /// The amount. Any number, as it is read. Written in version 2.
    pub amount: i64,
    /// The script. Written in version 2.
    pub script: Script,
}

impl PsbtOutput {
    /// An output of a PSBT of that version (`core:src/psbt.h:964-970`).
    pub fn new(version: PsbtVersion, amount: i64, script: Script) -> Self {
        Self {
            version,
            redeem_script: Script::new(),
            witness_script: Script::new(),
            hd_keypaths: BTreeMap::new(),
            tap_internal_key: XOnlyPubKey::default(),
            tap_tree: TapTree::default(),
            tap_bip32_paths: BTreeMap::new(),
            musig2_participants: BTreeMap::new(),
            unknown: BTreeMap::new(),
            proprietary: BTreeSet::new(),
            amount,
            script,
        }
    }

    /// `GetVersion` (`core:src/psbt.h:962`): the version of the PSBT this is for.
    pub fn version(&self) -> PsbtVersion {
        self.version
    }

    /// For the conversions of [`crate::PartiallySignedTransaction`].
    pub(crate) fn set_version(&mut self, version: PsbtVersion) {
        self.version = version;
    }

    /// `FillSignatureData` (`core:src/psbt.cpp:479-508`): puts what is here into `data`. The script tree is used only with an
    /// internal key that is a point.
    ///
    /// A leaf of the tree becomes a control block of up to 4 kB, however short its script: a tree of a megabyte can make
    /// hundreds. Core pays that when it reads the PSBT, this crate only here. A caller that fills in PSBTs from others
    /// limits their size.
    pub fn fill_signature_data(&self, data: &mut SignatureData) {
        if !self.redeem_script.is_empty() {
            data.redeem_script = self.redeem_script.clone();
        }
        if !self.witness_script.is_empty() {
            data.witness_script = self.witness_script.clone();
        }
        fill_key_paths(data, &self.hd_keypaths);
        if !self.tap_tree.is_empty() && self.tap_internal_key.is_fully_valid() {
            let mut builder = self.tap_tree.builder();
            if builder.finalize(&self.tap_internal_key).is_some()
                && let Some(spend_data) = builder.spend_data()
            {
                data.tr_spend_data.internal_key = self.tap_internal_key;
                data.tr_spend_data.merge(spend_data);
                data.tr_builder = Some(builder);
            }
        }
        fill_tap_key_paths(data, &self.tap_bip32_paths);
        insert_missing(&mut data.musig2_pub_keys, &self.musig2_participants);
    }

    /// `FromSignatureData` (`core:src/psbt.cpp:510-531`): takes what is in `data`. The tree of a builder comes out in
    /// another order of its branches than it went in. A builder that does not know all leaves gives no tree; Core would
    /// take the part it knows, which no PSBT may have, and has no such builder.
    pub fn from_signature_data(&mut self, data: &SignatureData) {
        take_if_empty(&mut self.redeem_script, &data.redeem_script);
        take_if_empty(&mut self.witness_script, &data.witness_script);
        take_key_paths(&mut self.hd_keypaths, data);
        if !data.tr_spend_data.internal_key.is_null() {
            self.tap_internal_key = data.tr_spend_data.internal_key;
        }
        if let Some(builder) = &data.tr_builder
            && builder.has_scripts()
            && let Some(tree) = builder.tree_tuples().and_then(TapTree::new)
        {
            self.tap_tree = tree;
        }
        insert_missing(&mut self.tap_bip32_paths, &data.taproot_misc_pub_keys);
        insert_missing(&mut self.musig2_participants, &data.musig2_pub_keys);
    }

    /// `Merge` (`core:src/psbt.cpp:533-545`): takes what is missing here.
    pub fn merge(&mut self, other: &Self) {
        insert_missing(&mut self.hd_keypaths, &other.hd_keypaths);
        insert_missing_proprietary(&mut self.proprietary, &other.proprietary);
        insert_missing(&mut self.unknown, &other.unknown);
        insert_missing(&mut self.tap_bip32_paths, &other.tap_bip32_paths);

        take_if_empty(&mut self.redeem_script, &other.redeem_script);
        take_if_empty(&mut self.witness_script, &other.witness_script);
        if self.tap_internal_key.is_null() {
            self.tap_internal_key = other.tap_internal_key;
        }
        if self.tap_tree.is_empty() {
            self.tap_tree.clone_from(&other.tap_tree);
        }
        insert_missing(&mut self.musig2_participants, &other.musig2_participants);
    }
}

redacted_debug!(PsbtOutput => "PsbtOutput");
