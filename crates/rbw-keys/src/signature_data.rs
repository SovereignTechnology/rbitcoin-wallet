//! What is known about the signatures of one input: `SignatureData` (`core:src/script/sign.h:82-120`).
//!
//! Only the data is here. Core's `ProduceSignature`, which fills it, needs a signing provider and is in the crate
//! `rbw-sign`.

use std::collections::{BTreeMap, BTreeSet};

use crate::bip32::KeyOriginInfo;
use crate::pubkey::{KeyId, PubKey, XOnlyPubKey};
use crate::script::Script;
use crate::secret::redacted_debug;
use crate::taproot_builder::{TaprootBuilder, TaprootSpendData};

/// `SigPair` (`core:src/script/sign.h:82`): a key and its signature.
#[derive(Clone, PartialEq, Eq)]
pub struct SigPair {
    /// The key.
    pub pub_key: PubKey,
    /// The signature, with its hash type.
    pub signature: Vec<u8>,
}

/// The preimages of hashes of `N` bytes. Core's `SignatureData` keys them by a vector; a hash has one length.
pub type Preimages<const N: usize> = BTreeMap<[u8; N], Vec<u8>>;

/// Taproot keys, with the hashes of the leaves they are in and where they come from.
pub type TapKeyOrigins = BTreeMap<XOnlyPubKey, (BTreeSet<[u8; 32]>, KeyOriginInfo)>;

/// Schnorr signatures of script path spends, by key and leaf hash.
pub type TapScriptSigs = BTreeMap<(XOnlyPubKey, [u8; 32]), Vec<u8>>;

/// The participants of each MuSig2 aggregate key, in their order.
pub type MuSig2Participants = BTreeMap<PubKey, Vec<PubKey>>;

/// What MuSig2 participants gave, by aggregate key and leaf hash (zero for the key path), then by participant.
pub type MuSig2Shares<T> = BTreeMap<(PubKey, [u8; 32]), BTreeMap<PubKey, T>>;

/// `SignatureData` (`core:src/script/sign.h:87-120`).
#[derive(Clone, Default)]
pub struct SignatureData {
    /// Whether `script_sig` and `script_witness` are complete.
    pub complete: bool,
    /// Whether this is a witness input.
    pub witness: bool,
    /// The input's script.
    pub script_sig: Script,
    /// The redeem script, empty if there is none.
    pub redeem_script: Script,
    /// The witness script, empty if there is none.
    pub witness_script: Script,
    /// The input's witness stack.
    pub script_witness: Vec<Vec<u8>>,
    /// Taproot spending data.
    pub tr_spend_data: TaprootSpendData,
    /// The tree `tr_spend_data` was made from.
    pub tr_builder: Option<TaprootBuilder>,
    /// Signatures in the style of BIP174.
    pub signatures: BTreeMap<KeyId, SigPair>,
    /// Other keys, with where they come from.
    pub misc_pub_keys: BTreeMap<KeyId, (PubKey, KeyOriginInfo)>,
    /// The signature of a key path spend, empty if there is none.
    pub taproot_key_path_sig: Vec<u8>,
    /// The signatures of script path spends.
    pub taproot_script_sigs: TapScriptSigs,
    /// Taproot keys, the internal and the output key among them.
    pub taproot_misc_pub_keys: TapKeyOrigins,
    /// Taproot keys by the hash of their 32 bytes.
    pub tap_pub_keys: BTreeMap<KeyId, XOnlyPubKey>,
    /// Keys that were not found.
    pub missing_pub_keys: Vec<KeyId>,
    /// Keys whose signatures were not found.
    pub missing_sigs: Vec<KeyId>,
    /// The identifier of the missing redeem script, zero if none is missing.
    pub missing_redeem_script: [u8; 20],
    /// The hash of the missing witness script, zero if none is missing.
    pub missing_witness_script: [u8; 32],
    /// SHA-256 preimages.
    pub sha256_preimages: Preimages<32>,
    /// Double SHA-256 preimages.
    pub hash256_preimages: Preimages<32>,
    /// RIPEMD-160 preimages.
    pub ripemd160_preimages: Preimages<20>,
    /// RIPEMD-160 of SHA-256 preimages.
    pub hash160_preimages: Preimages<20>,
    /// The participants of MuSig2 aggregate keys.
    pub musig2_pub_keys: MuSig2Participants,
    /// MuSig2 public nonces.
    pub musig2_pub_nonces: MuSig2Shares<Vec<u8>>,
    /// MuSig2 partial signatures.
    pub musig2_partial_sigs: MuSig2Shares<[u8; 32]>,
}

impl SignatureData {
    /// `MergeSignatureData` (`core:src/script/sign.cpp:924-938`). It merges the scripts and the signatures of BIP174 and
    /// nothing else: no taproot and no MuSig2 data.
    pub fn merge(&mut self, other: Self) {
        if self.complete {
            return;
        }
        if other.complete {
            *self = other;
            return;
        }
        if self.redeem_script.is_empty() && !other.redeem_script.is_empty() {
            self.redeem_script = other.redeem_script;
        }
        if self.witness_script.is_empty() && !other.witness_script.is_empty() {
            self.witness_script = other.witness_script;
        }
        for (id, pair) in other.signatures {
            self.signatures.entry(id).or_insert(pair);
        }
    }
}

redacted_debug! {
    SigPair => "SigPair",
    SignatureData => "SignatureData",
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(byte: u8) -> SigPair {
        SigPair {
            pub_key: PubKey::default(),
            signature: vec![byte],
        }
    }

    #[test]
    fn merging_keeps_what_is_there_and_takes_no_taproot_data() {
        let mut own = SignatureData {
            redeem_script: vec![1].into(),
            signatures: BTreeMap::from([(KeyId([1; 20]), pair(1))]),
            ..SignatureData::default()
        };
        let other = SignatureData {
            redeem_script: vec![2].into(),
            witness_script: vec![3].into(),
            signatures: BTreeMap::from([(KeyId([1; 20]), pair(2)), (KeyId([2; 20]), pair(3))]),
            taproot_key_path_sig: vec![4; 64],
            ..SignatureData::default()
        };
        own.merge(other);
        assert_eq!(own.redeem_script, vec![1].into());
        assert_eq!(own.witness_script, vec![3].into());
        assert_eq!(own.signatures.len(), 2);
        assert!(own.signatures[&KeyId([1; 20])] == pair(1));
        assert!(own.taproot_key_path_sig.is_empty());
    }

    #[test]
    fn the_first_complete_one_wins() {
        let complete = |byte| SignatureData {
            complete: true,
            script_sig: vec![byte].into(),
            ..SignatureData::default()
        };
        let mut own = SignatureData::default();
        own.merge(complete(1));
        assert!(own.complete && own.script_sig == vec![1].into());
        own.merge(complete(2));
        assert_eq!(own.script_sig, vec![1].into());
        assert_eq!(format!("{own:?}"), "SignatureData(<redacted>)");
    }
}
