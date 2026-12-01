//! Signing for taproot outputs: `SignTaproot` and what it is made of (`core:src/script/sign.cpp:283-402`, `:545-636`).

use std::collections::BTreeSet;

use rbw_keys::musig::{Tweak, synthetic_ext_pub_key};
use rbw_keys::serialize::{SizeCounter, write_bytes, write_length};
use rbw_keys::taproot::{LEAF_TAPSCRIPT, tapleaf_hash};
use rbw_keys::{KeyOriginInfo, PubKey, Script, XOnlyPubKey};

use crate::creator::{MuSig2Key, TaprootSpend};
use crate::miniscript::satisfy_tapscript;
use crate::produce::{Signing, Stack};

/// How an aggregate key becomes the key that is signed for.
struct Derived {
    key: PubKey,
    tweaks: Vec<Tweak>,
}

/// What became of [`derive_aggregate`].
enum Derivation {
    /// The key is derived from this aggregate.
    Found(Derived),
    /// It is not.
    Other,
    /// It cannot be: Core gives up on all aggregate keys.
    Impossible,
}

/// Checks that the key in a script is this aggregate or derived from it, and how (`core:src/script/sign.cpp:310-331`).
fn derive_aggregate(
    aggregate: &PubKey,
    script_key: &XOnlyPubKey,
    origin: &KeyOriginInfo,
) -> Derivation {
    let mut derived = Derived {
        key: *aggregate,
        tweaks: Vec::new(),
    };
    if XOnlyPubKey::from_pub_key(aggregate) == Some(*script_key) {
        return Derivation::Found(derived);
    }
    if origin.path.is_empty() || origin.fingerprint != aggregate.id().fingerprint() {
        return Derivation::Other;
    }
    let mut key = synthetic_ext_pub_key(aggregate);
    for child in &origin.path {
        // Not for a hardened step, which a public key cannot make.
        let Some((next, tweak)) = key.derive_with_tweak(*child) else {
            return Derivation::Impossible;
        };
        derived.tweaks.push(Tweak {
            tweak,
            x_only: false,
        });
        key = next;
    }
    if XOnlyPubKey::from_pub_key(&key.pub_key) != Some(*script_key) {
        return Derivation::Other;
    }
    derived.key = key.pub_key;
    Derivation::Found(derived)
}

/// The size of a stack as it is serialized.
fn serialized_size(stack: &Stack) -> usize {
    let mut counter = SizeCounter(0);
    write_length(&mut counter, stack.len());
    for element in stack {
        write_bytes(&mut counter, element);
    }
    counter.0
}

impl Signing<'_> {
    /// `SignMuSig2` (`core:src/script/sign.cpp:283-374`): signs as far as that goes for a key that can be an aggregate one,
    /// and puts the nonces, partial signatures or signatures into the data. False when a derivation is not possible; not
    /// when there is no signature.
    fn sign_musig2(&mut self, script_key: &XOnlyPubKey, spend: TaprootSpend<'_>) -> bool {
        let origin = self
            .data
            .taproot_misc_pub_keys
            .get(script_key)
            .map(|(_, origin)| origin.clone())
            .unwrap_or_default();
        for (aggregate, participants) in self.data.musig2_pub_keys.clone() {
            if participants.is_empty() {
                continue;
            }
            self.fill_participant_origins(&participants, spend);
            let mut derived = match derive_aggregate(&aggregate, script_key, &origin) {
                Derivation::Found(derived) => derived,
                Derivation::Other => continue,
                Derivation::Impossible => return false,
            };
            if let TaprootSpend::KeyPath {
                merkle_root: Some(root),
            } = spend
            {
                let root = (*root != [0; 32]).then_some(root);
                derived.tweaks.push(Tweak {
                    tweak: script_key.tap_tweak_hash(root),
                    x_only: true,
                });
                let Some((tweaked, odd)) = script_key.create_tap_tweak(root) else {
                    return false;
                };
                let [even_key, odd_key] = tweaked.pub_keys();
                derived.key = if odd { odd_key } else { even_key };
            }
            let key = MuSig2Key {
                aggregate: &aggregate,
                script_pub_key: &derived.key,
                tweaks: &derived.tweaks,
                spend,
            };
            self.sign_for_aggregate(script_key, &key, &participants);
        }
        true
    }

    /// The origins of the participants (`core:src/script/sign.cpp:297-308`).
    fn fill_participant_origins(&mut self, participants: &[PubKey], spend: TaprootSpend<'_>) {
        for participant in participants {
            let Some(origin) = self.provider.get_key_origin(&participant.id()) else {
                continue;
            };
            let Some(key) = XOnlyPubKey::from_pub_key(participant) else {
                continue;
            };
            let (leaves, _) = self
                .data
                .taproot_misc_pub_keys
                .entry(key)
                .or_insert_with(|| (BTreeSet::new(), origin));
            if let TaprootSpend::ScriptPath { leaf_hash } = spend {
                leaves.insert(*leaf_hash);
            }
        }
    }

    /// The signature, or else the partial signatures, or else the nonces (`core:src/script/sign.cpp:341-371`).
    fn sign_for_aggregate(
        &mut self,
        script_key: &XOnlyPubKey,
        key: &MuSig2Key<'_>,
        participants: &[PubKey],
    ) {
        let signature = self
            .creator
            .create_musig2_aggregate_sig(key, participants, self.data);
        if let Some(signature) = signature {
            match key.spend {
                TaprootSpend::KeyPath { .. } => self.data.taproot_key_path_sig = signature,
                TaprootSpend::ScriptPath { leaf_hash } => {
                    self.data
                        .taproot_script_sigs
                        .insert((*script_key, *leaf_hash), signature);
                }
            }
            return;
        }
        let lookup_key = key.lookup_key();
        for participant in participants {
            let partial =
                self.creator
                    .create_musig2_partial_sig(self.provider, key, participant, self.data);
            // Core assumes that it is not zero, and goes on without it if it is.
            if let Some(partial) = partial.filter(|partial| *partial != [0; 32]) {
                self.data
                    .musig2_partial_sigs
                    .entry(lookup_key)
                    .or_default()
                    .entry(*participant)
                    .or_insert(partial);
            }
        }
        let has_partial = self
            .data
            .musig2_partial_sigs
            .get(&lookup_key)
            .is_some_and(|partials| !partials.is_empty());
        if has_partial {
            return;
        }
        // Core makes the entry also when no nonce follows.
        self.data.musig2_pub_nonces.entry(lookup_key).or_default();
        for participant in participants {
            let known = self
                .data
                .musig2_pub_nonces
                .get(&lookup_key)
                .is_some_and(|nonces| nonces.contains_key(participant));
            if known {
                continue;
            }
            let nonce =
                self.creator
                    .create_musig2_nonce(self.provider, key, participant, self.data);
            if let Some(nonce) = nonce {
                self.data
                    .musig2_pub_nonces
                    .entry(lookup_key)
                    .or_default()
                    .insert(*participant, nonce);
            }
        }
    }

    /// `CreateTaprootScriptSig` (`core:src/script/sign.cpp:376-402`): the signature of a key in a leaf, which is also put
    /// into the data.
    pub(crate) fn create_taproot_script_sig(
        &mut self,
        pub_key: &XOnlyPubKey,
        leaf_hash: &[u8; 32],
    ) -> Option<Vec<u8>> {
        if let Some(origin) = self.provider.get_key_origin_by_x_only(pub_key) {
            let (leaves, _) = self
                .data
                .taproot_misc_pub_keys
                .entry(*pub_key)
                .or_insert_with(|| (BTreeSet::new(), origin));
            leaves.insert(*leaf_hash);
        }
        let lookup_key = (*pub_key, *leaf_hash);
        if let Some(signature) = self.data.taproot_script_sigs.get(&lookup_key) {
            return Some(signature.clone());
        }
        let spend = TaprootSpend::ScriptPath { leaf_hash };
        let signature = self
            .creator
            .create_schnorr_sig(self.provider, pub_key, spend);
        if let Some(signature) = signature {
            self.data.taproot_script_sigs.insert(lookup_key, signature);
        } else if !self.sign_musig2(pub_key, spend) {
            return None;
        }
        self.data.taproot_script_sigs.get(&lookup_key).cloned()
    }

    /// `SignTaprootScript` (`core:src/script/sign.cpp:545-556`): what satisfies a leaf. Only a tapscript is signed.
    fn sign_taproot_script(&mut self, leaf_version: u8, script: &[u8]) -> Option<Stack> {
        if leaf_version != LEAF_TAPSCRIPT {
            return None;
        }
        let leaf_hash = tapleaf_hash(leaf_version, script);
        satisfy_tapscript(self, &Script::from(script), &leaf_hash)
    }

    /// Puts where a key comes from into the data, if that is known and not there yet.
    fn fill_tap_origin(&mut self, key: &XOnlyPubKey) {
        if let Some(origin) = self.provider.get_key_origin_by_x_only(key) {
            self.data
                .taproot_misc_pub_keys
                .entry(*key)
                .or_insert_with(|| (BTreeSet::new(), origin));
        }
    }

    /// `make_keypath_sig` (`core:src/script/sign.cpp:593-600`).
    fn sign_key_path(&mut self, key: &XOnlyPubKey, merkle_root: Option<&[u8; 32]>) {
        let spend = TaprootSpend::KeyPath { merkle_root };
        match self.creator.create_schnorr_sig(self.provider, key, spend) {
            Some(signature) => self.data.taproot_key_path_sig = signature,
            None => {
                // Whether there is a signature is seen in the data.
                let _ = self.sign_musig2(key, spend);
            }
        }
    }

    /// `SignTaproot` (`core:src/script/sign.cpp:558-636`): the witness that spends an output: a signature of its key if there
    /// is one, else the smallest of those with a script.
    pub(crate) fn sign_taproot(&mut self, output: &XOnlyPubKey) -> Option<Stack> {
        if let Some(spend_data) = self.provider.get_taproot_spend_data(output) {
            self.data.tr_spend_data.merge(spend_data);
        }
        if let Some(builder) = self.provider.get_taproot_builder(output) {
            self.data.tr_builder = Some(builder);
        }
        for (aggregate, participants) in self.provider.get_all_musig2_participant_pub_keys() {
            self.data
                .musig2_pub_keys
                .entry(aggregate)
                .or_insert(participants);
        }

        let internal = self.data.tr_spend_data.internal_key;
        self.fill_tap_origin(&internal);
        self.fill_tap_origin(output);
        if self.data.taproot_key_path_sig.is_empty() {
            let root = self.data.tr_spend_data.merkle_root;
            self.sign_key_path(&internal, Some(&root));
        }
        if self.data.taproot_key_path_sig.is_empty() {
            self.sign_key_path(output, None);
        }
        if !self.data.taproot_key_path_sig.is_empty() {
            return Some(vec![self.data.taproot_key_path_sig.clone()]);
        }

        let mut smallest: Option<(usize, Stack)> = None;
        for ((script, leaf_version), control_blocks) in self.data.tr_spend_data.scripts.clone() {
            let Some(mut stack) = self.sign_taproot_script(leaf_version, &script.0) else {
                continue;
            };
            // The first is the shortest. Core reads it without looking whether there is one.
            let Some(control_block) = control_blocks.into_iter().next() else {
                continue;
            };
            stack.push(script.0);
            stack.push(control_block.0);
            let size = serialized_size(&stack);
            if smallest.as_ref().is_none_or(|(least, _)| size < *least) {
                smallest = Some((size, stack));
            }
        }
        smallest.map(|(_, stack)| stack)
    }
}
