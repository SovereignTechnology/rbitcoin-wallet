//! Miniscript: what satisfies the scripts that `SignStep` has no template for (`core:src/script/sign.cpp:403-556`, `:784-792`).
//! The language is `rbw-miniscript`'s; here are Core's `WshSatisfier` and `TapSatisfier`, which answer its questions from
//! what is being signed.
//!
//! The answer is the stack without the script itself, and `None` where `Satisfy` is not `Availability::YES`.

use rbw_keys::signature_data::Preimages;
use rbw_keys::{KeyId, PubKey, Script, XOnlyPubKey};
use rbw_miniscript::{
    Availability, Context, FromScriptContext, MiniscriptContext, Satisfier, from_script,
};
use rbw_script::SigVersion;

use crate::produce::{Signing, Stack};

/// What both satisfiers do (`core:src/script/sign.cpp:415-478`).
impl Signing<'_> {
    /// `CPubFromPKHBytes`: a key that is not known is noted.
    fn key_with_hash(&mut self, hash: &[u8]) -> Option<PubKey> {
        let id = KeyId(hash.try_into().ok()?);
        let key = self.get_pub_key(&id);
        if key.is_none() {
            self.data.missing_pub_keys.push(id);
        }
        key
    }

    fn check_after(&self, value: u32) -> bool {
        self.creator.checker().check_lock_time(i64::from(value))
    }

    fn check_older(&self, value: u32) -> bool {
        self.creator.checker().check_sequence(i64::from(value))
    }
}

/// `MsLookupHelper` (`core:src/script/sign.cpp:403-412`).
fn preimage<const N: usize>(known: &Preimages<N>, hash: &[u8]) -> (Availability, Vec<u8>) {
    let found = <[u8; N]>::try_from(hash)
        .ok()
        .and_then(|hash| known.get(&hash).cloned());
    available(found)
}

fn available(found: Option<Vec<u8>>) -> (Availability, Vec<u8>) {
    match found {
        Some(bytes) => (Availability::Yes, bytes),
        None => (Availability::No, Vec::new()),
    }
}

/// What the two implementations of [`Satisfier`] have in common.
macro_rules! satisfier_of_signing {
    () => {
        fn check_after(&mut self, value: u32) -> bool {
            self.signing.check_after(value)
        }

        fn check_older(&mut self, value: u32) -> bool {
            self.signing.check_older(value)
        }

        fn sat_sha256(&mut self, hash: &[u8]) -> (Availability, Vec<u8>) {
            preimage(&self.signing.data.sha256_preimages, hash)
        }

        fn sat_ripemd160(&mut self, hash: &[u8]) -> (Availability, Vec<u8>) {
            preimage(&self.signing.data.ripemd160_preimages, hash)
        }

        fn sat_hash256(&mut self, hash: &[u8]) -> (Availability, Vec<u8>) {
            preimage(&self.signing.data.hash256_preimages, hash)
        }

        fn sat_hash160(&mut self, hash: &[u8]) -> (Availability, Vec<u8>) {
            preimage(&self.signing.data.hash160_preimages, hash)
        }
    };
}

/// `WshSatisfier` (`core:src/script/sign.cpp:480-508`).
struct WshSatisfier<'s, 'a> {
    signing: &'s mut Signing<'a>,
    script: &'s Script,
}

impl Context for WshSatisfier<'_, '_> {
    type Key = PubKey;

    fn ms_context(&self) -> MiniscriptContext {
        MiniscriptContext::P2wsh
    }

    fn key_compare(&self, a: &PubKey, b: &PubKey) -> bool {
        a < b
    }
}

impl FromScriptContext for WshSatisfier<'_, '_> {
    fn key_from_pk_bytes(&mut self, bytes: &[u8]) -> Option<PubKey> {
        Some(PubKey::from_slice(bytes)).filter(PubKey::is_valid)
    }

    fn key_from_pkh_bytes(&mut self, hash: &[u8]) -> Option<PubKey> {
        self.signing.key_with_hash(hash)
    }
}

impl Satisfier for WshSatisfier<'_, '_> {
    fn to_pk_bytes(&self, key: &PubKey) -> Vec<u8> {
        key.as_bytes().to_vec()
    }

    fn sign(&mut self, key: &PubKey) -> (Availability, Vec<u8>) {
        available(
            self.signing
                .create_sig(key, self.script, SigVersion::WitnessV0),
        )
    }

    satisfier_of_signing!();
}

/// `TapSatisfier` (`core:src/script/sign.cpp:510-543`).
struct TapSatisfier<'s, 'a> {
    signing: &'s mut Signing<'a>,
    leaf_hash: &'s [u8; 32],
}

impl Context for TapSatisfier<'_, '_> {
    type Key = XOnlyPubKey;

    fn ms_context(&self) -> MiniscriptContext {
        MiniscriptContext::Tapscript
    }

    fn key_compare(&self, a: &XOnlyPubKey, b: &XOnlyPubKey) -> bool {
        a < b
    }
}

impl FromScriptContext for TapSatisfier<'_, '_> {
    fn key_from_pk_bytes(&mut self, bytes: &[u8]) -> Option<XOnlyPubKey> {
        bytes.try_into().ok().map(XOnlyPubKey)
    }

    /// The hash of a leaf's key is that of the 32 bytes. A key that has no X coordinate, where Core asserts, is refused.
    fn key_from_pkh_bytes(&mut self, hash: &[u8]) -> Option<XOnlyPubKey> {
        XOnlyPubKey::from_pub_key(&self.signing.key_with_hash(hash)?)
    }
}

impl Satisfier for TapSatisfier<'_, '_> {
    fn to_pk_bytes(&self, key: &XOnlyPubKey) -> Vec<u8> {
        key.0.to_vec()
    }

    fn sign(&mut self, key: &XOnlyPubKey) -> (Availability, Vec<u8>) {
        available(self.signing.create_taproot_script_sig(key, self.leaf_hash))
    }

    satisfier_of_signing!();
}

/// `FromScript` and `Satisfy`. What an assertion of Core's would stop is not satisfied.
fn satisfy<S: FromScriptContext + Satisfier>(script: &Script, satisfier: &mut S) -> Option<Stack> {
    let miniscript = from_script(script, satisfier)?;
    let satisfaction = miniscript.satisfy(satisfier, true).ok()?;
    (satisfaction.available == Availability::Yes).then_some(satisfaction.stack)
}

/// The stack for a witness script that is not a template, or whose keys are not known.
pub(crate) fn satisfy_witness_script(signing: &mut Signing<'_>, script: &Script) -> Option<Stack> {
    satisfy(script, &mut WshSatisfier { signing, script })
}

/// The stack for a tapscript.
pub(crate) fn satisfy_tapscript(
    signing: &mut Signing<'_>,
    script: &Script,
    leaf_hash: &[u8; 32],
) -> Option<Stack> {
    satisfy(script, &mut TapSatisfier { signing, leaf_hash })
}
