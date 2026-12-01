//! Where miniscript joins: the scripts that `SignStep` has no template for (`core:src/script/sign.cpp:404-556`, `:784-792`).
//!
//! Core hands them to miniscript, with a `Satisfier` (`core:src/script/sign.cpp:419-543`) that answers its questions from
//! what is being signed. Miniscript is another crate's, which is not here. The two functions of this module are all that
//! `ProduceSignature` calls; each gets the [`Signing`], which has what the satisfier is made of:
//!
//! | Core's satisfier | Here |
//! |---|---|
//! | `Sign` in P2WSH | [`Signing::create_sig`] with [`SigVersion::WitnessV0`](rbw_script::SigVersion::WitnessV0) and the witness script |
//! | `Sign` in a tapscript | [`Signing::create_taproot_script_sig`] with the leaf hash |
//! | `FromPKHBytes` | [`Signing::get_pub_key`]; a key that is not known goes into `data.missing_pub_keys` |
//! | `CheckAfter`, `CheckOlder` | `creator.checker()`: `check_lock_time`, `check_sequence` |
//! | `SatSHA256` and the other three | `data.sha256_preimages` and the other three |
//!
//! The answer is the stack without the script itself, and `None` where `Satisfy` is not `Availability::YES`.

use rbw_keys::opcode::OP_CHECKSIG;
use rbw_keys::{Script, XOnlyPubKey};

use crate::produce::{Signing, Stack};

/// The stack for a witness script that is not a template, or whose keys are not known. Not built: no script is satisfied.
pub(crate) fn satisfy_witness_script(
    _signing: &mut Signing<'_>,
    _script: &Script,
) -> Option<Stack> {
    None
}

/// The stack for a tapscript. Not built, but for `<key> OP_CHECKSIG`, the script of `pk(KEY)`, whose satisfaction is the
/// signature.
pub(crate) fn satisfy_tapscript(
    signing: &mut Signing<'_>,
    script: &Script,
    leaf_hash: &[u8; 32],
) -> Option<Stack> {
    let key = match script.as_bytes() {
        [32, key @ .., OP_CHECKSIG] => XOnlyPubKey(key.try_into().ok()?),
        _ => return None,
    };
    let signature = signing.create_taproot_script_sig(&key, leaf_hash)?;
    Some(vec![signature])
}
