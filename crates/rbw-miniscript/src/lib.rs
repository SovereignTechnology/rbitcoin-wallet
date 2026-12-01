//! Miniscript: a port of Bitcoin Core v32.1's `core:src/script/miniscript.h` and `core:src/script/miniscript.cpp`, for P2WSH and
//! for tapscript.
//!
//! | Here | Core |
//! |---|---|
//! | [`Node`], [`Fragment`] | `Node`, `Fragment`, with the checks `IsValid`, `IsSane`, `FindInsaneSub` and the limits |
//! | [`Type`] | `Type`, `ComputeType`, `SanitizeType` |
//! | [`from_string`], [`Node::write_string`] | `FromString`, `ToString` |
//! | [`from_script`], [`Node::to_script`] | `FromScript`, `ToScript` |
//! | [`Node::satisfy`] | `Satisfy` |
//! | [`parsing`] | `core:src/script/parsing.cpp` |
//!
//! Source locations are written `core:src/script/miniscript.h:112`: a path and line in the v32.1 tree.
//!
//! # Contexts
//!
//! A key is of any type. What Core's functions ask their `Ctx` is in traits here, one for each use:
//!
//! | Trait | Core |
//! |---|---|
//! | [`Context`] | `MsContext` and `KeyCompare`, which making a [`Node`] needs |
//! | [`FromStringContext`], [`FromScriptContext`] | `KeyParser` of descriptors, and the `Satisfier` of signing |
//! | [`ToScriptContext`] | `ScriptMaker` |
//! | [`ToStringContext`] | `StringMaker` |
//! | [`Satisfier`] | `WshSatisfier` and `TapSatisfier` |
//!
//! To satisfy a script, a signer implements [`FromScriptContext`] and [`Satisfier`] on one type, as Core does
//! (`core:src/script/sign.cpp:415-556`):
//!
//! ```ignore
//! let miniscript = rbw_miniscript::from_script(&script, &mut satisfier)?;
//! let witness = miniscript.satisfy(&mut satisfier, true)?;
//! if witness.available == Availability::Yes { /* witness.stack, then the script, then a control block */ }
//! ```
//!
//! * The key is a `PubKey` for P2WSH and an `XOnlyPubKey` for a leaf, and `key_compare` is `a < b`.
//! * `key_from_pk_bytes` gets 32 or 33 bytes. For P2WSH a key has to be valid by its first byte and length; for a leaf it has
//!   to be 32 bytes, and is not looked at.
//! * `key_from_pkh_bytes` asks the signature data and the provider for the key with a hash, and notes a missing one. For a leaf
//!   the hash is that of the 32 bytes.
//! * `sign` makes the ECDSA signature over the witness script, or the Schnorr signature over the leaf (which may be the one
//!   that `musig()` signers made together), or finds one in the signature data.
//! * Core does not ask whether the script is sane before it satisfies it. [`Node::satisfy`] gives what is valid only for a
//!   [`Node::valid_satisfactions`], and Core runs the script afterwards.
//!
//! # What differs from Core
//!
//! * Where Core asserts or throws, the answer is `None` or a [`ConsistencyError`]. Nothing here panics.
//! * The sums of sizes stay at the largest number instead of wrapping.
//! * Scripts, texts and witnesses are put together without Core's copies at each node, with the same result.
//!
//! # Secrets
//!
//! Scripts and keys are as sensitive as private keys in this project (`spec/06-security.md` SE-001). `Debug` of a [`Node`] and of
//! a [`Satisfaction`] shows none of them, there is no `Display`, and nothing is logged. The text form goes to a function of the
//! caller's, which can keep it in memory that is wiped.

mod context;
mod decode;
mod node;
mod output;
mod parse;
pub mod parsing;
mod satisfy;
mod sizes;
mod types;

pub use context::{
    Context, FromScriptContext, FromStringContext, MiniscriptContext, Satisfier, ToScriptContext,
    ToStringContext,
};
pub use decode::from_script;
pub use node::{Fragment, Node};
pub use parse::from_string;
pub use satisfy::{Availability, ConsistencyError, Satisfaction};
pub use types::{LOCKTIME_THRESHOLD, SEQUENCE_LOCKTIME_TYPE_FLAG, Type};
