//! Output descriptors: a port of Bitcoin Core v32.1's `core:src/script/descriptor.cpp`, with the signing providers and the
//! taproot trees of `core:src/script/signingprovider.cpp` that it works on.
//!
//! | Module | Core |
//! |---|---|
//! | [`parse`], [`infer_descriptor`] | `Parse`, `InferDescriptor` |
//! | [`Descriptor`] | `Descriptor`, `DescriptorImpl` and its kinds, `CompatDescriptorHash` |
//! | [`DescriptorCache`] | `DescriptorCache` |
//! | [`signing_provider`] | `SigningProvider`, `FlatSigningProvider`, `HidingSigningProvider`, `MultiSigningProvider` |
//! | [`taproot`] | `TaprootBuilder`, `TaprootSpendData`, `InferTaprootTree` |
//! | [`OutputType`] | `core:src/outputtype.cpp` |
//! | [`descriptor_checksum`] | `GetDescriptorChecksum` |
//!
//! Source locations are written `core:src/script/descriptor.cpp:112`: a path and line in the v32.1 tree.
//!
//! The chain of the keys and addresses is an argument here, where Core reads a global. A [`Descriptor`] keeps it, and
//! prints its keys for that chain.
//!
//! # Exactness
//!
//! A descriptor's printed text is hashed into its database id ([`Descriptor::compat_hash`]), and its error texts are
//! answers of the RPC, so both are Core's to the byte. That includes what looks like an oversight:
//!
//! * An error text can be empty: for text after a top-level expression, or after the expression in `sh()` or `wsh()`
//!   (`core:src/script/descriptor.cpp:2527`, `:2540`, `:3000-3008`).
//! * What follows the `)` of a `musig()` is ignored when it does not begin with `/`
//!   (`core:src/script/descriptor.cpp:2062-2134`).
//! * The private keys of a text are put into the provider also when the rest of it does not parse.
//!
//! # What is not built
//!
//! * Miniscript. Where Core hands an expression or a script to it, this crate answers [`ParseError::Miniscript`] or
//!   [`MiniscriptNotBuilt`], and never something else in its place. The module `miniscript` is where it goes.
//! * The MuSig2 secret nonces of a signing provider (`core:src/script/signingprovider.h:181-183`) and
//!   `FillableSigningProvider` (`core:src/script/signingprovider.h:261-331`). They belong to signing and to legacy wallets.
//!
//! # Secrets
//!
//! In this project extended public keys, descriptors, scripts and addresses are as sensitive as private keys
//! (`spec/06-security.md` SE-001). So:
//!
//! * `Debug` of every type here gives its name and `<redacted>`. There is no `Display`.
//! * A text of a descriptor is a `SecretString`, also without private keys in it. It is wiped when dropped, and so are the
//!   buffers it is put together in.
//! * An error text of the parser quotes its input wherever Core's does: a key that cannot be read (which may be a private
//!   key with a typing error), an element of a key path, a threshold, a fingerprint, a checksum, and the whole expression
//!   of a function that is not known. It is therefore a secret as well: [`ParseError`] has no `Display`, and
//!   [`ParseError::message`] is for the answer to the authenticated caller and for nothing else.
//! * Nothing is logged, and no function panics. Where Core asserts, the function answers `None` or an error.
//!
//! Recursion is bounded by the contexts of the language: a script is in at most two others, and a key in at most one
//! `musig()`. The nesting of a `tr()` is a loop with Core's limit of 128.

mod cache;
mod checksum;
mod descriptor;
mod infer;
mod key_expr;
mod miniscript;
mod output_type;
mod parse;
mod parsing;
pub mod signing_provider;
pub mod taproot;
mod text;

pub use cache::{CacheMismatch, DescriptorCache, ExtPubKeyMap};
pub use checksum::descriptor_checksum;
pub use descriptor::{Descriptor, ExtPubKeySet, PrivateString};
pub use infer::infer_descriptor;
pub use miniscript::MiniscriptNotBuilt;
pub use output_type::OutputType;
pub use parse::{ParseError, parse};
pub use signing_provider::{
    DummySigningProvider, FlatSigningProvider, HidingSigningProvider, MultiSigningProvider,
    ScriptId, SigningProvider, key_for_destination,
};
pub use taproot::{
    ControlBlock, LeafScript, TaprootBuilder, TaprootLeaf, TaprootSpendData, infer_taproot_tree,
};

/// `Debug` as the type's name and `<redacted>`, for types that hold keys, scripts or texts of them.
macro_rules! redacted_debug {
    ($($ty:ty => $name:literal),* $(,)?) => {$(
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!($name, "(<redacted>)"))
            }
        }
    )*};
}
pub(crate) use redacted_debug;
