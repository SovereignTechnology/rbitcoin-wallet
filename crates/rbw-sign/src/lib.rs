//! Signing: a port of Bitcoin Core v32.1's `src/script/sign.cpp`, and of the part of `src/psbt.cpp` that signs.
//!
//! | Here | Core |
//! |---|---|
//! | [`produce_signature`] | `ProduceSignature`, with `SignStep` and `SignTaproot` |
//! | [`SignatureCreator`], [`TransactionSignatureCreator`] | `BaseSignatureCreator`, `MutableTransactionSignatureCreator` |
//! | [`DUMMY_SIGNATURE_CREATOR`], [`DUMMY_MAXIMUM_SIGNATURE_CREATOR`], [`DummySignatureChecker`] | the same, and `DUMMY_CHECKER` |
//! | [`sign_transaction`], [`Coins`], [`InputError`] | `SignTransaction` |
//! | [`data_from_transaction`], [`update_input`], [`is_segwit_output`], [`sign_signature`] | `DataFromTransaction`, `UpdateInput`, `IsSegWitOutput`, `SignSignature` |
//! | [`sign_psbt_input`], [`PsbtFillOptions`], [`psbt_input_signed_and_verified`], [`update_psbt_output`] | `SignPSBTInput`, `PSBTFillOptions`, `PSBTInputSignedAndVerified`, `UpdatePSBTOutput` |
//! | [`finalize_psbt`], [`finalize_and_extract_psbt`] | `FinalizePSBT`, `FinalizeAndExtractPSBT` |
//! | [`PsbtInputSigner`] | what `AnalyzePSBT` calls, for [`rbw_psbt::analyze_psbt`] |
//! | [`transaction_weight`], [`virtual_transaction_size`] | `GetTransactionWeight`, `GetVirtualTransactionSize` |
//!
//! `SignatureData` and `MergeSignatureData` are [`rbw_keys::signature_data`], the providers and their MuSig2 nonces
//! `rbw-descriptor`, the MuSig2 arithmetic [`rbw_keys::musig`], the interpreter `rbw-script`. `PSBTInputSigned`,
//! `PrecomputePSBTData` and `RemoveUnnecessaryTransactions` are in `rbw-psbt`.
//!
//! Source locations are written `core:src/script/sign.cpp:745`: a path and line in the v32.1 tree.
//!
//! # Sizes without keys
//!
//! To know how large an input will be, sign it with a dummy creator and a provider that knows scripts and public keys; no
//! private key is asked for, and no transaction needed:
//!
//! ```
//! use rbw_descriptor::DummySigningProvider;
//! use rbw_keys::signature_data::SignatureData;
//! use rbw_keys::solver::script_for_raw_pub_key;
//! use rbw_keys::XOnlyPubKey;
//! use rbw_sign::{DUMMY_SIGNATURE_CREATOR, produce_signature};
//!
//! let script = script_for_raw_pub_key(&XOnlyPubKey::NUMS_H.even_pub_key());
//! let mut data = SignatureData::default();
//! let signed = produce_signature(&DummySigningProvider, &DUMMY_SIGNATURE_CREATOR, &script, &mut data);
//! assert!(signed);
//! assert_eq!(data.script_sig.len(), 1 + 71);
//! ```
//!
//! [`DUMMY_SIGNATURE_CREATOR`] makes ECDSA signatures of 71 bytes, the size of those whose R is low, as this wallet's are;
//! [`DUMMY_MAXIMUM_SIGNATURE_CREATOR`] of 72, for another signer. Schnorr signatures have 64 bytes with both, though one
//! that is not `SIGHASH_DEFAULT` has 65. A taproot output is always spent with its key, whether there is one or not.
//! Core's wallet estimates from descriptors (`MaxSatisfactionWeight`, `spec/03a` 6.7) and uses the dummies for what it has
//! no descriptor for and for the size of a PSBT.
//!
//! # What is not built
//!
//! Miniscript. A witness script that is no template, and a tapscript that is not `<key> OP_CHECKSIG`, are not satisfied:
//! they come out as scripts that cannot be signed. The module `miniscript` is where it joins.
//!
//! # What differs from Core
//!
//! * The random bytes of a MuSig2 nonce come from the caller ([`SignOptions::random`]); this crate draws none.
//! * A secret nonce is taken out of the provider to sign with it, and put back only if it has not signed. In Core it
//!   stays there while it signs.
//! * Nothing panics. Where Core asserts, a function answers `None`, false or an error, and says so.
//! * ECDSA signatures are Core's to the byte (RFC 6979, with the same counters for a low R), and so are Schnorr signatures,
//!   whose auxiliary bytes are zero as Core's are.
//!
//! # Secrets
//!
//! Private keys stay in [`rbw_keys::Key`], which is overwritten when dropped; one is fetched from the provider for each
//! signature and dropped after it. Scripts, public keys and signatures are in the caller's data. `Debug` of every type here
//! is redacted, and an error holds no part of its input.

mod creator;
mod extract;
mod miniscript;
mod produce;
mod psbt;
mod size;
mod taproot;
mod transaction;

pub use creator::{
    DUMMY_MAXIMUM_SIGNATURE_CREATOR, DUMMY_SIGNATURE_CREATOR, DummySignatureChecker,
    DummySignatureCreator, MuSig2Key, SignOptions, SignatureCreator, TaprootSpend,
    TransactionSignatureCreator,
};
pub use extract::data_from_transaction;
pub use produce::produce_signature;
pub use psbt::{
    PsbtFillOptions, PsbtInputSigner, finalize_and_extract_psbt, finalize_psbt,
    psbt_input_signed_and_verified, sign_psbt_input, update_psbt_output,
};
pub use size::{DEFAULT_BYTES_PER_SIG_OP, transaction_weight, virtual_transaction_size};
pub use transaction::{
    Coins, InputError, is_segwit_output, sign_signature, sign_transaction, update_input,
};

/// `Debug` as the type's name and `<redacted>`.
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
