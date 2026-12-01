//! Partially signed transactions: a port of Bitcoin Core v32.1's `src/psbt.h` and `src/psbt.cpp`, for versions 0 (BIP174)
//! and 2 (BIP370), with the fields of BIP371 (taproot) and BIP373 (MuSig2).
//!
//! | Here | Core |
//! |---|---|
//! | [`PartiallySignedTransaction`], [`PsbtInput`], [`PsbtOutput`], [`PsbtProprietary`] | the model (`core:src/psbt.h:99-1620`) |
//! | [`decode_base64_psbt`], [`decode_raw_psbt`], [`PartiallySignedTransaction::unserialize`] | reading (`core:src/psbt.cpp:862-883`) |
//! | [`PartiallySignedTransaction::to_bytes`], [`PartiallySignedTransaction::to_base64`] | writing |
//! | [`PartiallySignedTransaction::compute_time_lock`], [`PartiallySignedTransaction::unsigned_tx`], [`PartiallySignedTransaction::unique_id`] | the transaction (`core:src/psbt.cpp:86-159`) |
//! | [`PartiallySignedTransaction::merge`], [`combine_psbts`] | the Combiner (`core:src/psbt.cpp:37-84`, `:838-849`) |
//! | [`PartiallySignedTransaction::add_input`], [`PartiallySignedTransaction::add_output`] | the Constructor (`core:src/psbt.cpp:161-265`) |
//! | [`PsbtInput::fill_signature_data`], [`PsbtInput::from_signature_data`], and those of [`PsbtOutput`] | between a PSBT and the signing code (`core:src/psbt.cpp:290-418`, `:479-531`) |
//! | [`PsbtInput::utxo`], [`PsbtInput::is_signed`], [`count_unsigned_inputs`], [`remove_unnecessary_transactions`], [`precompute_psbt_data`] | `GetUTXO`, `PSBTInputSigned` and others |
//! | [`analyze_psbt`], [`PsbtRole`] | `AnalyzePSBT` (`core:src/node/psbt.cpp`), up to what signs |
//!
//! Not here, as it needs the script interpreter, a signing provider or a finalizer: `PSBTInputSignedAndVerified`,
//! `SignPSBTInput`, `UpdatePSBTOutput`, `FinalizePSBT`, and with it the first half of `FinalizeAndExtractPSBT`. They are in
//! the crate `rbw-sign`, which implements the trait [`InputSigner`] for [`analyze_psbt`]. Nor the RPCs.
//!
//! The types are our own and not those of the `bitcoin` crate, whose PSBT refuses version 2. The bytes written, and the
//! text of every error, are Core's.
//!
//! Source locations are written `core:src/psbt.h:281`: a path and line in the v32.1 tree.
//!
//! # What is kept as it came
//!
//! Records of an unknown type, and proprietary ones, are kept and written again. Records are written in Core's order, so
//! a PSBT that another program wrote can come out with its records in another order. What was read and written once is
//! stable from then on. These things are lost, as in Core:
//!
//! * an input with a final script or witness is written without what it was made from;
//! * a previous transaction is written without its witnesses;
//! * a field that holds its null value (an empty script, a key of zeros, an output whose amount is -1) is not written;
//! * a leaf hash that a key path has twice, and a second extended public key with the same key, chain code and origin.
//!
//! # Hostile input
//!
//! No input makes this crate panic or recurse. Reading takes memory for what is there, and nothing for what a number
//! claims is there; `parse` says how much larger than the input that can be. The caller limits the size of a PSBT.
//!
//! # Secrets
//!
//! A PSBT has scripts, addresses, keys, extended public keys and their origins, all of which are secret-grade in this
//! project (`spec/06-security.md` SE-001), and signatures and preimages. So `Debug` of these types shows a name and
//! `<redacted>`, at most with a count, and an error text holds no part of its input, with one exception that is Core's:
//! that of a duplicate key holds the key ([`ParseError::DuplicateKey`]). It is the answer to the caller who sent the PSBT
//! and belongs nowhere else.
//!
//! There are no private keys in a PSBT, and nothing here is erased when it is dropped (SE-051).

mod analysis;
mod error;
mod fields;
mod input;
mod output;
mod parse;
mod psbt;
mod record;
mod serialize;

pub use analysis::{InputSigner, PsbtAnalysis, PsbtInputAnalysis, PsbtRole, analyze_psbt};
pub use error::{DecodeError, MapKind, ParseError, PsbtError, SerializeError};
pub use fields::{
    GlobalXpub, ProprietaryRecords, PsbtProprietary, PsbtVersion, TapTree, TxModifiable,
    UnknownRecords,
};
pub use input::PsbtInput;
pub use output::PsbtOutput;
pub use parse::{decode_base64_psbt, decode_raw_psbt};
pub use psbt::{
    PartiallySignedTransaction, combine_psbts, count_unsigned_inputs, precompute_psbt_data,
    remove_unnecessary_transactions,
};
