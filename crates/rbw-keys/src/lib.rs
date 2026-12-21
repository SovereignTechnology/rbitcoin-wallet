//! Keys, addresses, transactions and signature hashes: a port of the parts of Bitcoin Core v32.1 that the wallet
//! process and the key utilities need below the RPC layer.
//!
//! | Module | Core |
//! |---|---|
//! | [`key`], [`pubkey`] | `CKey`, `KeyPair`, `CPubKey`, `XOnlyPubKey` (`core:src/key.cpp`, `core:src/pubkey.cpp`) |
//! | [`bip32`], [`keypath`] | `CExtKey`, `CExtPubKey`, `KeyOriginInfo`, key paths (`core:src/util/bip32.cpp`) |
//! | [`base58`], [`bech32`], [`key_io`] | the text forms of keys and addresses (`core:src/key_io.cpp`) |
//! | [`params`] | the prefixes of the five chains (`core:src/kernel/chainparams.cpp`) |
//! | [`script`], [`solver`], [`destination`] | `CScript`, `Solver`, `CTxDestination` |
//! | [`transaction`] | `CMutableTransaction`, `DecodeHexTx` |
//! | [`signmessage`] | `MessageSign`, `MessageVerify` (`core:src/common/signmessage.cpp`) |
//! | [`sighash`], [`taproot`] | `SignatureHash`, `SignatureHashSchnorr`, `ComputeTaprootMerkleRoot` |
//! | [`musig`] | MuSig2: the aggregate key of a set of keys, its BIP328 extended key, nonces and signatures (`core:src/musig.cpp`) |
//! | [`taproot_builder`] | `TaprootBuilder`, `TaprootSpendData` (`core:src/script/signingprovider.h`) |
//! | [`signature_data`] | `SignatureData`, the state of signing one input (`core:src/script/sign.h`) |
//! | [`ecdsa_der`] | `ecdsa_signature_parse_der_lax`, `IsValidSignatureEncoding` |
//! | [`amount`], [`hash`], [`serialize`] | what those are built on |
//!
//! Not here: the script interpreter, descriptors, PSBT (the crate `rbw-psbt`), what makes the scripts that spend (the
//! crate `rbw-sign`), and every RPC. The library does no input
//! or output and reads no clock, no environment and no random numbers: where Core draws random bytes, the caller passes
//! them.
//!
//! Source locations are written `core:src/key.cpp:210`: a path and line in the v32.1 tree.
//!
//! # Own types, libsecp256k1 for the curve
//!
//! Bytes, texts and edge cases are Core's, so the types are ports of Core's and not those of the `bitcoin` crate. Every
//! curve operation is libsecp256k1, the C library Core uses, through the `secp256k1` crate.
//!
//! # Secrets
//!
//! In this project extended public keys, descriptors and addresses are as sensitive as private keys (`spec/06-security.md`
//! SE-001). So:
//!
//! * No type that holds a private key, a public key, a key hash, a script or an address prints it: `Debug` gives the
//!   type's name and `<redacted>`, or a length. None of them has a `Display`; a [`Txid`] has, as it names a transaction
//!   in every answer of the RPC.
//! * An error text holds no part of its input. The exceptions are Core's: a bech32 string for another network is
//!   answered with its human-readable part and the prefix that was expected (`core:src/key_io.cpp:140`); a key path
//!   element and the name of a signature hash type are quoted (`core:src/util/bip32.cpp:17-39`,
//!   `core:src/core_io.cpp:279`).
//! * No function panics, whatever its input. Where Core asserts, the function returns `None` or an error.
//! * Private keys are in memory of their own and are overwritten when dropped, as are the buffers they pass through. Two keys
//!   are compared in time that does not depend on their bytes. A [`Key`], the texts and bytes of [`SecretBytes`]
//!   and [`SecretString`], and a MuSig2 secret nonce ([`musig::MuSig2SecNonce`]) are in memory locked with `mlock` where
//!   the kernel allows it (best effort, `spec/06-security.md` §7): a refused lock leaves them usable and swappable.
//!
//! What is not promised (SE-051): the values libsecp256k1 works on are on the stack while it does, and `secp256k1`'s
//! types are `Copy`, so their erasure is an attempt; the hash engines of `bitcoin_hashes` are not erased; the buffers
//! they pass through are wiped when dropped but not locked, so a temporary copy can reach swap.

pub mod amount;
pub mod base58;
pub mod bech32;
pub mod bip32;
pub mod destination;
pub mod ecdsa_der;
pub mod hash;
pub mod key;
pub mod key_io;
pub mod keypath;
pub mod musig;
pub mod opcode;
pub mod params;
pub mod pubkey;
pub mod script;
mod secret;
pub mod serialize;
pub mod sighash;
pub mod signature_data;
pub mod signmessage;
pub mod solver;
pub mod taproot;
pub mod taproot_builder;
pub mod transaction;

pub use bip32::{ChainCode, ExtKey, ExtPubKey, KeyOriginInfo, derive_ext_key};
pub use destination::{
    Destination, extract_destination, is_valid_destination, script_for_destination,
};
pub use key::{Key, KeyPair, SignError};
pub use params::AddressParams;
pub use pubkey::{KeyId, PubKey, XOnlyPubKey};
pub use script::Script;
pub use secret::{SecretBytes, SecretString};
pub use transaction::{OutPoint, Transaction, TxIn, TxOut, Txid, Wtxid};
