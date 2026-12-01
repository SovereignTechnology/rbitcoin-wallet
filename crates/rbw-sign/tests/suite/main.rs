#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Bitcoin Core's tests of signing, and this crate's own.
//!
//! `script_tests`, `transaction_tests`, `multisig_tests`, `script_p2sh_tests` and `psbt_tests` are Core's files of these
//! names, as far as they sign; what is not ported is named in their first lines. `wallet_psbt` is
//! `core:src/wallet/test/psbt_wallet_tests.cpp`, `rpc_psbt` the part of `core:test/functional/rpc_psbt.py` that signs, and
//! `bip341` BIP341's vectors. `dummies`, `inputs`, `kinds`, `musig2`, `analysis`, `taproot`, `sighash_types` and `secrecy`
//! are ours.
//!
//! The vector files are those of `rbw-keys`, `rbw-script` and `rbw-psbt`, and the helpers of the interpreter's tests are
//! used as they are.

mod analysis;
mod bip341;
mod common;
mod dummies;
mod inputs;
mod kinds;
mod miniscript;
mod multisig_tests;
mod musig2;
mod psbt_tests;
#[allow(dead_code)]
#[path = "../../../rbw-script/tests/suite/rng.rs"]
mod rng;
mod rpc_psbt;
mod script_p2sh_tests;
mod script_tests;
mod secrecy;
mod sighash_types;
#[allow(dead_code)]
#[path = "../../../rbw-script/tests/suite/support.rs"]
mod support;
mod taproot;
mod transaction_tests;
mod vectors;
mod wallet_psbt;
