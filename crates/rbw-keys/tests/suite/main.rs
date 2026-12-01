#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Bitcoin Core's tests of keys, addresses, transactions and signature hashes, and this crate's own.
//!
//! One file for each of Core's test files that has something to port, named in its first lines. What is not ported is
//! named there too. `properties` and `secrecy` are ours.

mod amounts;
mod base58;
mod bech32;
mod bip32;
mod bip328;
mod key_io;
mod keys;
mod musig;
mod properties;
mod rng;
mod script_standard;
mod secrecy;
mod sighash;
mod taproot;
mod transactions;
mod vectors;
