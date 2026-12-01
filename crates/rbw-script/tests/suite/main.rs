#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Bitcoin Core's tests of the script interpreter, and this crate's own.
//!
//! One file for each of Core's test files that has something to port, named in its first lines; what is not ported is
//! named there too. `opcodes`, `numbers`, `limits`, `checkers`, `verify`, `taproot`, `flags`, `properties` and `secrecy` are ours.

mod checkers;
mod flags;
mod limits;
mod multisig;
mod numbers;
mod opcodes;
mod p2sh;
mod properties;
mod rng;
mod script_tests;
mod secrecy;
mod segwit;
mod sigopcount;
mod support;
mod taproot;
mod transactions;
mod vectors;
mod verify;
