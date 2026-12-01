#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Bitcoin Core's tests of miniscript, and this crate's own.
//!
//! `core_fixed` ports `core:src/test/miniscript_tests.cpp`, with `support` and `satisfy` for what its cases are run with. The
//! others are ours.

mod core_fixed;
mod decoding;
mod generate;
mod hostile;
mod limits;
mod properties;
mod rng;
mod satisfactions;
mod satisfy;
mod secrecy;
mod support;
mod vectors;
