#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Bitcoin Core's tests of descriptors and taproot trees, and this crate's own.
//!
//! `descriptor_tests`, `taproot` and `wallet_miniscript` are ported, and name what is not. The others are ours.

mod cache;
mod descriptor_tests;
mod descriptor_vectors;
mod error_texts;
mod infer;
mod material;
mod properties;
mod rng;
mod secrecy;
mod signing_provider;
mod sizes;
mod taproot;
mod wallet_miniscript;
