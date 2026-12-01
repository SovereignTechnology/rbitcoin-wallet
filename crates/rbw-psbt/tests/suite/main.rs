#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Bitcoin Core's tests of partially signed transactions, and this crate's own.
//!
//! `rpc_vectors`, `core_unit` and `combine` port what Core tests; they name the file and lines, and what they leave out.
//! The others are ours. `bytes` puts PSBTs together from their parts, and `canonical` says a second time how Core writes
//! one.

mod analysis;
mod bytes;
mod canonical;
mod combine;
mod core_unit;
mod errors;
mod fields;
mod properties;
mod random;
mod rng;
mod rpc_vectors;
mod secrecy;
mod signature_data;
mod vectors;
