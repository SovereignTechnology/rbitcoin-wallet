#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Bitcoin Core's tests of coin selection, fee rates and random numbers, and this crate's own.
//!
//! One file for each of Core's test files that has something to port, named in its first lines. What is not ported is
//! named there too. `edges`, `groups`, `model`, `oracle` and `results` are ours.

mod amounts;
mod coinselection;
mod coinselector;
mod common;
mod edges;
mod feefrac;
mod groups;
mod model;
mod oracle;
mod properties;
mod random;
mod results;
mod rng;
