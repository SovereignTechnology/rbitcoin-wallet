//! What `rbw-util`, and each wallet process from M1, asks `rbw-chain` about the node's chain (`spec/04` CS-006;
//! step S21 of `docs/m0-plan.md`): the questions, the answers, and their bytes on the socket pair the launcher made
//! for the two (`spec/06` SE-023).
//!
//! * [`ChainSource`]: the questions, as a trait. `rbw-chain` answers them from the node; [`ChainClient`] asks them
//!   over the socket; a test answers them from a list.
//! * [`serve_queries`]: `rbw-chain`'s end.
//!
//! The frames are those of [`rbw_worker`], which carry any bytes: the name of a question in the place of the method,
//! its operands in the place of the parameters, no user, no peer and no wallet; and an answer in the place of the
//! result. The first byte of an answer is `0` before what was asked for, else the number of a [`QueryError`].
//! Integers are big-endian, hashes are 32 bytes as they are serialized, an option is `0`, or `1` and the value.
//!
//! | Question | Operands | Answer |
//! |---|---|---|
//! | `best_hash` | | hash |
//! | `hash_at` | height: u32 | option of hash |
//! | `header` | hash | option of header |
//! | `raw_block` | hash | the block's bytes |
//! | `coins` | mempool: u8, then txid and index: u32, for each output, at most [`COINS_MAX`] | an option of a coin for each |
//! | `raw_transaction` | txid | option of the transaction's bytes |
//! | `transaction_block` | txid | option of hash |
//!
//! # What is trusted
//!
//! An asker learns from `rbw-chain` what it could not check itself. What can be checked is checked at both ends: a
//! header and a block hash to the hash that was asked for, a transaction to the txid. A frame that is not an answer
//! is an error and never a panic; an answer's length says nothing about memory before the bytes are there.
//!
//! # What is never shown
//!
//! No `Display` and no `Debug` of this crate shows a hash, a txid, an outpoint, a script, a transaction or an amount
//! (`spec/06` SE-001, SE-015; `spec/04` CS-007).

#![forbid(unsafe_code)]

mod block;
mod client;
mod error;
mod hash;
mod header;
mod query;
mod server;
mod source;
mod tx;
mod wire;

pub use block::{Coin, RawBlock, RawTransaction};
pub use client::ChainClient;
pub use error::QueryError;
pub use hash::{BlockHash, OutPoint, Txid, bytes_of_hex, sha256d};
pub use header::{ChainWork, HEADER_SIZE, Header};
pub use query::COINS_MAX;
pub use server::serve_queries;
pub use source::ChainSource;
pub use tx::{BlockTransaction, Output, txid_of};
