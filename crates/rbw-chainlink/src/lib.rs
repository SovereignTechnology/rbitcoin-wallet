//! What `rbw-util`, and each wallet process from M1, asks `rbw-chain` about the node's chain (`spec/04` CS-006;
//! step S21 of `docs/m0-plan.md`): the questions, the answers, and their bytes on the socket pair the launcher made
//! for the two (`spec/06` SE-023).
//!
//! * [`ChainSource`]: the questions, as a trait. `rbw-chain` answers them from the node; [`ChainClient`] asks them
//!   over the socket; a test answers them from a list.
//! * [`WalletChain`]: what a wallet process asks beyond them, and nobody else: how far the node is, the mempool's
//!   entries, fees, and to have a transaction sent.
//! * [`serve_queries`], [`serve_wallet_queries`]: `rbw-chain`'s end.
//!
//! The frames are those of [`rbw_worker`], which carry any bytes: the name of a question in the place of the method,
//! its operands in the place of the parameters, no user, no peer and no wallet; and an answer in the place of the
//! result. The first byte of an answer is `0` before what was asked for, else the number of a [`QueryError`].
//! Integers are big-endian, hashes are 32 bytes as they are serialized, an option is `0`, or `1` and the value.
//!
//! In front of the operands of every question stands by when its answer is wanted: a u64, the milliseconds of the clock
//! that all processes of the machine share, 0 for a question that takes as long as it takes. [`limit`] says who has which.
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
//! | `mempool` | | option of the sequence, u64, and the list of txids |
//! | `transactions` | txids, at most [`TRANSACTIONS_MAX`] | an option of the bytes, with their length in front, for each |
//! | `has_filters` | | u8 |
//! | `filters` | hash, number: u32, at most [`FILTERS_MAX`] | the list of hashes, each with an option of the filter's bytes, with their length in front |
//!
//! A wallet process may ask these as well. A list has its number, u32, in front, where the question does not say it.
//!
//! | Question | Operands | Answer |
//! |---|---|---|
//! | `wait_for_tip` | hash, milliseconds: u32 | nothing |
//! | `state` | | heights of the tip and of the best header: u32, download, pruned: u8, option of the prune height: u32 |
//! | `max_time` | hash | option of i64 |
//! | `first_at_least` | time: i64, height: u32 | option of hash |
//! | `ancestors` | hash, height: u32, number: u32, at most [`ANCESTORS_MAX`] | option of the list of hashes, each with its greatest time: i64 |
//! | `mempool_entries` | txids, at most [`ENTRIES_MAX`] | an option of an entry for each |
//! | `mempool_cluster` | txid | option of the list of txids |
//! | `spenders` | txid and index: u32, for each output, at most [`COINS_MAX`] | an option of a txid for each |
//! | `policy` | | three rates: i64, two limits: u64 |
//! | `fee_estimate` | target: u32, conservative: u8 | option of the rate: i64, target: u32 |
//! | `broadcast` | any fee: u8, then the transaction's bytes | 1; or 0, code: i32, reason |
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
mod filter;
mod hash;
mod header;
pub mod limit;
mod query;
mod server;
mod source;
mod tx;
mod wallet;
mod wallet_query;
mod wire;

pub use block::{Coin, RawBlock, RawTransaction};
pub use client::ChainClient;
pub use error::QueryError;
pub use filter::BasicFilter;
pub use hash::{BlockHash, OutPoint, Txid, bytes_of_hex, sha256d};
pub use header::{ChainWork, HEADER_SIZE, Header, compact_to_target, pow_ok};
pub use query::COINS_MAX;
pub use server::{serve_queries, serve_wallet_queries};
pub use source::ChainSource;
pub use tx::{BlockTransaction, Output, merkle_root, txid_of};
pub use wallet::{
    ANCESTORS_MAX, Ancestor, BlockFilter, Broadcast, ChainState, ENTRIES_MAX, FILTERS_MAX,
    FeeEstimate, Mempool, MempoolEntry, Policy, REASON_MAX, TRANSACTIONS_MAX, WAIT_MAX,
    WalletChain,
};
