//! `rbw-chain`: the process that follows the node for all the others (`spec/04` section 2a). Step S17 of
//! `docs/m0-plan.md` built the library, step S21 the process. The mempool, block filters and everything about
//! wallets come with later steps.
//!
//! * [`run`]: the process. It answers the questions of [`rbw_chainlink`] from the node and tells the launcher about
//!   tips and warnings.
//! * [`Chain`]: queries over a [`rbw_nodelink::NodeLink`], and a cache of raw blocks by bytes.
//! * [`Follower`]: the recent chain and the walk that keeps it at the node's tip (`spec/04` section 4.2).
//! * [`Watcher`]: the loop over both, and the tip and warning events of the launcher's notify hooks (D19).
//!
//! # What is checked (`spec/06` SE-042)
//!
//! The node is trusted for validity and for which chain is the active one. What it sends is held against
//! what was asked: a header is put together from its members and hashed, and its parent is the one in the
//! hashed bytes; a raw block's header is hashed; a raw transaction's txid is computed; the genesis block and
//! the chain's name are compared. A block's transactions are not hashed up to its merkle root here.
//!
//! # What is never shown
//!
//! Nothing of a question or an answer is logged. No `Display` and no `Debug` of this crate shows a hash, a txid, an outpoint, a script,
//! a transaction, an amount or a text of the node, but the warnings of [`ChainInfo`] and
//! [`ChainEvent::Warning`], which are the node's public text, and heights of tips and of the recent chain
//! (`spec/06` SE-001, SE-015; `spec/04` CS-007).

#![forbid(unsafe_code)]

mod cache;
mod error;
mod follow;
mod header;
mod network;
mod process;
mod query;
mod source;
mod watch;

pub use error::ChainError;
pub use follow::{BlockRef, Follower, RECENT, TipChange};
pub use network::Network;
pub use process::run;
pub use query::{CACHE_LIMIT, Chain, ChainInfo, Tip};
pub use rbw_chainlink::{
    BlockHash, ChainWork, Coin, HEADER_SIZE, Header, OutPoint, RawBlock, RawTransaction, Txid,
};
pub use watch::{ChainEvent, WatchLimits, Watcher};
