//! A block header and its place in the chain.

use std::fmt;

use crate::hash::{BlockHash, sha256d};

/// The size of a serialized header.
pub const HEADER_SIZE: usize = 80;

/// The proof of work of the chain up to a block, as a number: comparing two compares the numbers.
pub type ChainWork = [u8; 32];

/// A block header and what the node says about the block's place.
///
/// The node reads the members of a verbose header one after another, the parent's hash by its height, with
/// no lock between them (`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:354-401`). During a reorg the
/// reply may therefore be another block's header, or have another block's parent. So the header is put
/// together again from the reply and hashed: a value of this type that was asked for by its hash hashes to it,
/// and its parent is the one in the hashed bytes (`spec/06` SE-042, `spec/04` CS-021;
/// [`Header::is_consistent`]).
///
/// `Debug` shows nothing: a wallet's rescan asks for headers of its own choice (`spec/06` SE-015).
#[derive(Clone, PartialEq, Eq)]
pub struct Header {
    /// The header's hash.
    pub hash: BlockHash,
    /// The parent's hash; `None` for a block without one.
    pub prev: Option<BlockHash>,
    /// The height, which the node leaves out when it does not know it. Not covered by the hash.
    pub height: Option<u32>,
    /// The node's `confirmations`: 1 for the tip, -1 for a block off the active chain
    /// (`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:619-690`). Not covered by the hash.
    pub confirmations: i64,
    /// The block's time.
    pub time: u32,
    /// The median of the last eleven times. Not covered by the hash.
    pub median_time: i64,
    /// The work of the chain up to the block. Not covered by the hash.
    pub chain_work: ChainWork,
    /// How many transactions the block has; 0 when the node has the header alone. Not covered by the hash.
    pub tx_count: u32,
    /// The header as it is serialized and hashed.
    pub bytes: [u8; HEADER_SIZE],
}

impl fmt::Debug for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Header").finish_non_exhaustive()
    }
}

impl Header {
    /// Whether the node says the block is on the active chain.
    pub fn is_active(&self) -> bool {
        self.confirmations >= 0
    }

    /// Whether the bytes hash to the hash, and name the parent as their parent.
    pub fn is_consistent(&self) -> bool {
        let no_parent = [0u8; 32];
        let parent = self.prev.as_ref().map_or(&no_parent, BlockHash::as_bytes);
        sha256d(&[&self.bytes]) == *self.hash.as_bytes()
            && self.bytes.get(4..36) == Some(&parent[..])
    }
}
