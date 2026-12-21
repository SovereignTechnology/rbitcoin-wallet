//! What a query can come to other than an answer.

use std::fmt;

use rbw_nodelink::LinkError;

/// Why a query gave no answer. `Display` and `Debug` show a kind and a method name: no hash, no txid, no
/// outpoint, no height, no text of the node (`spec/06` SE-001, SE-015).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainError {
    /// The call failed, or the node answered with an error this query does not expect.
    Link(LinkError),
    /// The node's result is not what the method returns.
    Malformed(&'static str),
    /// The result is not of the block or the transaction that was asked for: its bytes do not hash to the
    /// hash asked for (`spec/06` SE-042). For `getblockheader` this was what a reorg in the middle of the
    /// node's answer looked like up to 0.9.99.
    WrongHash(&'static str),
    /// The node knows no such block.
    BlockUnknown,
    /// The node has pruned the block. `pruned` and `pruneheight` are to be read again
    /// ([`crate::Chain::info`], `spec/04` CS-003).
    BlockPruned,
    /// The node knows the block's header and cannot give the block: it was never downloaded, or it is off
    /// the active chain and pruned.
    BlockUnavailable,
    /// The node is of another network than the expected one (`spec/04` CS-002).
    WrongNetwork,
    /// The chain changed under every attempt to walk it.
    Unsettled,
}

impl ChainError {
    /// The link's error, when that is what it is.
    pub fn link(&self) -> Option<&LinkError> {
        match self {
            Self::Link(error) => Some(error),
            _ => None,
        }
    }

    /// Whether the node does not serve: see [`LinkError::is_not_serving`].
    pub fn is_not_serving(&self) -> bool {
        self.link().is_some_and(LinkError::is_not_serving)
    }
}

impl From<LinkError> for ChainError {
    fn from(error: LinkError) -> Self {
        Self::Link(error)
    }
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Link(error) => error.fmt(f),
            Self::Malformed(method) => write!(f, "the node's result of {method} is malformed"),
            Self::WrongHash(method) => {
                write!(
                    f,
                    "the node's result of {method} is not of what was asked for"
                )
            }
            Self::BlockUnknown => f.write_str("the node does not know the block"),
            Self::BlockPruned => f.write_str("the node has pruned the block"),
            Self::BlockUnavailable => f.write_str("the node does not have the block"),
            Self::WrongNetwork => f.write_str("the node is of another network"),
            Self::Unsettled => f.write_str("the chain changed while it was being walked"),
        }
    }
}

impl std::error::Error for ChainError {}
