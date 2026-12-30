//! What a question can come to other than its answer.

use std::fmt;

use crate::wire::Reader;

/// Why a question has no answer. `Display` and `Debug` show no hash, no txid, no outpoint, no height and no text of
/// the node (`spec/06` SE-001, SE-015).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryError {
    /// The node does not serve, or the one on the link is of another network (`spec/04` section 8).
    NotServing,
    /// The node's work queue stayed full until the deadline (`spec/04` CS-064).
    Overloaded,
    /// There was no answer by the time it was wanted (`spec/04` CS-064).
    Late,
    /// The process is being stopped, or who asked was told to stop.
    Interrupted,
    /// The node knows no such block.
    BlockUnknown,
    /// The node has pruned the block.
    BlockPruned,
    /// The node knows the block's header and cannot give the block.
    BlockUnavailable,
    /// Anything else, in words.
    Failed(String),
}

impl QueryError {
    /// `rbw-chain` is gone, or what it sent is no answer.
    pub(crate) fn gone() -> Self {
        Self::Failed("rbw-chain has stopped".to_owned())
    }

    pub(crate) fn malformed() -> Self {
        Self::Failed("rbw-chain sent something that is no answer".to_owned())
    }

    /// The bytes of the error in an answer.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::NotServing => vec![1],
            Self::Overloaded => vec![2],
            Self::Interrupted => vec![3],
            Self::BlockUnknown => vec![4],
            Self::BlockPruned => vec![5],
            Self::BlockUnavailable => vec![6],
            Self::Failed(text) => [b"\x07", text.as_bytes()].concat(),
            Self::Late => vec![8],
        }
    }

    /// The error of this number, with what follows it.
    pub(crate) fn read(number: u8, mut rest: Reader<'_>) -> Option<Self> {
        let error = match number {
            1 => Self::NotServing,
            2 => Self::Overloaded,
            3 => Self::Interrupted,
            4 => Self::BlockUnknown,
            5 => Self::BlockPruned,
            6 => Self::BlockUnavailable,
            7 => Self::Failed(std::str::from_utf8(rest.rest()).ok()?.to_owned()),
            8 => Self::Late,
            _ => return None,
        };
        rest.end(error)
    }
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotServing => "the node is not serving",
            Self::Overloaded => "the node is overloaded",
            Self::Late => "the node did not answer in time",
            Self::Interrupted => "interrupted",
            Self::BlockUnknown => "the node does not know the block",
            Self::BlockPruned => "the node has pruned the block",
            Self::BlockUnavailable => "the node does not have the block",
            Self::Failed(text) => text,
        })
    }
}

impl std::error::Error for QueryError {}
