//! What can go wrong below the RPCs.

use std::fmt;

use rbw_walletdb::error::DatabaseError;
use rbw_walletdb::sqlite::BatchError;

use crate::chain::ChainError;

/// An error of the wallet that is no answer of a function of Core's.
#[derive(Clone, PartialEq, Eq)]
pub enum WalletError {
    /// A `std::exception` of Core's: the text is its `what()`, which a caller of the RPC sees with code -1
    /// (`core:src/rpc/server.cpp`, `ExecuteCommand`).
    Exception(String),
    /// Core asserts here, and its process ends. Ours answers with this text, code -1.
    Internal(&'static str),
    /// The chain did not answer.
    Chain(ChainError),
    /// The wallet file could not be written where Core does not look.
    Database(String),
}

impl WalletError {
    /// Core asserts here.
    pub fn internal(text: &'static str) -> Self {
        Self::Internal(text)
    }
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exception(text) | Self::Database(text) => f.write_str(text),
            Self::Internal(text) => write!(f, "Internal error: {text}"),
            Self::Chain(error) => error.fmt(f),
        }
    }
}

impl fmt::Debug for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Exception(_) => "Exception(<redacted>)",
            Self::Internal(_) => "Internal",
            Self::Chain(_) => "Chain",
            Self::Database(_) => "Database(<redacted>)",
        })
    }
}

impl std::error::Error for WalletError {}

impl From<ChainError> for WalletError {
    fn from(error: ChainError) -> Self {
        Self::Chain(error)
    }
}

impl From<BatchError> for WalletError {
    fn from(error: BatchError) -> Self {
        Self::Database(error.to_string())
    }
}

impl From<DatabaseError> for WalletError {
    fn from(error: DatabaseError) -> Self {
        Self::Database(error.text)
    }
}
