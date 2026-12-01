//! What can go wrong below the RPCs.

use std::fmt;

use rbw_rpc_util::SignerError;
use rbw_spkm::SpkmError;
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
    /// Core asserts here and stops, because what is in memory is not what is in the file. Our process has to stop too.
    Fatal(&'static str),
    /// A private key does not come into a wallet on this chain (`spec/10` M1).
    PrivateKeysRefused,
    /// The chain did not answer.
    Chain(ChainError),
    /// The wallet file could not be written where Core does not look.
    Database(String),
    /// An exception of Core's on the way to an external signer and back.
    Signer(SignerError),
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
            Self::Internal(text) | Self::Fatal(text) => write!(f, "Internal error: {text}"),
            Self::PrivateKeysRefused => f.write_str(SpkmError::PrivateKeysRefused.message()),
            Self::Chain(error) => error.fmt(f),
            Self::Signer(error) => f.write_str(&String::from_utf8_lossy(&error.what())),
        }
    }
}

impl fmt::Debug for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Exception(_) => "Exception(<redacted>)",
            Self::Internal(_) => "Internal",
            Self::Fatal(_) => "Fatal",
            Self::PrivateKeysRefused => "PrivateKeysRefused",
            Self::Chain(_) => "Chain",
            Self::Database(_) => "Database(<redacted>)",
            Self::Signer(_) => "Signer(<redacted>)",
        })
    }
}

impl std::error::Error for WalletError {}

impl From<ChainError> for WalletError {
    fn from(error: ChainError) -> Self {
        Self::Chain(error)
    }
}

impl From<SignerError> for WalletError {
    fn from(error: SignerError) -> Self {
        Self::Signer(error)
    }
}

impl From<SpkmError> for WalletError {
    /// A failure Core hands on as a text ([`SpkmError::Failed`]) is an exception to those who do not expect one.
    fn from(error: SpkmError) -> Self {
        match error {
            SpkmError::Failed(text) | SpkmError::Exception(text) => Self::Exception(text),
            SpkmError::Internal(text) => Self::Internal(text),
            SpkmError::PrivateKeysRefused => Self::PrivateKeysRefused,
        }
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
