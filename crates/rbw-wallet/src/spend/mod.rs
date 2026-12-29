//! Transactions that the wallet makes (`core:src/wallet/spend.h`, `core:src/wallet/spend.cpp`).
//!
//! Everything here is called with the wallet's lock held. The random numbers of one transaction come from one
//! [`rbw_coinselect::FastRandomContext`], seeded from [`crate::chain::Host::random`], in Core's order of use: the change
//! target, the coins' order, the algorithms, the place of the change, the lock time. Two things have a source of their own, as
//! in Core: the order of the inputs, and the order of the recipients of `sendtoaddress` and `sendmany`.

mod coins;
mod create;
mod select;
mod size;

use std::fmt;

use rbw_coinselect::{FastRandomContext, SelectionError, Violation};
use rbw_spkm::SpkmError;
use rbw_walletdb::sqlite::BatchError;

pub use coins::{
    CoinFilterParams, CoinsResult, available_coins, fetch_selected_inputs,
    find_non_change_parent_output, list_coins,
};
pub(crate) use coins::{combined_bump_fee, outpoint_text};
pub use create::{
    CreatedTransaction, Recipient, create_transaction, discourage_fee_sniping, fund_transaction,
    output_is_dust, recipient_size,
};
pub(crate) use create::{MAX_FEE_EXCEEDED, NO_FEE_ESTIMATE, fee_rate_too_low, output_value};
pub use select::{
    SelectionFilter, attempt_selection, automatic_coin_selection, choose_selection_result,
    group_outputs, select_coins,
};
pub use size::{
    TxSize, maximum_signed_input_size, maximum_signed_input_size_with, maximum_signed_tx_size,
    maximum_signed_tx_size_with,
};

use crate::chain::{ChainError, Host};
use crate::error::WalletError;

/// Why there is no transaction.
#[derive(Clone, PartialEq, Eq)]
pub enum SpendError {
    /// `util::Error`, with Core's text. An empty one is an error without a reason.
    Refused(String),
    /// Something below.
    Wallet(WalletError),
}

impl SpendError {
    /// `util::Error()`.
    pub fn nothing() -> Self {
        Self::Refused(String::new())
    }
}

impl fmt::Debug for SpendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Refused(_) => "Refused(<redacted>)",
            Self::Wallet(_) => "Wallet(<redacted>)",
        })
    }
}

impl fmt::Display for SpendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(text) => f.write_str(text),
            Self::Wallet(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for SpendError {}

impl From<&str> for SpendError {
    fn from(text: &str) -> Self {
        Self::Refused(text.to_owned())
    }
}

impl From<String> for SpendError {
    fn from(text: String) -> Self {
        Self::Refused(text)
    }
}

impl From<WalletError> for SpendError {
    fn from(error: WalletError) -> Self {
        Self::Wallet(error)
    }
}

impl From<ChainError> for SpendError {
    fn from(error: ChainError) -> Self {
        Self::Wallet(error.into())
    }
}

impl From<SpkmError> for SpendError {
    /// A failure that Core hands on as a text is a refusal.
    fn from(error: SpkmError) -> Self {
        match error {
            SpkmError::Failed(text) => Self::Refused(text),
            error => Self::Wallet(error.into()),
        }
    }
}

impl From<BatchError> for SpendError {
    fn from(error: BatchError) -> Self {
        Self::Wallet(error.into())
    }
}

impl From<Violation> for SpendError {
    /// Core ends its process for it, but for the one it throws (`core:src/wallet/coinselection.h:357`).
    fn from(violation: Violation) -> Self {
        Self::Wallet(match violation {
            Violation::SharedInputs => WalletError::Exception(violation.text().to_owned()),
            violation => WalletError::internal(violation.text()),
        })
    }
}

impl From<SelectionError> for SpendError {
    fn from(error: SelectionError) -> Self {
        match error {
            SelectionError::Violation(violation) => violation.into(),
            error => Self::Refused(error.text().to_owned()),
        }
    }
}

/// `FastRandomContext()`: a new one, with a seed of the host's.
pub fn random_context(host: &dyn Host) -> FastRandomContext {
    let mut seed = [0u8; 32];
    host.random(&mut seed);
    FastRandomContext::new(&seed)
}

/// `STR_INTERNAL_BUG` (`core:src/util/check.cpp:17-23`), which names the place in Core's source. Ours says that it is one.
pub(crate) fn internal_bug(text: &'static str) -> SpendError {
    SpendError::Wallet(WalletError::internal(text))
}
