//! Bitcoin Core's wallet, ported: `CWallet` without spending, and its RPCs.
//!
//! There are no threads, sockets or processes here. `rbw-walletd` has those; it answers [`chain::Chain`] and [`chain::Host`].

pub mod chain;
pub mod error;
pub mod process;
pub mod receive;
pub mod rpc;
pub mod transaction;
pub mod wallet;

#[cfg(test)]
mod played;
#[cfg(test)]
mod tests;

pub use error::WalletError;
pub use process::{Launcher, Process, ProcessConfig};
pub use wallet::Wallet;
