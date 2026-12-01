//! Bitcoin Core's wallet, ported: `CWallet` without spending, and its RPCs.
//!
//! There are no threads, sockets or processes here. `rbw-walletd` has those; it answers [`chain::Chain`] and [`chain::Host`].

pub mod chain;
pub mod error;
pub mod transaction;
