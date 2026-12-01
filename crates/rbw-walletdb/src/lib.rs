//! Bitcoin Core 32.1's wallet file, read and written natively: `spec/05-wallet-file-format.md`.
//!
//! * [`sqlite`]: the container, one SQLite connection on one `wallet.dat` ([`sqlite::Database`], [`sqlite::Batch`]).
//! * [`records`], [`flags`], [`wallet_tx`]: every record type as typed keys and values.
//! * [`wallet_batch`]: Core's `WalletBatch`, which writes them.
//! * [`load`]: Core's `LoadWallet`, and the writes Core makes after it.
//! * [`rails`]: how a wallet is opened and closed: the sidecar, the journal rule, the copy and its audit.
//! * [`dir`]: the names of wallets, and the walk over a wallet directory.
//! * [`dump`]: the file format of `bitcoin-wallet dump` and `createfromdump`.
//!
//! The library has no threads, no log and no descriptors. What parses descriptors is the caller's
//! ([`load::DescriptorCheck`]). No encryption is done here: the layouts of encrypted records are.
//!
//! The SQLite inside is built with the flags of `tools/sqlite-flags.sh`; without them nothing is opened
//! ([`sqlite::check_build`]). Nothing here may open a `wallet.dat` through `std` while a connection has it (WF-177): see
//! the module `files`.

mod codec;
pub mod dir;
pub mod dump;
pub mod error;
mod files;
pub mod flags;
pub mod load;
pub mod log;
pub mod network;
mod path;
pub mod rails;
pub mod records;
pub mod sqlite;
#[cfg(test)]
mod testing;
pub mod wallet_batch;
pub mod wallet_tx;

pub use codec::DecodeError;
