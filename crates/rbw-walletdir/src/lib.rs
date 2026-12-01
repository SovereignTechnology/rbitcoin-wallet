//! What can be said about a wallet without opening it: its name, its directory, and whether there is a wallet file
//! (`spec/05-wallet-file-format.md` section 1). The launcher resolves names and lists the wallet directory with this
//! (`spec/07` LA-202) and links no SQLite; `rbw-walletdb` has it inside and gives it to its callers under the same names.
//!
//! * [`dir`]: names, the wallet directory, and what is in it.
//! * [`error`]: how a wallet file is refused.
//! * [`network`]: the chain a wallet file belongs to.
//! * [`log`]: log lines, which go to the caller.
//! * [`files`]: the list of the files this process has open through SQLite, and reading files that are not on it.
//! * [`path`]: paths as Core compares and prints them.

pub mod dir;
pub mod error;
pub mod files;
pub mod log;
pub mod network;
pub mod path;
#[cfg(test)]
mod testing;
