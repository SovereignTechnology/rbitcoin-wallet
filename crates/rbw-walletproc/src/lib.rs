//! The life of a wallet process (`docs/m1-plan.md` section 1; `spec/07-launcher.md` LA-201 to LA-207): hello,
//! configuration, the links to the edge, to `rbw-chain` and, with `-signer`, to the launcher, and the calls until the wallet is closed or the launcher
//! says so. What a wallet is, is the [`Engine`]'s: `rbw-walletd` puts the engine in; tests of the launcher put a
//! stand-in.
//!
//! # What is said, and when
//!
//! [`Launcher::opened`] when the wallet is open, and [`Launcher::closed`] when nothing of it is open any more. Both wait for
//! the launcher to have brought `settings.json` up to date. The engine says them where Core changes the setting: after
//! that nothing may be open that a next process needs. A call that fails while no wallet is open ends the process, and
//! its `closed` is said here if the engine has not: before the answer goes out, so that the client's next call finds the
//! name free (section 1.2 of the plan).
//!
//! # The end
//!
//! * `shutdown`, or the end of the control channel: the calls that run are finished, [`Engine::stop`] closes the wallet,
//!   the exit status is 0.
//! * The link to the edge ends and no wallet is open: the exit status is 0.
//! * The link to the edge ends and the wallet is open: the edge stops, and the launcher says `shutdown` next.
//!
//! # Threads
//!
//! The main thread reads the control channel. `rbw-walletd-calls` serves the link to the edge, with as many threads for
//! calls as the configuration says. `rbw-walletd-open` opens a wallet of the startup. The threads of the engine are the
//! engine's.

mod log;
mod process;

pub use crate::log::{Level, log_line, log_line_bytes};
pub use crate::process::{Engine, Launcher, Setup, path_rules, run};

use std::path::{Path, PathBuf};

/// The per-wallet directories under the network data directory, derived from the wallet file's canonical path
/// (spec/05 WF-170, WF-172; spec/06 section 7): `rbw-wallet-copies/<hash>` for the copies of the wallet made before it
/// is opened, and `rbw-wallet-state/<hash>` for its sidecars. `<hash>` is the SHA-256 of the canonical path of
/// `wallet.dat`, which is what `rbw-walletdb` uses for the sidecar's home, so the two rules cover exactly the bytes the
/// wallet writes. `wallet_file` is `<folder>/wallet.dat` under the wallet's folder.
pub fn wallet_area(net_datadir: &Path, wallet_file: &Path) -> (PathBuf, PathBuf) {
    // The folder, canonicalized, then the file: the rails hash the same path, and the file need not exist yet.
    let parent = wallet_file
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    let real = std::fs::canonicalize(&parent)
        .map(|dir| dir.join("wallet.dat"))
        .unwrap_or_else(|_| {
            std::path::absolute(wallet_file).unwrap_or_else(|_| wallet_file.to_path_buf())
        });
    let mut name = String::with_capacity(64);
    use std::fmt::Write;
    for byte in rbw_keys::hash::sha256(real.as_os_str().as_encoded_bytes()) {
        let _ = write!(name, "{byte:02x}");
    }
    (
        net_datadir.join("rbw-wallet-copies").join(&name),
        net_datadir.join("rbw-wallet-state").join(&name),
    )
}
