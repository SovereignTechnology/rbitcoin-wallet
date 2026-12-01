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
pub use crate::process::{Engine, Launcher, Setup, run};
