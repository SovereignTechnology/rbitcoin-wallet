//! The stand-in for `rbw-walletd` of rbw-launcher's spawn tests (`crates/rbw-launcher/examples/rbw-launcher-wallet.rs`), built
//! here so that this crate's spawn tests can start it. Never installed, never released.

use std::process::ExitCode;

#[path = "../../rbw-launcher/examples/rbw-launcher-wallet.rs"]
mod played;

fn main() -> ExitCode {
    played::main()
}
