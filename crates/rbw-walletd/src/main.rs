//! The `rbw-walletd` binary: one wallet.
//!
//! It is started by `rbw-launcher` with the control channel as its standard input and takes no argument or environment
//! variable (`spec/06-security.md` section 3.1).

use std::process::ExitCode;

fn main() -> ExitCode {
    rbw_walletd::run(rbw_ipc::BUILD_IDENTITY)
}
