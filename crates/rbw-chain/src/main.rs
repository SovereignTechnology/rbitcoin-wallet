//! The `rbw-chain` binary: the product's `main` over the library. Built in step S21 of `docs/m0-plan.md`.
//!
//! It is started by `rbw-launcher` with the control channel as its standard input and takes no argument,
//! environment variable or file (`spec/06-security.md` section 3.1).

use std::process::ExitCode;

fn main() -> ExitCode {
    rbw_chain::run(rbw_ipc::BUILD_IDENTITY)
}
