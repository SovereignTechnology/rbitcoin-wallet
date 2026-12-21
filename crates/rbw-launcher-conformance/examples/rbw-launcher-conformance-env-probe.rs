//! The wrapper that notes the environment of a child in rbw-launcher's spawn tests
//! (`crates/rbw-launcher/examples/rbw-launcher-env-probe.rs`), built here so that this crate's spawn tests can start
//! it. Never installed, never released.

use std::process::ExitCode;

#[path = "../../rbw-launcher/examples/rbw-launcher-env-probe.rs"]
mod probe;

fn main() -> ExitCode {
    probe::main()
}
