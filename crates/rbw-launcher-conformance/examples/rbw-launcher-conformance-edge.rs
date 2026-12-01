//! The conformance edge (`rbw-edge-conformance`'s `main`), built in this package so that its tests can
//! start it beside the conformance launcher: cargo builds a package's examples for its tests, and no other
//! package's binaries.

use std::process::ExitCode;

use rbw_edge_conformance::ConformanceHooks;
use rbw_edge_core::{BUILD_IDENTITY, run};

fn main() -> ExitCode {
    run(ConformanceHooks, BUILD_IDENTITY)
}
