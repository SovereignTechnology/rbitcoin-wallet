//! The product's edge, built here so that this crate's spawn tests can start the real edge: cargo builds a
//! tested package's examples, and no other package's binaries, before its tests run. It is the `main` of the
//! `rbw-edge` binary (`crates/rbw-edge/src/main.rs`) and nothing else, so it has the build identity of the
//! launcher it is tested with (`spec/07-launcher.md` LA-217). Never installed, never released.

use std::process::ExitCode;

use rbw_edge_core::{BUILD_IDENTITY, ProductHooks, run};

fn main() -> ExitCode {
    run(ProductHooks, BUILD_IDENTITY)
}
