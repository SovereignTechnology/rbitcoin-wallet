//! The product's `rbw-util`, built here so that this crate's spawn tests can start the real process: cargo builds a
//! tested package's examples, and no other package's binaries, before its tests run. It is the `main` of the
//! `rbw-util` binary (`crates/rbw-util/src/main.rs`) and nothing else, so it has the build identity of the
//! launcher it is tested with (`spec/07-launcher.md` LA-217). Never installed, never released.

use std::process::ExitCode;

fn main() -> ExitCode {
    rbw_util::run(rbw_ipc::BUILD_IDENTITY)
}
