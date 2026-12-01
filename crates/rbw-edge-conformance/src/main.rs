//! The edge's conformance build: the edge's `main` with the conformance hooks
//! ([`rbw_edge_conformance::ConformanceHooks`]; `docs/m0-plan.md` decision D14). Started by
//! `rbw-launcher-conformance` exactly as `rbw-edge` is started by `rbw-launcher`: with the control channel
//! as its standard input, no argument, no environment of its own (`spec/07-launcher.md` LA-209).

use std::process::ExitCode;

use rbw_edge_conformance::ConformanceHooks;
use rbw_edge_core::{BUILD_IDENTITY, run};

fn main() -> ExitCode {
    run(ConformanceHooks, BUILD_IDENTITY)
}
