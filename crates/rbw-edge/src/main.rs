//! The edge binary: the product's `main` over `rbw-edge-core`. Built in step S11 of `docs/m0-plan.md`.
//!
//! It is started by `rbw-launcher` with the control channel as its standard input and takes no
//! argument, environment variable or file (`spec/06-security.md` section 3.1).

use std::process::ExitCode;

use rbw_edge_core::{BUILD_IDENTITY, ProductHooks, run};

fn main() -> ExitCode {
    run(ProductHooks, BUILD_IDENTITY)
}
