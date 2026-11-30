//! The launcher's start sequence with no child process, as the product was before step S10 of
//! `docs/m0-plan.md`: it runs everything up to the seam, logs one line and shuts down. The tests of the
//! start sequence in `tests/spawn.rs` run it, since the product itself now goes on to start a node; it is
//! the product's own code up to that point (`launcher_main` with `ProductHooks`). An example, not a binary
//! of the package, so the product never carries it.

use std::process::ExitCode;

use rbw_launcher_core::{NoChildren, ProductHooks, launcher_main};

fn main() -> ExitCode {
    launcher_main(&ProductHooks, &mut NoChildren)
}
