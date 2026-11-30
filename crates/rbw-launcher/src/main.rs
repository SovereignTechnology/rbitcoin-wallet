//! The launcher binary, installed also as `bitcoind` (`spec/07-launcher.md` LA-012): a thin `main` over
//! `rbw-launcher-core` with the product's hooks (`docs/m0-plan.md` decision D14). In this step nothing is
//! started after the start sequence: the node and the RPC front are steps S10 and S14.

use std::process::ExitCode;

use rbw_launcher_core::{NoChildren, ProductHooks, launcher_main};

fn main() -> ExitCode {
    launcher_main(&ProductHooks, &mut NoChildren)
}
