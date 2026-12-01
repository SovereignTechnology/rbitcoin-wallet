//! The launcher binary, installed also as `bitcoind` (`spec/07-launcher.md` LA-012): a thin `main` over
//! `rbw-launcher-core` with the product's hooks (`docs/m0-plan.md` decision D14). After the start sequence
//! it starts the node (managed mode, step S10) and the edge in front of it (step S14), and stops both.

use std::process::ExitCode;

use rbw_launcher_core::{ManagedChildren, ProductHooks, launcher_main};

fn main() -> ExitCode {
    launcher_main(&ProductHooks, &mut ManagedChildren::new())
}
