//! The launcher binary, installed also as `bitcoind` (`spec/07-launcher.md` LA-012): a thin `main` over
//! `rbw-launcher-core` with the product's hooks (`docs/m0-plan.md` decision D14). After the start sequence
//! it starts the node and watches it (managed mode, step S10); the RPC front is step S14.

use std::process::ExitCode;

use rbw_launcher_core::{ManagedNode, ProductHooks, launcher_main};

fn main() -> ExitCode {
    launcher_main(&ProductHooks, &mut ManagedNode::new())
}
