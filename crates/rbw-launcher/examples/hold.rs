//! The launcher with a stand-in for its child processes, for this crate's spawn tests: where the product
//! starts the node (`Children`, the seam of step S9 in `docs/m0-plan.md`) this one waits, holding the
//! locks and the pid file, until a file named `rbw-hold-release` appears in the chain's data directory or
//! a signal asks for shutdown, or fails as a child would when a file named `rbw-hold-fail` appears. When a
//! file named `rbw-hold-complete` appears its start is complete, which `-daemonwait` waits for. It is
//! an example, not a binary of the package, so the product never carries it; it reads no input of its
//! own, and the launcher's standard input stays free for whatever a later step needs it for.

use std::process::ExitCode;
use std::time::{Duration, Instant};

use rbw_launcher_core::{Children, Level, ProductHooks, StartContext, launcher_main};

struct HoldUntilReleased;

impl Children for HoldUntilReleased {
    fn run(&mut self, context: &mut StartContext<'_>) -> Result<(), Vec<u8>> {
        context.log(Level::Info, b"Holding until rbw-hold-release appears");
        let release = context.datadir_net.join("rbw-hold-release");
        let fail = context.datadir_net.join("rbw-hold-fail");
        let complete = context.datadir_net.join("rbw-hold-complete");
        // A test that dies must not leave this process behind for good.
        let deadline = Instant::now() + Duration::from_secs(300);
        while Instant::now() < deadline {
            if release.exists() || context.signals.stop_requested() {
                return Ok(());
            }
            if fail.exists() {
                return Err(b"rbitcoin-node: stand-in failure".to_vec());
            }
            if complete.exists() {
                context.start_complete();
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Err(b"the hold was never released".to_vec())
    }
}

fn main() -> ExitCode {
    launcher_main(&ProductHooks, &mut HoldUntilReleased)
}
