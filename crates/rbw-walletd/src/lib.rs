//! The wallet process (`docs/m1-plan.md` section 1, `spec/06` section 3.1): `rbw-wallet`, the engine, in the process
//! whose life `rbw-walletproc` has. What is here is what the engine asks of the chain and of its process, and the thread that
//! follows the chain.

mod convert;
mod engine;
pub mod follow;
pub mod host;
pub mod node;

use std::process::ExitCode;

#[cfg(test)]
mod played;

pub use engine::Engine;
pub use follow::{FollowError, Follower, Listener};
pub use node::Node;

/// The name this process's own log lines carry.
const PROGRAM: &str = "rbw-walletd";

/// Runs the process with standard input as its control channel, and gives its exit status. `build` is this build's
/// identity for the `hello` exchange.
pub fn run(build: &str) -> ExitCode {
    rbw_walletproc::run(build, engine::make)
}
