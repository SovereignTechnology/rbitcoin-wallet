//! The wallet process (`docs/m1-plan.md` section 1, `spec/06` section 3.1): `rbw-wallet`, the engine, in the process
//! whose life `rbw-walletproc` has. What is here is what the engine asks of the chain and of its process, and the thread that
//! follows the chain.

mod convert;
pub mod follow;
pub mod node;

#[cfg(test)]
mod played;

pub use follow::{FollowError, Follower, Listener};
pub use node::Node;
