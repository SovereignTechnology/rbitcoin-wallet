//! `rbw-util`: the process that answers the RPCs which need keys, addresses, descriptors or the chain and no wallet
//! (`docs/m0-plan.md` D1). Built in step S18; its link to `rbw-chain` in step S21.
//!
//! The launcher starts it and hands it one end of a socket pair; the other end is the edge's. A call comes over
//! it as the edge got it, with its parameters unread ([`rbw_worker`]), and this process does what Core's
//! `CRPCTable::execute` does from there: the arguments are put in order and checked
//! (`core:src/rpc/server.cpp:855-924`), the method runs, and its result or its error goes back.
//!
//! The process opens no file, listens on nothing, connects to nothing and runs no program; it reads its control
//! channel, its links to the edge, to `rbw-chain` and, with `-signer`, to the launcher, and the kernel's random numbers. It keeps nothing between two
//! calls but how far a scan is that runs. What it has to know of the chain it asks `rbw-chain` ([`rbw_chainlink`]); it has no way to the node.
//!
//! # Secrets
//!
//! A parameter can be a private key. It is held in the key types of `rbw-keys`, which are overwritten when they are
//! dropped, and before that in the bytes of the call and in a JSON tree, which are not (`spec/06-security.md`
//! SE-051). Nothing of a call is logged; a panic's report holds none of its message unless that is a constant of
//! the program.

mod activity;
mod mining;
mod output_script;
mod process;
mod psbt;
mod rawtransaction;
mod rpc;
mod scan;
mod scanblocks;
mod txoutproof;

pub use process::run;
pub use rpc::Util;
