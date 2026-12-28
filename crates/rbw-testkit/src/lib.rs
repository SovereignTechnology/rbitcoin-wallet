//! Test support for the other crates: a fake `rbitcoin-node` with fault modes. Built in step S8 of
//! `docs/m0-plan.md`. Never a dependency of a product binary: only ever a `[dev-dependencies]` entry.
//!
//! * [`FakeNode`]: the node's JSON-RPC endpoint in the test's own process, on a unix socket or on TCP
//!   with a Bearer token or a cookie. Scripted per method ([`Answer`], or a closure), recording every request
//!   ([`RecordedRequest`]), with faults for one method or for the next N requests ([`Fault`]).
//! * [`FakeHealth`]: the node's health listener, `/healthz`, `/readyz` and `/progress`, with answers
//!   the test sets, publishing its address in `run/health.addr` as the node does.
//! * [`TempDir`]: a directory of the test's own, with a short-path variant for unix sockets.
//! * [`free_port`]: a TCP port that no other test gets.
//! * The binary `rbitcoin-node`: the fake as a process, for tests that start a launcher. It is
//!   [`fake_node_main`] and nothing else; [`NodeScript`] is how a test tells it what to do.
//!
//! Everything here is plain threads and blocking I/O on the standard library, with `rbw-http` reading
//! the requests. Stopping a fake (or dropping it) joins its threads and removes its socket file.
//!
//! # What the fakes reproduce
//!
//! The real node is not Bitcoin Core, and the edge's reply reader has to be tested against what the
//! node writes. `FakeNode` follows `rbitcoin:crates/rbitcoin-rpc/src/server.rs` at the commit the
//! spec is pinned to (`9de2ab150`), and for the bytes on the wire the HTTP library of that commit's
//! `Cargo.lock`, hyper 1.12.0 under axum 0.8.9 ([`ReplyStyle::Node`]):
//!
//! * the envelope: a version 2 reply is `{"jsonrpc":"2.0","result":R,"id":I}` or
//!   `{"jsonrpc":"2.0","error":E,"id":I}`, a version 1 reply `{"result":R,"error":E,"id":I}` with the
//!   `id` member only if the request had one; the body ends with a newline;
//! * the HTTP status: 200 for version 2, and for a version 1 error 400 for `-32600`, 404 for
//!   `-32601`, else 500; 204 with no body when every call was a notification; 500 with a version 1
//!   `-32700 Parse error` for a body that is not JSON; batches as an array, 200;
//! * the node's own errors: `-32601 Method not found`, `-32600 Missing method`, `-32602 params must
//!   be array or object`, `-32600 JSON-RPC version not supported`, `-32600 Invalid Request object`;
//! * 503 `Work queue depth exceeded\n` as `text/plain`, connection kept; 401 `Unauthorized\n` with
//!   `www-authenticate: Bearer realm="jsonrpc"` and `connection: close`, connection closed; 404 off
//!   `/`; 405 with `allow: POST` for another method;
//! * the token rule on TCP and none on the unix socket; with [`FakeNode::set_cookie`] the cookie as HTTP
//!   Basic beside it, and the 401's challenge then `Basic`.
//!
//! What they do not reproduce: the node re-serializes `id` and writes results with sorted keys, where
//! the fake copies `id` from the request and sends a canned result as given; the node reads JSON with
//! `serde_json`, the fake with `rbw-json`; the node's limits (32 MiB body, 16 queue slots, 256
//! connections, 30 s deadlines) are not enforced, only their answers can be injected; no `/rest/`;
//! `Expect: 100-continue` is not answered.
//!
//! # Finding the binary from another crate's tests
//!
//! Cargo tells a test where a binary is (`CARGO_BIN_EXE_<name>`) only for binaries of the test's own
//! package, and builds another package's binaries for nobody. What cargo does build for every
//! package it tests, before any test runs, is that package's examples, and an example may use
//! `[dev-dependencies]`. So a crate whose tests need the fake node as a process adds:
//!
//! ```toml
//! [dev-dependencies]
//! rbw-testkit.workspace = true
//! ```
//!
//! and the file `examples/<package>-fake-node.rs`, with the package's own name in it so that two
//! crates' examples do not collide in the shared `target/<profile>/examples`:
//!
//! ```text
//! //! The fake `rbitcoin-node`, built here so that this crate's tests can start it.
//! fn main() -> std::process::ExitCode {
//!     rbw_testkit::fake_node_main()
//! }
//! ```
//!
//! Its tests then call [`fake_node_binary!`], which finds that example beside the running test
//! (`target/<profile>/deps/<test>` to `target/<profile>/examples/<package>-fake-node`), and
//! [`install_fake_node`] to have it under the name `rbitcoin-node` in a directory of their own. This
//! works under `cargo test --workspace` and under `cargo test -p <crate>` in a fresh checkout, with
//! no network, no build script and no cargo inside cargo. Two limits: `cargo test -p <crate> --test
//! <name>` builds no examples, so add `--example <package>-fake-node` to it (the error of
//! [`locate_fake_node`] says so); and the example is as stale as the last build that included it.
//!
//! This crate's own tests get the binary from `CARGO_BIN_EXE_rbitcoin-node`, through the same macro,
//! and prove the example route with an example of their own.
//!
//! # What a launcher test can and cannot see with the binary
//!
//! The fake creates what the node creates in its datadir (`store/`, `mempool/`, `.lock` under a BSD
//! `flock`, the `network` marker, `rpc.token`, `rpc.sock`, `run/health.addr`, `run/rpc.addr`), refuses
//! what the node refuses with the node's texts and exit statuses (an unknown conf key, a held lock,
//! another network's datadir), and writes `fake-node.started` with its arguments and the names of its
//! environment variables. It stops on its `stop` RPC, when the file `fake-node.stop` appears in its
//! datadir, and on each of the five signals the node takes as a request to stop (SIGTERM, SIGINT,
//! SIGHUP, SIGUSR1, SIGUSR2; `rbitcoin:crates/rbitcoin-node/src/run.rs:182-241`). Every one of these
//! honours the script's exit delay and exit status, with the listeners up until the end, and is noted
//! in `fake-node.stopped`: why it stopped (for a signal, which one) and, after the delay, the exit
//! status. So a test can see that the launcher sent SIGTERM and no other signal, that it waited while
//! the node took its time, and what it made of the node's exit status. A fake that is killed outright
//! (SIGKILL) notes nothing. `signal-hook` registers the handlers: this crate is test support and is
//! never linked into a product binary (`deps/*.allow` is the proof).

mod fake_node;
mod health;
mod locate;
mod net;
mod node_main;
mod port;
mod reply;
mod script;
mod tempdir;

pub use fake_node::{Answer, Call, FakeNode, Fault, RecordedRequest, publish_listener_addr};
pub use health::FakeHealth;
pub use locate::{fake_node_example_name, install_fake_node, locate_fake_node};
pub use node_main::{
    FAKE_NODE_DEFAULT_VERSION, PINNED_NODE_VERSION, STARTED_FILE_NAME, STOP_FILE_NAME,
    STOPPED_FILE_NAME, fake_node_main,
};
pub use port::free_port;
pub use reply::ReplyStyle;
pub use script::NodeScript;
pub use tempdir::TempDir;
