//! The fake `rbitcoin-node`, built as an example the way any other crate has it built for its own
//! tests (see "Finding the binary from another crate's tests" in the `rbw-testkit` documentation).
//! This crate's tests use it to prove that route.

fn main() -> std::process::ExitCode {
    rbw_testkit::fake_node_main()
}
