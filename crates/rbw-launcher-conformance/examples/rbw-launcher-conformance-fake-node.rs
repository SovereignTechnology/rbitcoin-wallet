//! The fake `rbitcoin-node`, built here so that this crate's tests can start it beside the launcher (see
//! "Finding the binary from another crate's tests" in the `rbw-testkit` documentation).

fn main() -> std::process::ExitCode {
    rbw_testkit::fake_node_main()
}
