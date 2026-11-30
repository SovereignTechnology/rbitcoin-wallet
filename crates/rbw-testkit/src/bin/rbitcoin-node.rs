//! The fake `rbitcoin-node`: a stand-in for the real node in tests that start a launcher. All of it
//! is `rbw_testkit::fake_node_main`; see the documentation of the `rbw-testkit` crate.

fn main() -> std::process::ExitCode {
    rbw_testkit::fake_node_main()
}
