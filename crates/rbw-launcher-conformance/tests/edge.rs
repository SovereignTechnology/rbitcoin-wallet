//! The spawn tests of the launcher with its RPC front (`crates/rbw-launcher/tests/edge/cases.rs`), run
//! against the conformance build: the real `rbw-launcher-conformance`, its edge
//! `rbw-edge-conformance` and the fake `rbitcoin-node` of `rbw-testkit` (step S14 of `docs/m0-plan.md`;
//! `spec/07-launcher.md` section 8). Every case the product passes, this build passes too; where a row
//! of `conformance/conformance-mode.toml` changes what a start shows, the constants below say what it
//! must show. They are written out here, not taken from the binary's source, so that a change to a row
//! is a change to this file as well.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

/// The build under test, the conformance build, and the effects of its rows of
/// `conformance/conformance-mode.toml`.
mod build {
    /// The launcher.
    pub const LAUNCHER: &str = env!("CARGO_BIN_EXE_rbw-launcher-conformance");
    /// The example of this package that is the conformance edge's `main`.
    pub const EDGE_EXAMPLE: &str = "rbw-launcher-conformance-edge";
    /// The example of this package that is `rbw-chain`'s `main`; the conformance build has no other.
    pub const CHAIN_EXAMPLE: &str = "rbw-launcher-conformance-chain";
    /// The example of this package that is `rbw-util`'s `main`; the conformance build has no other.
    pub const UTIL_EXAMPLE: &str = "rbw-launcher-conformance-util";
    /// The example of this package that stands in for `rbw-walletd`.
    pub const WALLET_EXAMPLE: &str = "rbw-launcher-conformance-wallet";
    /// The example of this package that notes the environment a child is started with, and becomes the child.
    pub const ENV_PROBE_EXAMPLE: &str = "rbw-launcher-conformance-env-probe";
    /// CM-002: the edge's file name beside the launcher (LA-209, decision D14).
    pub const EDGE_NAME: &str = "rbw-edge-conformance";
    /// CM-006: the `debug.log` line naming the build.
    pub const BANNER: Option<&str> = Some(
        "Conformance mode: this is rbw-launcher-conformance, which differs from the product as conformance/conformance-mode.toml lists",
    );
    /// CM-003: the node's variables beside `PATH` (`spec/04-chain-sync.md` CS-065).
    pub const NODE_ENVIRONMENT: &[&str] =
        &["RBITCOIN_RPC_PACKAGE_DIALECT", "RBITCOIN_RPC_WAIT_TIP_IDLE"];
    /// CM-004 and CM-024: the node's conf lines for the reported version (decision D7) and its log level.
    pub const NODE_CONF_EXTRA: &[&str] = &["log_level=trace", "rpc_client_version=320100"];
    /// CM-020: the node's own lines are copied into `debug.log`.
    pub const COPIES_NODE_LOG: bool = true;
    /// CM-005: the init error on mainnet (LA-143).
    pub const MAINNET_REFUSED: Option<&str> = Some(
        "This is the conformance build of the launcher, made for Bitcoin Core's functional tests: it does not run on mainnet",
    );
    /// CM-001: the client name with a profile file `Bitcoin Core` beside the launcher (decision D8).
    pub const PROFILE: Option<&str> = Some("Bitcoin Core");
    /// CM-001: the init error with a profile file that names no profile.
    pub const BAD_PROFILE: Option<&str> = Some(
        "The file rbw-conformance-client-name beside the launcher must hold one line, Bitcoin Core or rbitcoin-wallet",
    );
    /// CM-010: the framework's `connect=0` is accepted.
    pub const CONNECT_0_REFUSED: Option<&str> = None;
    /// CM-012: `-blocksdir` is taken as far as Core's existence check and the lock of the blocks directory.
    pub const BLOCKSDIR_REFUSED: Option<&str> = None;
}

#[path = "../../rbw-launcher/tests/edge/cases.rs"]
mod cases;
