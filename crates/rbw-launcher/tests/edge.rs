//! Spawn tests of the product with its RPC front: the real `rbw-launcher`, the real edge and the fake
//! `rbitcoin-node` of `rbw-testkit` (step S14 of `docs/m0-plan.md`). The cases are shared with the
//! conformance build's tests (`edge/cases.rs`); here they run against the product, which shows none of
//! the rows of `conformance/conformance-mode.toml` (`spec/07-launcher.md` LA-140).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

/// The build under test, the product, and what its rows of `conformance/conformance-mode.toml` are:
/// none.
mod build {
    /// The launcher.
    pub const LAUNCHER: &str = env!("CARGO_BIN_EXE_rbw-launcher");
    /// The example of this package that is the edge's `main`.
    pub const EDGE_EXAMPLE: &str = "rbw-launcher-edge";
    /// The example of this package that is `rbw-chain`'s `main`.
    pub const CHAIN_EXAMPLE: &str = "rbw-launcher-chain";
    /// The example of this package that is `rbw-util`'s `main`.
    pub const UTIL_EXAMPLE: &str = "rbw-launcher-util";
    /// The example of this package that stands in for `rbw-walletd`.
    pub const WALLET_EXAMPLE: &str = "rbw-launcher-wallet";
    /// The example of this package that notes the environment a child is started with, and becomes the child.
    pub const ENV_PROBE_EXAMPLE: &str = "rbw-launcher-env-probe";
    /// The edge's file name beside the launcher (LA-209).
    pub const EDGE_NAME: &str = "rbw-edge";
    /// The `debug.log` line naming the build: none.
    pub const BANNER: Option<&str> = None;
    /// The node's variables beside `PATH`: none (LA-062).
    pub const NODE_ENVIRONMENT: &[&str] = &[];
    /// The node's conf lines for the reported version and the log level: none (decision D7).
    pub const NODE_CONF_EXTRA: &[&str] = &[];
    /// Whether the node's own lines are copied into `debug.log`: never (decision D17).
    pub const COPIES_NODE_LOG: bool = false;
    /// The init error on mainnet: none.
    pub const MAINNET_REFUSED: Option<&str> = None;
    /// The client name with a profile file `Bitcoin Core` beside the launcher: the file is ignored.
    pub const PROFILE: Option<&str> = None;
    /// The init error with a profile file that names no profile: the file is ignored.
    pub const BAD_PROFILE: Option<&str> = None;
    /// The init error for the framework's `connect=0`, without `Error: `: refused (spec/07 decision D21).
    pub const CONNECT_0_REFUSED: Option<&str> = Some(
        "-connect=0 is not supported with rbitcoin-node: the node cannot be told to connect to nobody: it has no such switch and would still dial the peers of its peers file",
    );
    /// LA-041: `-blocksdir` is refused, the node keeping no block files (the conformance build takes it, CM-012).
    pub const BLOCKSDIR_REFUSED: Option<&str> = Some(
        "is not supported with rbitcoin-node: the node keeps no block files, so there is no blocks directory to move",
    );
}

#[path = "edge/cases.rs"]
mod cases;
