//! `-help` and `-version` as text (step S9 of `docs/m0-plan.md`; `spec/07-launcher.md` LA-002).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rbw_args::ArgsManager;
use rbw_launcher_core::{
    Hooks, ProductHooks, Timestamp, default_data_dir, register_options, usage_text,
};

const HELP_DEBUG: &str =
    include_str!("../../../conformance/data/core-32.1/texts/bitcoind-help-debug.txt");
const HELP: &str = include_str!("../../../conformance/data/core-32.1/texts/bitcoind-help.txt");
const VERSION: &str =
    include_str!("../../../conformance/data/core-32.1/texts/bitcoind-version.txt");

/// Hooks that name the client as the release binary does, as the conformance build may (decision D8).
struct NamedAsCore;

impl Hooks for NamedAsCore {
    fn client_name(&self) -> &'static str {
        "Bitcoin Core"
    }
    fn version(&self) -> &'static str {
        "v32.1.0"
    }
    fn core_version(&self) -> &'static str {
        "v32.1.0"
    }
    fn now(&self) -> Timestamp {
        Timestamp::default()
    }
}

fn parsed(argv: &[&str]) -> ArgsManager {
    let mut args = ArgsManager::new();
    register_options(&mut args).unwrap();
    let mut full = vec!["bitcoind"];
    full.extend_from_slice(argv);
    args.parse_parameters(&full).unwrap();
    args
}

/// With Core's name and version the help is the release binary's, byte for byte.
#[test]
fn the_help_is_cores_byte_for_byte_under_cores_name() {
    assert_eq!(usage_text(&NamedAsCore, &parsed(&["-help"])).unwrap(), HELP);
    assert_eq!(usage_text(&NamedAsCore, &parsed(&["-?"])).unwrap(), HELP);
    assert_eq!(
        usage_text(&NamedAsCore, &parsed(&["-help-debug"])).unwrap(),
        HELP_DEBUG
    );
}

/// The product's help differs from Core's in two lines and no other: line 1, `<CLIENT_NAME> daemon
/// version <version> bitcoind`, and line 3, `The <CLIENT_NAME> daemon (bitcoind) is ...`, which Core builds
/// from `CLIENT_NAME` and `FormatFullVersion()` (`core:src/bitcoind.cpp:141`, `:152`; decisions D1, D2).
#[test]
fn the_products_help_differs_in_the_two_lines_that_name_the_client() {
    let ours = usage_text(&ProductHooks, &parsed(&["-help"])).unwrap();
    let differing: Vec<(usize, &str, &str)> = ours
        .lines()
        .zip(HELP.lines())
        .enumerate()
        .filter(|(_, (ours, core))| ours != core)
        .map(|(index, (ours, core))| (index + 1, ours, core))
        .collect();
    let version = concat!("v", env!("CARGO_PKG_VERSION"));
    assert_eq!(
        differing,
        [
            (
                1,
                format!("rbitcoin-wallet daemon version {version} bitcoind").as_str(),
                "Bitcoin Core daemon version v32.1.0 bitcoind"
            ),
            (
                3,
                "The rbitcoin-wallet daemon (bitcoind) is a headless program that connects to the Bitcoin network to validate and relay transactions and blocks, as well as relaying addresses.",
                "The Bitcoin Core daemon (bitcoind) is a headless program that connects to the Bitcoin network to validate and relay transactions and blocks, as well as relaying addresses."
            ),
        ]
    );
    assert_eq!(ours.lines().count(), HELP.lines().count());
}

/// `-version`: Core's first line with our name and version, ending in `bitcoind`
/// (`core:test/functional/tool_bitcoin.py:108-110` reads the last word), then the Core release whose
/// interface is implemented and our licences, wrapped as Core wraps its licence text.
#[test]
fn the_version_text_has_cores_first_line_shape() {
    let ours = usage_text(&ProductHooks, &parsed(&["-version"])).unwrap();
    let version = concat!("v", env!("CARGO_PKG_VERSION"));
    assert_eq!(
        ours,
        format!(
            "rbitcoin-wallet daemon version {version} bitcoind\n\
             Implements the bitcoind interface of Bitcoin Core v32.1.0 in front of an\n\
             rbitcoin node.\n\
             \n\
             This is experimental software.\n\
             Distributed under the MIT software license or the Apache License 2.0, see the\n\
             accompanying files LICENSE-MIT and LICENSE-APACHE.\n"
        )
    );
    // The same first line under Core's name is the recorded one.
    let as_core = usage_text(&NamedAsCore, &parsed(&["-version"])).unwrap();
    assert_eq!(as_core.lines().next(), VERSION.lines().next());
    assert!(ours.lines().all(|line| line.len() <= 79));
}

/// Decision D15: `$HOME/.local/share/rbitcoin-wallet`, and nothing without a `HOME`.
#[test]
fn the_default_data_directory_is_never_cores() {
    use std::ffi::OsStr;
    use std::path::Path;
    assert_eq!(
        default_data_dir(Some(OsStr::new("/home/u"))).as_deref(),
        Some(Path::new("/home/u/.local/share/rbitcoin-wallet"))
    );
    assert_eq!(default_data_dir(Some(OsStr::new(""))), None);
    assert_eq!(default_data_dir(None), None);
}
