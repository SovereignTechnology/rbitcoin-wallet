//! `-help` and `-version` as text (step S9 of `docs/m0-plan.md`; `spec/07-launcher.md` LA-002).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rbw_args::ArgsManager;
use rbw_launcher_core::{
    Environment, Hooks, ProductHooks, Timestamp, default_data_dir, register_options, usage_text,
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
             This is experimental software, not part of Bitcoin Core or rbitcoin and not\n\
             endorsed by their developers: do not use it with real funds.\n\
             Distributed under the MIT software license or the Apache License 2.0, see the\n\
             accompanying files LICENSE-MIT and LICENSE-APACHE.\n"
        )
    );
    // The same first line under Core's name is the recorded one.
    let as_core = usage_text(&NamedAsCore, &parsed(&["-version"])).unwrap();
    assert_eq!(as_core.lines().next(), VERSION.lines().next());
    assert!(ours.lines().all(|line| line.len() <= 79));
}

/// Decision D15, LA-100: `${XDG_DATA_HOME:-$HOME/.local/share}/rbitcoin-wallet`, and nothing with neither.
#[test]
fn the_default_data_directory_is_never_cores() {
    use std::ffi::OsString;
    use std::path::Path;
    let environment =
        |home: Option<&str>, data_home: Option<&str>, runtime: Option<&str>| Environment {
            home: home.map(OsString::from),
            xdg_data_home: data_home.map(OsString::from),
            xdg_runtime_dir: runtime.map(OsString::from),
        };
    let dir = |home, data_home| default_data_dir(&environment(home, data_home, None));
    assert_eq!(
        dir(Some("/home/u"), None).as_deref(),
        Some(Path::new("/home/u/.local/share/rbitcoin-wallet"))
    );
    assert_eq!(
        dir(Some("/home/u"), Some("/data/u")).as_deref(),
        Some(Path::new("/data/u/rbitcoin-wallet"))
    );
    // XDG_DATA_HOME alone is enough.
    assert_eq!(
        dir(None, Some("/data/u")).as_deref(),
        Some(Path::new("/data/u/rbitcoin-wallet"))
    );
    // An empty or relative XDG_DATA_HOME is ignored, as the XDG base directory specification says.
    for ignored in ["", "relative/data", "./data"] {
        assert_eq!(
            dir(Some("/home/u"), Some(ignored)).as_deref(),
            Some(Path::new("/home/u/.local/share/rbitcoin-wallet")),
            "{ignored:?}"
        );
        assert_eq!(dir(None, Some(ignored)), None, "{ignored:?}");
    }
    assert_eq!(dir(Some(""), None), None);
    assert_eq!(dir(None, None), None);
    // XDG_RUNTIME_DIR is taken only as an absolute path (LA-063).
    let runtime = |value| environment(None, None, value);
    assert_eq!(
        runtime(Some("/run/user/1000")).runtime_dir(),
        Some(Path::new("/run/user/1000"))
    );
    assert_eq!(runtime(Some("run")).runtime_dir(), None);
    assert_eq!(runtime(Some("")).runtime_dir(), None);
    assert_eq!(runtime(None).runtime_dir(), None);
}
