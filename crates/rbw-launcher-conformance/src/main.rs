//! The launcher's conformance build: the binary Bitcoin Core's functional tests start as `bitcoind`
//! (`spec/07-launcher.md` section 8; `docs/m0-plan.md` decision D14). It is the product's launcher with
//! other [`Hooks`]: everything it does differently is a row of `conformance/conformance-mode.toml`
//! (`spec/09-conformance.md` CF-023, LA-141), and none of it is in the release binary `rbw-launcher`
//! (LA-140), which `tools/check-conformance-separation.py` and `tools/check-deps.sh` prove on every gate.
//!
//! An installation for a test run is one directory: this binary under the name `bitcoind`, the stock
//! `rbitcoin-node` beside it (LA-060), the edge's conformance build `rbw-edge-conformance` beside it
//! ([`EDGE_BINARY`]), and, for a test profile whose assertions are about the stock client, the file
//! [`CLIENT_NAME_FILE`] (decision D8).
//!
//! What it does differently, each with the method of [`Hooks`] that does it:
//!
//! * `client_name`: the test profile's `CLIENT_NAME`, from [`CLIENT_NAME_FILE`] beside the binary.
//! * `edge_binary_name`: [`EDGE_BINARY`].
//! * `node_environment`: rbitcoin's two test dialects, [`NODE_ENVIRONMENT`] (`spec/04-chain-sync.md`
//!   CS-065).
//! * `node_conf_extra`: the version the node reports raised to Core's, [`NODE_CONF_EXTRA`] (decision
//!   D7).
//! * `refuse_chain`: mainnet is refused (LA-143), and so is every chain when the profile file is bad.
//! * `banner`: one `debug.log` line, [`BANNER`].
//!
//! It fabricates nothing (LA-142): no hook writes a file of the node's, a log line the node did not
//! log or an answer the node did not give. The rows that need the option engine of step S22
//! (`-connect=0`, `-addnode`, `-blocksdir`, `-maxmempool`, `-acceptnonstdtxn`) are listed in the table as
//! pending; their hook point is [`Hooks::conformance_verdicts`], which this build does not override yet.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use rbw_args::ChainType;
use rbw_launcher_core::{Hooks, ManagedChildren, ProductHooks, Timestamp, launcher_main};

/// The file beside the binary that names the test profile's `CLIENT_NAME` (decision D8): `Bitcoin Core`
/// for a profile whose assertions are about the stock client, ours otherwise. Core's framework keeps
/// `CLIENT_NAME` in its `config.ini`, which it does not hand to `bitcoind`; the lab job that installs the
/// binaries writes this file per profile. No environment variable is read: the product reads none
/// beyond its three (LA-062), and this build reads none either.
pub const CLIENT_NAME_FILE: &str = "rbw-conformance-client-name";

/// The names a profile can give: Core's own (`core:CMakeLists.txt:29`) and ours (decision D1).
const CLIENT_NAMES: [&str; 2] = ["Bitcoin Core", "rbitcoin-wallet"];

/// The edge this build starts beside itself (LA-209, decision D14).
pub const EDGE_BINARY: &str = "rbw-edge-conformance";

/// rbitcoin's test dialects, as rbitcoin's own adapter sets them (`spec/07-launcher.md` section 8, which
/// cites `rbitcoin:docs/core-functional.md:66-71`, `:92-100`): with `RBITCOIN_RPC_WAIT_TIP_IDLE`
/// `getblockcount` and `getbestblockhash` wait until the tip-accept lane is empty, which Core's
/// `sync_blocks` relies on (`spec/04-chain-sync.md` CS-065); with `RBITCOIN_RPC_PACKAGE_DIALECT`
/// `submitpackage` takes Core's child-with-parents rule. The product starts the node with `PATH` alone
/// (LA-062).
pub const NODE_ENVIRONMENT: [(&str, &str); 2] = [
    ("RBITCOIN_RPC_PACKAGE_DIALECT", "1"),
    ("RBITCOIN_RPC_WAIT_TIP_IDLE", "1"),
];

/// The version the node reports, raised to Core 32.1's (decision D7): the key `rpc_client_version`
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:2061-2064`, `rbitcoin:crates/rbitcoin-rpc/src/methods/net.rs:396-407`;
/// `conformance/data/rbitcoin-0e2d21f19/conf-keys.txt` line 85). The product leaves the node's 190000.
pub const NODE_CONF_EXTRA: [(&str, &str); 1] = [("rpc_client_version", "320100")];

/// The init error on mainnet (LA-143).
pub const MAINNET_REFUSED: &str = "This is the conformance build of the launcher, made for Bitcoin Core's functional tests: it does not run on mainnet";

/// The init error when [`CLIENT_NAME_FILE`] is there but names no profile.
pub const BAD_PROFILE: &str = "The file rbw-conformance-client-name beside the launcher must hold one line, Bitcoin Core or rbitcoin-wallet";

/// The line at the start of `debug.log` that makes a misplaced conformance binary visible (section 8).
pub const BANNER: &str = "Conformance mode: this is rbw-launcher-conformance, which differs from the product as conformance/conformance-mode.toml lists";

/// What [`CLIENT_NAME_FILE`] in `dir` says: our name when there is no such file, `Err` when it names no
/// profile. The file is one of [`CLIENT_NAMES`], with or without a line feed after it.
fn read_profile(dir: Option<&Path>) -> Result<&'static str, ()> {
    let Some(dir) = dir else {
        return Ok(ProductHooks.client_name());
    };
    match std::fs::read(dir.join(CLIENT_NAME_FILE)) {
        Ok(content) => {
            let name = content.strip_suffix(b"\n").unwrap_or(&content);
            CLIENT_NAMES
                .into_iter()
                .find(|known| known.as_bytes() == name)
                .ok_or(())
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(ProductHooks.client_name()),
        Err(_) => Err(()),
    }
}

/// The directory of this executable, every link resolved, as the launcher finds the node and the edge
/// beside it (LA-060, LA-209).
fn own_dir() -> Option<PathBuf> {
    let own = std::env::current_exe().ok()?;
    Some(own.parent()?.to_path_buf())
}

/// The conformance build's hooks (the crate documentation).
#[derive(Clone, Copy, Debug)]
struct ConformanceHooks {
    /// The profile's `CLIENT_NAME`, or `Err` for a profile file that names none.
    client_name: Result<&'static str, ()>,
}

impl Hooks for ConformanceHooks {
    fn client_name(&self) -> &'static str {
        self.client_name
            .unwrap_or_else(|()| ProductHooks.client_name())
    }

    fn version(&self) -> &'static str {
        ProductHooks.version()
    }

    fn core_version(&self) -> &'static str {
        ProductHooks.core_version()
    }

    fn now(&self) -> Timestamp {
        ProductHooks.now()
    }

    fn edge_binary_name(&self) -> &'static str {
        EDGE_BINARY
    }

    fn node_environment(&self) -> &'static [(&'static str, &'static str)] {
        &NODE_ENVIRONMENT
    }

    fn node_conf_extra(&self) -> &'static [(&'static str, &'static str)] {
        &NODE_CONF_EXTRA
    }

    fn refuse_chain(&self, chain: ChainType) -> Option<&'static str> {
        if self.client_name.is_err() {
            return Some(BAD_PROFILE);
        }
        (chain == ChainType::Main).then_some(MAINNET_REFUSED)
    }

    fn banner(&self) -> Option<&'static str> {
        Some(BANNER)
    }
}

fn main() -> ExitCode {
    let hooks = ConformanceHooks {
        client_name: read_profile(own_dir().as_deref()),
    };
    launcher_main(&hooks, &mut ManagedChildren::new())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::collections::{BTreeMap, BTreeSet};

    use super::*;

    fn hooks(client_name: Result<&'static str, ()>) -> ConformanceHooks {
        ConformanceHooks { client_name }
    }

    #[test]
    fn the_profile_file_names_one_of_two_clients_or_none() {
        let dir =
            std::env::temp_dir().join(format!("rbw-conformance-profile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(CLIENT_NAME_FILE);
        let _ = std::fs::remove_file(&file);
        assert_eq!(read_profile(Some(&dir)), Ok("rbitcoin-wallet"));
        assert_eq!(read_profile(None), Ok("rbitcoin-wallet"));
        let cases: [(&[u8], Result<&str, ()>); 9] = [
            (b"Bitcoin Core", Ok("Bitcoin Core")),
            (b"Bitcoin Core\n", Ok("Bitcoin Core")),
            (b"rbitcoin-wallet\n", Ok("rbitcoin-wallet")),
            (b"Bitcoin Core\n\n", Err(())),
            (b"bitcoin core", Err(())),
            (b" Bitcoin Core", Err(())),
            (b"", Err(())),
            (b"\n", Err(())),
            (b"Bitcoin Core\r\n", Err(())),
        ];
        for (content, expected) in cases {
            std::fs::write(&file, content).unwrap();
            assert_eq!(read_profile(Some(&dir)), expected, "{content:?}");
        }
        // A directory in the file's place is no profile either.
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert_eq!(read_profile(Some(&dir)), Err(()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// LA-143, and a bad profile refuses every chain.
    #[test]
    fn mainnet_and_a_bad_profile_are_refused() {
        let good = hooks(Ok("Bitcoin Core"));
        assert_eq!(good.client_name(), "Bitcoin Core");
        assert_eq!(good.refuse_chain(ChainType::Main), Some(MAINNET_REFUSED));
        for chain in [
            ChainType::Testnet,
            ChainType::Testnet4,
            ChainType::Signet,
            ChainType::Regtest,
        ] {
            assert_eq!(good.refuse_chain(chain), None, "{chain:?}");
        }
        let bad = hooks(Err(()));
        assert_eq!(bad.refuse_chain(ChainType::Regtest), Some(BAD_PROFILE));
        assert_eq!(bad.client_name(), "rbitcoin-wallet");
    }

    /// The rows that do not differ: the version texts and the clock are the product's.
    #[test]
    fn the_version_texts_are_the_products() {
        let hooks = hooks(Ok("rbitcoin-wallet"));
        assert_eq!(hooks.version(), ProductHooks.version());
        assert_eq!(hooks.core_version(), ProductHooks.core_version());
        assert!(hooks.now().secs > 1_700_000_000);
        assert_eq!(hooks.banner(), Some(BANNER));
        assert_eq!(hooks.edge_binary_name(), "rbw-edge-conformance");
    }

    /// The rows of `conformance/conformance-mode.toml`, each a map of its keys to their values. The
    /// file is the subset of TOML it is written in: comments, `[[row]]` headers and `key = "string"`
    /// lines without escapes.
    fn rows(text: &str) -> Vec<BTreeMap<&str, &str>> {
        let mut rows: Vec<BTreeMap<&str, &str>> = Vec::new();
        for (number, line) in text.lines().enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == "[[row]]" {
                rows.push(BTreeMap::new());
                continue;
            }
            let (key, value) = line
                .split_once(" = ")
                .unwrap_or_else(|| panic!("line {}: {line:?}", number + 1));
            let value = value
                .strip_prefix('"')
                .and_then(|value| value.strip_suffix('"'))
                .filter(|value| !value.contains(['"', '\\']))
                .unwrap_or_else(|| panic!("line {}: {line:?}", number + 1));
            let row = rows
                .last_mut()
                .unwrap_or_else(|| panic!("line {}", number + 1));
            assert!(
                row.insert(key, value).is_none(),
                "line {}: {key} twice",
                number + 1
            );
        }
        rows
    }

    /// The methods of the trait that `header` opens in `source`.
    fn trait_methods(source: &str, header: &str) -> BTreeSet<String> {
        let start = source.find(header).unwrap();
        let block = &source[start..];
        let block = &block[..block.find("\n}\n").unwrap()];
        block
            .lines()
            .filter_map(|line| line.trim_start().strip_prefix("fn "))
            .map(|rest| rest.split(['(', '<']).next().unwrap().to_owned())
            .collect()
    }

    /// The methods that the `impl` block `header` in `source` overrides: every one it has, but those
    /// whose whole body is the product's answer, `ProductHooks.<method>()`.
    fn overridden(source: &str, header: &str) -> BTreeSet<String> {
        let start = source.find(header).unwrap();
        let block = &source[start + header.len()..];
        let block = &block[..block.find("\n}\n").unwrap_or(0)];
        let mut methods = BTreeSet::new();
        for method in block.split("\n    fn ").skip(1) {
            let name = method.split('(').next().unwrap();
            let body = method.split_once("{\n").unwrap().1;
            let body = body.split("\n    }").next().unwrap().trim();
            if body != format!("ProductHooks.{name}()") {
                methods.insert(name.to_owned());
            }
        }
        methods
    }

    /// `spec/09-conformance.md` CF-023, `spec/07-launcher.md` LA-141: every method of a `Hooks` trait
    /// that a conformance binary answers differently from the product has a built row, every row names
    /// a method of its binary's trait, and a pending row's method is not answered yet.
    #[test]
    fn the_table_is_the_hooks_and_the_hooks_are_the_table() {
        let table = rows(include_str!("../../../conformance/conformance-mode.toml"));
        let launcher = "rbw-launcher-conformance";
        let edge = "rbw-edge-conformance";
        let traits = BTreeMap::from([
            (
                launcher,
                trait_methods(
                    include_str!("../../rbw-launcher-core/src/hooks.rs"),
                    "pub trait Hooks {",
                ),
            ),
            (
                edge,
                trait_methods(
                    include_str!("../../rbw-edge-core/src/lib.rs"),
                    "pub trait Hooks: Send + Sync + 'static {",
                ),
            ),
        ]);
        let answered = BTreeMap::from([
            (
                launcher,
                overridden(include_str!("main.rs"), "impl Hooks for ConformanceHooks {"),
            ),
            (
                edge,
                overridden(
                    include_str!("../../rbw-edge-conformance/src/lib.rs"),
                    "impl Hooks for ConformanceHooks {",
                ),
            ),
        ]);
        // What the binaries answer differently today (the crate documentation).
        assert_eq!(
            answered[launcher]
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            [
                "banner",
                "client_name",
                "edge_binary_name",
                "node_conf_extra",
                "node_environment",
                "refuse_chain"
            ]
        );
        assert!(answered[edge].is_empty());
        assert!(
            traits[launcher].contains("conformance_verdicts"),
            "{traits:?}"
        );
        assert!(traits[edge].contains("link_limits"), "{traits:?}");

        let mut ids = BTreeSet::new();
        let mut built = BTreeSet::new();
        for row in &table {
            let id = row["id"];
            assert!(
                id.len() == 6
                    && id.starts_with("CM-")
                    && id[3..].bytes().all(|b| b.is_ascii_digit()),
                "{row:?}"
            );
            assert!(ids.insert(id), "{id} twice");
            for key in ["difference", "product", "conformance", "needed_by", "why"] {
                assert!(!row[key].is_empty(), "{id}: {key}");
            }
            let binary = row["binary"];
            let hook = row["hook"];
            let methods = traits
                .get(binary)
                .unwrap_or_else(|| panic!("{id}: no binary {binary}"));
            assert!(
                hook.is_empty() || methods.contains(hook),
                "{id}: no hook {hook} of {binary}"
            );
            match row["status"] {
                "built" => {
                    assert!(
                        answered[binary].contains(hook),
                        "{id}: {hook} is not overridden"
                    );
                    assert!(!row.contains_key("step"), "{id}");
                    built.insert((binary, hook));
                }
                "pending" => {
                    assert!(!row["step"].is_empty(), "{id}");
                    assert!(
                        hook.is_empty() || !answered[binary].contains(hook),
                        "{id}: {hook} answers already"
                    );
                }
                status => panic!("{id}: status {status}"),
            }
            let keys: Vec<&str> = row.keys().copied().collect();
            let mut want = vec![
                "binary",
                "conformance",
                "difference",
                "hook",
                "id",
                "needed_by",
                "product",
                "status",
                "why",
            ];
            if row["status"] == "pending" {
                want.push("step");
                want.sort_unstable();
            }
            assert_eq!(keys, want, "{id}");
        }
        for (binary, methods) in &answered {
            for method in methods {
                assert!(
                    built.contains(&(*binary, method.as_str())),
                    "{binary} overrides {method} with no built row"
                );
            }
        }
        // The rows that wait for step S22 have their hook point already (rbw-launcher-core's test
        // `conformance_verdicts_sees_every_option_and_the_product_keeps_its_own`).
        let s22: Vec<&str> = table
            .iter()
            .filter(|row| row.get("step") == Some(&"S22"))
            .map(|row| row["hook"])
            .collect();
        assert_eq!(s22, ["conformance_verdicts"; 5]);
    }
}
