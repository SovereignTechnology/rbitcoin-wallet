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
//! * `node_conf_extra`: the version the node reports raised to Core's (decision D7), and the node's log at
//!   trace level, [`NODE_CONF_EXTRA`].
//! * `refuse_chain`: mainnet is refused (LA-143), and so is every chain when the profile file is bad.
//! * `signer_any_transaction`: a wallet takes what the external signer returns for the PSBT it sent, whatever transaction it is
//!   of, as Core does.
//! * `banner`: one `debug.log` line, [`BANNER`].
//! * `copies_node_log` and `node_log_needles`: each line of the node's own log is copied into `debug.log`, followed
//!   by the lines rbitcoin's map gives for it ([`node_log`]).
//! * `wallet_compiled`: false when the file [`NO_WALLET_FILE`] is beside the binary: a Core built without the
//!   wallet, which has no wallets whatever the options say.
//! * `wallets_on_shared_fs`: true when the file [`SHARED_FS_FILE`] is beside the binary: wallets are opened on a
//!   network or FUSE filesystem as with `-rbwallownetfs`.
//! * `wallets_unconfined`: true when the file [`WALLETS_UNCONFINED_FILE`] is beside the binary: wallet processes run
//!   without the Landlock path rules, as with `-rbwallowfs`, because Core's tests name backup and restore files
//!   outside the wallet folder (CM-029).
//! * `conformance_verdicts`: the options of [`ANSWERED`] (LA-144). `-noconnect` and `connect=0` are
//!   `no_seeds=1`, `-maxmempool=n` is `mempool_size_mb=4n`, `-acceptnonstdtxn` has no effect, a second
//!   `-bind=…=onion` is a plain listener, and `-blocksdir` is the launcher's: Core's existence check and
//!   `blocks/.lock` only (CM-012).
//!
//! It fabricates nothing (LA-142): no hook writes a file of the node's, a log line that is not the node's
//! or Core's words for one of its lines, or an answer the node did not give. The row for `-addnode` is listed in
//! the table as pending: it is refused here too.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod debuglog_map;
mod node_log;

use rbw_args::{ArgsManager, ChainType};
use rbw_launcher_core::{
    Hooks, ManagedChildren, NodeConf, OptionRow, Owner, ProductHooks, Timestamp, Verdict,
    bind_extra_onions_plain, launcher_main,
};

/// The file beside the binary that names the test profile's `CLIENT_NAME` (decision D8): `Bitcoin Core`
/// for a profile whose assertions are about the stock client, ours otherwise. Core's framework keeps
/// `CLIENT_NAME` in its `config.ini`, which it does not hand to `bitcoind`; the lab job that installs the
/// binaries writes this file per profile. No environment variable is read: the product reads none
/// beyond its three (LA-062), and this build reads none either.
pub const CLIENT_NAME_FILE: &str = "rbw-conformance-client-name";

/// The file beside the binary that makes this build a Core without the wallet (CM-025). The lab job writes it for
/// a group whose `config.ini` has `ENABLE_WALLET=false` and removes it for one with the wallet
/// (`conformance/harness/run_functional.py`): there a script that asks `is_wallet_compiled()`
/// (`core:test/functional/test_framework/test_framework.py:1137-1139`) sets no `-disablewallet` and expects no
/// wallet methods (`core:test/functional/rpc_help.py:141-142`). Its content is not read.
pub const NO_WALLET_FILE: &str = "rbw-conformance-no-wallet";

/// The file beside the binary that opens wallets on network and FUSE filesystems as `-rbwallownetfs` does (CM-027).
/// Core's tests make their wallets under the runner's `--tmpdirprefix`; the lab job puts that on a local filesystem
/// and writes this file only where it cannot (`conformance/harness/lab_gate.sh`). Its content is not read.
pub const SHARED_FS_FILE: &str = "rbw-conformance-shared-fs";

/// The file beside the binary that leaves wallet processes unconfined as `-rbwallowfs` does (CM-029): Core's tests
/// name backup and restore files outside the wallet folder, which the product's Landlock path rules refuse until the
/// launcher's fd handoff (SE-053) is built. The lab job writes it for Core's tests (`conformance/harness/lab_gate.sh`);
/// the product's confinement is proved by `wallet_policy.rs` and the isolation oracle, not by Core's tests. Its
/// content is not read.
pub const WALLETS_UNCONFINED_FILE: &str = "rbw-conformance-allow-fs";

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

/// The node's conf lines of this build. `rpc_client_version`: the version the node reports, raised to Core 32.1's
/// (decision D7; `rbitcoin:crates/rbitcoin-node/src/config.rs:2061-2064`,
/// `rbitcoin:crates/rbitcoin-rpc/src/methods/net.rs:396-407`; `conformance/data/rbitcoin-0e2d21f19/conf-keys.txt`
/// line 85); the product leaves the node's 190000. `log_level` (CM-024; `rbitcoin:crates/rbitcoin-node/src/config.rs:2033-2037`,
/// conf-keys.txt line 47): Core's framework starts every node with `-debug` and `-loglevel=trace`
/// (`core:test/functional/test_framework/test_node.py:146`, `:169-170`), which rbitcoin's adapter hands the node as
/// `--log-level trace` (`rbitcoin:scripts/core-functional/bitcoind:643-646`, `:807-808`), and several lines that
/// [`node_log`] maps are the node's trace lines. The product's `-debug` is its own processes' (decision D17).
pub const NODE_CONF_EXTRA: [(&str, &str); 2] =
    [("log_level", "trace"), ("rpc_client_version", "320100")];

/// The init error on mainnet (LA-143).
pub const MAINNET_REFUSED: &str = "This is the conformance build of the launcher, made for Bitcoin Core's functional tests: it does not run on mainnet";

/// The init error when [`CLIENT_NAME_FILE`] is there but names no profile.
pub const BAD_PROFILE: &str = "The file rbw-conformance-client-name beside the launcher must hold one line, Bitcoin Core or rbitcoin-wallet";

/// The line at the start of `debug.log` that makes a misplaced conformance binary visible (section 8).
pub const BANNER: &str = "Conformance mode: this is rbw-launcher-conformance, which differs from the product as conformance/conformance-mode.toml lists";

/// The options whose verdicts this build replaces: one built row of the table each (LA-144).
pub const ANSWERED: [&str; 5] = [
    "-acceptnonstdtxn",
    "-bind",
    "-blocksdir",
    "-connect",
    "-maxmempool",
];

/// The warning for `-acceptnonstdtxn`, which the product refuses: rbitcoin's own adapter ignores it
/// (`rbitcoin:scripts/core-functional/bitcoind:162-242`).
pub const ACCEPTNONSTDTXN: &str =
    "-acceptnonstdtxn is accepted by the conformance build and has no effect";

fn node_conf(key: &'static str, value: Vec<u8>) -> Verdict {
    Verdict::NodeConf(NodeConf {
        key,
        value,
        sensitive: false,
    })
}

/// `-noconnect` and `connect=0`, which Core's framework writes into every `bitcoin.conf`
/// (`core:test/functional/test_framework/util.py:556-557`): the node dials none of its seeds. With
/// `-dnsseed=0`, which parameter interaction sets unless the user turned it on
/// (`core:src/init.cpp:807-812`), that line is written already. Any other `-connect` is the product's.
fn connect(args: &ArgsManager) -> Option<Vec<Verdict>> {
    let values = args.get_args("-connect").ok()?;
    if !args.is_arg_negated("-connect") && values != [b"0".to_vec()] {
        return None;
    }
    let seeds = args.get_bool_arg_or("-dnsseed", true).ok()?;
    let line = node_conf("no_seeds", b"1".to_vec());
    Some(seeds.then_some(line).into_iter().collect())
}

/// `-maxmempool=n`: four times the product's number, so that `getmempoolinfo.maxmempool`, a quarter of
/// the node's budget in weight units, is the `n` MB Core reports
/// (`rbitcoin:scripts/core-functional/bitcoind:288-303`). What the product does not accept stays so, and
/// without the option the node keeps its own default, as under rbitcoin's adapter.
fn maxmempool(args: &ArgsManager, product: &[Verdict]) -> Option<Vec<Verdict>> {
    if product
        .iter()
        .any(|verdict| !matches!(verdict, Verdict::NodeConf(_)))
    {
        return None;
    }
    let megabytes = args.get_int_arg("-maxmempool").ok()??;
    let value = megabytes.checked_mul(4)?.to_string();
    Some(vec![node_conf("mempool_size_mb", value.into_bytes())])
}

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

/// Whether this build has the wallet: not when [`NO_WALLET_FILE`] is in `dir`. A directory that cannot be read
/// counts as without the file, the product's answer.
fn wallet_compiled(dir: Option<&Path>) -> bool {
    !has_file(dir, NO_WALLET_FILE)
}

/// Whether wallets are opened on a shared filesystem: when [`SHARED_FS_FILE`] is in `dir`. A directory that cannot be
/// read gives the product's answer.
fn wallets_on_shared_fs(dir: Option<&Path>) -> bool {
    has_file(dir, SHARED_FS_FILE)
}

fn has_file(dir: Option<&Path>, name: &str) -> bool {
    dir.is_some_and(|dir| dir.join(name).try_exists().unwrap_or(false))
}

/// The directory of this executable, every link resolved, as the launcher finds the node and the edge
/// beside it (LA-060, LA-209).
fn own_dir() -> Option<PathBuf> {
    let own = std::env::current_exe().ok()?;
    Some(own.parent()?.to_path_buf())
}

/// The conformance build's hooks (the crate documentation).
#[derive(Clone, Debug)]
struct ConformanceHooks {
    /// The profile's `CLIENT_NAME`, or `Err` for a profile file that names none.
    client_name: Result<&'static str, ()>,
    /// rbitcoin's map of the node's log lines, or `None` if a rule did not compile, which the tests of [`node_log`]
    /// rule out: the node's lines are copied then without Core's words for them.
    node_log: Option<node_log::NodeLogMap>,
    /// False for a Core without the wallet ([`NO_WALLET_FILE`]).
    wallet_compiled: bool,
    wallets_on_shared_fs: bool,
    wallets_unconfined: bool,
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

    fn signer_any_transaction(&self) -> bool {
        true
    }

    fn banner(&self) -> Option<&'static str> {
        Some(BANNER)
    }

    fn copies_node_log(&self) -> bool {
        true
    }

    fn node_log_needles(&self, line: &[u8]) -> Vec<Vec<u8>> {
        self.node_log
            .as_ref()
            .map_or_else(Vec::new, |map| map.needles(line))
    }

    fn wallet_compiled(&self) -> bool {
        self.wallet_compiled
    }

    fn wallets_on_shared_fs(&self) -> bool {
        self.wallets_on_shared_fs
    }

    fn wallets_unconfined(&self) -> bool {
        self.wallets_unconfined
    }

    fn conformance_verdicts(
        &self,
        option: &'static OptionRow,
        args: &ArgsManager,
        product: &[Verdict],
    ) -> Option<Vec<Verdict>> {
        match option.name {
            "-bind" => bind_extra_onions_plain(option, args, args.get_chain_type().ok()?).ok(),
            // CM-012: the launcher's own check and lock (`-blocksdir` is `Owner::Launcher`), not the node's.
            // The product refuses the option; here it is taken as far as the blocks directory goes, which
            // Core's `feature_filelock.py` alone needs (the node keeps no block files).
            "-blocksdir" => args
                .is_arg_set(option.name)
                .then(|| vec![Verdict::Emulated(Owner::Launcher)]),
            "-connect" => connect(args),
            "-maxmempool" => maxmempool(args, product),
            "-acceptnonstdtxn" => (!product.is_empty())
                .then(|| vec![Verdict::Warning(ACCEPTNONSTDTXN.as_bytes().to_vec())]),
            _ => None,
        }
    }
}

fn main() -> ExitCode {
    let dir = own_dir();
    let hooks = ConformanceHooks {
        client_name: read_profile(dir.as_deref()),
        node_log: node_log::NodeLogMap::new().ok(),
        wallet_compiled: wallet_compiled(dir.as_deref()),
        wallets_on_shared_fs: wallets_on_shared_fs(dir.as_deref()),
        wallets_unconfined: has_file(dir.as_deref(), WALLETS_UNCONFINED_FILE),
    };
    launcher_main(&hooks, &mut ManagedChildren::new())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::collections::{BTreeMap, BTreeSet};

    use rbw_launcher_core::{evaluate, evaluate_with, register_options};

    use super::*;

    fn hooks(client_name: Result<&'static str, ()>) -> ConformanceHooks {
        ConformanceHooks {
            client_name,
            node_log: None,
            wallet_compiled: true,
            wallets_on_shared_fs: false,
            wallets_unconfined: false,
        }
    }

    #[test]
    fn the_shared_fs_file_opens_wallets_on_a_shared_filesystem() {
        let dir =
            std::env::temp_dir().join(format!("rbw-conformance-sharedfs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(SHARED_FS_FILE);
        let _ = std::fs::remove_file(&file);
        assert!(!wallets_on_shared_fs(Some(&dir)));
        assert!(!wallets_on_shared_fs(None));
        std::fs::write(&file, b"").unwrap();
        assert!(wallets_on_shared_fs(Some(&dir)));
        std::fs::remove_file(&file).unwrap();
        assert!(!wallets_on_shared_fs(Some(&dir)));
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(!ProductHooks.wallets_on_shared_fs());
    }

    #[test]
    fn the_allow_fs_file_leaves_the_wallet_unconfined() {
        let dir =
            std::env::temp_dir().join(format!("rbw-conformance-allowfs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(WALLETS_UNCONFINED_FILE);
        let _ = std::fs::remove_file(&file);
        assert!(!has_file(Some(&dir), WALLETS_UNCONFINED_FILE));
        assert!(!has_file(None, WALLETS_UNCONFINED_FILE));
        std::fs::write(&file, b"").unwrap();
        assert!(has_file(Some(&dir), WALLETS_UNCONFINED_FILE));
        std::fs::remove_file(&file).unwrap();
        assert!(!has_file(Some(&dir), WALLETS_UNCONFINED_FILE));
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(!ProductHooks.wallets_unconfined());
    }

    #[test]
    fn the_no_wallet_file_takes_the_wallet_away() {
        let dir =
            std::env::temp_dir().join(format!("rbw-conformance-nowallet-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(NO_WALLET_FILE);
        let _ = std::fs::remove_file(&file);
        assert!(wallet_compiled(Some(&dir)));
        assert!(wallet_compiled(None));
        // What it holds is not read: an empty file is enough.
        std::fs::write(&file, b"").unwrap();
        assert!(!wallet_compiled(Some(&dir)));
        std::fs::remove_file(&file).unwrap();
        assert!(wallet_compiled(Some(&dir)));
        std::fs::remove_dir_all(&dir).unwrap();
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
        assert!(hooks.signer_any_transaction() && !ProductHooks.signer_any_transaction());
        assert_eq!(hooks.edge_binary_name(), "rbw-edge-conformance");
    }

    /// An option, the arguments, and what they lead to in the product and in this build.
    type Case<'a> = (&'a str, &'a [&'a str], &'a [&'a str], &'a [&'a str]);

    /// What `argv` leads to for `option`, as lines: in the product, and in this build.
    fn verdicts(option: &str, argv: &[&str]) -> (Vec<String>, Vec<String>) {
        let mut args = ArgsManager::new();
        register_options(&mut args).unwrap();
        let mut full = vec!["bitcoind"];
        full.extend_from_slice(argv);
        args.parse_parameters(&full).unwrap();
        let show = |findings: Vec<rbw_launcher_core::Finding>| -> Vec<String> {
            findings
                .into_iter()
                .filter(|finding| finding.option.name == option)
                .map(|finding| match finding.verdict {
                    Verdict::NodeConf(conf) => {
                        format!("{}={}", conf.key, String::from_utf8(conf.value).unwrap())
                    }
                    Verdict::Warning(text) => {
                        format!("warning: {}", String::from_utf8(text).unwrap())
                    }
                    Verdict::Refused(_) => "refused".to_owned(),
                    Verdict::Invalid(_) => "invalid".to_owned(),
                    Verdict::CoreWarning(_) => "Core's warning".to_owned(),
                    Verdict::Emulated(_) => "emulated".to_owned(),
                })
                .collect()
        };
        let build = hooks(Ok("rbitcoin-wallet"));
        let ours = evaluate_with(&args, ChainType::Regtest, &|option, product| {
            build.conformance_verdicts(option, &args, product)
        });
        (
            show(evaluate(&args, ChainType::Regtest).unwrap()),
            show(ours.unwrap()),
        )
    }

    /// The built rows CM-010, CM-013, CM-014 and CM-026 (LA-144), and that everything else is the product's.
    #[test]
    fn the_answered_options_are_the_rows_of_the_table() {
        let warning = format!("warning: {ACCEPTNONSTDTXN}");
        let cases: [Case<'_>; 23] = [
            // p2p_getaddr_caching's binds, beside the framework's own -bind=127.0.0.1 (CM-026).
            (
                "-bind",
                &[
                    "-regtest",
                    "-bind=127.0.0.1",
                    "-bind=127.0.0.1:11001=onion",
                    "-bind=127.0.0.1:11002=onion",
                ],
                &["refused"],
                &[
                    "listen=127.0.0.1:18444",
                    "listen=127.0.0.1:11001=onion",
                    "listen=127.0.0.1:11002",
                ],
            ),
            // One onion listener is the product's.
            (
                "-bind",
                &["-regtest", "-bind=127.0.0.1:11001=onion"],
                &["listen=127.0.0.1:11001=onion"],
                &["listen=127.0.0.1:11001=onion"],
            ),
            // On any address the node takes none: refused in both.
            (
                "-bind",
                &["-regtest", "-bind=0.0.0.0:11001=onion"],
                &["refused"],
                &["refused"],
            ),
            (
                "-bind",
                &[
                    "-regtest",
                    "-bind=127.0.0.1:11001=onion",
                    "-bind=0.0.0.0:11002=onion",
                ],
                &["refused"],
                &["refused"],
            ),
            // A bad port still has Core's warning.
            (
                "-bind",
                &[
                    "-regtest",
                    "-bind=127.0.0.1:6667",
                    "-bind=127.0.0.1:11001=onion",
                    "-bind=127.0.0.1:11002=onion",
                ],
                &["refused"],
                &[
                    "Core's warning",
                    "listen=127.0.0.1:6667",
                    "listen=127.0.0.1:11001=onion",
                    "listen=127.0.0.1:11002",
                ],
            ),
            ("-connect", &[], &[], &[]),
            ("-connect", &["-connect=0"], &["refused"], &["no_seeds=1"]),
            ("-connect", &["-noconnect"], &["refused"], &["no_seeds=1"]),
            // `-dnsseed=0` writes the line already.
            ("-connect", &["-connect=0", "-dnsseed=0"], &["refused"], &[]),
            (
                "-connect",
                &["-connect=127.0.0.1:1"],
                &["connect=127.0.0.1:1"],
                &["connect=127.0.0.1:1"],
            ),
            ("-maxmempool", &[], &[], &[]),
            (
                "-maxmempool",
                &["-maxmempool=5"],
                &["mempool_size_mb=5"],
                &["mempool_size_mb=20"],
            ),
            (
                "-maxmempool",
                &["-maxmempool=300"],
                &[],
                &["mempool_size_mb=1200"],
            ),
            (
                "-maxmempool",
                &["-maxmempool=4"],
                &["invalid"],
                &["invalid"],
            ),
            (
                "-maxmempool",
                &["-maxmempool=-1"],
                &["invalid"],
                &["invalid"],
            ),
            (
                "-maxmempool",
                &["-maxmempool=0"],
                &["refused"],
                &["refused"],
            ),
            (
                "-maxmempool",
                &["-maxmempool=9223372036854775807"],
                &["refused"],
                &["refused"],
            ),
            ("-acceptnonstdtxn", &[], &[], &[]),
            (
                "-acceptnonstdtxn",
                &["-acceptnonstdtxn=1"],
                &["refused"],
                &[&warning],
            ),
            ("-acceptnonstdtxn", &["-acceptnonstdtxn=0"], &[], &[]),
            // The pending rows: as the product.
            (
                "-addnode",
                &["-addnode=a.example"],
                &["refused"],
                &["refused"],
            ),
            // CM-012: the launcher's existence check and lock; `-addnode` alone is still pending.
            (
                "-blocksdir",
                &["-blocksdir=/x"],
                &["refused"],
                &["emulated"],
            ),
            ("-par", &[], &[], &[]),
        ];
        for (option, argv, product, conformance) in cases {
            let (in_product, here) = verdicts(option, argv);
            assert_eq!(in_product, product, "{option} {argv:?} in the product");
            assert_eq!(here, conformance, "{option} {argv:?} here");
        }
        // No other option is answered, given or not.
        let given: Vec<String> = rbw_launcher_core::option_table()
            .iter()
            .map(|row| row.name.to_owned())
            .filter(|name| !ANSWERED.contains(&name.as_str()))
            .collect();
        let build = hooks(Ok("rbitcoin-wallet"));
        let args = ArgsManager::new();
        for name in given {
            let row = rbw_launcher_core::find_option(&name).unwrap();
            let product = [Verdict::Refused(Vec::new())];
            assert_eq!(
                build.conformance_verdicts(row, &args, &product),
                None,
                "{name}"
            );
        }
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
                "conformance_verdicts",
                "copies_node_log",
                "edge_binary_name",
                "node_conf_extra",
                "node_environment",
                "node_log_needles",
                "refuse_chain",
                "signer_any_transaction",
                "wallet_compiled",
                "wallets_on_shared_fs",
                "wallets_unconfined"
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
        let mut options = BTreeSet::new();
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
            // A row about an option names it, and the hook answers for the built ones alone (LA-144).
            let by_option = hook == "conformance_verdicts";
            assert_eq!(row.contains_key("option"), by_option, "{id}");
            if by_option {
                let option = row["option"];
                assert!(
                    rbw_launcher_core::find_option(option).is_some(),
                    "{id}: {option}"
                );
                assert_eq!(
                    ANSWERED.contains(&option),
                    row["status"] == "built",
                    "{id}: {option}"
                );
                assert!(options.insert(option), "{id}: {option} twice");
            }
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
                        hook.is_empty() || by_option || !answered[binary].contains(hook),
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
            }
            if by_option {
                want.push("option");
            }
            want.sort_unstable();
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
        for option in ANSWERED {
            assert!(options.contains(option), "{option} is answered with no row");
        }
    }
}
