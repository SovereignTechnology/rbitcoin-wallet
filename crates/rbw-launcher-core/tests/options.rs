//! The option table and the disposition engine (step S6 of `docs/m0-plan.md`; `spec/07-launcher.md`
//! LA-040, LA-041, LA-045).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bitcoin_hashes::sha256;
use rbw_args::{ArgsManager, OptionsCategory, help_message_opt};
use rbw_coreutil::hex_str;
use rbw_launcher_core::{
    Conversion, CoreDefault, Disposition, Finding, LAUNCHER_OPTIONS, OptionRow, Verdict, evaluate,
    find_option, is_sensitive_name, option_table, option_table_inputs, pending_mappings,
    register_launcher_options, register_options,
};

const OPTIONS_JSON: &[u8] = include_bytes!("../../../conformance/data/core-32.1/options.json");
const HELP_DEBUG: &str =
    include_str!("../../../conformance/data/core-32.1/texts/bitcoind-help-debug.txt");
const HELP: &str = include_str!("../../../conformance/data/core-32.1/texts/bitcoind-help.txt");
const OVERLAY: &str = include_str!("../../../spec/07-options-overlay.toml");

/// What `bitcoind -help` prints before the option list (`core:src/bitcoind.cpp:141-158`). Lines 1 and 3
/// name the client (`CLIENT_NAME`) and line 1 its version: those are the lines our help differs in.
const CORE_USAGE_HEAD: &str = "Bitcoin Core daemon version v32.1.0 bitcoind\n\nThe Bitcoin Core daemon (bitcoind) is a headless program that connects to the Bitcoin network to validate and relay transactions and blocks, as well as relaying addresses.\n\nIt provides the backbone of the Bitcoin network and its RPC, REST and ZMQ services can provide various transaction, block and address-related services.\n\nThere is an optional wallet component which provides transaction services.\n\nIt can be used in a headless environment or as part of a server setup.\n\nUsage: bitcoind [options]\n\n";

fn registered() -> ArgsManager {
    let mut args = ArgsManager::new();
    register_options(&mut args).unwrap();
    args
}

/// A manager that has parsed `argv` (after the program name).
fn parsed(argv: &[&str]) -> ArgsManager {
    let mut args = registered();
    let mut full = vec!["bitcoind"];
    full.extend_from_slice(argv);
    args.parse_parameters(&full).unwrap();
    args
}

fn findings(argv: &[&str]) -> Vec<Finding> {
    let args = parsed(argv);
    evaluate(&args, args.get_chain_type().unwrap()).unwrap()
}

/// What an evaluation finds when no option asks for anything: Core's default listeners and its default `-discover=1`,
/// which the launcher writes because the node's own defaults are others (spec/07 decision D12).
fn is_default(finding: &Finding) -> bool {
    matches!(&finding.verdict, Verdict::NodeConf(line) if ["listen", "discover_from_peers"].contains(&line.key))
}

/// The verdicts about one option.
fn verdicts(argv: &[&str], name: &str) -> Vec<Verdict> {
    findings(argv)
        .into_iter()
        .filter(|finding| finding.option.name == name)
        .map(|finding| finding.verdict)
        .collect()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// `-name=<a value that is not Core's default>` and, where the default is a value, `-name=<the default>`.
fn off_and_at_default(row: &OptionRow) -> (String, String, Option<String>) {
    let (other, default) = match row.default {
        CoreDefault::Bool(default) => (
            u8::from(!default).to_string(),
            Some(u8::from(default).to_string()),
        ),
        CoreDefault::Int(default) => ((default + 1).to_string(), Some(default.to_string())),
        CoreDefault::Str(default) => ("basic".to_owned(), Some(default.to_owned())),
        CoreDefault::Amount(default) => (
            format!("0.{:08}", default + 1),
            Some(format!("0.{default:08}")),
        ),
        CoreDefault::Unset | CoreDefault::Varies => ("value".to_owned(), None),
    };
    (
        format!("{}={other}", row.name),
        other,
        default.map(|default| format!("{}={default}", row.name)),
    )
}

#[test]
fn the_generated_table_is_not_stale() {
    let inputs: [(&str, &[u8]); 4] = [
        ("conformance/data/core-32.1/options.json", OPTIONS_JSON),
        (
            "conformance/data/core-32.1/texts/bitcoind-help-debug.txt",
            HELP_DEBUG.as_bytes(),
        ),
        (
            "conformance/data/core-32.1/texts/bitcoind-help.txt",
            HELP.as_bytes(),
        ),
        ("spec/07-options-overlay.toml", OVERLAY.as_bytes()),
    ];
    assert_eq!(option_table_inputs().len(), inputs.len());
    for ((path, recorded), (expected_path, bytes)) in option_table_inputs().iter().zip(inputs) {
        assert_eq!(*path, expected_path);
        assert_eq!(
            *recorded,
            hex_str(&sha256::Hash::hash(bytes).to_byte_array()),
            "{path} changed: run conformance/tools/gen_options.py"
        );
    }
}

/// LA-040: every option `bitcoind` registers, with the same flags, and no other.
#[test]
fn the_whole_table_registers_with_cores_flags() {
    let args = registered();
    assert_eq!(option_table().len(), 197);
    for row in option_table() {
        assert_eq!(
            args.get_arg_flags(row.name),
            Some(row.flags),
            "{}",
            row.name
        );
        assert_eq!(find_option(row.name), Some(row));
        assert_eq!(row.hidden, row.category == OptionsCategory::Hidden);
        assert_eq!(row.hidden, row.help.is_empty(), "{}", row.name);
        assert!(row.registration.starts_with(row.name), "{}", row.name);
        // Core strips `no` from any key (core:src/common/args.cpp:84), so such a name could never be set.
        assert!(!row.name.starts_with("-no"), "{}", row.name);
        // Core gives every option ALLOW_ANY but one (core:src/init/common.cpp:37).
        assert_eq!(
            (row.flags & ArgsManager::ALLOW_ANY) == 0,
            row.name == "-loglevel",
            "{}",
            row.name
        );
    }
    assert_eq!(option_table().iter().filter(|row| row.hidden).count(), 13);
    // The options Core flags SENSITIVE (core:src/init.cpp:626, :736, :742, :746).
    let sensitive: Vec<&str> = option_table()
        .iter()
        .filter(|row| row.is_sensitive())
        .map(|row| row.name)
        .collect();
    assert_eq!(
        sensitive,
        ["-torpassword", "-rpcauth", "-rpcpassword", "-rpcuser"]
    );
    assert!(is_sensitive_name(b"rpcpassword") && !is_sensitive_name(b"rpcport"));
    // LA-040: `-ipcbind` is not registered for bitcoind, so it is an invalid parameter.
    assert_eq!(args.get_arg_flags("-ipcbind"), None);
    let mut args = registered();
    let error = args
        .parse_parameters(&["bitcoind", "-ipcbind=unix"])
        .unwrap_err();
    assert_eq!(error.as_bytes(), b"Invalid parameter -ipcbind=unix");
}

/// Every option has exactly one row in the overlay, and the overlay has no other row but `-ipcbind`'s.
#[test]
fn every_option_has_one_overlay_row_and_one_disposition() {
    let headers: Vec<&str> = OVERLAY
        .lines()
        .filter(|line| line.starts_with('['))
        .collect();
    for row in option_table() {
        let header = format!("[\"{}\"]", row.name);
        assert_eq!(
            headers.iter().filter(|line| **line == header).count(),
            1,
            "{header}"
        );
        // The fields a disposition needs, and none that belongs to another.
        match row.disposition {
            Disposition::Refused => assert!(!row.reason.is_empty(), "{}", row.name),
            Disposition::Mapped => assert!(row.mapping.is_some(), "{}", row.name),
            Disposition::Emulated => assert_eq!(row.default, CoreDefault::Unset, "{}", row.name),
            Disposition::AcceptedNoEffect => {}
        }
        assert_eq!(
            row.mapping.is_some(),
            row.disposition == Disposition::Mapped
        );
        assert!(row.requirement.starts_with("LA-"), "{}", row.name);
    }
    assert_eq!(headers.len(), option_table().len() + 1);
    assert!(headers.contains(&"[\"-ipcbind\"]"));
    let count = |disposition| {
        option_table()
            .iter()
            .filter(|row| row.disposition == disposition)
            .count()
    };
    assert_eq!(
        [
            count(Disposition::Emulated),
            count(Disposition::Mapped),
            count(Disposition::AcceptedNoEffect),
            count(Disposition::Refused)
        ],
        [73, 52, 42, 30]
    );
}

/// The visible options and each help text are the ones the release binary prints: every option's block,
/// formatted by Core's `HelpMessageOpt`, is in the recorded `-help-debug` text once, and the blocks
/// together with the group headings are the whole text.
#[test]
fn every_help_text_is_the_recorded_one() {
    let mut blocks = 0;
    let mut length = CORE_USAGE_HEAD.len();
    for row in option_table().iter().filter(|row| !row.hidden) {
        let (name, param) = row.registration.split_at(row.name.len());
        let block = help_message_opt(name, param, row.help, false);
        assert_eq!(HELP_DEBUG.matches(&block).count(), 1, "{}", row.name);
        blocks += 1;
        length += block.len();
    }
    assert_eq!(blocks, 184);
    assert_eq!(HELP_DEBUG.matches("\n  -").count(), 184);
    let headings: usize = HELP_DEBUG
        .lines()
        .skip(12)
        .filter(|line| !line.starts_with(' ') && line.ends_with(':'))
        .map(|line| line.len() + 2)
        .sum();
    assert_eq!(length + headings, HELP_DEBUG.len());
}

/// `-help` and `-help-debug` rebuilt from the table are Core's bytes. The recorded texts start with twelve
/// lines that `bitcoind` builds itself (`core:src/bitcoind.cpp:141-158`); lines 1 and 3 of them name the
/// client and its version, and those are the only lines in which the launcher's own help differs.
#[test]
fn the_help_rebuilt_from_the_table_is_cores() {
    let args = parsed(&[]);
    assert_eq!(
        format!("{CORE_USAGE_HEAD}{}", args.get_help_message().unwrap()),
        HELP
    );
    let args = parsed(&["-help-debug"]);
    assert_eq!(
        format!("{CORE_USAGE_HEAD}{}", args.get_help_message().unwrap()),
        HELP_DEBUG
    );
}

/// LA-041: every refused row gives its error for a value that is not Core's default, and nothing for the
/// default or for the option left out.
#[test]
fn every_refused_row_refuses_only_a_non_default_value() {
    let mut refused = 0;
    for row in option_table()
        .iter()
        .filter(|row| row.disposition == Disposition::Refused)
    {
        let (set, value, at_default) = off_and_at_default(row);
        let expected = format!(
            "{}={value} is not supported with rbitcoin-node: {}",
            row.name, row.reason
        );
        // On mainnet the error for -vbparams is Core's own (`the_test_options_are_regtest_only` in mappings.rs).
        let argv: &[&str] = if row.name == "-vbparams" {
            &["-regtest", &set]
        } else {
            &[&set]
        };
        assert_eq!(
            verdicts(argv, row.name),
            [Verdict::Refused(expected.into_bytes())],
            "{set}"
        );
        assert!(findings(&[]).iter().all(is_default), "nothing set");
        if let Some(at_default) = at_default {
            assert_eq!(verdicts(&[&at_default], row.name), [], "{at_default}");
        }
        refused += 1;
    }
    assert_eq!(refused, 30);
    // Core's own readings of "the default": a negated boolean, a bare boolean, an integer with a unit.
    assert_eq!(verdicts(&["-nocoinstatsindex"], "-coinstatsindex"), []);
    assert_eq!(verdicts(&["-dns"], "-dns"), []);
    assert_eq!(verdicts(&["-maxuploadtarget=0M"], "-maxuploadtarget"), []);
    assert_eq!(verdicts(&["-noloadblock"], "-loadblock"), []);
    // An amount at Core's default however it is written, as clients pass it (ldk-server's tests:
    // `-incrementalrelayfee=0.00000100`).
    for written in ["0.000001", "0.00000100", "0.0000010", " 0.000001"] {
        let set = format!("-incrementalrelayfee={written}");
        assert_eq!(verdicts(&[&set], "-incrementalrelayfee"), [], "{set}");
    }
    let doubled = "-incrementalrelayfee=0.000002 is not supported with rbitcoin-node: the node's incremental relay fee cannot be set";
    assert_eq!(
        verdicts(&["-incrementalrelayfee=0.000002"], "-incrementalrelayfee"),
        [Verdict::Refused(doubled.as_bytes().to_vec())]
    );
    // A bare boolean reads as 1.
    let bare = "-coinstatsindex=1 is not supported with rbitcoin-node: the node keeps no UTXO set to index";
    assert_eq!(
        verdicts(&["-coinstatsindex"], "-coinstatsindex"),
        [Verdict::Refused(bare.as_bytes().to_vec())]
    );
}

/// Every mapping that is a function has its function (step S22 of `docs/m0-plan.md`): none is left that
/// would be refused as not built. The 35 are listed, in the table's order.
#[test]
fn every_mapping_that_is_a_function_has_one() {
    assert_eq!(pending_mappings().count(), 0);
    let functions: Vec<&str> = option_table()
        .iter()
        .filter(|row| {
            row.mapping
                .is_some_and(|mapping| mapping.conversion == Conversion::Function)
        })
        .map(|row| row.name)
        .collect();
    assert_eq!(
        functions,
        [
            "-assumevalid",
            "-maxmempool",
            "-minimumchainwork",
            "-prune",
            "-blockfilterindex",
            "-asmap",
            "-bind",
            "-connect",
            "-discover",
            "-externalip",
            "-listen",
            "-listenonion",
            "-maxconnections",
            "-onion",
            "-i2psam",
            "-i2pacceptincoming",
            "-onlynet",
            "-peerblockfilters",
            "-port",
            "-proxy",
            "-peertimeout",
            "-torcontrol",
            "-whitebind",
            "-whitelist",
            "-test",
            "-limitclustercount",
            "-limitclustersize",
            "-mocktime",
            "-uacomment",
            "-dustrelayfee",
            "-minrelaytxfee",
            "-blockmintxfee",
            "-blockversion",
            "-testactivationheight",
            "-signetchallenge",
        ],
        "in the table's order"
    );
    // Nothing of the old refusal is left.
    for finding in findings(&["-port=18445", "-uacomment=x", "-peertimeout=5"]) {
        if let Verdict::Refused(refused) = &finding.verdict {
            panic!("{}", text(refused));
        }
    }
    // `-noconnect` is not `-connect` left out (spec/07 decision D21): its function refuses it.
    assert!(matches!(
        verdicts(&["-noconnect"], "-connect").as_slice(),
        [Verdict::Refused(_)]
    ));
    assert_eq!(verdicts(&["-noprune"], "-prune"), []);
}

/// Accepted-no-effect rows: one warning for `debug.log` for a value that is not the default, nothing for
/// the default, and never anything for the GUI-only options.
#[test]
fn accepted_no_effect_rows_warn_only_for_a_non_default_value() {
    for row in option_table()
        .iter()
        .filter(|row| row.disposition == Disposition::AcceptedNoEffect && row.node_does.is_none())
    {
        let (set, value, at_default) = off_and_at_default(row);
        let expected = if row.silent {
            Vec::new()
        } else {
            let reason = if row.reason.is_empty() {
                String::new()
            } else {
                format!(": {}", row.reason)
            };
            let text = format!(
                "{}={value} has no effect with rbitcoin-node{reason}",
                row.name
            );
            vec![Verdict::Warning(text.into_bytes())]
        };
        assert_eq!(verdicts(&[&set], row.name), expected, "{set}");
        if let Some(at_default) = at_default {
            assert_eq!(verdicts(&[&at_default], row.name), [], "{at_default}");
        }
    }
    assert_eq!(option_table().iter().filter(|row| row.silent).count(), 7);
    assert_eq!(verdicts(&["-lang=es", "-splash"], "-lang"), []);
    // `-fixedseeds=0` alone has no node key: its warning says what it follows. With `-dnsseed=0` it
    // has its effect (the overlay's `node_follows`; spec/07 section 3.3).
    assert_eq!(
        verdicts(&["-fixedseeds=0"], "-fixedseeds"),
        [Verdict::Warning(
            b"-fixedseeds=0 has no effect with rbitcoin-node: the node has no key for its fixed seeds alone; they are off exactly when -dnsseed=0 turns its seeds off (no_seeds)"
                .to_vec()
        )]
    );
    assert_eq!(
        verdicts(&["-fixedseeds=0", "-dnsseed=0"], "-fixedseeds"),
        []
    );
    assert_eq!(
        verdicts(&["-nofixedseeds", "-nodnsseed"], "-fixedseeds"),
        []
    );
    let follows: Vec<(&str, &str)> = option_table()
        .iter()
        .filter_map(|row| Some((row.name, row.node_follows?)))
        .collect();
    assert_eq!(follows, [("-fixedseeds", "-dnsseed")]);
    // `-rpcdoccheck`, which the framework always passes, is accepted without a word (silent).
    assert_eq!(verdicts(&["-rpcdoccheck=1"], "-rpcdoccheck"), []);
}

/// The rows whose Core default is not what the node does (the overlay's `node_does`): the value the
/// node acts as earns no warning, and the other one, given explicitly, does. The node always has its
/// transaction index, never maps a port and has no standardness rules (spec/07 sections 3.2, 3.3 and 3.6).
#[test]
fn what_the_node_does_anyway_is_not_warned_about() {
    let rows: Vec<(&str, Option<bool>)> = option_table()
        .iter()
        .filter(|row| row.node_does.is_some())
        .map(|row| (row.name, row.node_does))
        .collect();
    assert_eq!(
        rows,
        [
            ("-txindex", Some(true)),
            ("-natpmp", Some(false)),
            ("-acceptnonstdtxn", Some(true))
        ]
    );
    let warning = |text: &str| vec![Verdict::Warning(text.as_bytes().to_vec())];
    assert_eq!(verdicts(&["-txindex=1"], "-txindex"), []);
    assert_eq!(verdicts(&["-txindex"], "-txindex"), []);
    assert_eq!(verdicts(&[], "-txindex"), []);
    assert_eq!(
        verdicts(&["-txindex=0"], "-txindex"),
        warning("-txindex=0 has no effect with rbitcoin-node")
    );
    assert_eq!(
        verdicts(&["-notxindex"], "-txindex"),
        warning("-txindex=0 has no effect with rbitcoin-node")
    );
    assert_eq!(verdicts(&["-natpmp=0"], "-natpmp"), []);
    assert_eq!(verdicts(&[], "-natpmp"), []);
    assert_eq!(
        verdicts(&["-natpmp=1"], "-natpmp"),
        warning("-natpmp=1 has no effect with rbitcoin-node")
    );
}

fn conf(argv: &[&str], name: &str) -> Vec<String> {
    verdicts(argv, name)
        .into_iter()
        .map(|verdict| match verdict {
            Verdict::NodeConf(line) => format!("{}={}", line.key, text(&line.value)),
            Verdict::Warning(warning) => format!("warning: {}", text(&warning)),
            other => panic!("{other:?}"),
        })
        .collect()
}

/// The mappings that are plain data (spec/07 section 3; the overlay's `conversion`).
#[test]
fn trivial_mappings_give_node_conf_lines() {
    assert_eq!(conf(&["-discover=0"], "-discover"), ["no_discover=1"]);
    assert_eq!(
        conf(&["-nopersistmempool"], "-persistmempool"),
        [
            "persist_mempool=0",
            "warning: -persistmempool=0: the node saves its mempool all the same, and a later start without this option loads it"
        ]
    );
    assert_eq!(
        conf(&["-persistmempool"], "-persistmempool"),
        [] as [&str; 0]
    );
    assert_eq!(
        conf(&["-dnsseed=0"], "-dnsseed"),
        [
            "no_seeds=1",
            "warning: -dnsseed=0: the node's no_seeds also turns its fixed seeds off"
        ]
    );
    assert_eq!(conf(&["-dnsseed=1"], "-dnsseed"), [] as [&str; 0]);
    // Core reads integers with atoi: what follows the digits is dropped.
    assert_eq!(
        conf(&["-mempoolexpiry=10h"], "-mempoolexpiry"),
        ["mempool_expiry=10"]
    );
    assert_eq!(
        conf(&["-seednode=a:1", "-seednode=b"], "-seednode"),
        ["seed_node=a:1", "seed_node=b"]
    );
    assert_eq!(conf(&["-regtest"], "-regtest"), ["network=regtest"]);
    assert_eq!(conf(&["-chain=test"], "-chain"), ["network=testnet"]);
    assert_eq!(conf(&["-chain=main"], "-chain"), [] as [&str; 0]);
    assert_eq!(conf(&["-signet"], "-signet"), ["network=signet"]);
    let data = option_table()
        .iter()
        .filter_map(|row| row.mapping)
        .filter(|mapping| mapping.conversion != Conversion::Function);
    assert_eq!(data.count(), 17);
}

/// An emulated option that is set is handed to its owner by a later step; nothing is said about one that
/// is not set.
#[test]
fn emulated_options_name_their_owner() {
    let found = findings(&["-rpcport=1234", "-keypool=5", "-daemon=0"]);
    let owners: Vec<(&str, &str)> = found
        .iter()
        .filter(|finding| !is_default(finding))
        .map(|finding| match finding.verdict {
            Verdict::Emulated(owner) => (finding.option.name, owner.as_str()),
            ref other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        owners,
        [
            ("-rpcport", "edge"),
            ("-daemon", "launcher"),
            ("-keypool", "walletd")
        ]
    );
}

/// LA-027: no error or warning text holds the value of a SENSITIVE option, wherever it was given, and the
/// one that is mapped is marked so that nothing prints it.
#[test]
fn no_text_holds_a_sensitive_value() {
    const CANARY: &str = "c4n4ry-s3cret-value";
    let mut args = registered();
    args.parse_parameters(&[
        "bitcoind".to_owned(),
        format!("-rpcuser={CANARY}"),
        format!("-rpcauth={CANARY}:x$y"),
        format!("-torpassword={CANARY}"),
        "-coinstatsindex".to_owned(),
        "-dbcache=1".to_owned(),
    ])
    .unwrap();
    args.read_config_string(format!("rpcpassword={CANARY}\n").as_bytes())
        .unwrap();
    let found = evaluate(&args, args.get_chain_type().unwrap()).unwrap();
    let mut sensitive_lines = 0;
    for finding in &found {
        match &finding.verdict {
            Verdict::Refused(text)
            | Verdict::Invalid(_, text)
            | Verdict::CoreWarning(_, text)
            | Verdict::Warning(text)
            | Verdict::Note(text) => {
                assert!(!String::from_utf8_lossy(text).contains(CANARY));
            }
            Verdict::NodeConf(line) => {
                assert_eq!(line.sensitive, finding.option.is_sensitive());
                sensitive_lines += usize::from(line.sensitive);
            }
            Verdict::Emulated(_) => {}
        }
        assert!(!format!("{finding:?}").contains(CANARY), "{finding:?}");
    }
    assert_eq!(sensitive_lines, 1);
    // The six that are set, Core's three default listeners: bind on any address, both families, and its default onion
    // target (core:src/init.cpp:2215, :2270-2278), and its default -discover=1.
    assert_eq!(found.len(), 10);
    // No SENSITIVE option is refused or warned about, so no such text could name its value at all.
    for row in option_table().iter().filter(|row| row.is_sensitive()) {
        assert!(matches!(
            row.disposition,
            Disposition::Emulated | Disposition::Mapped
        ));
        assert!(row.warning.is_empty());
    }
}

/// LA-028: every option of the launcher's own starts with `-rbw`, none is a Core option or carries a
/// secret, and they register beside Core's table without a clash. They are hidden: both help texts stay
/// Core's (LA-002).
#[test]
fn the_launchers_own_options_start_with_rbw_and_change_no_help_text() {
    let mut args = registered();
    register_launcher_options(&mut args).unwrap();
    for name in LAUNCHER_OPTIONS {
        assert!(name.starts_with("-rbw"), "{name}");
        assert!(find_option(name).is_none(), "{name}");
        assert!(!is_sensitive_name(&name.as_bytes()[1..]), "{name}");
    }
    for help in ["-help", "-help-debug"] {
        let mut with = registered();
        register_launcher_options(&mut with).unwrap();
        with.parse_parameters(&["bitcoind", help]).unwrap();
        assert_eq!(
            with.get_help_message().unwrap(),
            parsed(&[help]).get_help_message().unwrap(),
            "{help}"
        );
    }
    args.parse_parameters(&[
        "bitcoind",
        "-rbwnodebin=/opt/rbitcoin-node",
        "-rbwnoderpcport=18443",
    ])
    .unwrap();
    assert_eq!(
        args.get_arg("-rbwnodebin").unwrap().as_deref(),
        Some(&b"/opt/rbitcoin-node"[..])
    );
    assert_eq!(args.get_int_arg("-rbwnoderpcport").unwrap(), Some(18_443));
    // Without the registration they are what any unknown option is.
    let error = registered()
        .parse_parameters(&["bitcoind", "-rbwnodebin=/opt/rbitcoin-node"])
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "Invalid parameter -rbwnodebin=/opt/rbitcoin-node"
    );
}
