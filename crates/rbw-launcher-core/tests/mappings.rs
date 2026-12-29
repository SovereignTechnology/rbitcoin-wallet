//! The mappings that are functions, and parameter interaction (step S22 of `docs/m0-plan.md`;
//! `spec/07-launcher.md` sections 2.1 and 3.2 to 3.6, LA-026, LA-041 to LA-043).
//!
//! One table per group of options. A case is a command line, the option whose verdicts are looked at, and
//! what they are: `key=value` for a line of the node's conf file, a method and its parameters for a call to the
//! node when it starts to serve, `Error: ` and Core's own text for a value Core rejects, `Refused: ` and the reason
//! for what the node cannot do, `Warning: ` for a warning of Core's, `[warning] ` for one of ours and `[note] ` for a
//! line of ours that warns of nothing. The chain is main unless the command line says otherwise.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rbw_args::{ArgsManager, ChainType};
use rbw_launcher_core::{
    Finding, StartCall, Verdict, evaluate, evaluate_with, init_parameter_interaction, option_table,
    register_options,
};

/// A command line as the launcher sees it once Core's parameter interaction is applied: the arguments,
/// the chain and the lines Core logs for the interaction.
fn interacted(argv: &[&str], conf: &str) -> (ArgsManager, ChainType, Vec<String>) {
    let mut args = ArgsManager::new();
    register_options(&mut args).unwrap();
    let mut full = vec!["bitcoind"];
    full.extend_from_slice(argv);
    args.parse_parameters(&full).unwrap();
    if !conf.is_empty() {
        args.read_config_string(conf.as_bytes()).unwrap();
    }
    let chain = args.get_chain_type().unwrap();
    args.select_base_params(chain);
    let log = init_parameter_interaction(&mut args).unwrap();
    (args, chain, log)
}

fn show(finding: &Finding) -> Option<String> {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    Some(match &finding.verdict {
        Verdict::NodeConf(line) => format!("{}={}", line.key, text(&line.value)),
        Verdict::Invalid(_, error) => format!("Error: {}", text(error)),
        Verdict::Refused(error) => {
            let error = text(error);
            let (shown, reason) = error
                .split_once(" is not supported with rbitcoin-node: ")
                .unwrap_or_else(|| panic!("{error}"));
            format!("Refused: {shown}: {reason}")
        }
        Verdict::CoreWarning(_, warning) => format!("Warning: {}", text(warning)),
        Verdict::Warning(warning) => format!("[warning] {}", text(warning)),
        Verdict::Note(note) => format!("[note] {}", text(note)),
        Verdict::StartCall(StartCall::SetMockTime(seconds)) => format!("setmocktime {seconds}"),
        Verdict::StartCall(StartCall::AddNode(peer)) => format!("addnode {peer} add"),
        Verdict::Emulated(_) => return None,
    })
}

/// Everything the product finds for `argv`, but the options that are another process's.
fn all(argv: &[&str]) -> Vec<String> {
    let (args, chain, _) = interacted(argv, "");
    let found = evaluate(&args, chain).unwrap();
    found.iter().filter_map(show).collect()
}

/// What the product finds for one option.
fn of(argv: &[&str], option: &str) -> Vec<String> {
    let (args, chain, _) = interacted(argv, "");
    let found = evaluate(&args, chain).unwrap();
    found
        .iter()
        .filter(|finding| finding.option.name == option)
        .filter_map(show)
        .collect()
}

/// What stops the start: the first error or refusal in the table's order, as the launcher prints it.
fn stops(argv: &[&str]) -> String {
    all(argv)
        .into_iter()
        .find(|line| line.starts_with("Error: ") || line.starts_with("Refused: "))
        .unwrap_or_default()
}

fn interaction(argv: &[&str]) -> Vec<String> {
    interacted(argv, "").2
}

/// The cases of one option: each command line gives exactly these verdicts for it.
#[track_caller]
fn check(option: &str, cases: &[(&[&str], &[&str])]) {
    for (argv, expected) in cases {
        assert_eq!(of(argv, option), *expected, "{option}: {argv:?}");
    }
}

/// Each command line is stopped with exactly this text.
#[track_caller]
fn check_stops(cases: &[(&[&str], &str)]) {
    for (argv, expected) in cases {
        assert_eq!(stops(argv), *expected, "{argv:?}");
    }
}

const NONE: &[&str] = &[];
/// What `-discover=0` is for the node, and `-discover=1` where the node can do what it can of it.
const OFF: &[&str] = &["no_discover=1"];
const ASKS: &[&str] = &["discover_from_peers=1"];

/// What the product finds for the options that decide who can reach the node, in the table's order.
fn listeners(argv: &[&str]) -> Vec<String> {
    let (args, chain, _) = interacted(argv, "");
    let found = evaluate(&args, chain).unwrap();
    let theirs = ["-bind", "-listen", "-i2pacceptincoming", "-whitebind"];
    found
        .iter()
        .filter(|finding| theirs.contains(&finding.option.name))
        .filter_map(show)
        .collect()
}

/// The listener that the launcher adds, with the line that says why.
fn own(reason: &str) -> [String; 2] {
    [
        "listen=127.0.0.1:0".to_owned(),
        format!(
            "[note] The node also listens on 127.0.0.1, at a port that the system picks, {reason}."
        ),
    ]
}
const FOR_FORWARDERS: &str = "for the peers that the I2P router or Tor brings";

// ------------------------------------------------------------------------------------------ section 3.2

/// Core's default of `option` for one chain, as the help text of its release names it: `default` for main, else
/// `testnet3`, `testnet4` or `signet`.
fn default_of(option: &str, chain: &str) -> String {
    let mut rows = option_table().iter();
    let help = rows.find(|row| row.name == option).unwrap().help;
    let (_, value) = help.split_once(&format!("{chain}: ")).unwrap();
    value.split([',', ')']).next().unwrap().to_owned()
}

#[test]
fn assumevalid_is_zero_or_cores_default() {
    // spec/07 section 3.2; core:src/node/chainstatemanager_args.cpp:40-46.
    const NOT_A_HASH: &str = "the node's milestone is a block height, not a block hash; only 0, which turns the skipping of script checks off, and Bitcoin Core's default for the chain can be given";
    let refused = |given: &str| vec![format!("Refused: {given}: {NOT_A_HASH}")];
    check(
        "-assumevalid",
        &[
            (&[], NONE),
            (&["-assumevalid=0"], &["milestone=0"]),
            (&["-noassumevalid"], &["milestone=0"]),
            (&["-assumevalid=0x0000"], &["milestone=0"]),
            (&["-signet", "-assumevalid=0"], &["milestone=0"]),
            (
                &["-assumevalid=xyz"],
                &[
                    "Error: Invalid assumevalid block hash specified (xyz), must be up to 64 hex digits (or 0 to disable)",
                ],
            ),
        ],
    );
    let long = format!("-assumevalid={}", "0".repeat(65));
    assert!(stops(&[&long]).starts_with("Error: Invalid assumevalid block hash specified (0000"));
    assert_eq!(
        of(&["-assumevalid=1f"], "-assumevalid"),
        refused("-assumevalid=1f")
    );
    // The node has the block of Core's defaults for two of the chains (`probe:node-default-milestone`).
    for (chain, name, has_it) in [
        ("-chain=main", "default", true),
        ("-testnet", "testnet3", true),
        ("-testnet4", "testnet4", false),
        ("-signet", "signet", false),
    ] {
        let hash = default_of("-assumevalid", name);
        assert_eq!(hash.len(), 64, "{hash}");
        let without_zeros = hash.trim_start_matches('0').to_owned();
        for written in [&hash, &format!("0x{}", hash.to_uppercase()), &without_zeros] {
            let given = format!("-assumevalid={written}");
            let text = "the node checks the scripts of every block on this chain";
            let warned = (!has_it).then(|| format!("[warning] {given}: {text}"));
            assert_eq!(
                of(&[chain, &given], "-assumevalid"),
                Vec::from_iter(warned),
                "{chain}"
            );
        }
        // It is the default of that chain alone.
        let given = format!("-assumevalid={hash}");
        let another = if name == "default" {
            "-testnet"
        } else {
            "-chain=main"
        };
        for argv in [
            &[another, &given][..],
            &["-regtest", &given],
            &["-signet", "-signetchallenge=51", &given],
        ] {
            assert_eq!(of(argv, "-assumevalid"), refused(&given), "{argv:?}");
        }
    }
}

#[test]
fn maxmempool_has_cores_floor_and_the_nodes() {
    // spec/07 section 3.2; core:src/txmempool.cpp:166-173; core:test/functional/mempool_limit.py:287.
    check(
        "-maxmempool",
        &[
            (&[], NONE),
            (&["-maxmempool=300"], NONE),
            (&["-maxmempool=100"], &["mempool_size_mb=100"]),
            (&["-maxmempool=5"], &["mempool_size_mb=5"]),
            (
                &["-maxmempool=4"],
                &["Error: -maxmempool must be at least 5 MB"],
            ),
            (
                &["-maxmempool=-1"],
                &["Error: -maxmempool must be at least 5 MB"],
            ),
            (
                &["-maxmempool=1", "-limitclustersize=10"],
                &["mempool_size_mb=1"],
            ),
            (
                &["-maxmempool=1", "-limitclustersize=26"],
                &["Error: -maxmempool must be at least 2 MB"],
            ),
            (
                &["-maxmempool=0"],
                &[
                    "Refused: -maxmempool=0: the node's mempool cannot be turned off: its mempool_size_mb is at least 1",
                ],
            ),
            (
                &["-maxmempool=9223372036855"],
                &["Refused: -maxmempool=9223372036855: the number is out of range"],
            ),
            // The default has to reach the floor too.
            (&["-limitclustersize=7500"], NONE),
            (
                &["-limitclustersize=8000"],
                &["Error: -maxmempool must be at least 320 MB"],
            ),
            (
                &["-limitclustersize=8000", "-maxmempool=320"],
                &["mempool_size_mb=320"],
            ),
            // -limitclustersize refuses such a number itself.
            (&["-limitclustersize=9223372036854775807"], NONE),
            // core:src/init.cpp:855-857: the soft-set of blocks-only mode is mapped like a given value.
            (&["-blocksonly"], &["mempool_size_mb=5"]),
        ],
    );
}

#[test]
fn minimumchainwork_is_cores_hex_number() {
    // spec/07 section 3.2; core:src/node/chainstatemanager_args.cpp:32-38.
    check(
        "-minimumchainwork",
        &[
            (&[], NONE),
            (&["-minimumchainwork=0x1f"], &["min_chain_work=1f"]),
            (&["-minimumchainwork=0"], &["min_chain_work=0"]),
            // Core's default for the public signet is the only one that the node does not have.
            (&["-testnet"], NONE),
            (&["-testnet4"], NONE),
            (&["-regtest"], NONE),
            (&["-signet"], &["min_chain_work=1090e9dc1520"]),
            (&["-signet", "-minimumchainwork=0"], &["min_chain_work=0"]),
            (&["-signet", "-signetchallenge=51"], NONE),
            (
                &["-minimumchainwork=xyz"],
                &["Error: Invalid minimum work specified (xyz), must be up to 64 hex digits"],
            ),
        ],
    );
    let signet = default_of("-minimumchainwork", "signet");
    assert_eq!(signet.trim_start_matches('0'), "1090e9dc1520");
}

#[test]
fn blocksdir_is_the_nodes_second_directory() {
    // spec/07 section 3.2, LA-055; core:src/common/args.cpp:298.
    let root = std::env::temp_dir().join(format!("rbw-mappings-blocksdir-{}", std::process::id()));
    let (data, blocks) = (root.join("data"), root.join("blocks"));
    for dir in [&data, &blocks] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let datadir = format!("-datadir={}", data.display());
    let given = |dir: &std::path::Path, more: &[&str]| {
        let option = format!("-blocksdir={}", dir.display());
        let argv = [&[datadir.as_str(), option.as_str()], more].concat();
        of(&argv, "-blocksdir")
    };
    let shown = blocks.display();
    let warning = |moved: u32| {
        format!(
            "[warning] -blocksdir={shown}: rbitcoin-node keeps a part of its block data there: on the main chain some {moved} GiB, while some 210 GiB stay in the data directory. The next starts need -blocksdir too"
        )
    };
    assert_eq!(
        given(&blocks, &[]),
        [
            format!("datadir_cold={shown}/blocks/rbitcoin"),
            warning(552)
        ]
    );
    // A directory for each chain, as Core has it, and less there with -prune.
    assert_eq!(
        given(&blocks, &["-regtest", "-prune=550"]),
        [
            format!("datadir_cold={shown}/regtest/blocks/rbitcoin"),
            warning(45)
        ]
    );
    // What is used without the option is no second directory, and one that is not there is Core's error, which the
    // start gives (core:src/init.cpp:998-1000).
    assert_eq!(given(&data, &[]), NONE);
    assert_eq!(given(&root.join("missing"), &[]), NONE);
    check("-blocksdir", &[(&[], NONE)]);
    assert_eq!(
        std::fs::read_dir(&blocks).unwrap().count(),
        0,
        "nothing was made there"
    );
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn prune_is_the_nodes_witness_pruning_or_refused() {
    // spec/07 section 3.2, decision D11; core:src/node/blockmanager_args.cpp:23-35;
    // core:src/init.cpp:1031-1039; core:test/functional/feature_pruning.py:123.
    const BELOW: &str =
        "Error: Prune configured below the minimum of 550 MiB.  Please use a higher number.";
    check(
        "-prune",
        &[
            (&[], NONE),
            (&["-prune=0"], NONE),
            (&["-noprune"], NONE),
            (
                &["-prune=550"],
                &[
                    "prune_seqsigwit=1",
                    "[warning] -prune=550: the target size has no effect: rbitcoin-node drops the signatures of the blocks before its last 288 and nothing else, so that on the main chain some 255 GiB stay. This data directory cannot be used without -prune again, and a wallet that has to read older blocks cannot follow the node",
                ],
            ),
            (
                &["-prune=1"],
                &["Refused: -prune=1: the node has no manual pruning: it has no pruneblockchain"],
            ),
            (&["-prune=2"], &[BELOW]),
            (&["-prune=549"], &[BELOW]),
            (
                &["-prune=-1"],
                &["Error: Prune cannot be configured with a negative value."],
            ),
            (
                &["-prune=550", "-txindex"],
                &["Error: Prune mode is incompatible with -txindex."],
            ),
            (
                &["-prune=550", "-reindex-chainstate"],
                &[
                    "Error: Prune mode is incompatible with -reindex-chainstate. Use full -reindex instead.",
                ],
            ),
        ],
    );
}

#[test]
fn blockfilterindex_and_peerblockfilters_follow_cores_checks() {
    // spec/07 sections 3.2 and 3.3; core:src/init.cpp:1000-1027;
    // core:test/functional/p2p_blockfilters.py:269, :274.
    const SERVES: &str = ": the node also serves the filters to its peers (BIP 157) once the index has reached the tip, as Bitcoin Core does only with -peerblockfilters=1";
    let warned = |value: &str| format!("[warning] -blockfilterindex={value}{SERVES}");
    assert_eq!(
        of(&["-blockfilterindex=1"], "-blockfilterindex"),
        ["block_filter_index=1".to_owned(), warned("1")]
    );
    assert_eq!(
        of(&["-blockfilterindex=basic"], "-blockfilterindex"),
        ["block_filter_index=1".to_owned(), warned("basic")]
    );
    check(
        "-blockfilterindex",
        &[
            (&[], NONE),
            (&["-blockfilterindex=0"], NONE),
            (
                &["-blockfilterindex=basic", "-peerblockfilters"],
                &["block_filter_index=1"],
            ),
            (
                &["-blockfilterindex=abc"],
                &["Error: Unknown -blockfilterindex value abc."],
            ),
        ],
    );
    check(
        "-peerblockfilters",
        &[
            (&[], NONE),
            (&["-peerblockfilters=0"], NONE),
            (&["-peerblockfilters", "-blockfilterindex=basic"], NONE),
            (
                &["-peerblockfilters"],
                &["Error: Cannot set -peerblockfilters without -blockfilterindex."],
            ),
        ],
    );
}

#[test]
fn asmap_is_a_file_that_holds_a_map() {
    // spec/07 section 3.3; core:src/init.cpp:1662-1682; core:test/functional/feature_asmap.py:112-126.
    let dir = std::env::temp_dir().join(format!("rbw-mappings-asmap-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("a \"map\".dat");
    let shown = file.to_str().unwrap().replace('"', "\\\"");
    let asked = format!("-asmap={}", file.to_str().unwrap());
    // One RETURN: every address is of the same autonomous system.
    std::fs::write(&file, [0, 0, 0]).unwrap();
    assert_eq!(
        of(&[&asked], "-asmap"),
        [format!("asmap={}", file.to_str().unwrap())]
    );
    for bad in [&b""[..], b"not a map", &[0, 0, 0, 0]] {
        std::fs::write(&file, bad).unwrap();
        assert_eq!(
            of(&[&asked], "-asmap"),
            [format!("Error: Could not parse asmap file \"{shown}\"")],
            "{bad:?}"
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(
        of(&[&asked], "-asmap"),
        [format!("Error: Could not find asmap file \"{shown}\"")]
    );
    // A folder is there, and is no map.
    let folder = std::env::temp_dir();
    let folder = folder.to_str().unwrap().trim_end_matches('/');
    assert_eq!(
        of(&[&format!("-asmap={folder}")], "-asmap"),
        [format!("Error: Could not parse asmap file \"{folder}\"")]
    );
    check(
        "-asmap",
        &[
            (&[], NONE),
            (&["-noasmap"], NONE),
            (
                &["-asmap"],
                &[
                    "Refused: -asmap=: the node has no embedded asmap; give the path of an asmap file",
                ],
            ),
            (
                &["-asmap=1"],
                &[
                    "Refused: -asmap=1: the node has no embedded asmap; give the path of an asmap file",
                ],
            ),
        ],
    );
}

// --------------------------------------------------------------------------------- section 3.3: listeners

#[test]
fn the_default_listeners_are_cores_bind_on_any_address() {
    // spec/07 section 3.3 (-listen), decision D12; core:src/net.cpp:3556-3569;
    // core:src/kernel/chainparams.cpp:153, :278, :385, :535, :624.
    let chains: [(&[&str], u16); 5] = [
        (NONE, 8333),
        (&["-testnet"], 18333),
        (&["-testnet4"], 48333),
        (&["-signet"], 38333),
        (&["-regtest"], 18444),
    ];
    for (chain, port) in chains {
        // And Core's default onion target, loopback on the next port (core:src/init.cpp:2215, :2270-2278).
        assert_eq!(
            of(chain, "-listen"),
            [
                format!("listen=[::]:{port}"),
                format!("listen=0.0.0.0:{port}"),
                format!("listen=127.0.0.1:{}=onion", port + 1),
            ],
            "{chain:?}"
        );
    }
    check(
        "-listen",
        &[
            (
                &["-port=1234"],
                &[
                    "listen=[::]:1234",
                    "listen=0.0.0.0:1234",
                    "listen=127.0.0.1:1235=onion",
                ],
            ),
            (
                &["-listen=1"],
                &[
                    "listen=[::]:8333",
                    "listen=0.0.0.0:8333",
                    "listen=127.0.0.1:8334=onion",
                ],
            ),
            // Core's target on port 65535 wraps to 0, which the node takes nowhere.
            (
                &["-port=65535"],
                &["listen=[::]:65535", "listen=0.0.0.0:65535"],
            ),
            (&["-listen=0"], &["listen=0"]),
            (&["-nolisten"], &["listen=0"]),
            // With -bind the lines are its own; -whitebind alone keeps Core's onion target
            // (core:src/init.cpp:2270-2278 looks at -bind only).
            (&["-bind=127.0.0.1"], NONE),
            (
                &["-whitebind=noban@127.0.0.1:8555"],
                &["listen=127.0.0.1:8334=onion"],
            ),
        ],
    );
    check("-port", &[(&["-port=1234"], NONE), (&[], NONE)]);
    // core:src/init.cpp:1289-1299; core:test/functional/feature_port.py:54, :56.
    check_stops(&[
        (&["-port=0"], "Error: Invalid port specified in -port: '0'"),
        (
            &["-port=65536"],
            "Error: Invalid port specified in -port: '65536'",
        ),
        (
            &["-port=18444x"],
            "Error: Invalid port specified in -port: '18444x'",
        ),
        (&["-noport"], "Error: Invalid port specified in -port: '0'"),
    ]);
}

#[test]
fn bind_gives_the_nodes_listen_lines() {
    // spec/07 section 3.3 (-bind); core:src/init.cpp:1306, :2213-2249.
    check(
        "-bind",
        &[
            (&[], NONE),
            (&["-bind=127.0.0.1"], &["listen=127.0.0.1:8333"]),
            (
                &["-bind=127.0.0.1", "-port=1234"],
                &["listen=127.0.0.1:1234"],
            ),
            (
                &["-regtest", "-bind=127.0.0.1"],
                &["listen=127.0.0.1:18444"],
            ),
            // core:test/functional/test_framework/test_node.py:260-261
            (
                &["-bind=0.0.0.0:11000", "-bind=127.0.0.1:21000=onion"],
                &["listen=0.0.0.0:11000", "listen=127.0.0.1:21000=onion"],
            ),
            (&["-bind=[::1]:8444"], &["listen=[::1]:8444"]),
            (&["-bind=::1"], &["listen=[::1]:8333"]),
            (
                &["-bind=[::ffff:127.0.0.1]:8444"],
                &["listen=127.0.0.1:8444"],
            ),
            // Core's onion bind is on the next port (core:src/init.cpp:2216).
            (&["-bind=127.0.0.1=onion"], &["listen=127.0.0.1:8334=onion"]),
            (
                &["-bind=127.0.0.1:8333=onion", "-bind=127.0.0.2:8334=onion"],
                &[
                    "Refused: -bind=127.0.0.2:8334=onion: the node takes one =onion listener, on a specific address",
                ],
            ),
            (
                &["-bind=0.0.0.0:8334=onion"],
                &[
                    "Refused: -bind=0.0.0.0:8334=onion: the node takes one =onion listener, on a specific address",
                ],
            ),
        ],
    );
    // Core's warning for a port another service owns: for a plain -bind, and for -port when Core binds on
    // any address (core:src/init.cpp:2217-2234, :2258-2269; core:src/netbase.cpp:866-958).
    let bad = |option: &str, port: u16| {
        format!(
            "Warning: {option} request to listen on port {port}. This port is considered \"bad\" and thus it is unlikely that any peer will connect to it. See doc/p2p-bad-ports.md for details and a full list."
        )
    };
    let (bind_22, port_6667) = (bad("-bind", 22), bad("-port", 6667));
    check(
        "-bind",
        &[
            (
                &["-bind=127.0.0.1:22"],
                &[bind_22.as_str(), "listen=127.0.0.1:22"],
            ),
            (
                &["-bind=127.0.0.1:22=onion"],
                &["listen=127.0.0.1:22=onion"],
            ),
        ],
    );
    check("-port", &[(&["-port=6667"], &[port_6667.as_str()])]);
    assert_eq!(
        all(&["-port=22", "-bind=127.0.0.1"])
            .iter()
            .filter(|line| line.starts_with("Warning: "))
            .collect::<Vec<_>>(),
        [&bind_22]
    );
    check_stops(&[
        (
            &["-bind=127.0.0.1:0"],
            "Error: Invalid port specified in -bind: '127.0.0.1:0'",
        ),
        (
            &["-bind=127.0.0.1:99999"],
            "Error: Invalid port specified in -bind: '127.0.0.1:99999'",
        ),
        (
            &["-bind=127.0.0.1:0=onion"],
            "Error: Invalid port specified in -bind: '127.0.0.1:0=onion'",
        ),
        (
            &["-bind=localhost"],
            "Error: Cannot resolve -bind address: 'localhost'",
        ),
        (
            &["-bind=127.0.0.1=tor"],
            "Error: Cannot resolve -bind address: '127.0.0.1=tor'",
        ),
        (&["-bind="], "Error: Cannot resolve -bind address: ''"),
        // core:src/init.cpp:1046-1050; core:test/functional/p2p_permissions.py:102.
        (
            &["-bind=127.0.0.1", "-listen=0"],
            "Error: Cannot set -bind or -whitebind together with -listen=0",
        ),
        (
            &["-whitebind=noban@127.0.0.1:8555", "-listen=0"],
            "Error: Cannot set -bind or -whitebind together with -listen=0",
        ),
        // core:src/init.cpp:1343-1368, :2365-2370.
        (
            &["-bind=127.0.0.1:8444", "-bind=127.0.0.1:8444"],
            "Error: Duplicate binding configuration for address 127.0.0.1:8444. Please check your -bind, -bind=...=onion and -whitebind settings.",
        ),
        (
            &["-bind=127.0.0.1:8444", "-whitebind=noban@127.0.0.1:8444"],
            "Error: Duplicate binding configuration for address 127.0.0.1:8444. Please check your -bind, -bind=...=onion and -whitebind settings.",
        ),
        // Without -bind Core binds its onion target, loopback on the next port (core:src/init.cpp:2274-2282).
        (
            &["-whitebind=127.0.0.1:8334"],
            "Error: Duplicate binding configuration for address 127.0.0.1:8334. Please check your -bind, -bind=...=onion and -whitebind settings.",
        ),
    ]);
}

#[test]
fn whitebind_and_whitelist_carry_cores_permissions() {
    // spec/07 section 3.3; core:src/net_permissions.cpp:26-146; core:src/init.cpp:1309.
    let idle = |value: &str| {
        format!(
            "[warning] {value}: the permissions mempool and bloomfilter have no effect: the node ends the connection to any peer that asks for its mempool or sends it a bloom filter (BIP 35, BIP 37)"
        )
    };
    let (idle_bind, idle_list) = (
        idle("-whitebind=relay,bloom@10.0.0.5:8555"),
        idle("-whitelist=mempool@fd00::/ffff:ffff::"),
    );
    check(
        "-whitebind",
        &[
            (&[], NONE),
            (
                &["-whitebind=noban@127.0.0.1:8555"],
                &["net_permission_bind=v1,noban@127.0.0.1:8555"],
            ),
            (
                &["-whitebind=relay,bloom@10.0.0.5:8555"],
                &[
                    "net_permission_bind=v1,relay,bloom@10.0.0.5:8555",
                    &idle_bind,
                ],
            ),
        ],
    );
    let out = "[warning] -whitelist=noban,in,out@127.0.0.1: the node gives these permissions to every peer of the network that it connects to, where Bitcoin Core gives them only to those that -connect, -addnode or the addnode RPC names";
    check(
        "-whitelist",
        &[
            (&[], NONE),
            // core:test/functional/test_framework/test_framework.py:452
            (
                &["-whitelist=noban,in,out@127.0.0.1"],
                &["net_permission=noban,in,out@127.0.0.1/32", out],
            ),
            (&["-whitelist=127.0.0.1"], &["net_permission=127.0.0.1/32"]),
            (
                &["-whitelist=relay@10.0.0.0/8", "-whitelist=[::1]/128"],
                &["net_permission=relay@10.0.0.0/8", "net_permission=::1/128"],
            ),
            // A netmask Core takes is the same network as its prefix length (core:src/netaddress.cpp:967-995).
            (
                &["-whitelist=1.2.3.0/255.255.255.0"],
                &["net_permission=1.2.3.0/24"],
            ),
            (
                &["-whitelist=mempool@fd00::/ffff:ffff::"],
                &["net_permission=mempool@fd00::/32", &idle_list],
            ),
            (
                &["-whitelist=1.2.3.0/255.0.255.0"],
                &["Error: Invalid netmask specified in -whitelist: '1.2.3.0/255.0.255.0'"],
            ),
            (
                &["-whitelist=1.2.3.0/ffff::"],
                &["Error: Invalid netmask specified in -whitelist: '1.2.3.0/ffff::'"],
            ),
        ],
    );
    check_stops(&[
        (
            &["-whitebind=noban@127.0.0.1"],
            "Error: Need to specify a port with -whitebind: '127.0.0.1'",
        ),
        (
            &["-whitebind=noban@127.0.0.1:0"],
            "Error: Invalid port specified in -whitebind: 'noban@127.0.0.1:0'",
        ),
        (
            &["-whitebind=noban@localhost:8555"],
            "Error: Cannot resolve -whitebind address: 'localhost:8555'",
        ),
        (
            &["-whitebind=oops@127.0.0.1:8555"],
            "Error: Invalid P2P permission: 'oops'",
        ),
        // The node's own `v1` is not a permission of Core's.
        (
            &["-whitebind=v1@127.0.0.1:8555"],
            "Error: Invalid P2P permission: 'v1'",
        ),
        (
            &["-whitebind=noban,out@127.0.0.1:8555"],
            "Error: whitebind may only be used for incoming connections (\"out\" was passed)",
        ),
        // core:test/functional/p2p_permissions.py:99-100
        (
            &["-whitelist=oopsie@127.0.0.1"],
            "Error: Invalid P2P permission: 'oopsie'",
        ),
        (
            &["-whitelist=noban@127.0.0.1:230"],
            "Error: Invalid netmask specified in -whitelist: '127.0.0.1:230'",
        ),
        (
            &["-whitelist=1.2.3.4/33"],
            "Error: Invalid netmask specified in -whitelist: '1.2.3.4/33'",
        ),
        (
            &["-whitelist=in@1.2.3.4"],
            "Error: Only direction was set, no permissions: 'in@1.2.3.4'",
        ),
    ]);
}

/// A listener of Core's takes v1 connections and those of v2, one of the node's v2 alone, unless it is a `-whitebind`
/// with the node's own permission `v1` (`rbitcoin:crates/rbitcoin-net/src/v1.rs:210-238`), which it takes on a loopback
/// or private address, at another port than its first plain listener and its `=onion` one
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:967-1006`).
#[test]
fn a_whitebind_takes_v1_connections_where_the_node_lets_it() {
    let own = own("because the node needs one beside those of -whitebind that take v1 connections");
    let [own_line, own_note] = &own;
    let only_v2 = |value: &str| {
        format!(
            "[warning] {value}: this listener takes v2 connections only (BIP 324), so a program that knows only v1 cannot use it; on a loopback or private address, at a port that no -bind has, it takes both"
        )
    };
    const ONION: &str = "listen=127.0.0.1:8334=onion";
    let cases: [(&[&str], Vec<&str>); 13] = [
        // The bare form names its permissions, as the node would give them (core:src/net.cpp:586-592).
        (
            &["-whitebind=127.0.0.1:8555"],
            vec![
                own_line,
                own_note,
                ONION,
                "net_permission_bind=v1,noban,mempool,relay@127.0.0.1:8555",
            ],
        ),
        (
            &[
                "-whitebind=127.0.0.1:8555",
                "-whitelistrelay=0",
                "-whitelistforcerelay=1",
            ],
            vec![
                own_line,
                own_note,
                ONION,
                "net_permission_bind=v1,noban,mempool,forcerelay@127.0.0.1:8555",
            ],
        ),
        // One that names none has none.
        (
            &["-bind=1.2.3.4", "-whitebind=@127.0.0.1:8555"],
            vec![
                "listen=1.2.3.4:8333",
                "net_permission_bind=v1,@127.0.0.1:8555",
            ],
        ),
        (
            &["-bind=127.0.0.1", "-whitebind=noban@192.168.1.5:8555"],
            vec![
                "listen=127.0.0.1:8333",
                "net_permission_bind=v1,noban@192.168.1.5:8555",
            ],
        ),
        (
            &[
                "-bind=127.0.0.1",
                "-whitebind=noban@100.64.0.5:8555",
                "-whitebind=noban@[fd00::5]:8555",
                "-whitebind=noban@[::1]:8555",
            ],
            vec![
                "listen=127.0.0.1:8333",
                "net_permission_bind=v1,noban@100.64.0.5:8555",
                "net_permission_bind=v1,noban@[fd00::5]:8555",
                "net_permission_bind=v1,noban@[::1]:8555",
            ],
        ),
        // The port of another -bind than the first is no obstacle.
        (
            &[
                "-bind=127.0.0.1",
                "-bind=127.0.0.1:8555",
                "-whitebind=noban@127.0.0.2:8555",
            ],
            vec![
                "listen=127.0.0.1:8333",
                "listen=127.0.0.1:8555",
                "net_permission_bind=v1,noban@127.0.0.2:8555",
            ],
        ),
        (
            &["-bind=127.0.0.1", "-whitebind=noban@127.0.0.2:8333"],
            vec![
                "listen=127.0.0.1:8333",
                "net_permission_bind=noban@127.0.0.2:8333",
                "V2:-whitebind=noban@127.0.0.2:8333",
            ],
        ),
        (
            &["-whitebind=noban@127.0.0.2:8334", "-whitebind=1.2.3.4:8555"],
            vec![
                ONION,
                "net_permission_bind=noban@127.0.0.2:8334",
                "V2:-whitebind=noban@127.0.0.2:8334",
                "net_permission_bind=1.2.3.4:8555",
                "V2:-whitebind=1.2.3.4:8555",
            ],
        ),
        // A public address, and one of every interface: no v1 there, and then it is the node's first listener.
        (
            &[
                "-whitebind=noban,relay@[::1]:8555",
                "-whitebind=@0.0.0.0:8556",
            ],
            vec![
                ONION,
                "net_permission_bind=v1,noban,relay@[::1]:8555",
                "net_permission_bind=@0.0.0.0:8556",
                "V2:-whitebind=@0.0.0.0:8556",
            ],
        ),
        // At the port of the one that cannot, the one before it cannot either.
        (
            &[
                "-whitebind=noban@127.0.0.1:8555",
                "-whitebind=relay@1.2.3.4:8555",
            ],
            vec![
                ONION,
                "net_permission_bind=noban@127.0.0.1:8555",
                "V2:-whitebind=noban@127.0.0.1:8555",
                "net_permission_bind=relay@1.2.3.4:8555",
                "V2:-whitebind=relay@1.2.3.4:8555",
            ],
        ),
        (
            &["-bind=127.0.0.1", "-whitebind=noban@[fc00::5]:8555"],
            vec![
                "listen=127.0.0.1:8333",
                "net_permission_bind=noban@[fc00::5]:8555",
                "V2:-whitebind=noban@[fc00::5]:8555",
            ],
        ),
        // With only the one for Tor beside it, too.
        (
            &[
                "-bind=127.0.0.1:8334=onion",
                "-whitebind=noban@127.0.0.1:8555",
            ],
            vec![
                own_line,
                own_note,
                ONION,
                "net_permission_bind=v1,noban@127.0.0.1:8555",
            ],
        ),
        // Nobody gets in, so there is no listener.
        (
            &[
                "-whitebind=127.0.0.1:8555",
                "-bind=127.0.0.1:8556",
                "-maxconnections=11",
            ],
            vec!["listen=0"],
        ),
    ];
    for (argv, expected) in cases {
        let expected: Vec<String> = expected
            .into_iter()
            .map(|line| {
                line.strip_prefix("V2:")
                    .map_or_else(|| line.to_owned(), only_v2)
            })
            .collect();
        assert_eq!(listeners(argv), expected, "{argv:?}");
    }
}

/// The I2P router brings its peers to the port of the node's first plain listener, at 127.0.0.1, and so does Tor where
/// no listener is marked `=onion` (`rbitcoin:crates/rbitcoin-node/src/run.rs:919-958`): they get one that is for nobody
/// else.
#[test]
fn the_peers_of_i2p_and_tor_come_in_at_a_listener_of_their_own() {
    let own = own(FOR_FORWARDERS);
    let [own_line, own_note] = &own;
    const SAM: &str = "-i2psam=127.0.0.1:7656";
    const ELSEWHERE: &str = "-i2psam=192.0.2.1:7656";
    const ACCEPTS: &str = "i2p_accept_incoming=1";
    const OUT_OF_REACH: &str = "[warning] -i2psam=192.0.2.1:7656: nobody can connect to this node over I2P, because the node has the router bring such peers to 127.0.0.1, and this router is on another machine; with a router on this one they can";
    const USUAL: [&str; 3] = [
        "listen=[::]:8333",
        "listen=0.0.0.0:8333",
        "listen=127.0.0.1:8334=onion",
    ];
    let cases: [(&[&str], Vec<&str>); 13] = [
        (
            &[SAM],
            [&[own_line.as_str(), own_note][..], &USUAL, &[ACCEPTS]].concat(),
        ),
        (
            &[SAM, "-bind=1.2.3.4"],
            vec![own_line, own_note, "listen=1.2.3.4:8333", ACCEPTS],
        ),
        (
            &[SAM, "-bind=127.0.0.1:8334=onion"],
            vec![own_line, own_note, "listen=127.0.0.1:8334=onion", ACCEPTS],
        ),
        // What they come in at is not the -whitebind, which gives permissions. And the first listener is another then,
        // so that a -whitebind at the port of -bind can take v1 connections.
        (
            &[SAM, "-bind=127.0.0.1", "-whitebind=noban@127.0.0.2:8333"],
            vec![
                own_line,
                own_note,
                "listen=127.0.0.1:8333",
                ACCEPTS,
                "net_permission_bind=v1,noban@127.0.0.2:8333",
            ],
        ),
        (&[SAM, "-i2pacceptincoming=0"], USUAL.to_vec()),
        (&[ELSEWHERE], [&USUAL[..], &[OUT_OF_REACH]].concat()),
        (&[ELSEWHERE, "-i2pacceptincoming=0"], USUAL.to_vec()),
        (&[SAM, "-maxconnections=11"], vec!["listen=0"]),
        (&[ELSEWHERE, "-maxconnections=11"], vec!["listen=0"]),
        // The onion service has Core's target, or the one that is named; without both it needs one.
        (&["-listenonion=1"], USUAL.to_vec()),
        (
            &["-listenonion=1", "-bind=1.2.3.4"],
            vec![own_line, own_note, "listen=1.2.3.4:8333"],
        ),
        (
            &[
                "-listenonion=1",
                "-bind=1.2.3.4",
                "-bind=127.0.0.1:8334=onion",
            ],
            vec!["listen=1.2.3.4:8333", "listen=127.0.0.1:8334=onion"],
        ),
        (
            &["-listenonion=1", "-port=65535"],
            vec![
                own_line,
                own_note,
                "listen=[::]:65535",
                "listen=0.0.0.0:65535",
            ],
        ),
    ];
    for (argv, expected) in cases {
        assert_eq!(listeners(argv), expected, "{argv:?}");
    }
}

/// Where the node takes a connection from this machine for one of Tor's or of the I2P router's, a rule of `-whitelist`
/// for it does not hold (`rbitcoin:crates/rbitcoin-net/src/peers.rs:2598-2617`).
#[test]
fn a_whitelist_rule_for_this_machine_does_not_hold_beside_forwarded_peers() {
    const SAM: &str = "-i2psam=127.0.0.1:7656";
    const LOST: &str = "a connection from this machine does not get these permissions, because the peers that the I2P router or Tor brings come from here too; a -whitebind at a port of its own gives them";
    let onion = "-externalip=abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";
    for (rule, argv, lost) in [
        ("noban@127.0.0.1", &[][..], false),
        ("noban@127.0.0.1", &[SAM], true),
        ("noban@0.0.0.0/0", &[SAM], true),
        ("noban@[::1]", &[SAM], true),
        ("noban@10.0.0.0/8", &[SAM], false),
        ("noban@127.0.0.1", &[SAM, "-i2pacceptincoming=0"], false),
        ("noban@127.0.0.1", &[SAM, "-maxconnections=11"], false),
        ("noban@127.0.0.1", &["-i2psam=192.0.2.1:7656"], false),
        // Tor's have a listener of their own, but for a -bind that is not marked.
        ("noban@127.0.0.1", &["-listenonion=1"], false),
        (
            "noban@127.0.0.1",
            &["-listenonion=1", "-bind=1.2.3.4"],
            true,
        ),
        ("noban@127.0.0.1", &[onion], false),
        ("noban@127.0.0.1", &[onion, "-bind=127.0.0.1"], true),
    ] {
        let option = format!("-whitelist={rule}");
        let found = of(&[&[option.as_str()], argv].concat(), "-whitelist");
        assert!(found[0].starts_with("net_permission=noban@"), "{found:?}");
        let warned = found[1..] == [format!("[warning] {option}: {LOST}")];
        assert_eq!(warned, lost, "{rule} {argv:?}: {found:?}");
        assert_eq!(found.len(), if lost { 2 } else { 1 }, "{found:?}");
    }
    // A rule for what the node connects to is not in question.
    let found = of(&["-whitelist=noban,out@127.0.0.1", SAM], "-whitelist");
    assert!(found.len() == 2 && !found[1].contains(LOST), "{found:?}");
}

// ------------------------------------------------------------------------------------ section 3.3: peers

/// An onion address and one of I2P, by their form.
const ONION: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";
const I2P: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst.b32.i2p";
const PROXY: &str = "-proxy=127.0.0.1:9050";
const TOR: &str = "-onion=127.0.0.1:9050";
const SAM: &str = "-i2psam=127.0.0.1:7656";

/// Why the node cannot connect to a peer, or not while it catches up with the chain.
const NO_TOR: &str = "the node reaches onion addresses only through -proxy or -onion";
const NO_I2P: &str = "the node reaches I2P addresses only with -i2psam";
const NO_NAMES: &str = "behind -proxy the node connects to a peer by its name only once it has caught up with the chain, and for that it needs another peer; give the peer's address";
const LEFT_OUT: &str = "-onlynet leaves out the network of this peer, and the node, unlike Bitcoin Core, then does not connect to it to catch up with the chain";
const NO_CJDNS: &str = "the node takes an address of fc00::/8 for one of CJDNS, and connects to it only with -cjdnsreachable=1";

#[test]
fn connect_is_exclusive_and_connecting_to_nobody_is_refused() {
    // spec/07 section 3.3, decision D21; core:src/init.cpp:2330-2338.
    const NOBODY: &str = "Refused: -connect=0: the node cannot be told to connect to nobody: it has no such switch and would still dial the peers of its peers file";
    check(
        "-connect",
        &[
            (&[], NONE),
            (
                &["-connect=1.2.3.4:8333", "-connect=node.example"],
                &["connect=1.2.3.4:8333", "connect=node.example"],
            ),
            (&["-connect=0"], &[NOBODY]),
            (&["-connect=0", "-connect=0"], &[NOBODY]),
            (&["-noconnect"], &[NOBODY]),
            // Beside another value a 0 is one more name for Core, and nobody has it.
            (
                &["-connect=0", "-connect=1.2.3.4"],
                &["connect=1.2.3.4:8333"],
            ),
        ],
    );
    // The soft-sets that come with it reach the node too (core:src/init.cpp:807-814).
    let lines = all(&["-connect=1.2.3.4"]);
    for line in [
        "connect=1.2.3.4:8333",
        "no_seeds=1",
        "no_discover=1",
        "listen=0",
    ] {
        assert!(lines.contains(&line.to_owned()), "{line}: {lines:?}");
    }
}

/// The node takes an address without a port for the name of a host
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:2274-2299`), so it is given the port that Core would take.
#[test]
fn a_peer_is_given_to_the_node_with_its_port() {
    let onion = format!("-connect={ONION}");
    let i2p = format!("-connect={I2P}");
    let cases: [(&[&str], String); 10] = [
        (&["-connect=1.2.3.4"], "1.2.3.4:8333".to_owned()),
        (&["-connect=1.2.3.4:9000"], "1.2.3.4:9000".to_owned()),
        (
            &["-regtest", "-connect=1.2.3.4"],
            "1.2.3.4:18444".to_owned(),
        ),
        (&["-connect=2600::1"], "[2600::1]:8333".to_owned()),
        (&["-connect=[2600::1]:9000"], "[2600::1]:9000".to_owned()),
        // The same address for Core.
        (&["-connect=::ffff:1.2.3.4"], "1.2.3.4:8333".to_owned()),
        (
            &["-connect=node.example:9000"],
            "node.example:9000".to_owned(),
        ),
        (&[&onion, TOR], format!("{ONION}:8333")),
        // An I2P address has no ports (core:src/net.cpp:3509-3517).
        (&[&i2p, SAM], format!("{I2P}:0")),
        (
            &["-connect=fc00::1", "-cjdnsreachable"],
            "[fc00::1]:8333".to_owned(),
        ),
    ];
    for (argv, peer) in cases {
        assert_eq!(of(argv, "-connect"), [format!("connect={peer}")]);
        // -seednode is read the same way, but for the name of a host.
        let argv: Vec<String> = argv
            .iter()
            .map(|arg| arg.replace("-connect=", "-seednode="))
            .collect();
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let expected = if peer.starts_with("node.") {
            "Refused: -seednode=node.example:9000: the node takes an IP address, an onion address or an I2P address here, not a host name".to_owned()
        } else {
            format!("seed_node={peer}")
        };
        assert_eq!(of(&argv, "-seednode"), [expected]);
    }
    for (value, reason) in [
        ("", "it is neither an address nor a host name"),
        ("a b", "it is neither an address nor a host name"),
        ("node..example", "it is neither an address nor a host name"),
        ("1.2.3.4/32", "it is neither an address nor a host name"),
        ("1.2.3.4:0", "the node needs a port other than 0"),
        ("node.example:0", "the node needs a port other than 0"),
        (
            "0.0.0.0",
            "the address is not one a connection can be made to",
        ),
        (
            "2001:db8::1",
            "the address is not one a connection can be made to",
        ),
        // A start with it would end in the node, which reads the address.
        ("node.onion", "it is not a complete onion or I2P address"),
        ("node.B32.I2P", "it is not a complete onion or I2P address"),
    ] {
        for option in ["-connect", "-seednode", "-addnode"] {
            if option == "-addnode" && value.is_empty() {
                continue;
            }
            let given = format!("{option}={value}");
            assert_eq!(
                of(&[&given, TOR, SAM], option),
                [format!("Refused: {given}: {reason}")]
            );
        }
    }
}

/// spec/07 section 3.3, LA-057: the node has no conf key for such a peer, so it is named to the node when that starts
/// to serve, with the text of the option: `addnode <peer> remove` has to give the same again
/// (`core:src/net.cpp:3862-3872`).
#[test]
fn a_peer_to_add_is_named_to_the_node_as_it_was_given() {
    let (onion, i2p) = (format!("-addnode={ONION}"), format!("-addnode={I2P}:0"));
    for given in [
        "1.2.3.4",
        "1.2.3.4:9000",
        "2600::1",
        "[2600::1]",
        "[2600::1]:9000",
        "node.example",
        "node.example:9000",
        // Neither program asks for -cjdnsreachable here.
        "fc00::1",
    ] {
        let option = format!("-addnode={given}");
        for more in [
            &[][..],
            &["-regtest"],
            &["-connect=1.2.3.5"],
            &["-onlynet=ipv6"],
            &["-onlynet=ipv4"],
            &[PROXY],
        ] {
            let argv = [&[option.as_str()], more].concat();
            assert_eq!(
                of(&argv, "-addnode"),
                [format!("addnode {given} add")],
                "{argv:?}"
            );
        }
    }
    // What the node would read otherwise than Core: brackets around what is no IPv6 address, and an IPv4 address that
    // is written as one of IPv6.
    for (given, named) in [
        ("[1.2.3.4]", "1.2.3.4:8333"),
        ("[1.2.3.4]:9000", "1.2.3.4:9000"),
        ("::ffff:1.2.3.4", "1.2.3.4:8333"),
        ("[::ffff:1.2.3.4]:9000", "1.2.3.4:9000"),
        ("[node.example]", "node.example"),
        ("[node.example]:9000", "node.example:9000"),
    ] {
        let option = format!("-addnode={given}");
        assert_eq!(
            of(&[&option], "-addnode"),
            [format!("addnode {named} add")],
            "{given}"
        );
    }
    const EMPTY: &str = "[warning] Ignoring empty -addnode value";
    check(
        "-addnode",
        &[
            (&[], NONE),
            (&["-addnode=1.2.3.4", "-noaddnode"], NONE),
            (
                &["-addnode=node.example", "-addnode=1.2.3.4"],
                &["addnode node.example add", "addnode 1.2.3.4 add"],
            ),
            // core:src/init.cpp:2196-2204
            (&["-addnode="], &[EMPTY]),
            (
                &["-addnode= ", "-addnode=1.2.3.4"],
                &[EMPTY, "addnode 1.2.3.4 add"],
            ),
        ],
    );
    // A network that the node has no way to: it is named all the same, as Core keeps on trying it.
    for (option, way, problem) in [(&onion, TOR, NO_TOR), (&i2p, SAM, NO_I2P)] {
        let named = format!("{} add", option.replace("-addnode=", "addnode "));
        let warned = [named, format!("[warning] {option}: {problem}")];
        assert_eq!(of(&[option, way], "-addnode"), warned[..1]);
        assert_eq!(of(&[option], "-addnode"), warned);
    }
}

/// Until it has caught up with the chain the node does not connect to every peer that `-connect` names
/// (`rbitcoin:crates/rbitcoin-ibd/src/ibd/dial.rs:297-302`), and with none left it goes on trying without end.
#[test]
fn a_peer_that_the_node_cannot_catch_up_from_is_refused_or_warned_of() {
    let onion = format!("{ONION}:8333");
    let i2p = format!("{I2P}:0");
    let cases: [(&[&str], &str, &str); 9] = [
        (&[], &onion, NO_TOR),
        (&["-onion=0"], &onion, NO_TOR),
        (&[TOR], &i2p, NO_I2P),
        (&[PROXY], "node.example", NO_NAMES),
        (&["-onlynet=ipv6"], "1.2.3.5:8333", LEFT_OUT),
        (&["-onlynet=ipv4"], "[2600::1]:8333", LEFT_OUT),
        (&[TOR, "-onlynet=ipv4"], &onion, LEFT_OUT),
        (&[SAM, "-onlynet=IPv4"], &i2p, LEFT_OUT),
        (
            &[TOR, "-onlynet=onion", "-onlynet=ipv4", SAM],
            &i2p,
            LEFT_OUT,
        ),
    ];
    for (options, peer, reason) in cases {
        let named = format!("-connect={peer}");
        let argv = [options, &[named.as_str()]].concat();
        assert_eq!(
            of(&argv, "-connect"),
            [format!("Refused: {named}: {reason}")],
            "{argv:?}"
        );
        // Beside one that it can connect to, it is a warning: later the node connects to it, or tries to.
        let other = if options.contains(&"-onlynet=ipv6") {
            "[2600::2]:8333"
        } else {
            "1.2.3.4:8333"
        };
        let reachable = format!("-connect={other}");
        let argv = [options, &[named.as_str(), &reachable]].concat();
        assert_eq!(
            of(&argv, "-connect"),
            [
                format!("connect={peer}"),
                format!("connect={other}"),
                format!("[warning] {named}: {reason}"),
            ],
            "{argv:?}"
        );
    }
    // The node does not start with a CJDNS peer that it cannot connect to, whoever else is named.
    for argv in [
        &["-connect=fc00::1"][..],
        &["-connect=1.2.3.4", "-connect=fc00::1"],
        &["-connect=fc00::1", "-cjdnsreachable=0"],
    ] {
        let refused = format!("Refused: -connect=fc00::1: {NO_CJDNS}");
        assert_eq!(of(argv, "-connect"), [refused], "{argv:?}");
    }
    // A name is looked up where -onlynet leaves IPv4 or IPv6, and nothing is wrong with these.
    for argv in [
        &["-connect=node.example"][..],
        &["-connect=node.example", "-onlynet=ipv6"],
        &["-connect=node.example", TOR, "-onlynet=ipv4"],
    ] {
        assert_eq!(of(argv, "-connect"), ["connect=node.example"], "{argv:?}");
    }
    assert_eq!(
        of(
            &["-connect=node.example", TOR, "-onlynet=onion"],
            "-connect"
        ),
        [format!("Refused: -connect=node.example: {LEFT_OUT}")]
    );
    // What is wrong with a proxy is the proxy's to say, and it comes first.
    let lines = all(&["-connect=node.example", "-proxy=127.0.0.1:9050=ipv4"]);
    assert!(
        lines.contains(&"connect=node.example".to_owned()),
        "{lines:?}"
    );
}

#[test]
fn a_seed_node_is_only_for_a_start_without_connect() {
    // spec/07 section 3.3; core:src/init.cpp:2328-2341.
    const IGNORED: &str = "[note] -seednode is ignored when -connect is used";
    let onion = format!("-seednode={ONION}");
    let i2p = format!("-seednode={I2P}:0");
    check(
        "-seednode",
        &[
            (&[], NONE),
            (
                &["-seednode=1.2.3.4", "-seednode=1.2.3.5:9000"],
                &["seed_node=1.2.3.4:8333", "seed_node=1.2.3.5:9000"],
            ),
            // The node connects to one whatever -onlynet says, as Core does.
            (
                &["-seednode=1.2.3.4", "-onlynet=ipv6"],
                &["seed_node=1.2.3.4:8333"],
            ),
            (&["-seednode=1.2.3.4", "-connect=1.2.3.5"], &[IGNORED]),
            // Core says it only where -connect names somebody.
            (&["-seednode=1.2.3.4", "-connect=0"], NONE),
            (&["-seednode=1.2.3.4", "-noconnect"], NONE),
            (&["-connect=1.2.3.5"], NONE),
        ],
    );
    assert_eq!(
        of(&[&onion], "-seednode"),
        [
            format!("seed_node={ONION}:8333"),
            format!("[warning] {onion}: {NO_TOR}")
        ]
    );
    assert_eq!(
        of(&[&i2p, TOR], "-seednode"),
        [
            format!("seed_node={I2P}:0"),
            format!("[warning] {i2p}: {NO_I2P}")
        ]
    );
    assert_eq!(of(&[&onion, PROXY], "-seednode").len(), 1);
}

/// `-signetseednode` names whom Core asks in the place of its own DNS seeds
/// (`core:src/kernel/chainparams.cpp:499-501`).
#[test]
fn a_signet_seed_takes_the_place_of_the_nodes_own_seeds() {
    const SEED: &str = "-signetseednode=1.2.3.4";
    const CUSTOM: &str = "-signetchallenge=51";
    check(
        "-signetseednode",
        &[
            (&["-signet"], NONE),
            (
                &["-signet", SEED, "-signetseednode=1.2.3.5:9000"],
                &["seed_node=1.2.3.4:38333", "seed_node=1.2.3.5:9000"],
            ),
            (&["-signet", CUSTOM, SEED], &["seed_node=1.2.3.4:38333"]),
            // Core reads it on signet alone (core:src/chainparams.cpp:99-103).
            (&[SEED], NONE),
            (&["-regtest", "-signetseednode=seed.example"], NONE),
            // It asks no DNS seed then.
            (&["-signet", SEED, "-dnsseed=0"], NONE),
            (&["-signet", SEED, "-connect=1.2.3.6"], NONE),
            (&["-signet", SEED, "-connect=1.2.3.6", "-dnsseed=1"], NONE),
            (&["-signet", SEED, "-onlynet=onion", TOR], NONE),
            (
                &["-signet", "-signetseednode=seed.example"],
                &[
                    "Refused: -signetseednode=seed.example: the node takes an IP address, an onion address or an I2P address here, not a host name",
                ],
            ),
        ],
    );
    let onion = format!("-signetseednode={ONION}");
    assert_eq!(
        of(&["-signet", &onion], "-signetseednode"),
        [
            format!("seed_node={ONION}:38333"),
            format!("[warning] {onion}: {NO_TOR}")
        ]
    );
    // The node has one switch for its DNS seeds and its fixed ones.
    check(
        "-dnsseed",
        &[
            (
                &["-signet", SEED, "-signetseednode=1.2.3.5"],
                &[
                    "no_seeds=1",
                    "[warning] -signetseednode=1.2.3.4: the node's fixed seeds are off too, because it has one switch for both",
                ],
            ),
            (&["-signet", SEED, "-fixedseeds=0"], &["no_seeds=1"]),
            (&["-signet", SEED, "-connect=1.2.3.6"], &["no_seeds=1"]),
            (&["-signet", SEED, "-connect=1.2.3.6", "-dnsseed=1"], NONE),
            // On a signet of its own the node has no seeds, as Core has none
            // (rbitcoin:crates/rbitcoin-node/src/run.rs:2097-2102).
            (&["-signet", CUSTOM, SEED], NONE),
            (&["-signet"], NONE),
            (&[SEED], NONE),
        ],
    );
    check(
        "-fixedseeds",
        &[
            (&["-signet", SEED, "-fixedseeds=0"], NONE),
            (
                &["-signet", "-fixedseeds=0"],
                &[
                    "[warning] -fixedseeds=0 has no effect with rbitcoin-node: the node has one switch for its fixed seeds and its DNS seeds; -dnsseed=0 turns both off",
                ],
            ),
        ],
    );
}

/// The node has one switch for its DNS seeds and its fixed ones
/// (`rbitcoin:crates/rbitcoin-node/src/run.rs:2078-2116`).
#[test]
fn the_seeds_are_turned_off_where_core_would_use_none() {
    const BOTH: &[&str] = &[
        "no_seeds=1",
        "[warning] -dnsseed=0: the node's fixed seeds are off too, because it has one switch for both",
    ];
    const NO_SEEDS: &[&str] = &["no_seeds=1"];
    check(
        "-dnsseed",
        &[
            (&[], NONE),
            (&["-dnsseed=1"], NONE),
            (&["-dnsseed=0"], BOTH),
            (&["-nodnsseed"], BOTH),
            (&["-dnsseed=0", "-fixedseeds=0"], NO_SEEDS),
            // With -connect Core uses neither (core:src/init.cpp:807-812).
            (&["-connect=1.2.3.4"], NO_SEEDS),
            (&["-connect=1.2.3.4", "-dnsseed=0"], NO_SEEDS),
            (&["-connect=1.2.3.4", "-dnsseed=1"], NONE),
            // core:src/init.cpp:2343-2345
            (
                &["-connect=1.2.3.4", "-dnsseed=1", PROXY],
                &["[note] -dnsseed is ignored when -connect is used and -proxy is specified"],
            ),
            (&["-dnsseed=1", PROXY], NONE),
            // Without IPv4 and IPv6 Core turns its DNS seeds off (core:src/init.cpp:865-874), and has its fixed ones.
            // There the node asks no DNS seed either, and has nobody but the fixed ones to start from.
            (&["-onlynet=onion", TOR], NONE),
            (&["-onlynet=onion", TOR, "-dnsseed=0"], NONE),
            (&["-onlynet=onion", TOR, "-fixedseeds=0"], NO_SEEDS),
            (&["-onlynet=onion", TOR, "-connect=1.2.3.4"], NO_SEEDS),
            (&["-onlynet=onion", "-onlynet=IPv4", TOR], NONE),
            (
                &["-onlynet=onion", "-onlynet=IPv4", TOR, "-dnsseed=0"],
                BOTH,
            ),
        ],
    );
}

/// The node's `no_discover` would keep an `external_ip` unannounced, which Core's `-discover=0` does not
/// (`core:src/net.cpp:285`, `core:test/functional/p2p_addr_selfannouncement.py`).
#[test]
fn discovery_that_is_off_leaves_a_named_address_alone() {
    check(
        "-discover",
        &[
            (&["-discover=0"], OFF),
            (&["-externalip=1.2.3.4"], NONE),
            (&["-externalip=1.2.3.4", "-discover=0"], NONE),
            (&["-noexternalip", "-discover=0"], OFF),
            // Nothing is announced without a listener, and -proxy and -connect turn that off.
            (&["-externalip=1.2.3.4", "-listen=0"], OFF),
            (&["-externalip=1.2.3.4", "-proxy=127.0.0.1"], OFF),
            (&["-externalip=1.2.3.4", "-connect=1.2.3.5"], OFF),
            // The node opens no listener without an inbound slot: 11 are Core's outbound ones.
            (&["-externalip=1.2.3.4", "-maxconnections=11"], OFF),
            (&["-externalip=1.2.3.4", "-maxconnections=12"], NONE),
            (
                &["-externalip=1.2.3.4", "-proxy=127.0.0.1", "-listen=1"],
                NONE,
            ),
        ],
    );
}

/// Core's `-discover=1` also tells a peer the address which that peer reports (`core:src/net.cpp:234-267`). The node
/// does it at the port of its first listener, unless that is on loopback
/// (`rbitcoin:crates/rbitcoin-node/src/run.rs:3988-3994`).
#[test]
fn discovery_asks_the_peers_where_the_node_would_announce_the_right_port() {
    let not_in_full = |why: &str| {
        format!(
            "[note] Bitcoin Core's -discover=1 does not hold in full: rbitcoin-node does not look for its address, and {why}. An address that others are to know is one for -externalip."
        )
    };
    let port = not_in_full(
        "it announces the one its peers report only for its first listener, which is not the one to announce here",
    );
    let port = &[port.as_str()][..];
    let proxied =
        not_in_full("it announces none that a peer reports which it reaches through -proxy");
    let proxied = &[proxied.as_str()][..];
    check(
        "-discover",
        &[
            (&[], ASKS),
            (&["-discover=1"], ASKS),
            (&["-port=1234"], ASKS),
            (&["-externalip=1.2.3.4", "-discover=1"], ASKS),
            (&["-bind=1.2.3.4"], ASKS),
            (&["-bind=192.168.1.5:7777"], ASKS),
            (&["-bind=127.0.0.1:8334=onion", "-bind=0.0.0.0"], ASKS),
            (&["-whitebind=relay@1.2.3.4:7777"], ASKS),
            // Core announces the first port that a -bind names (core:src/net.cpp:139-163).
            (&["-bind=1.2.3.4", "-bind=1.2.3.5:7777"], port),
            (&["-bind=127.0.0.1", "-bind=1.2.3.4"], port),
            // One with noban does not count for the port, but it is the first listener.
            (&["-whitebind=noban@1.2.3.4:7777"], port),
            // The first listener is the launcher's own.
            (&["-i2psam=127.0.0.1"], port),
            (&["-listenonion=1", "-bind=1.2.3.4"], port),
            // Only programs on this machine can connect: there is no address to announce.
            (&["-bind=127.0.0.1"], NONE),
            (&["-bind=127.0.0.1:8334=onion"], NONE),
            (&["-whitebind=noban@127.0.0.1:8555"], NONE),
            (&["-i2psam=127.0.0.1", "-bind=127.0.0.1"], NONE),
            // Nobody can.
            (&["-maxconnections=11"], NONE),
            (&["-listen=0", "-discover=1"], NONE),
            // Core takes no address of a network that -onlynet leaves out (core:src/net.cpp:220-227).
            (&["-onlynet=onion", "-onion=127.0.0.1"], NONE),
            (
                &["-onlynet=onion", "-onlynet=IPv6", "-onion=127.0.0.1"],
                ASKS,
            ),
            // A peer that is reached through the proxy sees another address.
            (&["-proxy=127.0.0.1", "-listen=1", "-discover=1"], proxied),
            (
                &[
                    "-proxy=127.0.0.1=onion",
                    "-listen=1",
                    "-discover=1",
                    "-bind=127.0.0.1",
                    "-bind=1.2.3.4",
                ],
                port,
            ),
            // What is wrong with another option is that one's to say.
            (&["-bind=localhost"], NONE),
        ],
    );
}

/// The node announces a CJDNS address that its first plain listener is on, unless `no_discover` keeps it from that
/// (`rbitcoin:crates/rbitcoin-node/src/run.rs:3999-4015`), and Core only with the discovery on
/// (`core:src/net.cpp:3532`). So where the two differ that listener is not the first.
#[test]
fn no_cjdns_address_is_announced_that_core_does_not_announce() {
    let own = own("so that the node does not announce the CJDNS address that it listens on");
    const NAMED: &str = "-externalip=1.2.3.4";
    const BIND: &str = "-bind=[fc00::1]:8333";
    let with =
        |more: &[&'static str], option: &str| of(&[&["-cjdnsreachable"], more].concat(), option);
    let has_own = |argv: &[&'static str]| {
        let found = with(argv, "-bind");
        let own_line = found.iter().any(|line| line == "listen=127.0.0.1:0");
        assert_eq!(own_line, found.starts_with(&own), "{argv:?}: {found:?}");
        own_line
    };
    for hidden in [
        &[NAMED, BIND][..],
        &[NAMED, BIND, "-bind=1.2.3.4"],
        &[NAMED, BIND, "-whitebind=noban@1.2.3.4:8335"],
        &[NAMED, "-bind=127.0.0.1:8334=onion", BIND],
        &[NAMED, "-whitebind=relay@[fc00::1]:8333"],
        &[NAMED, "-discover=0", BIND],
        &["-externalip=[fc00::2]:8333", BIND],
        // Core announces none that gives noban, and none of a network that -onlynet leaves out.
        &["-whitebind=noban@[fc00::1]:8333"],
        &["-onlynet=ipv4", BIND],
    ] {
        assert!(has_own(hidden), "{hidden:?}");
    }
    for plain in [
        // Core announces it as well.
        &[BIND][..],
        &[NAMED, "-discover=1", BIND],
        &["-whitebind=relay@[fc00::1]:8333"],
        &["-onlynet=cjdns", BIND],
        // The user has named it.
        &[NAMED, "-externalip=[fc00::1]:8333", BIND],
        // It is not the first listener, or not a plain one.
        &[NAMED, "-bind=1.2.3.4", BIND],
        &[NAMED, "-bind=127.0.0.1", "-bind=[fc00::1]:8334=onion"],
        &[NAMED, "-bind=1.2.3.4", "-whitebind=noban@[fc00::1]:8335"],
        &[NAMED, "-bind=127.0.0.1"],
        // `no_discover` is written.
        &["-discover=0", BIND],
        &[NAMED, "-maxconnections=11", BIND],
    ] {
        assert!(!has_own(plain), "{plain:?}");
    }
    assert_eq!(with(&["-discover=0", BIND], "-discover"), OFF);
    assert_eq!(with(&[NAMED, "-maxconnections=11", BIND], "-discover"), OFF);
    assert_eq!(with(&[NAMED, BIND], "-discover"), NONE);
    assert_eq!(
        of(&[NAMED, BIND], "-bind"),
        ["listen=[fc00::1]:8333"],
        "without -cjdnsreachable it is an address like any other"
    );
}

/// The node takes a peer that it dials through its proxy for one of Tor's and tells it the onion address it has
/// (`rbitcoin:crates/rbitcoin-net/src/peers.rs:1051-1074`). Core keeps that address from every peer of another
/// network (`core:src/net.cpp:176-182`), also with the command line of its own guide (`core:doc/tor.md:221-223`).
#[test]
fn an_onion_address_is_not_told_to_clearnet_peers_behind_the_proxy() {
    const HOST: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";
    let named = format!("-externalip={HOST}");
    let peer = format!("-connect={HOST}:8333");
    let silent = format!(
        "[warning] {named}: no address is announced, because the node would also tell this one to the IPv4 and IPv6 peers it reaches through -proxy, which could then link those connections to it; with -onlynet=onion it is announced, to onion peers only"
    );
    let with = |more: &[&str]| of(&[&[named.as_str()], more].concat(), "-discover");
    let (proxy, listen) = ("-proxy=127.0.0.1:9050", "-listen=1");
    for kept in [
        &[proxy, listen][..],
        &[proxy, listen, "-discover=0"],
        &[proxy, listen, "-discover=1"],
        &[proxy, listen, "-externalip=1.2.3.4"],
        &[proxy, listen, "-bind=127.0.0.1:8334=onion"],
        &[proxy, listen, "-onlynet=onion", "-onlynet=IPv4"],
        &[proxy, listen, "-onlynet=ipv6"],
        &[proxy, listen, "-connect=1.2.3.5"],
        &[proxy, listen, "-connect=node.example"],
        // -connect is not held to -onlynet, in Core or in the node.
        &[proxy, listen, "-onlynet=onion", "-connect=1.2.3.5"],
        &[proxy, listen, &peer, "-connect=1.2.3.5"],
    ] {
        assert_eq!(with(kept), ["no_discover=1", &silent], "{kept:?}");
    }
    for announced in [
        &[][..],
        &["-onion=127.0.0.1:9050"],
        &["-proxy=127.0.0.1:9050=onion", listen],
        &[proxy, listen, "-onlynet=onion"],
        &[proxy, listen, "-onlynet=onion", "-discover=1"],
        &[proxy, listen, &peer],
        &[proxy, listen, "-connect=[fc00::1]:8333"],
    ] {
        assert_eq!(with(announced), NONE, "{announced:?}");
    }
    // Without a listener nothing is announced, and there is nothing to warn of. Any -proxy turns it off, for Core too.
    assert_eq!(with(&[proxy]), OFF);
    assert_eq!(with(&["-proxy=127.0.0.1:9050=onion"]), OFF);
    assert_eq!(with(&[proxy, listen, "-maxconnections=11"]), OFF);

    // The address of the node's own onion service has no such switch.
    const OWN: &str = "[warning] -listenonion=1: the node also tells the address of its onion service to the IPv4 and IPv6 peers it reaches through -proxy, which can then link those connections to it; with -onlynet=onion it tells onion peers only";
    let service = |more: &[&str]| of(&[&["-listenonion=1"], more].concat(), "-listenonion");
    assert_eq!(service(&[proxy, listen]), ["listen_onion=1", OWN]);
    assert_eq!(
        service(&[proxy, listen, "-discover=0"]),
        ["listen_onion=1", OWN]
    );
    for quiet in [
        &["-onion=127.0.0.1:9050"][..],
        &[proxy, listen, "-onlynet=onion"],
    ] {
        assert_eq!(service(quiet), ["listen_onion=1"], "{quiet:?}");
    }
}

#[test]
fn externalip_gets_cores_listening_port() {
    // spec/07 section 3.3; core:src/init.cpp:1861-1867; core:src/net.cpp:139-163.
    let onion = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";
    assert_eq!(
        of(&[&format!("-externalip={onion}")], "-externalip"),
        [format!("external_ip={onion}:8333")]
    );
    check(
        "-externalip",
        &[
            (&[], NONE),
            (&["-externalip=1.2.3.4"], &["external_ip=1.2.3.4:8333"]),
            (&["-externalip=1.2.3.4:9999"], &["external_ip=1.2.3.4:9999"]),
            (&["-externalip=2a00::1"], &["external_ip=[2a00::1]:8333"]),
            (
                &["-externalip=1.2.3.4", "-port=4444"],
                &["external_ip=1.2.3.4:4444"],
            ),
            (
                &["-externalip=1.2.3.4", "-bind=127.0.0.1:7777"],
                &["external_ip=1.2.3.4:7777"],
            ),
            (
                &["-externalip=1.2.3.4", "-whitebind=relay@127.0.0.1:7778"],
                &["external_ip=1.2.3.4:7778"],
            ),
            (
                &["-externalip=0.0.0.0"],
                &["Error: Cannot resolve -externalip address: '0.0.0.0'"],
            ),
            (
                &["-externalip=2001:db8::1"],
                &["Error: Cannot resolve -externalip address: '2001:db8::1'"],
            ),
            (
                &["-externalip=host.example"],
                &[
                    "Refused: -externalip=host.example: the node takes an IP address or an onion address here, not a host name",
                ],
            ),
        ],
    );
}

/// With `-discover=1` Core announces the addresses it is bound to as well, those that others can reach
/// (`core:src/net.cpp:3532-3534`); the node only those of `external_ip`.
#[test]
fn an_address_that_core_is_bound_to_is_announced() {
    check(
        "-externalip",
        &[
            (&["-bind=1.2.3.4"], &["external_ip=1.2.3.4:8333"]),
            (
                &[
                    "-bind=127.0.0.1",
                    "-bind=1.2.3.4:7777",
                    "-bind=[2a00::1]:7778",
                ],
                &["external_ip=1.2.3.4:7777", "external_ip=[2a00::1]:7778"],
            ),
            (&["-bind=1.2.3.4", "-discover=0"], NONE),
            (&["-bind=1.2.3.4:8334=onion"], NONE),
            (&["-bind=192.168.1.5"], NONE),
            (&["-bind=0.0.0.0"], NONE),
            (
                &["-whitebind=relay@1.2.3.4:7777"],
                &["external_ip=1.2.3.4:7777"],
            ),
            // The bare form gives noban later, and is announced (core:src/net_permissions.h:43-46).
            (&["-whitebind=1.2.3.4:7777"], &["external_ip=1.2.3.4:7777"]),
            (&["-whitebind=noban@1.2.3.4:7777"], NONE),
            (&["-bind=1.2.3.4", "-onlynet=ipv6"], NONE),
            (
                &["-bind=1.2.3.4", "-onlynet=IPv4"],
                &["external_ip=1.2.3.4:8333"],
            ),
            // The ones that the user names come first, and an IP address is there once.
            (
                &[
                    "-bind=1.2.3.4",
                    "-bind=1.2.3.5",
                    "-externalip=1.2.3.6",
                    "-externalip=1.2.3.4:9999",
                    "-discover=1",
                ],
                &[
                    "external_ip=1.2.3.6:8333",
                    "external_ip=1.2.3.4:9999",
                    "external_ip=1.2.3.5:8333",
                ],
            ),
            (
                &["-bind=1.2.3.4", "-externalip=1.2.3.6"],
                &["external_ip=1.2.3.6:8333"],
            ),
            (&["-bind=[fc00::1]:8333"], NONE),
            (
                &["-bind=[fc00::1]:8333", "-cjdnsreachable"],
                &["external_ip=[fc00::1]:8333"],
            ),
            (&["-bind=1.2.3.4", "-maxconnections=11"], NONE),
            // What is wrong with -bind is that option's to say.
            (&["-bind=localhost"], NONE),
        ],
    );
    // Beside the listener for Tor the node would announce no address that the user names.
    let own = own("because without one beside that for Tor it announces no address of -externalip");
    let onion = "-externalip=abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";
    let bind = "-bind=127.0.0.1:8334=onion";
    let marked = "listen=127.0.0.1:8334=onion".to_owned();
    assert_eq!(
        of(&[bind, "-externalip=1.2.3.4"], "-bind"),
        [&own[..], std::slice::from_ref(&marked)].concat()
    );
    assert_eq!(of(&[bind, onion], "-bind"), [marked]);
}

#[test]
fn the_onion_service_is_mapped_only_when_asked_for() {
    // spec/07 section 3.3 (-listenonion, -torcontrol), decision D12; core:src/init.cpp:1052-1055, :1308.
    const NO_PEERS: &str = "[warning] -listenonion=1: onion peers can connect to this node, but it connects to none, because it does not ask Tor for a proxy; with -onion=127.0.0.1:9050, or where Tor's SOCKS port is, it does";
    check(
        "-listenonion",
        &[
            (&[], NONE),
            (&["-listenonion=0"], NONE),
            (&["-listenonion=1"], &["listen_onion=1", NO_PEERS]),
            (&["-listenonion"], &["listen_onion=1", NO_PEERS]),
            // Told of a proxy, or that there is to be none, or of no onion peers.
            (&["-listenonion=1", TOR], &["listen_onion=1"]),
            (&["-listenonion=1", "-noonion"], &["listen_onion=1"]),
            (&["-listenonion=1", "-onlynet=ipv4"], &["listen_onion=1"]),
            (
                &["-listenonion=1", "-listen=1", "-connect=1.2.3.4"],
                &["listen_onion=1"],
            ),
            (
                &["-listen=0", "-listenonion=1"],
                &["Error: Cannot set -listen=0 together with -listenonion=1"],
            ),
            // -proxy turns listening off (core:src/init.cpp:817-820).
            (
                &["-proxy=127.0.0.1:9050", "-listenonion=1"],
                &["Error: Cannot set -listen=0 together with -listenonion=1"],
            ),
            (
                &["-listenonion=1", "-maxconnections=11"],
                &[
                    "Refused: -listenonion=1: the node's onion service needs inbound slots: -maxconnections must be above 11",
                ],
            ),
        ],
    );
    check(
        "-torcontrol",
        &[
            (&[], NONE),
            (&["-listenonion=0"], NONE),
            (&["-listenonion=1"], &["tor_control=127.0.0.1:9051"]),
            (
                &["-listenonion=1", "-torcontrol=10.0.0.5"],
                &["tor_control=10.0.0.5:9051"],
            ),
            // Core talks to Tor for the onion service alone (core:src/init.cpp:2281-2288).
            (
                &["-torcontrol=tor.example:9151"],
                &[
                    "[warning] -torcontrol=tor.example:9151: it is used for the onion service, which this node makes with -listenonion=1",
                ],
            ),
            (&["-torcontrol=10.0.0.5:9151", "-listenonion=0"], NONE),
            (
                &["-listenonion=1", "-torcontrol=tor.example:9051"],
                &[
                    "Refused: -torcontrol=tor.example:9051: the node takes an IP address here, not a host name",
                ],
            ),
            (
                &["-torcontrol=127.0.0.1:abc"],
                &["Error: Invalid port specified in -torcontrol: '127.0.0.1:abc'"],
            ),
        ],
    );
}

#[test]
fn maxconnections_and_peertimeout_follow_cores_bounds() {
    // spec/07 section 3.3; core:src/init.cpp:1062-1070, :1147-1150;
    // core:test/functional/p2p_timeouts.py:106.
    check(
        "-maxconnections",
        &[
            (&[], NONE),
            (&["-maxconnections=200"], NONE),
            // core:test/functional/test_framework/util.py:571
            (
                &["-maxconnections=76"],
                &["max_inbound=65", "max_outbound=8"],
            ),
            (
                &["-maxconnections=12"],
                &["max_inbound=1", "max_outbound=8"],
            ),
            (
                &["-maxconnections=11"],
                &[
                    "max_inbound=0",
                    "max_outbound=8",
                    "[note] With -maxconnections=11 nobody can connect to this node, because the first 11 connections are for those it makes itself. So it does not listen, and a -bind or -whitebind opens no port.",
                ],
            ),
            (
                &["-maxconnections=5"],
                &[
                    "max_inbound=0",
                    "max_outbound=5",
                    "[note] With -maxconnections=5 nobody can connect to this node, because the first 11 connections are for those it makes itself. So it does not listen, and a -bind or -whitebind opens no port.",
                ],
            ),
            (
                &["-maxconnections=5", "-listen=0"],
                &["max_inbound=0", "max_outbound=5"],
            ),
            (
                &["-maxconnections=3000"],
                &[
                    "Warning: Reducing -maxconnections from 3000 to 2000.",
                    "max_inbound=1989",
                    "max_outbound=8",
                ],
            ),
            (
                &["-maxconnections=-1"],
                &["Error: -maxconnections must be greater or equal than zero"],
            ),
            (
                &["-maxconnections=0"],
                &[
                    "Refused: -maxconnections=0: the node always makes outbound connections (its max_outbound is at least 1), so it cannot run with none",
                ],
            ),
        ],
    );
    // Core's checks of the listeners stay, and so does its warning; what the node could not do does not matter.
    assert_eq!(
        of(
            &[
                "-maxconnections=5",
                "-bind=127.0.0.1:22",
                "-bind=0.0.0.0:8334=onion"
            ],
            "-bind"
        ),
        [
            "Warning: -bind request to listen on port 22. This port is considered \"bad\" and thus it is unlikely that any peer will connect to it. See doc/p2p-bad-ports.md for details and a full list."
        ]
    );
    check_stops(&[(
        &["-maxconnections=5", "-bind=1.2.3.4", "-bind=1.2.3.4"],
        "Error: Duplicate binding configuration for address 1.2.3.4:8333. Please check your -bind, -bind=...=onion and -whitebind settings.",
    )]);
    check(
        "-peertimeout",
        &[
            (&[], NONE),
            (&["-peertimeout=60"], NONE),
            // core:test/functional/test_framework/util.py:550
            (&["-peertimeout=999999999"], &["peer_timeout=999999999"]),
            (
                &["-peertimeout=0"],
                &["Error: peertimeout must be a positive integer."],
            ),
            (
                &["-nopeertimeout"],
                &["Error: peertimeout must be a positive integer."],
            ),
        ],
    );
}

// ---------------------------------------------------------------------------------- section 3.3: proxies

/// How the node sends its own transactions once it has a proxy (`rbitcoin:crates/rbitcoin-node/src/run.rs:2111-2116`).
const SENT: &str = "the node sends the transactions of its own wallets and RPCs over new connections through this proxy, to two peers that it knows of, and not to the peers it is connected to. It does so again every few minutes, until one of those sends the transaction back";
const NOT_TOLD: &str = "the node is not told of this proxy, because -connect or -onlynet leaves it no onion peer to connect to, and with the proxy it would send the transactions of its own wallets to onion peers alone. An onion address that the addnode RPC names is not reached";

/// The proxy for everything, with its warning.
fn for_all(proxy: &str) -> Vec<String> {
    vec![
        format!("proxy={proxy}"),
        format!("[warning] -proxy={proxy}: {SENT}"),
    ]
}

/// The proxy for onion addresses where there is no other, as `shown` gave it.
fn for_onion_alone(shown: &str, proxy: &str) -> Vec<String> {
    vec![
        format!("onion={proxy}"),
        format!("[warning] {shown}: {SENT}. So only onion peers get them from this node"),
    ]
}

#[test]
fn proxy_and_onion_are_the_nodes_two_proxies() {
    // spec/07 section 3.3; core:src/init.cpp:1755-1859.
    let none = Vec::<String>::new;
    let cases: [(&[&str], Vec<String>, Vec<String>); 12] = [
        (NONE, none(), none()),
        (&["-noproxy"], none(), none()),
        (&["-proxy=127.0.0.1"], for_all("127.0.0.1:9050"), none()),
        (&["-proxy=[::1]:9150"], for_all("[::1]:9150"), none()),
        // A later -proxy=0 takes the proxy away again.
        (&["-proxy=127.0.0.1", "-proxy=0"], none(), none()),
        (
            &["-proxy=127.0.0.1:9150", TOR],
            for_all("127.0.0.1:9150"),
            vec!["onion=127.0.0.1:9050".to_owned()],
        ),
        // core:test/functional/feature_proxy.py:476-481
        (
            &["-proxy=127.1.1.1:1111", "-proxy=127.2.2.2:2222=OnIoN"],
            for_all("127.1.1.1:1111"),
            vec!["onion=127.2.2.2:2222".to_owned()],
        ),
        // core:test/functional/feature_proxy.py:483-490. The node connects to no CJDNS address without -cjdnsreachable.
        (
            &["-proxy=127.1.1.1:1111", "-proxy=0=cjdns"],
            for_all("127.1.1.1:1111"),
            none(),
        ),
        (
            &["-onion=127.0.0.1"],
            none(),
            for_onion_alone(TOR, "127.0.0.1:9050"),
        ),
        (
            &["-proxy=127.0.0.1:9050=onion"],
            none(),
            for_onion_alone("-proxy=127.0.0.1:9050=onion", "127.0.0.1:9050"),
        ),
        // -onion wins over -proxy=...=onion (core:src/init.cpp:1823-1843).
        (
            &["-proxy=127.0.0.2:9050=onion", "-onion=127.0.0.3:9050"],
            none(),
            for_onion_alone("-onion=127.0.0.3:9050", "127.0.0.3:9050"),
        ),
        (&["-noonion"], none(), none()),
    ];
    for (argv, proxy, onion) in cases {
        assert_eq!(of(argv, "-proxy"), proxy, "{argv:?}");
        assert_eq!(of(argv, "-onion"), onion, "{argv:?}");
    }
    let long_unix = format!("-proxy=unix:{}", "x".repeat(1000));
    assert_eq!(
        stops(&[&long_unix]),
        format!(
            "Error: Invalid -proxy address or hostname: '{}'",
            &long_unix[7..]
        )
    );
    const ONE: &str = "the node has one proxy for every network and one for onion addresses; a proxy for one other network cannot be mapped";
    let one = |shown: &str| format!("Refused: {shown}: {ONE}");
    assert_eq!(
        stops(&["-proxy=127.0.0.1:9050=ipv4"]),
        one("-proxy=127.0.0.1:9050=ipv4")
    );
    // core:test/functional/feature_proxy.py:384-402, :452-459
    check_stops(&[
        (
            &["-proxy=192.0.0.1:def"],
            "Error: Invalid port specified in -proxy: '192.0.0.1:def'",
        ),
        (
            &["-proxy=abc..abc:23456"],
            "Error: Invalid -proxy address or hostname: 'abc..abc:23456'",
        ),
        (
            &["-proxy=0.0.0.0:9050"],
            "Error: Invalid -proxy address or hostname: '0.0.0.0:9050'",
        ),
        (
            &["-proxy=127.0.0.1:9050="],
            "Error: Invalid -proxy address or hostname, ends with '=': '127.0.0.1:9050='",
        ),
        (
            &["-proxy=127.0.0.1:9050=i2p"],
            "Error: Unrecognized network in -proxy='127.0.0.1:9050=i2p': 'i2p'",
        ),
        (
            &["-proxy=127.0.0.1:9050=tor"],
            "Error: Unrecognized network in -proxy='127.0.0.1:9050=tor': 'tor'",
        ),
        (
            &["-onion=xyz..xyz:23456"],
            "Error: Invalid -onion address or hostname: 'xyz..xyz:23456'",
        ),
        (
            &["-onion=192.0.0.1:def"],
            "Error: Invalid port specified in -onion: '192.0.0.1:def'",
        ),
        (
            &["-proxy=unix:/run/tor/socks"],
            "Refused: -proxy=unix:/run/tor/socks: the node reaches it over TCP only, not through a unix socket",
        ),
        (
            &["-onion=unix:/run/tor/socks"],
            "Refused: -onion=unix:/run/tor/socks: the node reaches it over TCP only, not through a unix socket",
        ),
        (
            &["-proxy=tor.example:9050"],
            "Refused: -proxy=tor.example:9050: the node takes an IP address here, not a host name",
        ),
        (
            &["-proxy=127.0.0.1:9050", "-noonion"],
            "Refused: -onion=0: the node sends its onion connections through its proxy and cannot keep them off it",
        ),
        (
            &["-proxy=127.0.0.1:9050", "-proxy=0=onion"],
            "Refused: -proxy=0=onion: the node sends its onion connections through its proxy and cannot keep them off it",
        ),
    ]);
}

/// With a proxy the node sends its own transactions to peers that it reaches through one, and to nobody else
/// (`rbitcoin:crates/rbitcoin-net/src/ephemeral.rs:23-60`): with none such, a payment would go nowhere.
#[test]
fn a_proxy_with_which_no_payment_would_go_out_is_refused_or_left_out() {
    let i2p = format!("-connect={I2P}");
    let onion = format!("-connect={ONION}");
    const NOBODY: &str = "Refused: -proxy=127.0.0.1:9050: with a proxy the node sends the transactions of its own wallets through that alone, and with I2P or CJDNS peers only there is nobody it reaches that way; leave -proxy out, or let the node connect to onion peers too";
    for refused in [
        &[PROXY, SAM, "-onlynet=I2P"][..],
        &[PROXY, SAM, &i2p],
        &[PROXY, "-proxy=0=cjdns", "-cjdnsreachable", "-onlynet=cjdns"],
        &[
            PROXY,
            "-proxy=0=cjdns",
            "-cjdnsreachable",
            "-connect=fc00::1",
        ],
        // A 0 beside other values is no peer.
        &[PROXY, SAM, "-connect=0", &i2p],
        &[PROXY, SAM, &i2p, "-connect=0"],
    ] {
        assert_eq!(of(refused, "-proxy"), [NOBODY], "{refused:?}");
    }
    for taken in [
        &[PROXY, SAM, "-onlynet=i2p", "-onlynet=onion"][..],
        &[PROXY, SAM, &i2p, &onion],
        &[PROXY, SAM, &i2p, "-connect=1.2.3.4"],
        &[PROXY, SAM, "-connect=0", &i2p, &onion],
    ] {
        assert_eq!(of(taken, "-proxy"), for_all("127.0.0.1:9050"), "{taken:?}");
    }

    // A proxy for onion addresses alone, and no onion peer: the node is not told of it, and sends its transactions as
    // Core does.
    let not_told = |shown: &str| [format!("[warning] {shown}: {NOT_TOLD}")];
    for left_out in [
        &[TOR, "-onlynet=ipv4", "-onlynet=ipv6"][..],
        &[TOR, "-connect=1.2.3.4"],
        &[TOR, "-onlynet=onion", "-onlynet=ipv4", "-connect=1.2.3.4"],
    ] {
        assert_eq!(of(left_out, "-onion"), not_told(TOR), "{left_out:?}");
    }
    let by_proxy = "-proxy=127.0.0.1:9050=onion";
    assert_eq!(
        of(&[by_proxy, "-connect=1.2.3.4"], "-onion"),
        not_told(by_proxy)
    );
    // The node ends its start when only_net names onion and it has no proxy for it
    // (rbitcoin:crates/rbitcoin-node/src/config.rs:1137-1145).
    assert_eq!(
        of(
            &[TOR, "-onlynet=onion", "-onlynet=ipv4", "-connect=1.2.3.4"],
            "-onlynet"
        ),
        ["only_net=ipv4"]
    );
    for told in [
        &[TOR, "-onlynet=onion"][..],
        &[TOR, "-onlynet=ipv4", "-onlynet=Onion"],
        &[TOR, &onion, "-connect=1.2.3.4"],
    ] {
        assert_eq!(
            of(told, "-onion"),
            for_onion_alone(TOR, "127.0.0.1:9050"),
            "{told:?}"
        );
    }
    // With a proxy for everything there are other peers that get them.
    assert_eq!(
        of(
            &["-proxy=127.0.0.1:9150", TOR, "-connect=1.2.3.4"],
            "-onion"
        ),
        ["onion=127.0.0.1:9050"]
    );
}

/// The node connects to CJDNS addresses directly, whatever its proxy
/// (`rbitcoin:crates/rbitcoin-net/src/socks.rs:305-307`); Core goes through `-proxy` unless it is told not to.
#[test]
fn a_proxy_for_cjdns_is_refused_where_the_node_connects_to_cjdns() {
    const DIRECT: &str = "Refused: -proxy=127.0.0.1:9050: with -cjdnsreachable=1 the node connects to CJDNS addresses directly and not through a proxy; -proxy=0=cjdns after it says the same to Bitcoin Core";
    assert_eq!(of(&[PROXY, "-cjdnsreachable"], "-proxy"), [DIRECT]);
    for taken in [
        &[PROXY, "-cjdnsreachable", "-proxy=0=cjdns"][..],
        &[PROXY, "-cjdnsreachable=0"],
    ] {
        assert_eq!(of(taken, "-proxy"), for_all("127.0.0.1:9050"), "{taken:?}");
    }
}

#[test]
fn i2p_needs_its_sam_proxy_and_a_listener() {
    // spec/07 section 3.3; core:src/init.cpp:1303, :2348-2363; core:test/functional/feature_proxy.py:404-412.
    check(
        "-i2psam",
        &[
            (&[], NONE),
            (&[SAM], &["i2p_sam=127.0.0.1:7656"]),
            (&["-i2psam=127.0.0.1"], &["i2p_sam=127.0.0.1:7656"]),
            (
                &["-i2psam=def..def:23456"],
                &["Error: Invalid -i2psam address or hostname: 'def..def:23456'"],
            ),
            (
                &["-i2psam=192.0.0.1:def"],
                &["Error: Invalid port specified in -i2psam: '192.0.0.1:def'"],
            ),
            (
                &["-i2psam=sam.example:7656"],
                &[
                    "Refused: -i2psam=sam.example:7656: the node takes an IP address here, not a host name",
                ],
            ),
        ],
    );
    check(
        "-i2pacceptincoming",
        &[
            (&[], NONE),
            // Core ignores it without -i2psam (core:src/init.cpp:593).
            (&["-i2pacceptincoming=1"], NONE),
            (&[SAM], &["i2p_accept_incoming=1"]),
            (&[SAM, "-i2pacceptincoming=0"], NONE),
            // core:src/init.cpp:839-841: not listening turns it off.
            (&[SAM, "-listen=0"], NONE),
            (
                &[SAM, "-listen=0", "-i2pacceptincoming=1"],
                &[
                    "Refused: -i2pacceptincoming=1: the node's I2P listener forwards to a P2P listener, and -listen=0 leaves it none",
                ],
            ),
        ],
    );
}

#[test]
fn onlynet_names_networks_the_node_can_reach() {
    // spec/07 section 3.3; core:src/init.cpp:1604-1622, :1744-1749, :1826-1858, :2355-2360;
    // core:test/functional/feature_proxy.py:413-448.
    const NO_PROXY: &str = "Error: Outbound connections restricted to Tor (-onlynet=onion) but the proxy for reaching the Tor network is ";
    check(
        "-onlynet",
        &[
            (&[], NONE),
            (
                &["-onlynet=ipv4", "-onlynet=IPv6"],
                &["only_net=ipv4", "only_net=ipv6"],
            ),
            (
                &["-onlynet=onion", "-proxy=127.0.0.1:9050"],
                &["only_net=onion"],
            ),
            (
                &["-onlynet=onion", "-onion=127.0.0.1:9050"],
                &["only_net=onion"],
            ),
            (
                &["-onlynet=i2p", "-i2psam=127.0.0.1:7656"],
                &["only_net=i2p"],
            ),
            (&["-onlynet=cjdns", "-cjdnsreachable"], &["only_net=cjdns"]),
            (
                &["-onlynet=tor"],
                &["Error: Unknown network specified in -onlynet: 'tor'"],
            ),
            (
                &["-onlynet=cjdns"],
                &[
                    "Error: Outbound connections restricted to CJDNS (-onlynet=cjdns) but -cjdnsreachable is not provided",
                ],
            ),
            (
                &["-onlynet=cjdns", "-cjdnsreachable=0"],
                &[
                    "Refused: -onlynet=cjdns: the node dials CJDNS addresses only with -cjdnsreachable=1",
                ],
            ),
            (
                &["-onlynet=onion", "-proxy=127.0.0.1", "-dnsseed=1"],
                &[
                    "Error: Incompatible options: -dnsseed=1 was explicitly specified, but -onlynet forbids connections to IPv4/IPv6",
                ],
            ),
            (
                &["-onlynet=i2p"],
                &[
                    "Error: Outbound connections restricted to i2p (-onlynet=i2p) but -i2psam is not provided",
                ],
            ),
            // Core waits for the Tor control port to give it a proxy; the node needs one named.
            (
                &["-onlynet=onion"],
                &[
                    "Refused: -onlynet=onion: the node needs -proxy or -onion to reach Tor; it does not learn a proxy from the Tor control port",
                ],
            ),
        ],
    );
    for forbidden in ["-onion=0", "-noonion"] {
        assert_eq!(
            of(&["-onlynet=onion", forbidden], "-onlynet"),
            [format!("{NO_PROXY}explicitly forbidden: -onion=0")]
        );
    }
    assert_eq!(
        of(&["-onlynet=onion", "-listenonion=0"], "-onlynet"),
        [format!(
            "{NO_PROXY}not provided: none of -proxy, -onion or -listenonion is given"
        )]
    );
}

// ------------------------------------------------------------------------------- sections 3.5 and 3.6

#[test]
fn the_test_options_are_regtest_only() {
    // spec/07 section 3.5; core:src/init.cpp:1171-1184; core:src/common/args.cpp:845-849.
    check(
        "-test",
        &[
            (&["-regtest"], NONE),
            (&["-regtest", "-test=bip94"], &["test=bip94"]),
            (
                &["-test=bip94"],
                &["Error: -test=<option> can only be used with regtest"],
            ),
            (
                &["-regtest", "-test=addrman"],
                &[
                    "Refused: -test=addrman: the node has no deterministic address manager for tests",
                ],
            ),
            (
                &["-regtest", "-test=reindex_after_failure_noninteractive_yes"],
                &[
                    "Refused: -test=reindex_after_failure_noninteractive_yes: the node never asks for a reindex, so there is no answer to give for it",
                ],
            ),
            (
                &["-regtest", "-test=nonsense", "-test=bip94"],
                &[
                    "Warning: Unrecognised option \"nonsense\" provided in -test=<option>.",
                    "test=bip94",
                ],
            ),
        ],
    );
    // spec/07 section 3.5; core:src/chainparams.cpp:28-46; core:src/init.cpp:1187-1190.
    check(
        "-testactivationheight",
        &[
            (&["-regtest"], NONE),
            (
                &[
                    "-regtest",
                    "-testactivationheight=segwit@100",
                    "-testactivationheight=csv@0",
                ],
                &[
                    "test_activation_height=segwit@100",
                    "test_activation_height=csv@0",
                ],
            ),
            (
                &["-regtest", "-testactivationheight=segwit"],
                &["Error: Invalid format (segwit) for -testactivationheight=name@height."],
            ),
            (
                &["-regtest", "-testactivationheight=segwit@-1"],
                &["Error: Invalid height value (segwit@-1) for -testactivationheight=name@height."],
            ),
            (
                &["-regtest", "-testactivationheight=segwit@2147483647"],
                &[
                    "Error: Invalid height value (segwit@2147483647) for -testactivationheight=name@height.",
                ],
            ),
            (
                &["-regtest", "-testactivationheight=taproot@1"],
                &["Error: Invalid name (taproot@1) for -testactivationheight=name@height."],
            ),
            (
                &["-testactivationheight=segwit@1"],
                &["Error: The -testactivationheight option may not be used on mainnet."],
            ),
            (
                &["-signet", "-testactivationheight=segwit@1"],
                &[
                    "Refused: -testactivationheight=segwit@1: the node changes activation heights on regtest only",
                ],
            ),
        ],
    );
    // Core's own error on mainnet (core:src/init.cpp:1190-1192), ours elsewhere: the node has no key for it.
    let refused = &["Refused: -vbparams=testdummy:0:9: the node has no key for it"];
    check(
        "-vbparams",
        &[
            (&[], NONE),
            (
                &["-vbparams=testdummy:0:9"],
                &["Error: The -vbparams option may not be used on mainnet."],
            ),
            (&["-regtest", "-vbparams=testdummy:0:9"], refused),
            (&["-signet", "-vbparams=testdummy:0:9"], refused),
        ],
    );
    // core:src/node/mempool_args.cpp:101-104. Elsewhere the node does what 1 asks.
    check(
        "-acceptnonstdtxn",
        &[
            (
                &["-acceptnonstdtxn=1"],
                &["Error: acceptnonstdtxn is not currently supported for main chain"],
            ),
            (
                &["-acceptnonstdtxn=0"],
                &[
                    "[warning] -acceptnonstdtxn=0 has no effect with rbitcoin-node: the node takes every transaction that the consensus rules allow, but for a few limits of its own",
                ],
            ),
            (&["-regtest", "-acceptnonstdtxn=1"], NONE),
            (&["-signet", "-acceptnonstdtxn"], NONE),
        ],
    );
    // spec/07 section 3.5; core:src/chainparams.cpp:99-113.
    check(
        "-signetchallenge",
        &[
            (&["-signet"], NONE),
            (
                &["-signet", "-signetchallenge=51"],
                &["signet_challenge=51"],
            ),
            // Core skips white space between the bytes; the node takes none.
            (
                &["-signet", "-signetchallenge= 51 AE\t52 "],
                &["signet_challenge=51ae52"],
            ),
            (&["-signetchallenge=51"], NONE),
        ],
    );
    // spec/07 section 3.6; core:src/node/miner.cpp:152-156.
    check(
        "-blockversion",
        &[
            (&["-regtest"], NONE),
            (&["-regtest", "-blockversion=4"], &["block_version=4"]),
            (
                &["-blockversion=4"],
                &[
                    "[warning] -blockversion=4: ignored on any chain but regtest, as in Bitcoin Core",
                ],
            ),
            (
                &["-regtest", "-blockversion=4294967296"],
                &["Refused: -blockversion=4294967296: a block version is a 32-bit number"],
            ),
        ],
    );
}

#[test]
fn the_mempool_limits_the_clock_and_the_fees_are_checked_as_core_checks_them() {
    // spec/07 section 3.5; core:src/node/mempool_args.cpp:34-36, :104-106.
    check(
        "-limitclustercount",
        &[
            (&[], NONE),
            (&["-limitclustercount=64"], NONE),
            (&["-limitclustercount=10"], &["limit_cluster_count=10"]),
            (
                &["-limitclustercount=65"],
                &["Error: limitclustercount must be less than or equal to 64"],
            ),
            (
                &["-limitclustercount=-1"],
                &["Error: limitclustercount must be less than or equal to 64"],
            ),
        ],
    );
    check(
        "-limitclustersize",
        &[
            (&[], NONE),
            (&["-limitclustersize=101"], NONE),
            (&["-limitclustersize=50"], &["limit_cluster_size=50"]),
            (
                &["-limitclustersize=-1"],
                &["Refused: -limitclustersize=-1: the node takes a size from 0 to 4294967295 kvB"],
            ),
        ],
    );
    // spec/07 section 3.5, LA-057; core:src/init.cpp:1161-1164.
    check(
        "-mocktime",
        &[
            (&[], NONE),
            (&["-mocktime=0"], NONE),
            (&["-regtest", "-mocktime=0"], NONE),
            (
                &["-regtest", "-mocktime=1700000000"],
                &["mock_time=1700000000", "setmocktime 1700000000"],
            ),
            (
                &["-regtest", "-mocktime=9223372036"],
                &["mock_time=9223372036", "setmocktime 9223372036"],
            ),
            (
                &["-regtest", "-mocktime=9223372037"],
                &[
                    "Refused: -mocktime=9223372037: the clock of the node ends 9223372036 seconds after 1970, as Bitcoin Core's does",
                ],
            ),
            (
                &["-mocktime=1700000000"],
                &[
                    "mock_time=1700000000",
                    "[warning] -mocktime=1700000000: the node's mempool and its peers keep the real time, because the node takes a time for them on regtest alone",
                ],
            ),
            (
                &["-mocktime=-5"],
                &[
                    "Refused: -mocktime=-5: a mock time is a number of seconds since 1970 and cannot be negative",
                ],
            ),
        ],
    );
    // spec/07 section 3.5; core:src/chain.h:430-436.
    check(
        "-maxtipage",
        &[
            (&[], NONE),
            (&["-maxtipage=86400"], NONE),
            (&["-maxtipage=100"], &["max_tip_age=100"]),
            (&["-maxtipage=0"], &["max_tip_age=0"]),
            (
                &["-maxtipage=-1"],
                &[
                    "Refused: -maxtipage=-1: the node takes no number below 0 here: it cannot be kept in its initial download for good",
                ],
            ),
        ],
    );
    // spec/07 section 3.6; core:src/node/mempool_args.cpp:65-71; core:src/node/mining_args.cpp:63-67.
    check(
        "-dustrelayfee",
        &[
            (&[], NONE),
            (&["-dustrelayfee=0"], NONE),
            (&["-dustrelayfee=0.00003"], NONE),
            (
                &["-dustrelayfee=0.0001"],
                &[
                    "[warning] -dustrelayfee=0.0001: the rate is the wallets' only; rbitcoin-node relays dust",
                ],
            ),
            (
                &["-dustrelayfee=-1"],
                &["Error: Invalid amount for -dustrelayfee=<amount>: '-1'"],
            ),
        ],
    );
    check(
        "-minrelaytxfee",
        &[
            (&[], NONE),
            (
                &["-minrelaytxfee=0.00001"],
                &["min_relay_tx_fee=0.00001000"],
            ),
            (&["-minrelaytxfee=1"], &["min_relay_tx_fee=1.00000000"]),
            (
                &["-minrelaytxfee=abc"],
                &["Error: Invalid amount for -minrelaytxfee=<amount>: 'abc'"],
            ),
        ],
    );
    check(
        "-blockmintxfee",
        &[
            (&[], NONE),
            (
                &["-blockmintxfee=0.00000001"],
                &["block_min_tx_fee=0.00000001"],
            ),
            (
                &["-blockmintxfee=-1"],
                &["Error: Invalid amount for -blockmintxfee=<amount>: '-1'"],
            ),
        ],
    );
}

#[test]
fn uacomment_is_held_to_cores_safe_characters() {
    // spec/07 section 3.5; core:src/init.cpp:1732-1737; core:test/functional/feature_uacomment.py:35-37.
    check(
        "-uacomment",
        &[
            (&[], NONE),
            (
                &["-uacomment=testnode0", "-uacomment=foo bar_1.2,3;4-5?6@7"],
                &["ua_comment=testnode0", "ua_comment=foo bar_1.2,3;4-5?6@7"],
            ),
            // The node trims its conf values (rbitcoin:crates/rbitcoin-node/src/config.rs:1422).
            (
                &["-uacomment= padded"],
                &[
                    "Refused: -uacomment= padded: the node trims what it reads, so a comment that starts or ends with a space would not be the one given",
                ],
            ),
        ],
    );
    for unsafe_char in ["/", ":", "(", ")", "₿", "🏃"] {
        assert_eq!(
            stops(&[&format!("-uacomment={unsafe_char}")]),
            format!("Error: User Agent comment ({unsafe_char}) contains unsafe characters.")
        );
    }
}

// ------------------------------------------------------------------------------- parameter interaction

#[test]
fn parameter_interaction_is_cores_with_cores_lines() {
    // spec/07 section 2.1, LA-026; core:src/init.cpp:794-875; core:src/wallet/init.cpp:85-100.
    const P: &str = "parameter interaction: ";
    let lines = |list: &[&str]| {
        list.iter()
            .map(|line| format!("{P}{line}"))
            .collect::<Vec<_>>()
    };
    const NOT_LISTENING: [&str; 4] = [
        "-listen=0 -> setting -natpmp=0",
        "-listen=0 -> setting -discover=0",
        "-listen=0 -> setting -listenonion=0",
        "-listen=0 -> setting -i2pacceptincoming=0",
    ];
    const CONNECT: [&str; 2] = [
        "-connect or -maxconnections=0 set -> setting -dnsseed=0",
        "-connect or -maxconnections=0 set -> setting -listen=0",
    ];
    assert_eq!(interaction(&[]), [] as [&str; 0]);
    assert_eq!(
        interaction(&["-bind=127.0.0.1"]),
        lines(&["-bind set -> setting -listen=1"])
    );
    assert_eq!(
        interaction(&["-whitebind=noban@127.0.0.1:8555"]),
        lines(&["-whitebind set -> setting -listen=1"])
    );
    for nobody in [
        "-connect=1.2.3.4",
        "-noconnect",
        "-connect=0",
        "-maxconnections=0",
    ] {
        assert_eq!(
            interaction(&[nobody]),
            lines(&[CONNECT.as_slice(), NOT_LISTENING.as_slice()].concat()),
            "{nobody}"
        );
    }
    // An explicit binding address is listened on even with -connect.
    assert_eq!(
        interaction(&["-connect=1.2.3.4", "-bind=127.0.0.1"]),
        lines(&["-bind set -> setting -listen=1", CONNECT[0]])
    );
    assert_eq!(
        interaction(&["-proxy=127.0.0.1:9050"]),
        lines(&[
            "-proxy set -> setting -listen=0",
            "-proxy set -> setting -natpmp=0",
            "-proxy set -> setting -discover=0",
            NOT_LISTENING[2],
            NOT_LISTENING[3],
        ])
    );
    assert_eq!(interaction(&["-proxy=0"]), [] as [&str; 0]);
    assert_eq!(interaction(&["-noproxy"]), [] as [&str; 0]);
    assert_eq!(interaction(&["-listen=0"]), lines(&NOT_LISTENING));
    assert_eq!(
        interaction(&["-externalip=1.2.3.4"]),
        lines(&["-externalip set -> setting -discover=0"])
    );
    let blocksonly = lines(&[
        "-blocksonly=1 -> setting -whitelistrelay=0",
        "-blocksonly=1 -> setting -maxmempool=5",
    ]);
    let wallet = "Parameter interaction: -blocksonly=1 -> setting -walletbroadcast=0".to_owned();
    assert_eq!(
        interaction(&["-blocksonly"]),
        [blocksonly.clone(), vec![wallet.clone()]].concat()
    );
    assert_eq!(
        interaction(&["-blocksonly", "-disablewallet", "-wallet=w1", "-wallet=w2"]),
        [
            blocksonly.clone(),
            vec![
                "Parameter interaction: -disablewallet -> ignoring -wallet=w1".to_owned(),
                "Parameter interaction: -disablewallet -> ignoring -wallet=w2".to_owned(),
            ]
        ]
        .concat()
    );
    assert_eq!(
        interaction(&["-whitelistforcerelay"]),
        lines(&["-whitelistforcerelay=1 -> setting -whitelistrelay=1"])
    );
    // Blocks-only mode has turned -whitelistrelay off by then.
    assert_eq!(
        interaction(&["-blocksonly", "-whitelistforcerelay"]),
        [blocksonly, vec![wallet]].concat()
    );
    assert_eq!(
        interaction(&["-onlynet=onion", "-onlynet=i2p"]),
        lines(&["-onlynet excludes IPv4 and IPv6 -> setting -dnsseed=0"])
    );
    assert_eq!(
        interaction(&["-onlynet=onion", "-onlynet=IPv4"]),
        [] as [&str; 0]
    );
    // What the user sets is never changed.
    assert_eq!(
        interaction(&[
            "-proxy=127.0.0.1",
            "-listen=1",
            "-discover=1",
            "-natpmp=1",
            "-blocksonly",
            "-whitelistrelay=1",
            "-maxmempool=50",
            "-walletbroadcast=1",
        ]),
        [] as [&str; 0]
    );
}

#[test]
fn the_soft_sets_reach_the_nodes_conf() {
    // LA-026: applied before any option is mapped.
    let has = |argv: &[&str], wanted: &[&str], unwanted: &[&str]| {
        let lines = all(argv);
        for line in wanted {
            assert!(
                lines.contains(&(*line).to_owned()),
                "{argv:?}: no {line} in {lines:?}"
            );
        }
        for line in unwanted {
            assert!(
                !lines.contains(&(*line).to_owned()),
                "{argv:?}: {line} in {lines:?}"
            );
        }
    };
    has(
        &["-blocksonly"],
        &["mempool_size_mb=5", "net_permission_relay=0"],
        &[],
    );
    has(
        &["-blocksonly", "-maxmempool=50", "-whitelistrelay=1"],
        &["mempool_size_mb=50"],
        &["net_permission_relay=0", "net_permission_relay=1"],
    );
    has(
        &["-proxy=127.0.0.1"],
        &["proxy=127.0.0.1:9050", "no_discover=1", "listen=0"],
        &["listen=0.0.0.0:8333"],
    );
    has(
        &["-proxy=127.0.0.1", "-listen=1", "-discover=1"],
        &[
            "proxy=127.0.0.1:9050",
            "listen=[::]:8333",
            "listen=0.0.0.0:8333",
        ],
        &["no_discover=1", "listen=0"],
    );
    // Core turns the discovery off here too, and announces the address nevertheless.
    has(
        &["-externalip=1.2.3.4"],
        &["external_ip=1.2.3.4:8333"],
        &["no_discover=1"],
    );
    has(
        &["-whitelistforcerelay"],
        &["net_permission_force_relay=1"],
        &["net_permission_relay=1"],
    );
    // Core turns its DNS seeds off here, and starts from the fixed ones, which the node has the same switch for.
    has(
        &["-onlynet=onion", "-onion=127.0.0.1:9050"],
        &["only_net=onion"],
        &["no_seeds=1"],
    );
    has(
        &["-listen=0"],
        &["listen=0", "no_discover=1"],
        &["listen_onion=1"],
    );
}

// ---------------------------------------------------------------------- Core's test framework and secrets

/// The `bitcoin.conf` Core's test framework writes for node `n` and the command line it starts the node
/// with (`core:test/functional/test_framework/util.py:520-575`, `test_node.py:143-183`,
/// `test_framework.py:443-444`), on ports of this test's choosing.
fn framework(n: u16) -> (String, Vec<String>) {
    let (p2p, rpc) = (11000 + n, 16000 + n);
    let conf = format!(
        "regtest=1\n[regtest]\nport={p2p}\nrpcport={rpc}\nrpcservertimeout=99000\nrpcdoccheck=1\nrpcthreads=2\nfallbackfee=0.0002\nserver=1\nkeypool=1\ndiscover=0\ndnsseed=0\nfixedseeds=0\nlistenonion=0\npeertimeout=999999999\nprinttoconsole=0\nnatpmp=0\nshrinkdebugfile=0\nunsafesqlitesync=1\nconnect=0\nmaxconnections=76\npar=2\nprevoutfetchthreads=1\nbind=127.0.0.1\n"
    );
    let argv = [
        "-datadir=/nonexistent/node",
        "-logtimemicros",
        "-debug",
        "-debugexclude=leveldb",
        "-debugexclude=rand",
        &format!("-uacomment=testnode{n}"),
        "-disablewallet",
        "-logthreadnames",
        "-logsourcelocations",
        "-loglevel=trace",
        "-nologratelimit",
        "-v2transport=0",
    ];
    (conf, argv.iter().map(|arg| (*arg).to_owned()).collect())
}

#[test]
fn the_frameworks_default_start_is_refused_only_for_connect_0() {
    for n in [0u16, 1] {
        let (conf, argv) = framework(n);
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let (args, chain, log) = interacted(&argv, &conf);
        assert_eq!(chain, ChainType::Regtest);
        assert_eq!(
            log,
            ["parameter interaction: -bind set -> setting -listen=1"]
        );
        // The product (decision D21; spec/07 section 8): one refusal, for connect=0, and no other.
        let product: Vec<String> = evaluate(&args, chain)
            .unwrap()
            .iter()
            .filter_map(show)
            .collect();
        let stopping: Vec<&String> = product
            .iter()
            .filter(|line| line.starts_with("Error: ") || line.starts_with("Refused: "))
            .collect();
        assert_eq!(
            stopping,
            [
                "Refused: -connect=0: the node cannot be told to connect to nobody: it has no such switch and would still dial the peers of its peers file"
            ]
        );
        // With that one row answered as the conformance build is to answer it (`no_seeds=1`, which
        // dnsseed=0 gives already), this is all that is left: the node's conf lines and the warnings.
        let found = evaluate_with(&args, chain, &|option, _| {
            (option.name == "-connect").then(Vec::new)
        });
        let found: Vec<String> = found.unwrap().iter().filter_map(show).collect();
        assert_eq!(
            found,
            [
                "[warning] -par=2 has no effect with rbitcoin-node".to_owned(),
                "[warning] -prevoutfetchthreads=1 has no effect with rbitcoin-node".to_owned(),
                format!("listen=127.0.0.1:{}", 11000 + n),
                "no_discover=1".to_owned(),
                "no_seeds=1".to_owned(),
                "max_inbound=65".to_owned(),
                "max_outbound=8".to_owned(),
                "[warning] -v2transport=0 has no effect with rbitcoin-node".to_owned(),
                "peer_timeout=999999999".to_owned(),
                format!("ua_comment=testnode{n}"),
                "network=regtest".to_owned(),
            ]
        );
    }
}

/// LA-027: no error, warning or log line of a mapping holds the value of a SENSITIVE option.
#[test]
fn no_text_of_a_mapping_holds_a_sensitive_value() {
    const CANARY: &str = "c4n4ry-s3cret-value";
    let secrets = [
        format!("-rpcuser={CANARY}"),
        format!("-rpcpassword={CANARY}"),
        format!("-rpcauth={CANARY}:x$y"),
        format!("-torpassword={CANARY}"),
    ];
    let cases: [&[&str]; 7] = [
        // With a warning and two notes.
        &["-i2psam=127.0.0.1", "-bind=1.2.3.4", "-whitelist=127.0.0.1"],
        &["-prune=1"],
        &["-bind=localhost"],
        &["-proxy=tor.example"],
        &["-connect=0"],
        &["-maxmempool=4"],
        &[
            "-listenonion=1",
            "-maxconnections=3000",
            "-blockfilterindex=1",
        ],
    ];
    for stopping in cases {
        let mut argv: Vec<&str> = secrets.iter().map(String::as_str).collect();
        argv.extend_from_slice(stopping);
        let (args, chain, log) = interacted(&argv, "");
        let found = evaluate(&args, chain).unwrap();
        for finding in &found {
            match &finding.verdict {
                Verdict::Refused(text)
                | Verdict::Invalid(_, text)
                | Verdict::CoreWarning(_, text)
                | Verdict::Warning(text)
                | Verdict::Note(text) => {
                    assert!(
                        !String::from_utf8_lossy(text).contains(CANARY),
                        "{finding:?}"
                    );
                }
                Verdict::NodeConf(line) => {
                    assert_eq!(line.sensitive, finding.option.name == "-torpassword");
                }
                Verdict::StartCall(_) | Verdict::Emulated(_) => {}
            }
            assert!(!format!("{finding:?}").contains(CANARY), "{finding:?}");
        }
        assert!(!log.join("\n").contains(CANARY), "{log:?}");
    }
}
