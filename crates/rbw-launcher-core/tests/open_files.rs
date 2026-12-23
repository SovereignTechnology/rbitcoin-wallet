//! The limit on open files, as a function of the options with a stand-in for the machine (`spec/07-launcher.md`
//! LA-050). The rule is `core:src/init.cpp:1090-1136`; `core:test/functional/feature_init.py:360-430` tests it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::Cell;

use rbw_args::{ArgsManager, ChainType};
use rbw_launcher_core::{OpenFiles, check_open_files, register_options};

/// What `bitcoind <argv>` asks a machine for that allows `allowed` files, and what it makes of the answer. Core sets
/// `-server` for the user (`core:src/bitcoind.cpp:186`).
fn asks(argv: &[&str], allowed: i32) -> (Option<i32>, OpenFiles) {
    let mut args = ArgsManager::new();
    register_options(&mut args).unwrap();
    let mut full = vec!["bitcoind"];
    full.extend_from_slice(argv);
    args.parse_parameters(&full).unwrap();
    args.select_base_params(ChainType::Regtest);
    args.soft_set_bool_arg("-server", true);
    let asked = Cell::new(None);
    let made = check_open_files(&args, |wanted| {
        asked.set(Some(wanted));
        wanted.min(allowed)
    });
    (asked.get(), made.unwrap())
}

fn reduced(asked: i32, left: i32) -> OpenFiles {
    OpenFiles::Reduced { asked, left }
}

fn too_few(text: &str) -> OpenFiles {
    OpenFiles::TooFew(text.as_bytes().to_vec())
}

#[test]
fn each_option_adds_its_files() {
    // 151 for Core itself, 8 for -addnode, one P2P listener, two of the RPC server and its 16 clients: 178.
    let cases: &[(&[&str], i32)] = &[
        (&[], 178 + 200),
        (&["-maxconnections=0"], 178),
        (&["-maxconnections=76"], 178 + 76),
        // What is over Core's most has been cut before.
        (&["-maxconnections=3000"], 178 + 2000),
        (&["-bind=127.0.0.1"], 178 + 200),
        (
            &["-bind=127.0.0.1", "-bind=127.0.0.2", "-whitebind=[::1]:1"],
            178 + 2 + 200,
        ),
        (&["-rpcbind=127.0.0.1"], 178 + 200),
        (
            &["-rpcbind=127.0.0.1", "-rpcbind=[::1]", "-rpcbind=127.0.0.2"],
            178 + 1 + 200,
        ),
        (&["-rpcmaxconnections=1"], 178 - 15 + 200),
        (&["-rpcmaxconnections=100"], 178 + 84 + 200),
        (&["-privatebroadcast=1"], 178 + 64 + 200),
        // Without the RPC server nothing is set aside for it.
        (
            &["-server=0", "-rpcmaxconnections=100", "-rpcbind=127.0.0.1"],
            160 + 200,
        ),
    ];
    for (argv, wanted) in cases {
        assert_eq!(
            asks(argv, i32::MAX),
            (Some(*wanted), OpenFiles::Enough),
            "{argv:?}"
        );
    }
}

#[test]
fn too_few_files_leave_fewer_peers() {
    assert_eq!(asks(&[], 378).1, OpenFiles::Enough);
    assert_eq!(asks(&[], 377).1, reduced(200, 199));
    assert_eq!(asks(&[], 178).1, reduced(200, 0));
    assert_eq!(asks(&["-maxconnections=0"], 178).1, OpenFiles::Enough);
    assert_eq!(asks(&["-maxconnections=2000"], 1024).1, reduced(2000, 846));
    assert_eq!(asks(&["-maxconnections=3000"], 1024).1, reduced(2000, 846));
    assert_eq!(asks(&["-maxconnections=846"], 1024).1, OpenFiles::Enough);
    // The connections of a private broadcast are asked for, but they take none from the peers.
    let private = ["-maxconnections=846", "-privatebroadcast=1"];
    assert_eq!(asks(&private, 1024), (Some(1024 + 64), OpenFiles::Enough));
}

#[test]
fn too_few_files_for_a_start_are_cores_errors() {
    assert_eq!(
        asks(&[], 177).1,
        too_few("Not enough file descriptors available. 177 available, 178 required.")
    );
    assert_eq!(
        asks(&["-server=0"], 100).1,
        too_few("Not enough file descriptors available. 100 available, 160 required.")
    );
    // Whoever asks for more RPC clients than usual is told about those, not given fewer peers.
    let clients = "Not enough file descriptors available. Try reducing -rpcmaxconnections or using the default value of 16";
    assert_eq!(asks(&["-rpcmaxconnections=17"], 378).1, too_few(clients));
    assert_eq!(asks(&["-rpcmaxconnections=17"], 379).1, OpenFiles::Enough);
    assert_eq!(
        asks(
            &[
                "-rpcmaxconnections=17",
                "-maxconnections=846",
                "-privatebroadcast=1"
            ],
            1025
        )
        .1,
        too_few(clients)
    );
    // Nothing is asked of the machine for a number no machine has.
    let too_many = "Too many file descriptors requested. Try lower values for -rpcmaxconnections or -maxconnections, or fewer settings of -rpcbind, -bind and -whitebind";
    let most = "-rpcmaxconnections=18446744073709551616";
    assert_eq!(asks(&[most], i32::MAX), (None, too_few(too_many)));
    assert_eq!(
        asks(&[most, "-server=0"], i32::MAX),
        (Some(360), OpenFiles::Enough)
    );
}
