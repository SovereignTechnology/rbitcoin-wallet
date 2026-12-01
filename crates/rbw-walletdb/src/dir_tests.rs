//! The directory rules of `rbw-walletdir` with real wallets.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::dir::{DATA_FILE, DatabaseOptions, SQLITE_MAGIC, is_sqlite_file, list_databases};
use crate::error::DatabaseStatus;
use crate::network::MessageStart;
use crate::path::path_text;
use crate::rails::{OpenWallet, make_database};
use crate::testing::{Lines, TempDir, rails, settings};

fn open(dir: &TempDir, path: &Path, lines: &Lines) -> OpenWallet {
    make_database(
        path,
        &DatabaseOptions::default(),
        &rails(dir),
        settings(lines),
        None,
    )
    .expect("open")
}

/// `listwalletdir` of `wallet_multiwallet.py` over wallets that are closed and wallets that are open (WF-004).
#[test]
fn wallets_are_listed() {
    let dir = TempDir::new("list");
    let other = TempDir::new("list-other");
    let wallets = dir.path();
    let lines = Lines::default();
    let names = ["", "w1", "sub/w5"];
    let list = || -> BTreeSet<String> {
        list_databases(wallets, MessageStart::REGTEST, &lines.log())
            .into_iter()
            .map(|(path, format)| {
                assert_eq!(format.to_string(), "sqlite");
                path_text(&path)
            })
            .collect()
    };
    let expected: BTreeSet<String> = names.iter().map(|n| (*n).to_owned()).collect();
    for name in names {
        open(&other, &wallets.join(name), &lines)
            .close()
            .expect("close");
    }
    assert_eq!(list(), expected);
    let wallet = open(&other, &wallets.join("w1"), &lines);
    lines.take();
    assert_eq!(list(), expected);
    let file = wallets.join("w1").join(DATA_FILE);
    assert!(is_sqlite_file(&file, MessageStart::REGTEST, &lines.log()).expect("looks"));
    assert!(is_sqlite_file(&file, MessageStart::MAIN, &lines.log()).expect("looks"));
    wallet.close().expect("close");
    assert!(!is_sqlite_file(&file, MessageStart::MAIN, &lines.log()).expect("looks"));
    assert!(lines.take().is_empty());
}

/// Each status and text of `MakeDatabase`.
#[test]
fn make_database_statuses() {
    let dir = TempDir::new("make");
    let other = TempDir::new("make-other");
    let open = |path: &Path, require_existing: bool, require_create: bool| {
        let options = DatabaseOptions {
            require_existing,
            require_create,
            verify: true,
        };
        make_database(
            path,
            &options,
            &rails(&other),
            settings(&Lines::default()),
            None,
        )
        .map(|w| w.close().expect("close"))
        .map_err(|e| (e.status, e.text))
    };
    let path = dir.path().join("wallets");
    let shown = path_text(&path);
    assert_eq!(
        open(&path, true, false),
        Err((
            DatabaseStatus::FailedNotFound,
            format!("Failed to load database path '{shown}'. Path does not exist.")
        ))
    );
    assert!(!path.exists());
    fs::create_dir(&path).expect("mkdir");
    assert_eq!(
        open(&path, true, false),
        Err((
            DatabaseStatus::FailedBadFormat,
            format!("Failed to load database path '{shown}'. Data is not in recognized format.")
        ))
    );
    assert_eq!(fs::read_dir(&path).expect("list").count(), 0);
    assert_eq!(open(&path, false, true), Ok(()));
    assert_eq!(
        open(&path, false, true),
        Err((
            DatabaseStatus::FailedAlreadyExists,
            format!("Failed to create database path '{shown}'. Database already exists.")
        ))
    );
    assert_eq!(open(&path, true, false), Ok(()));
    assert_eq!(open(&path, false, false), Ok(()));

    let legacy = dir.path().join("legacy");
    fs::create_dir(&legacy).expect("mkdir");
    let mut bytes = vec![0; 4096];
    bytes[12..16].copy_from_slice(&[0x62, 0x31, 0x05, 0x00]);
    fs::write(legacy.join(DATA_FILE), &bytes).expect("write");
    for require_create in [false, true] {
        let (status, text) = open(&legacy, false, require_create).expect_err("legacy");
        let shown = path_text(&legacy);
        if require_create {
            assert_eq!(status, DatabaseStatus::FailedAlreadyExists);
        } else {
            assert_eq!(
                (status, text),
                (
                    DatabaseStatus::FailedLegacyDisabled,
                    format!(
                        "Failed to open database path '{shown}'. The wallet appears to be a Legacy wallet, please use the wallet migration tool (migratewallet RPC or the GUI option)."
                    )
                )
            );
        }
    }
    // A legacy wallet by the name of its file, and a file that is both.
    let file = dir.path().join("old.dat");
    fs::write(&file, &bytes).expect("write");
    let error = open(&file, true, false).expect_err("legacy");
    assert_eq!(error.0, DatabaseStatus::FailedLegacyDisabled);
    bytes[..12].copy_from_slice(&SQLITE_MAGIC[..12]);
    assert_eq!(
        open(&path.join("wallet.dat/x"), true, false).expect_err("below a file"),
        (
            DatabaseStatus::FailedNotFound,
            format!("Failed to load database path '{shown}/wallet.dat/x'. Path does not exist.")
        )
    );
    // `w8/bad` of `test_creation`.
    let below = file.join("bad");
    let (status, text) = open(&below, false, true).expect_err("below a file");
    assert_eq!(status, DatabaseStatus::FailedLoad);
    assert_eq!(
        text,
        format!(
            "filesystem error: cannot create directories: Not a directory [{}]",
            path_text(&below)
        )
    );
}
