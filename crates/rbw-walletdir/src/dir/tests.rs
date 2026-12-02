use std::collections::BTreeSet;
use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;
use crate::files::{FileId, open_files};
use crate::testing::{Lines, TempDir};

/// What passes for a wallet here: the directory, and the first bytes of a wallet file.
fn make(path: &Path) {
    fs::create_dir_all(path).expect("mkdir");
    let mut bytes = vec![0; 512];
    bytes[..16].copy_from_slice(SQLITE_MAGIC);
    bytes[68..72].copy_from_slice(&MessageStart::REGTEST.0);
    fs::write(path.join(DATA_FILE), bytes).expect("write");
}

/// `init_tests.cpp`, and the texts of `wallet_multiwallet.py`.
#[test]
fn core_wallet_dir_is_verified() {
    let dir = TempDir::new("walletdir");
    let wallets = dir.path().join("wallets");
    fs::create_dir(&wallets).expect("mkdir");
    let shown = path_text(&wallets);
    for name in [shown.clone(), format!("{shown}/"), format!("{shown}//")] {
        assert_eq!(verify_wallet_dir(Path::new(&name)), Ok(wallets.clone()));
    }
    let link = dir.path().join("link");
    symlink(&wallets, &link).expect("symlink");
    assert_eq!(verify_wallet_dir(&link), Ok(wallets));
    let file = dir.path().join("not_a_directory.dat");
    fs::write(&file, b"").expect("write");
    for (path, text) in [
        (dir.path().join("path_does_not_exist"), "does not exist"),
        (file, "is not a directory"),
        (PathBuf::from("wallets_not_here"), "does not exist"),
        // The working directory of a test is the crate's.
        (PathBuf::from("src"), "is a relative path"),
        (PathBuf::from("Cargo.toml"), "is not a directory"),
    ] {
        assert_eq!(
            verify_wallet_dir(&path),
            Err(format!(
                "Specified -walletdir \"{}\" {text}",
                path_text(&path)
            ))
        );
    }
}

#[test]
fn the_wallet_dir() {
    let dir = TempDir::new("getwalletdir");
    let datadir = dir.path();
    assert_eq!(get_wallet_dir(None, datadir), datadir);
    let wallets = datadir.join("wallets");
    fs::write(&wallets, b"").expect("write");
    assert_eq!(get_wallet_dir(None, datadir), datadir, "a file");
    assert_eq!(get_wallet_dir(Some(&wallets), datadir), Path::new(""));
    fs::remove_file(&wallets).expect("remove");
    fs::create_dir(&wallets).expect("mkdir");
    assert_eq!(get_wallet_dir(None, datadir), wallets);
    assert_eq!(get_wallet_dir(Some(datadir), &wallets), datadir);
}

/// `test_invalid_wallet_names` of `wallet_multiwallet.py`.
#[test]
fn core_invalid_wallet_names() {
    let dir = TempDir::new("names");
    let refused = |names: &[&str], text: &str| {
        for name in names {
            let error = get_wallet_path(dir.path(), name).expect_err(name);
            assert_eq!(
                (error.status, error.text.as_str()),
                (DatabaseStatus::FailedBadPath, text),
                "{name}"
            );
        }
    };
    refused(
        &[
            "bad/./path",
            "bad/../path",
            "/bad/./path",
            "/bad/../path",
            "../",
            "./",
            "./wallet",
            "../wallets/../wallets/wallet",
        ],
        "Wallet name given as a path must be normalized",
    );
    refused(
        &["../wallets/wallet", "..", "."],
        "Wallet name given as a relative path cannot begin with ./ or ../, for wallets not in the walletdir, please use an absolute path.",
    );
    refused(&["/"], "Wallet name cannot be the root path");
}

/// The wallets of `test_mixed_wallets`, the link of `test_init`, and `GetWalletPath`'s last text.
#[test]
fn core_wallet_names() {
    let dir = TempDir::new("mixed");
    let wallets = dir.path();
    let path = |name: &str| get_wallet_path(wallets, name).map(|p| path_text(&p));
    let shown = path_text(wallets);
    for name in ["w1", "sub/w5", "w7_symlink", "...", ".hidden", "a b"] {
        assert_eq!(path(name), Ok(format!("{shown}/{name}")));
    }
    // `AbsPathJoin` gives the directory itself for the empty name (`core:src/util/fs.cpp:32-36`).
    assert_eq!(path(""), Ok(shown.clone()));
    assert_eq!(path("/extern/w6"), Ok("/extern/w6".to_owned()));
    fs::create_dir(wallets.join("w7")).expect("mkdir");
    symlink("w7", wallets.join("w7_symlink")).expect("symlink");
    assert!(path("w7").is_ok() && path("w7_symlink").is_ok());
    // A file in the wallet directory is the name of an old wallet. A link to one is not, nor is a file elsewhere.
    fs::write(wallets.join("w8"), b"").expect("write");
    assert_eq!(path("w8"), Ok(format!("{shown}/w8")));
    symlink("w8", wallets.join("w8_symlink")).expect("symlink");
    symlink("nowhere", wallets.join("dangling")).expect("symlink");
    fs::write(wallets.join("w7/file"), b"").expect("write");
    let absolute = format!("{shown}/w8");
    for name in ["w8_symlink", "dangling", "w7/file", &absolute] {
        let error = path(name).expect_err(name);
        assert_eq!(error.status, DatabaseStatus::FailedBadPath);
        assert_eq!(
            error.text,
            format!(
                "Invalid -wallet path '{name}'. -wallet path should point to a directory where wallet.dat and database/log.?????????? files can be stored, a location where such a directory could be created, or (for backwards compatibility) the name of an existing data file in -walletdir (\"{shown}\")"
            )
        );
    }
    // Below a file there is nothing yet, as in Core: making it is what fails.
    assert!(path("w8/bad").is_ok());
}

/// `listwalletdir` of `wallet_multiwallet.py`: what is found, what is not, and that nothing is written.
#[test]
fn core_databases_are_listed() {
    let dir = TempDir::new("list");
    let wallets = dir.path();
    let lines = Lines::default();
    let list = || -> BTreeSet<(String, String)> {
        list_databases(wallets, MessageStart::REGTEST, &lines.log())
            .into_iter()
            .map(|(path, format)| (path_text(&path), format.to_string()))
            .collect()
    };
    let names = |names: &[&str]| -> BTreeSet<(String, String)> {
        names
            .iter()
            .map(|n| ((*n).to_owned(), "sqlite".to_owned()))
            .collect()
    };
    assert!(list().is_empty());
    for name in ["w1", "sub/w5", "w7"] {
        make(&wallets.join(name));
    }
    symlink("w7", wallets.join("w7_symlink")).expect("symlink");
    symlink("..", wallets.join("recursive_dir_symlink")).expect("symlink");
    // Not wallets: another name, an empty file, text, another chain's, a file in a directory without one.
    fs::copy(wallets.join("w1/wallet.dat"), wallets.join("w8")).expect("copy");
    fs::write(wallets.join("empty"), b"").expect("write");
    fs::create_dir(wallets.join("text")).expect("mkdir");
    fs::write(wallets.join("text/wallet.dat"), "x".repeat(9000)).expect("write");
    let mut bytes = fs::read(wallets.join("w1/wallet.dat")).expect("read");
    bytes[68] ^= 1;
    fs::create_dir(wallets.join("chain")).expect("mkdir");
    fs::write(wallets.join("chain/wallet.dat"), &bytes).expect("write");
    fs::write(wallets.join("text/wallet.dat.bak"), &bytes).expect("write");
    let found = names(&["w1", "sub/w5", "w7", "w7_symlink"]);
    assert_eq!(list(), found);
    assert!(lines.take().is_empty());
    assert_eq!(
        list_databases(
            wallets,
            MessageStart([bytes[68], bytes[69], bytes[70], bytes[71]]),
            &lines.log()
        )
        .len(),
        1
    );

    // The default wallet is the one with no name.
    make(wallets);
    let with_default = names(&["", "w1", "sub/w5", "w7", "w7_symlink"]);
    assert_eq!(list(), with_default);

    // A file that a connection of this process has is a wallet, and is not opened (WF-004): it is not read either.
    let file = wallets.join("w1").join(DATA_FILE);
    fs::write(&file, b"").expect("write");
    let id = FileId::at(&file).expect("stat").expect("there");
    let registration = open_files().register(id).expect("first");
    assert_eq!(list(), with_default);
    assert!(is_sqlite_file(&file, MessageStart::REGTEST, &lines.log()).expect("looks"));
    assert!(!is_bdb_file(&file, &lines.log()).expect("looks"));
    drop(registration);
    assert_eq!(list().len(), with_default.len() - 1);
    make(&wallets.join("w1"));

    // `test_scanning_symlink_levels`.
    fs::create_dir(wallets.join("self_walletdat_symlink")).expect("mkdir");
    symlink(
        "wallet.dat",
        wallets.join("self_walletdat_symlink/wallet.dat"),
    )
    .expect("symlink");
    assert_eq!(list(), with_default);
    let shown = path_text(wallets);
    assert_eq!(
        lines.take(),
        [format!(
            "Error while scanning wallet dir item: filesystem error: status: Too many levels of symbolic links [{shown}/self_walletdat_symlink/wallet.dat] [{shown}/self_walletdat_symlink]."
        )]
    );
}

/// `test_scanning_main_dir_access` and `test_scanning_sub_dir`. Root can read everything.
#[test]
fn core_directories_without_access() {
    let dir = TempDir::new("access");
    let lines = Lines::default();
    let list = || list_databases(dir.path(), MessageStart::REGTEST, &lines.log());
    let closed = dir.path().join("no_access");
    fs::create_dir(&closed).expect("mkdir");
    let mode = |mode: u32| {
        fs::set_permissions(&closed, fs::Permissions::from_mode(mode)).expect("chmod");
    };
    mode(0);
    let is_root = fs::read_dir(&closed).is_ok();
    list();
    let said = lines.take();
    let main = list_databases(&closed, MessageStart::REGTEST, &lines.log());
    let said_main = lines.take();
    // A directory that can be entered and not listed.
    mode(0o100);
    list();
    let said_unlisted = lines.take();
    mode(0o700);
    list();
    assert!(lines.take().is_empty());
    assert!(main.is_empty());
    if is_root {
        return;
    }
    let shown = path_text(dir.path());
    assert_eq!(
        said,
        [format!(
            "Error while scanning wallet dir item: filesystem error: status: Permission denied [{shown}/no_access/wallet.dat] [{shown}/no_access]."
        )]
    );
    assert_eq!(
        said_main,
        [format!(
            "Error scanning directory entries under {shown}/no_access: Permission denied"
        )]
    );
    assert_eq!(
        said_unlisted,
        [format!(
            "Error scanning directory entries under {shown}: Permission denied"
        )]
    );
}

/// `IsBDBFile` and `IsSQLiteFile` at the borders of their sizes and their magic numbers.
#[test]
fn formats() {
    let dir = TempDir::new("formats");
    let log = Lines::default().log();
    let file = dir.path().join("file");
    let bdb = |bytes: &[u8]| {
        fs::write(&file, bytes).expect("write");
        is_bdb_file(&file, &log).expect("looks")
    };
    let mut bytes = vec![0; 4096];
    for (magic, is_one) in [
        ([0x62, 0x31, 0x05, 0x00], true),
        ([0x00, 0x05, 0x31, 0x62], true),
        ([0x62, 0x31, 0x05, 0x01], false),
    ] {
        bytes[12..16].copy_from_slice(&magic);
        assert_eq!(bdb(&bytes), is_one);
    }
    bytes[12..16].copy_from_slice(&[0x62, 0x31, 0x05, 0x00]);
    assert!(!bdb(&bytes[..4095]), "too small");

    let sqlite = |bytes: &[u8]| {
        fs::write(&file, bytes).expect("write");
        is_sqlite_file(&file, MessageStart::REGTEST, &log).expect("looks")
    };
    let mut bytes = vec![0; 512];
    bytes[..16].copy_from_slice(SQLITE_MAGIC);
    bytes[68..72].copy_from_slice(&[0xfa, 0xbf, 0xb5, 0xda]);
    assert!(sqlite(&bytes));
    assert!(!sqlite(&bytes[..511]), "too small");
    for at in [0, 15, 68, 71] {
        let mut other = bytes.clone();
        other[at] ^= 1;
        assert!(!sqlite(&other), "{at}");
    }
    let nothing = dir.path().join("nothing");
    assert!(!is_bdb_file(&nothing, &log).expect("looks"));
    assert!(!is_sqlite_file(&nothing, MessageStart::REGTEST, &log).expect("looks"));
    // A directory, and what would make an open wait.
    let lines = Lines::default();
    assert!(!is_sqlite_file(dir.path(), MessageStart::REGTEST, &lines.log()).expect("looks"));
    assert_eq!(
        lines.take(),
        [format!(
            "Error reading file_size: Is a directory [{}]",
            path_text(dir.path())
        )]
    );
    let pipe = dir.path().join("pipe");
    rustix::fs::mkfifoat(rustix::fs::CWD, &pipe, rustix::fs::Mode::RUSR).expect("mkfifo");
    assert!(!is_bdb_file(&pipe, &lines.log()).expect("looks"));
}

/// What `MakeDatabase` says before anything is opened. The rest of its texts are tested in `rbw-walletdb`.
#[test]
fn examined() {
    let dir = TempDir::new("examine");
    let look = |path: &Path, require_existing: bool, require_create: bool| {
        let options = DatabaseOptions {
            require_existing,
            require_create,
            verify: true,
        };
        examine(path, &options, MessageStart::REGTEST, &Log::none()).map_err(|e| (e.status, e.text))
    };
    let path = dir.path().join("w");
    assert_eq!(look(&path, false, false), Ok(false));
    assert_eq!(look(&path, false, true), Ok(false));
    assert_eq!(
        look(&path, true, false).expect_err("none").0,
        DatabaseStatus::FailedNotFound
    );
    fs::create_dir(&path).expect("mkdir");
    assert_eq!(look(&path, false, true), Ok(false));
    assert_eq!(
        look(&path, true, false).expect_err("empty").0,
        DatabaseStatus::FailedBadFormat
    );
    make(&path);
    assert_eq!(look(&path, true, false), Ok(true));
    assert_eq!(look(&path, false, false), Ok(true));
    assert_eq!(
        look(&path, false, true).expect_err("there").0,
        DatabaseStatus::FailedAlreadyExists
    );
    // The two magic numbers overlap, and below a file there is nothing: no path is ambiguous, unless it changes meanwhile.
    let mut both = vec![0; 4096];
    both[..16].copy_from_slice(SQLITE_MAGIC);
    both[12..16].copy_from_slice(&[0x62, 0x31, 0x05, 0x00]);
    both[68..72].copy_from_slice(&MessageStart::REGTEST.0);
    fs::write(path.join(DATA_FILE), &both).expect("write");
    assert_eq!(
        look(&path, false, true).expect_err("legacy").0,
        DatabaseStatus::FailedAlreadyExists
    );
    assert_eq!(
        look(&path, true, false).expect_err("legacy").0,
        DatabaseStatus::FailedLegacyDisabled
    );
}

#[test]
fn the_same_path() {
    for (a, b, same) in [
        ("w1", "w1", true),
        ("a//b", "a/b", true),
        ("w1/", "w1", false),
        ("w1", "w2", false),
        ("/a", "a", false),
    ] {
        assert_eq!(is_same_path(Path::new(a), Path::new(b)), same, "{a} {b}");
    }
}
