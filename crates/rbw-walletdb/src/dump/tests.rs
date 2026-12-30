use std::os::fd::AsRawFd;
use std::os::unix::fs::{PermissionsExt, symlink};

use rbw_keys::hash::{hash256, sha256};
use rustix::fs::{MemfdFlags, memfd_create};

use super::*;
use crate::error::Rail;
use crate::rails::{Audit, sidecar_path};
use crate::testing::{Check, Lines, Random, TempDir, load_options, rails, records, settings};
use crate::wallet_batch::WalletBatch;

fn sidecar_of(dir: &TempDir, wallet: &Path) -> PathBuf {
    sidecar_path(&rails(dir).state_dir, wallet).expect("a path")
}

fn text(path: &Path) -> String {
    path_text(path)
}

/// A wallet with a record of each type, closed.
fn wallet(dir: &TempDir) -> PathBuf {
    let path = dir.path().join("todump");
    let wallet = make_database(
        &path,
        &DatabaseOptions::default(),
        &rails(dir),
        settings(&Lines::default()),
        None,
    )
    .expect("create");
    let mut batch = WalletBatch::new(wallet.database()).expect("batch");
    for record in records(&mut Random::new(1)) {
        batch.put(&record).expect("write");
    }
    // What only the dump sees.
    batch.raw().write(b"other", b"\x00", true).expect("write");
    drop(batch);
    wallet.close().expect("close");
    path
}

fn open(dir: &TempDir, path: &Path) -> crate::rails::OpenWallet {
    let options = DatabaseOptions {
        require_existing: true,
        ..DatabaseOptions::default()
    };
    make_database(
        path,
        &options,
        &rails(dir),
        settings(&Lines::default()),
        None,
    )
    .expect("open")
}

fn dump(dir: &TempDir, path: &Path, to: &Path) -> Result<(), DumpError> {
    let wallet = open(dir, path);
    let result = dump_wallet(wallet.database(), &text(to));
    wallet.close().expect("close");
    result
}

fn create(dir: &TempDir, from: &str, name: &str) -> Result<(), DumpError> {
    create_from_dump(
        from,
        name,
        &dir.path().join(name),
        &rails(dir),
        settings(&Lines::default()),
    )
}

/// `test_dump_createfromdump` of `tool_wallet.py`.
#[test]
fn core_dump_and_create_from_dump() {
    let dir = TempDir::new("dump");
    let path = wallet(&dir);
    let file = dir.path().join("wallet.dump");
    let open_wallet = open(&dir, &path);
    assert_eq!(
        dump_wallet(open_wallet.database(), "")
            .expect_err("no file")
            .text(),
        "No dump file provided. To use dump, -dumpfile=<filename> must be provided."
    );
    open_wallet.close().expect("close");
    dump(&dir, &path, &file).expect("dump");
    let contents = fs::read_to_string(&file).expect("read");
    let lines: Vec<_> = contents.lines().collect();
    assert_eq!(lines[0], "BITCOIN_CORE_WALLET_DUMP,1");
    assert_eq!(lines[1], "format,sqlite");
    // The checksum is of every byte before its line.
    let last = lines.last().expect("checksum");
    let before = contents.len() - last.len() - 1;
    let checksum = hex_str(&hash256(&contents.as_bytes()[..before]));
    assert_eq!(*last, format!("checksum,{checksum}"));
    let mode = fs::metadata(&file).expect("stat").permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // The hash of the sidecar is of the sorted record lines (WF-172).
    let mut sorted: Vec<_> = lines[2..lines.len() - 1].to_vec();
    sorted.sort_unstable();
    let sorted = sorted.iter().map(|l| format!("{l}\n")).collect::<String>();
    let sidecar = fs::read_to_string(sidecar_of(&dir, &path)).expect("read");
    assert!(sidecar.contains(&format!(
        "records {}\n",
        hex_str(&sha256(sorted.as_bytes()))
    )));

    assert_eq!(
        dump(&dir, &path, &file).expect_err("there").text(),
        format!(
            "File {} already exists. If you are sure this is what you want, move it out of the way first.",
            text(&file)
        )
    );
    assert_eq!(fs::read_to_string(&file).expect("read"), contents);

    let refused = |from: &str, name: &str, expected: &str| {
        assert_eq!(
            create(&dir, from, name).expect_err(expected).text(),
            expected
        );
    };
    refused(
        "",
        "load",
        "No dump file provided. To use createfromdump, -dumpfile=<filename> must be provided.",
    );
    refused(&text(&file), "", "Wallet name cannot be empty");
    let none = dir.path().join("wallet.nodump");
    refused(
        &text(&none),
        "load",
        &format!("Dump file {} does not exist.", text(&none)),
    );
    refused(
        &text(&file),
        "todump",
        &format!(
            "Failed to create database path '{}'. Database already exists.",
            text(&path)
        ),
    );
    assert!(path.join("wallet.dat").exists() && sidecar_of(&dir, &path).exists());

    create(&dir, &text(&file), "load").expect("create");
    let again = dir.path().join("rt-load.dump");
    dump(&dir, &dir.path().join("load"), &again).expect("dump");
    let mut ours: Vec<_> = lines.clone();
    let theirs = fs::read_to_string(&again).expect("read");
    let mut theirs: Vec<_> = theirs.lines().collect();
    ours.pop();
    theirs.pop();
    ours.sort_unstable();
    theirs.sort_unstable();
    assert_eq!(ours, theirs);

    let bad = dir.path().join("bad.dump");
    let body = &contents[..before];
    let bad_dump = |contents: &str, expected: &str| {
        fs::write(&bad, contents).expect("write");
        refused(&text(&bad), "badload", expected);
        assert!(!dir.path().join("badload").exists(), "{expected}");
    };
    for version in ["0", "2"] {
        bad_dump(
            &contents.replacen(",1", &format!(",{version}"), 1),
            &format!(
                "Error: Dumpfile version is not supported. This version of bitcoin-wallet only supports version 1 dumpfiles. Got dumpfile with version {version}"
            ),
        );
    }
    bad_dump(
        &contents.replacen("BITCOIN_CORE_WALLET_DUMP", "not_the_right_magic", 1),
        "Error: Dumpfile identifier record is incorrect. Got \"not_the_right_magic\", expected \"BITCOIN_CORE_WALLET_DUMP\".",
    );
    bad_dump(
        &format!("{body}checksum,{}\n", "1".repeat(64)),
        &format!(
            "Error: Dumpfile checksum does not match. Computed {checksum}, expected {}",
            "1".repeat(64)
        ),
    );
    bad_dump(body, "Error: Missing checksum");
    for digits in ["2".repeat(10), "3".repeat(66)] {
        bad_dump(
            &format!("{body}checksum,{digits}\n"),
            "Error: Checksum is not the correct size",
        );
    }
    bad_dump(
        "",
        "Error: Dumpfile identifier record is incorrect. Got \"\", expected \"BITCOIN_CORE_WALLET_DUMP\".",
    );
    for version in ["", "x", "-1", "4294967296", " 1"] {
        bad_dump(
            &format!("{MAGIC},{version}\n"),
            &format!("Error: Unable to parse version {version} as a uint32_t"),
        );
    }
    bad_dump(
        &format!("{MAGIC},1\nformatx,sqlite\n"),
        "Error: Dumpfile format record is incorrect. Got \"formatx\", expected \"format\".",
    );
    bad_dump(
        &format!("{MAGIC},1\nformat,bdb\n"),
        "Error: Dumpfile specifies an unsupported database format (bdb). Only sqlite database dumps are supported",
    );
    let head = format!("{MAGIC},1\nformat,sqlite\n");
    bad_dump(
        &format!("{head}xx,00\n"),
        "Error: Got key that was not hex: xx",
    );
    bad_dump(
        &format!("{head}00,0\n"),
        "Error: Got value that was not hex: 0",
    );
    bad_dump(
        &format!("{head}checksum,\n"),
        "Error: Checksum is not the correct size",
    );
    let zeros = format!("{head}checksum,{}\n", "0".repeat(64));
    bad_dump(&zeros, "Error: Missing checksum");
}

/// What `std::getline` makes of the odd lines, with the checksum of what it read.
#[test]
fn odd_dumps() {
    let dir = TempDir::new("odd");
    let file = dir.path().join("odd.dump");
    let load = |name: &str, body: &str| {
        let head = format!("{MAGIC},1\nformat,sqlite\n");
        let sum = hex_str(&hash256(format!("{head}{body}").as_bytes()));
        fs::write(&file, format!("{head}{body}checksum,{sum}")).expect("write");
        create(&dir, &text(&file), name)
    };
    // An empty key, an empty value, a line twice, capitals, and no line end at the end of the file.
    load("a", "00,01\n,02\n03,\n00,04\nAB,CD\n").expect("create");
    let wallet = open(&dir, &dir.path().join("a"));
    let mut found = Vec::new();
    let batch = wallet.database().batch().expect("batch");
    batch
        .for_each_sorted(|k, v| {
            found.push((k.to_vec(), v.to_vec()));
            Ok::<_, ()>(())
        })
        .expect("cursor");
    assert_eq!(found, [(vec![0], vec![4]), (vec![0xab], vec![0xcd])]);
    drop(batch);
    wallet.close().expect("close");
    // What follows the checksum is not read.
    let mut contents = fs::read_to_string(&file).expect("read");
    contents.push_str("\nzz,zz\n");
    fs::write(&file, contents).expect("write");
    create(&dir, &text(&file), "b").expect("create");
}

/// A wallet from a dump is not ours to vouch for: no hash is kept, and its first load audits it.
#[test]
fn a_wallet_from_a_dump_is_audited() {
    let dir = TempDir::new("audited");
    let path = wallet(&dir);
    let file = dir.path().join("wallet.dump");
    dump(&dir, &path, &file).expect("dump");
    create(&dir, &text(&file), "load").expect("create");
    let load = dir.path().join("load");
    let sidecar = fs::read_to_string(sidecar_of(&dir, &load)).expect("read");
    assert!(!sidecar.contains("records"), "{sidecar}");
    let options = load_options();
    let audit = Audit {
        options: &options,
        check: &Check,
        refuse_keys: None,
    };
    let error = make_database(
        &load,
        &DatabaseOptions::default(),
        &rails(&dir),
        settings(&Lines::default()),
        Some(audit),
    )
    .expect_err("the records of the test do not belong together");
    assert!(matches!(error.rail, Some(Rail::Audit(_))));
}

/// The files that were there before stay when a creation fails.
#[test]
fn a_creation_that_fails_removes_its_own_files() {
    let dir = TempDir::new("remove");
    let target = dir.path().join("w");
    fs::create_dir(&target).expect("mkdir");
    fs::write(target.join("mine"), b"x").expect("write");
    let file = dir.path().join("bad.dump");
    fs::write(&file, format!("{MAGIC},1\nformat,sqlite\n00,01\n")).expect("write");
    assert_eq!(
        create(&dir, &text(&file), "w")
            .expect_err("no checksum")
            .text(),
        "Error: Missing checksum"
    );
    let left: Vec<_> = fs::read_dir(&target)
        .expect("list")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(left, ["mine"]);
}

/// The wallet of an import that failed stays when another program has it by then, and the log says so. A directory that
/// stays because the user has files in it is no news.
#[test]
fn what_a_failed_import_leaves_behind() {
    let dir = TempDir::new("behind");
    let path = wallet(&dir);
    let file = path.join("wallet.dat");
    let lines = Lines::default();
    let open_wallet = open(&dir, &path);
    let made = open_wallet.made();
    take_away(&made, &lines.log());
    assert!(file.exists());
    assert_eq!(
        lines.take(),
        [format!(
            "What a failed import made in {} cannot be removed: the wallet is in use",
            text(&path)
        )]
    );
    open_wallet.close().expect("close");
    fs::write(path.join("mine"), b"x").expect("write");
    take_away(&made, &lines.log());
    assert!(!file.exists());
    assert!(path.join("mine").exists());
    assert_eq!(lines.take(), [""; 0]);
}

/// Another file is in the place of the import's by the time it fails: it stays, and the log says so.
#[test]
fn a_failed_import_whose_file_was_replaced() {
    let dir = TempDir::new("replaced");
    let path = wallet(&dir);
    let file = path.join("wallet.dat");
    let lines = Lines::default();
    let open_wallet = open(&dir, &path);
    let made = open_wallet.made();
    open_wallet.close().expect("close");
    let other = path.join("other");
    fs::write(&other, b"another's").expect("write");
    fs::rename(&other, &file).expect("rename");
    take_away(&made, &lines.log());
    assert_eq!(fs::read(&file).expect("read"), b"another's");
    assert_eq!(
        lines.take(),
        [format!(
            "What a failed import made in {} cannot be removed: wallet.dat is not the file that was made",
            text(&path)
        )]
    );
}

/// A dump file that is said to be longer than memory can be is refused.
#[test]
fn a_dump_file_too_large_to_hold() {
    let dir = TempDir::new("large");
    let file = File::from(memfd_create("dump", MemfdFlags::CLOEXEC).expect("a file"));
    file.set_len(i64::MAX as u64).expect("a length");
    let path = format!("/proc/self/fd/{}", file.as_raw_fd());
    assert_eq!(
        create(&dir, &path, "x").expect_err("too large").text(),
        format!("Dump file {path} is too large to be read into memory.")
    );
    assert!(!dir.path().join("x").exists());
}

/// A dump file that is an open wallet is not opened; a directory or a pipe reads as nothing.
#[test]
fn dump_files_that_are_not_read() {
    let dir = TempDir::new("notread");
    let path = wallet(&dir);
    let open_wallet = open(&dir, &path);
    let link = dir.path().join("link");
    symlink(path.join("wallet.dat"), &link).expect("symlink");
    assert_eq!(
        create(&dir, &text(&link), "x").expect_err("open").text(),
        format!("Dump file {} is a wallet that is loaded.", text(&link))
    );
    open_wallet.close().expect("close");
    let error = create(&dir, &text(dir.path()), "x").expect_err("a directory");
    assert!(
        error
            .text()
            .starts_with("Error: Dumpfile identifier record is incorrect. Got \"\"")
    );
    let missing = dir.path().join("no/dir/file");
    assert_eq!(
        dump(&dir, &path, &missing)
            .expect_err("no directory")
            .text(),
        format!("Unable to open {} for writing", text(&missing))
    );
    // A dangling link is not there, and is not followed.
    let dangling = dir.path().join("dangling");
    symlink(dir.path().join("target"), &dangling).expect("symlink");
    assert!(dump(&dir, &path, &dangling).is_err());
    assert!(!dir.path().join("target").exists());
    assert_eq!(
        format!("{:?}", DumpError("secret".to_owned())),
        "DumpError(<redacted>)"
    );
}
