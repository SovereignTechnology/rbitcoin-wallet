//! What only a second process can show: the lock, a crash in the middle of a transaction, and the test of the lock.
//!
//! The second process is this test binary again, told by an environment variable what to be. The wallets are on `/tmp`: in a
//! Kata guest the shared directories are virtiofs, on which no wallet is opened.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rbw_walletdb::dir::DatabaseOptions;
use rbw_walletdb::error::{DatabaseError, DatabaseStatus, Rail};
use rbw_walletdb::log::Log;
use rbw_walletdb::network::MessageStart;
use rbw_walletdb::rails::{
    LockTest, OpenWallet, Rails, lock_self_test, make_database, restore_file, sidecar_path,
};
use rbw_walletdb::sqlite::Settings;
use rustix::fs::{FlockOperation, flock};

const ROLE: &str = "RBW_WALLETDB_TEST_ROLE";
const PATH: &str = "RBW_WALLETDB_TEST_PATH";
const LOCKED: &str = "SQLiteDatabase: Unable to obtain an exclusive lock on the database, is it being used by another instance of Bitcoin Core?\n";

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let path = PathBuf::from(format!(
            "/tmp/rbw-walletdb-process-{}-{}-{name}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(std::fs::canonicalize(path).unwrap())
    }

    fn wallet(&self) -> PathBuf {
        self.0.join("wallet")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Where the sidecars are.
fn state_dir(wallet: &Path) -> PathBuf {
    wallet.parent().unwrap().join("rbw-wallet-state")
}

fn sidecar(wallet: &Path) -> PathBuf {
    sidecar_path(&state_dir(wallet), wallet).unwrap()
}

/// The process that has the wallet open, as the sidecar says.
fn opened_by(wallet: &Path) -> Option<u32> {
    let state = std::fs::read_to_string(sidecar(wallet)).unwrap();
    let marker = state.lines().find_map(|line| line.strip_prefix("open "))?;
    Some(marker.split(' ').next().unwrap().parse().unwrap())
}

fn open_with(dir: &Path, force_journal: bool) -> Result<OpenWallet, DatabaseError> {
    open_logged(dir, force_journal, Log::none())
}

fn open_logged(dir: &Path, force_journal: bool, log: Log) -> Result<OpenWallet, DatabaseError> {
    let (rails, options) = (rails(dir, force_journal), DatabaseOptions::default());
    make_database(dir, &options, &rails, settings(log), None)
}

fn rails(dir: &Path, force_journal: bool) -> Rails {
    Rails {
        wallet_name: "w".to_owned(),
        copies_dir: dir.parent().unwrap().join("rbw-wallet-copies"),
        state_dir: state_dir(dir),
        version: "test".to_owned(),
        allow_network_fs: true,
        force_journal,
    }
}

fn settings(log: Log) -> Settings {
    Settings {
        network: MessageStart::REGTEST,
        client_name: "Bitcoin Core".to_owned(),
        log,
    }
}

fn open(dir: &Path) -> Result<OpenWallet, DatabaseError> {
    open_with(dir, false)
}

/// Makes a wallet with a few records.
fn make(dir: &Path) {
    let wallet = open(dir).unwrap();
    let mut batch = wallet.database().batch().unwrap();
    for i in 0..10_u8 {
        batch.write(&[b'k', i], &[i; 100], true).unwrap();
    }
    batch.close().unwrap();
    wallet.close().unwrap();
}

fn records(wallet: &OpenWallet) -> Vec<(Vec<u8>, Vec<u8>)> {
    let batch = wallet.database().batch().unwrap();
    let mut out = Vec::new();
    batch
        .for_each(|k, v| {
            out.push((k.to_vec(), v.to_vec()));
            Ok::<_, ()>(())
        })
        .unwrap();
    out.sort();
    out
}

/// Not a test: what the second process does. It says one line when it is ready and waits for its input to end.
#[test]
fn second_process() {
    let Some(role) = std::env::var_os(ROLE) else {
        return;
    };
    let path = PathBuf::from(std::env::var_os(PATH).unwrap());
    let say = |text: &str| {
        let mut out = std::io::stdout();
        writeln!(out, "\nsaid {text}").unwrap();
        out.flush().unwrap();
    };
    let wait = || {
        let _ = std::io::stdin().read_to_end(&mut Vec::new());
    };
    match role.to_str().unwrap() {
        "hold" => {
            let wallet = open(&path).unwrap();
            say("ready");
            wait();
            drop(wallet);
        }
        "try to hold" => match open(&path) {
            Ok(wallet) => {
                say("ready");
                wait();
                drop(wallet);
            }
            Err(error) => say(error.text.trim_end()),
        },
        "write" => {
            let wallet = open(&path).unwrap();
            let mut batch = wallet.database().batch().unwrap();
            batch.write(b"second", b"process", true).unwrap();
            say("ready");
            wait();
        }
        "crash" => {
            let wallet = open(&path).unwrap();
            let mut batch = wallet.database().batch().unwrap();
            batch.txn_begin().unwrap();
            batch.erase_prefix(b"k").unwrap();
            // More than the cache holds, so that pages go to the file before the commit.
            for i in 0..4000_u32 {
                batch.write(&i.to_be_bytes(), &[0xee; 2000], true).unwrap();
            }
            say("ready");
            wait();
        }
        "lock test" => match lock_self_test(&path) {
            Ok(LockTest::Enforced) => say("enforced"),
            Ok(LockTest::NotEnforced) => say("not enforced"),
            Err(error) => say(&error.text),
        },
        other => panic!("{other}"),
    }
}

struct Second {
    child: Child,
    input: Option<ChildStdin>,
    said: String,
}

impl Second {
    /// Starts it and waits for its line.
    fn start(role: &str, path: &Path) -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "second_process", "--nocapture"])
            .env(ROLE, role)
            .env(PATH, path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        let said = loop {
            line.clear();
            assert_ne!(out.read_line(&mut line).unwrap(), 0, "{role} ended");
            if let Some(said) = line.strip_prefix("said ") {
                break said.trim_end().to_owned();
            }
        };
        // Kept open, so that a later line of the test harness does not fail.
        std::thread::spawn(move || {
            let _ = out.read_to_end(&mut Vec::new());
        });
        Self { child, input, said }
    }

    /// It ends by itself.
    fn end(mut self) {
        drop(self.input.take());
        assert!(self.child.wait().unwrap().success());
    }

    /// `kill -9`.
    fn kill(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }
}

impl Drop for Second {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Core's text for a wallet that another process has, whether it has written to it or not
/// (`core:test/functional/feature_filelock.py`, `wallet_multiwallet.py`).
#[test]
fn a_wallet_of_another_process() {
    let dir = TempDir::new("lock");
    let wallet = dir.wallet();
    make(&wallet);
    for role in ["hold", "write"] {
        let second = Second::start(role, &wallet);
        assert_eq!(wallet.join("wallet.dat-journal").exists(), role == "write");
        let marked = std::fs::read(sidecar(&wallet)).unwrap();
        for force in [false, true] {
            let error = open_with(&wallet, force).unwrap_err();
            assert_eq!(
                (error.status, error.text.as_str()),
                (DatabaseStatus::FailedLoad, LOCKED)
            );
            assert_eq!(error.rail, None, "{role}");
            // The marker of the other process is still there.
            assert_eq!(std::fs::read(sidecar(&wallet)).unwrap(), marked);
        }
        second.end();
        // It ended without the close of the rails: its marker is still there.
        open(&wallet).unwrap().close().unwrap();
    }
    let open = open(&wallet).unwrap();
    assert!(
        records(&open)
            .iter()
            .any(|(k, v)| k == b"second" && v == b"process")
    );
}

/// Two processes open a wallet at once: one has it, and the sidecar names that one. The other hears that the wallet is locked,
/// and neither its own marker nor what it found there is left in the place of the first one's (WF-172).
#[test]
fn two_opens_at_once() {
    let dir = TempDir::new("two");
    let wallet = dir.wallet();
    make(&wallet);
    // After a crash the open speaks of the journal when it has read the sidecar and not yet written it. The other process
    // opens the wallet there.
    Second::start("crash", &wallet).kill();
    let other = Arc::new(Mutex::new(None));
    let log = {
        let (other, wallet) = (Arc::clone(&other), wallet.clone());
        Log::new(move |line| {
            if line.text.contains("is there from a process of ours") {
                *other.lock().unwrap() = Some(Second::start("try to hold", &wallet));
            }
        })
    };
    let ours = open_logged(&wallet, false, log);
    let other = other.lock().unwrap().take().unwrap();
    let (owner, refused) = match &ours {
        Ok(_) => (std::process::id(), other.said.as_str()),
        Err(error) => {
            assert_eq!(other.said, "ready");
            (other.child.id(), error.text.trim_end())
        }
    };
    assert_eq!(refused, LOCKED.trim_end());
    assert_eq!(opened_by(&wallet), Some(owner));
    if let Ok(ours) = ours {
        ours.close().unwrap();
        assert_eq!(opened_by(&wallet), None);
    }
}

/// An open elsewhere that has begun is waited for by what gives the lock of SQLite away and then goes by the sidecar: a close,
/// and the reopening of WF-178. An open does not wait for it: that program has the wallet, or is about to.
#[test]
fn turns() {
    let dir = TempDir::new("turns");
    let wallet = dir.wallet();
    make(&wallet);
    // What another process does for as long as it opens the wallet.
    let home = std::fs::File::open(sidecar(&wallet).parent().unwrap()).unwrap();
    let begin = || flock(&home, FlockOperation::LockExclusive).unwrap();
    let end = || flock(&home, FlockOperation::Unlock).unwrap();

    begin();
    let before = std::fs::read(sidecar(&wallet)).unwrap();
    let error = open(&wallet).unwrap_err();
    assert_eq!((error.text.as_str(), error.rail), (LOCKED, None));
    assert_eq!(std::fs::read(sidecar(&wallet)).unwrap(), before);
    end();

    let mut open_wallet = Some(open(&wallet).unwrap());
    let marked = std::fs::read(sidecar(&wallet)).unwrap();
    for close in [false, true] {
        begin();
        let ours = open_wallet.take().unwrap();
        let at_work = std::thread::spawn(move || {
            if close {
                ours.close().map(|()| None)
            } else {
                ours.close_and_reopen().map(|()| Some(ours))
            }
        });
        std::thread::sleep(Duration::from_millis(300));
        assert!(!at_work.is_finished(), "close: {close}");
        assert_eq!(std::fs::read(sidecar(&wallet)).unwrap(), marked);
        assert_eq!(
            Second::start("lock test", &wallet.join("wallet.dat")).said,
            "enforced",
            "the wallet is still locked while it waits"
        );
        end();
        open_wallet = at_work.join().unwrap().unwrap();
    }
    assert!(open_wallet.is_none());
    assert_eq!(opened_by(&wallet), None);
}

/// Between a restore and its load another process opened the wallet: the load is refused, and what was restored is not taken
/// away from the other one (WF-172).
#[test]
fn a_restored_wallet_of_another_process() {
    let dir = TempDir::new("restored");
    let wallet = dir.wallet();
    make(&wallet);
    let backup = dir.0.join("w.bak");
    std::fs::rename(wallet.join("wallet.dat"), &backup).unwrap();
    let (rails, settings) = (rails(&wallet, false), settings(Log::none()));
    let restored = restore_file(&backup, &wallet, &rails, &settings).unwrap();
    let second = Second::start("write", &wallet);
    let marked = std::fs::read(sidecar(&wallet)).unwrap();
    assert_eq!(open(&wallet).unwrap_err().text, LOCKED);
    assert_eq!(
        restored.remove().unwrap_err().kind(),
        ErrorKind::ResourceBusy
    );
    assert_eq!(std::fs::read(sidecar(&wallet)).unwrap(), marked);
    assert!(wallet.join("wallet.dat-journal").exists());
    second.end();
    let open = open(&wallet).unwrap();
    assert_eq!(records(&open).len(), 11);
    open.close().unwrap();
}

/// The lock stays while this process looks at the file in every way it can.
#[test]
fn the_lock_survives_what_this_process_does() {
    let dir = TempDir::new("keep");
    let wallet = dir.wallet();
    make(&wallet);
    let file = wallet.join("wallet.dat");
    let open_wallet = open(&wallet).unwrap();
    let locked = || Second::start("lock test", &file).said.clone();
    assert_eq!(locked(), "enforced");
    let log = Log::new(|_| {});
    let found = rbw_walletdb::dir::list_databases(&dir.0, MessageStart::REGTEST, &log);
    assert_eq!(found.len(), 1);
    assert!(rbw_walletdb::dir::is_sqlite_file(&file, MessageStart::REGTEST, &log).unwrap());
    assert!(open(&wallet).is_err());
    assert!(lock_self_test(&file).is_err());
    assert!(!open_wallet.database().backup(&file));
    assert!(open_wallet.database().backup(&dir.0.join("backup")));
    assert!(open_wallet.database().rewrite());
    rbw_walletdb::dump::dump_wallet(open_wallet.database(), dir.0.join("dump").to_str().unwrap())
        .unwrap();
    assert_eq!(locked(), "enforced");
    let mut batch = open_wallet.database().batch().unwrap();
    batch.write(b"a", b"b", true).unwrap();
    drop(batch);
    assert_eq!(
        locked(),
        "enforced",
        "in exclusive mode it stays after a write"
    );
    open_wallet.close_and_reopen().unwrap();
    assert_eq!(locked(), "enforced");
    open_wallet.close().unwrap();
    assert_eq!(locked(), "not enforced");
}

/// `kill -9` in the middle of a transaction whose pages are in the file already.
#[test]
fn a_crash_in_a_transaction() {
    let dir = TempDir::new("crash");
    let wallet = dir.wallet();
    make(&wallet);
    let file = wallet.join("wallet.dat");
    let before = {
        let open = open(&wallet).unwrap();
        let records = records(&open);
        open.close().unwrap();
        records
    };
    assert_eq!(before.len(), 10);
    let clean = std::fs::read(&file).unwrap();
    Second::start("crash", &wallet).kill();
    let journal = wallet.join("wallet.dat-journal");
    assert!(journal.exists());
    let torn = std::fs::read(&file).unwrap();
    assert!(torn.len() > clean.len(), "the transaction is in the file");

    // To another program, or at another place, it is not our crash (WF-171).
    let moved = TempDir::new("moved");
    std::fs::create_dir(moved.wallet()).unwrap();
    for name in ["wallet.dat", "wallet.dat-journal"] {
        std::fs::copy(wallet.join(name), moved.wallet().join(name)).unwrap();
    }
    let error = open(&moved.wallet()).unwrap_err();
    assert_eq!(error.rail, Some(Rail::Journal));
    // The marker of the other place, and then one that says it is of this place: the file is another one.
    let theirs = sidecar(&moved.wallet());
    std::fs::create_dir_all(theirs.parent().unwrap()).unwrap();
    std::fs::copy(sidecar(&wallet), &theirs).unwrap();
    let error = open(&moved.wallet()).unwrap_err();
    assert_eq!(error.rail, Some(Rail::Journal));
    std::fs::remove_file(&theirs).unwrap();
    // A wallet that was put in the place of ours is not ours.
    let kept = dir.0.join("kept.dat");
    std::fs::rename(&file, &kept).unwrap();
    std::fs::copy(&kept, &file).unwrap();
    let error = open(&wallet).unwrap_err();
    assert_eq!(error.rail, Some(Rail::Journal));
    std::fs::rename(&kept, &file).unwrap();
    assert_eq!(
        std::fs::read(moved.wallet().join("wallet.dat")).unwrap(),
        torn
    );
    // Unless the operator says so.
    let forced = open_with(&moved.wallet(), true).unwrap();
    assert_eq!(records(&forced), before);
    forced.close().unwrap();

    // Where it happened it is, and the transaction never was.
    let open_wallet = open(&wallet).unwrap();
    assert_eq!(records(&open_wallet), before);
    open_wallet.database().verify().unwrap();
    open_wallet.close().unwrap();
    assert!(!journal.exists());
    assert_eq!(std::fs::metadata(&file).unwrap().len() % 4096, 0);
}

/// A crash right after a commit: the record is there, and the journal has nothing to play back.
#[test]
fn a_crash_after_a_commit() {
    let dir = TempDir::new("after");
    let wallet = dir.wallet();
    make(&wallet);
    Second::start("write", &wallet).kill();
    assert!(wallet.join("wallet.dat-journal").exists());
    let open = open(&wallet).unwrap();
    let records = records(&open);
    assert_eq!(records.len(), 11);
    open.close().unwrap();
}
