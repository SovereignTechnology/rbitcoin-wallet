use std::cell::Cell;
use std::hash::{BuildHasher, RandomState};
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixListener;

use rbw_keys::SecretBytes;

use super::*;
use crate::flags::WalletFlags;
use crate::load::{DescriptorError, LoadedDescriptor};
use crate::records::{DescriptorId, Record};
use crate::testing::{Check, Lines, TempDir, descriptor, load_options, rails, settings};

/// A wallet in a directory of its own, and where its copies go.
struct Wallet {
    home: TempDir,
    lines: Lines,
    rails: Rails,
}

impl Wallet {
    /// There is no wallet yet.
    fn none() -> Self {
        let home = TempDir::new("rails");
        let rails = rails(&home);
        Self {
            home,
            lines: Lines::default(),
            rails,
        }
    }

    /// With flags and a descriptor, closed by us.
    fn new() -> Self {
        let wallet = Self::none();
        let open = wallet.open(None).expect("create");
        let mut batch = WalletBatch::new(open.database()).expect("batch");
        let flags = WalletFlags::new(WalletFlags::DESCRIPTORS).expect("known");
        batch.write_wallet_flags(flags).expect("write");
        batch
            .write_descriptor(DescriptorId([1; 32]), &descriptor("wpkh(*)"))
            .expect("write");
        drop(batch);
        open.close().expect("close");
        wallet.lines.take();
        wallet
    }

    fn dir(&self) -> PathBuf {
        self.home.path().join("wallet")
    }

    fn file(&self) -> PathBuf {
        self.dir().join(DATA_FILE)
    }

    fn sidecar(&self) -> Sidecar {
        Sidecar::new(&self.dir(), &self.file(), &self.rails)
    }

    fn state(&self) -> State {
        self.sidecar().read().expect("a sidecar")
    }

    fn open(&self, audit: Option<Audit<'_>>) -> Result<OpenWallet, DatabaseError> {
        make_database(
            &self.dir(),
            &DatabaseOptions::default(),
            &self.rails,
            settings(&self.lines),
            audit,
        )
    }

    fn audited(&self) -> Result<OpenWallet, DatabaseError> {
        self.audited_with(&Check)
    }

    fn audited_with(&self, check: &dyn DescriptorCheck) -> Result<OpenWallet, DatabaseError> {
        let options = load_options();
        self.open(Some(Audit {
            options: &options,
            check,
            refuse_keys: None,
        }))
    }

    /// What `restorewallet` does before the load.
    fn restore(&self, backup: &Path) -> Result<Restored, DatabaseError> {
        restore_file(backup, &self.dir(), &self.rails, &settings(&self.lines))
    }

    /// The open is refused by this rule, and the directory and the sidecar are as they were before.
    #[track_caller]
    fn refused(&self, rule: Rail) -> DatabaseError {
        let before = self.snapshot();
        let error = self.audited().expect_err("refused");
        assert_eq!(error.rail, Some(rule), "{error}");
        assert_eq!(self.snapshot(), before, "{error}");
        assert_eq!(self.copies(), Vec::<PathBuf>::new());
        error
    }

    /// The names and contents of the wallet's directory and of the sidecars'.
    fn snapshot(&self) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        let mut out: Vec<_> = [self.dir(), self.sidecar().home]
            .iter()
            .filter_map(|dir| fs::read_dir(dir).ok())
            .flatten()
            .map(|entry| entry.expect("entry").path())
            .map(|path| (path.clone(), fs::read(path).ok()))
            .collect();
        out.sort();
        out
    }

    /// The temporary file of the sidecar.
    fn temporary(&self) -> PathBuf {
        self.sidecar().home.join(SIDECAR_TEMPORARY)
    }

    fn copies(&self) -> Vec<PathBuf> {
        copies(&self.rails.copies_dir, "w").expect("list")
    }

    /// Another program writes to the wallet.
    fn foreign(&self, sql: &str) {
        let conn = Connection::open(self.file()).expect("open");
        conn.execute_batch(sql).expect(sql);
        conn.close().expect("close");
    }

    fn write(&self, open: &OpenWallet) {
        let mut batch = WalletBatch::new(open.database()).expect("batch");
        batch.write_order_pos_next(5).expect("write");
    }
}

const UNKNOWN_RECORD: &str = "INSERT INTO main VALUES(X'0578787878780A', X'00')";

/// From the creation to the second open: the marker, the hash, and no copy of what is ours.
#[test]
fn our_own_wallet() {
    let wallet = Wallet::none();
    let open = wallet.open(None).expect("create");
    assert!(open.is_created() && open.copy().is_none());
    let state = wallet.state();
    let marker = state.open.expect("marked");
    assert_eq!(
        (marker.pid, marker.path),
        (std::process::id(), path_hash(&wallet.file()))
    );
    assert_eq!((state.records, state.version.as_str()), (None, "0.0.1"));
    wallet.write(&open);
    open.close().expect("close");
    let closed = wallet.state();
    assert!(closed.open.is_none() && closed.records.is_some());
    let mode = |path: &Path| {
        let metadata = fs::metadata(path).expect("stat");
        metadata.permissions().mode() & 0o777
    };
    assert_eq!(mode(&wallet.sidecar().path()), 0o600);
    assert_eq!(mode(&wallet.sidecar().home), 0o700);
    assert_eq!(mode(&wallet.rails.state_dir), 0o700);
    // What is in the wallet's directory is what Core has there.
    let names: Vec<_> = fs::read_dir(wallet.dir())
        .expect("list")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(names, [DATA_FILE]);

    let wallet = Wallet::new();
    let first = wallet.state();
    let open = wallet.audited().expect("open");
    assert!(!open.is_created() && open.copy().is_none());
    assert_eq!(wallet.state().records, first.records, "until it is closed");
    wallet.write(&open);
    open.close().expect("close");
    assert!(wallet.copies().is_empty());
    let second = wallet.state();
    assert!(second.open.is_none());
    assert_ne!(second.records, first.records);
    wallet.audited().expect("open").close().expect("close");
    assert_eq!(wallet.state(), second);
    assert!(wallet.lines.take().is_empty());
}

/// Another one each time.
fn master_key() -> MasterKey {
    let salt = RandomState::new().hash_one(std::process::id());
    MasterKey {
        crypted_key: SecretBytes::new(vec![1; 48]),
        salt: salt.to_le_bytes().to_vec(),
        derivation_method: 0,
        derive_iterations: 25_000,
        other_derivation_parameters: Vec::new(),
    }
}

/// A process that dies when the wallet has its new master key leaves the copies of before to the next one. When it died earlier,
/// they are still of use.
#[test]
fn an_interrupted_deletion_is_finished() {
    for is_encrypted in [true, false] {
        let wallet = Wallet::new();
        wallet.foreign(UNKNOWN_RECORD);
        let open = wallet.audited().expect("open");
        let old = open.copy().expect("a copy").to_path_buf();
        let key = master_key();
        open.copies_go_with(&key).expect("write");
        assert!(wallet.state().copies.is_some() && wallet.state().open.is_some());
        wallet.write(&open);
        drop(open);
        assert_eq!(wallet.copies(), [old.as_path()]);

        let open = wallet.audited().expect("open");
        let new = open.copy().expect("a copy").to_path_buf();
        assert!(wallet.state().copies.is_some());
        let other = master_key();
        let there = [master_key(), if is_encrypted { key } else { other }];
        open.finish_deletion(&there).expect("finish");
        assert_eq!(old.exists(), !is_encrypted);
        assert!(new.exists());
        assert!(wallet.state().copies.is_none() && wallet.state().open.is_some());
        // It is done once.
        open.finish_deletion(&there).expect("nothing");
        assert!(new.exists());
        open.close().expect("close");
        assert_eq!(wallet.state().copies, None);
    }
}

#[test]
fn copies_that_cannot_be_deleted_are_tried_again() {
    let wallet = Wallet::new();
    let open = wallet.audited().expect("open");
    let copies_dir = &wallet.rails.copies_dir;
    let stuck = copies_dir.join("w-20260101T000000Z.sqlite");
    fs::create_dir_all(&stuck).expect("a folder");
    let later = copies_dir.join("w-20260102T000000Z.sqlite");
    fs::write(&later, b"").expect("a file");
    let there = [master_key()];
    open.copies_go_with(&there[0]).expect("write");
    let error = open.delete_copies().expect_err("a folder");
    assert_eq!(error.rail, Some(Rail::Copy));
    // The others go all the same.
    assert!(!later.exists());
    assert_eq!(wallet.state().copies, Some(Due::Now));
    // Another passphrase, which does not come into the wallet: the copies are due all the same.
    open.copies_go_with(&master_key()).expect("write");
    assert_eq!(wallet.state().copies, Some(Due::Now));
    open.close().expect("close");
    assert_eq!(wallet.state().copies, Some(Due::Now));

    let open = wallet.audited().expect("open");
    open.finish_deletion(&there).expect_err("still a folder");
    assert_eq!(wallet.state().copies, Some(Due::Now));
    fs::remove_dir(&stuck).expect("remove");
    fs::write(&stuck, b"").expect("a file");
    open.finish_deletion(&there).expect("finish");
    assert!(!stuck.exists());
    assert_eq!(wallet.state().copies, None);
    // Without anybody dying nothing is left to do.
    fs::write(&stuck, b"").expect("a file");
    open.copies_go_with(&master_key()).expect("write");
    open.delete_copies().expect("delete");
    assert!(!stuck.exists());
    open.close().expect("close");
    assert_eq!(wallet.state().copies, None);
}

/// Records another program wrote: a copy is kept, as it was, and reported.
#[test]
fn another_writer() {
    let wallet = Wallet::new();
    wallet.foreign(UNKNOWN_RECORD);
    let before = fs::read(wallet.file()).expect("read");
    let open = wallet.audited().expect("open");
    let copy = open.copy().expect("a copy").to_path_buf();
    assert_eq!(wallet.copies(), [copy.as_path()]);
    assert_eq!(fs::read(&copy).expect("read"), before);
    let mode = |path: &Path| fs::metadata(path).expect("stat").permissions().mode() & 0o777;
    assert_eq!(mode(&copy), 0o600);
    assert_eq!(mode(&wallet.rails.copies_dir), 0o700);
    assert_eq!(
        wallet.lines.take(),
        [format!(
            "The wallet was not last written by this program. A copy of it as it was found is in {}",
            path_text(&copy)
        )]
    );
    open.close().expect("close");
    let open = wallet.audited().expect("ours now");
    assert!(open.copy().is_none());
    open.close().expect("close");
    assert_eq!(wallet.copies().len(), 1);
    // A second one in the same second has another name.
    wallet.foreign("INSERT INTO main VALUES(X'01', X'')");
    wallet.audited().expect("open").close().expect("close");
    assert_eq!(wallet.copies().len(), 2);
    assert_eq!(
        delete_copies(&wallet.rails.copies_dir, None)
            .expect("delete")
            .len(),
        2
    );
    assert!(wallet.copies().is_empty());
}

/// No sidecar, or one that is not ours, is another writer too.
#[test]
fn a_sidecar_that_says_nothing() {
    let good = Wallet::new().state().text();
    let path_of = |w: &Wallet| w.sidecar().path();
    type Change = Box<dyn Fn(&Wallet)>;
    let cases: Vec<Change> = vec![
        Box::new(move |w| fs::remove_file(path_of(w)).expect("remove")),
        Box::new(move |w| fs::write(path_of(w), b"").expect("write")),
        Box::new(move |w| fs::write(path_of(w), b"\xff\xfe").expect("write")),
        Box::new(move |w| {
            let text = fs::read_to_string(path_of(w)).expect("read");
            let long = text.replacen("0.0.1", &"1".repeat(5000), 1);
            fs::write(path_of(w), long).expect("write");
        }),
        Box::new(move |w| {
            // The right contents, by way of a link.
            let there = w.home.path().join("elsewhere");
            fs::rename(path_of(w), &there).expect("rename");
            symlink(&there, path_of(w)).expect("symlink");
        }),
    ];
    for (n, change) in cases.iter().enumerate() {
        let wallet = Wallet::new();
        change(&wallet);
        assert_eq!(wallet.sidecar().read(), None, "{n}");
        let open = wallet.audited().expect("open");
        assert!(open.copy().is_some(), "{n}");
        open.close().expect("close");
        assert!(wallet.state().records.is_some());
    }
    for (what, bad) in [
        (
            "another version of it",
            good.replacen("rbw-state 1", "rbw-state 2", 1),
        ),
        ("no end", good.trim_end().to_owned()),
        ("more", format!("{good}more\n")),
        ("twice", format!("{good}{good}")),
        ("digits", good.replacen("records ", "records 0", 1)),
        ("not digits", good.replacen("records ", "records zz", 1)),
        ("copies of nothing", format!("{good}copies \n")),
        ("copies of later", format!("{good}copies later\n")),
        (
            "copies of two",
            format!("{good}copies {0}\ncopies {0}\n", "00".repeat(32)),
        ),
        ("a marker of four", format!("{good}open 1 2 boot 00\n")),
        (
            "a marker of five",
            format!("{good}open 1 2 boot 00 {}\n", "00".repeat(32)),
        ),
        (
            "a marker of seven",
            format!("{good}open 1 2 boot 00 {} 5 x\n", "00".repeat(32)),
        ),
        (
            "a marker of words",
            format!("{good}open one 2 boot 00 {} 5\n", "00".repeat(32)),
        ),
    ] {
        assert_eq!(State::parse(&bad), None, "{what}");
    }
    let parsed = State::parse(&good).expect("good");
    assert_eq!(parsed.text(), good);
    let marked = State {
        copies: Some(Due::With([5; 32])),
        open: Some(Marker {
            pid: 1,
            start: 2,
            boot: "b".to_owned(),
            host: vec![0x68],
            path: [3; 32],
            inode: 4,
        }),
        ..parsed
    };
    assert_eq!(State::parse(&marked.text()), Some(marked.clone()));
    let bare = State {
        records: None,
        copies: Some(Due::Now),
        ..marked
    };
    assert_eq!(State::parse(&bare.text()), Some(bare));
}

/// The name of the host and the rest of the marker fit into it.
#[test]
fn the_sidecar_is_small() {
    let state = State {
        version: "1".repeat(64),
        records: Some([0; 32]),
        copies: Some(Due::With([0; 32])),
        open: Some(Marker {
            pid: u32::MAX,
            start: u64::MAX,
            boot: "0".repeat(36),
            host: vec![b'h'; 64],
            path: [0; 32],
            inode: u64::MAX,
        }),
    };
    assert!(state.text().len() < 1024);
    let wallet = Wallet::new();
    let before = wallet.state();
    let large = State {
        version: "1".repeat(4096),
        ..before.clone()
    };
    let error = wallet.sidecar().write(&large).expect_err("too large");
    assert_eq!(error.rail, Some(Rail::Sidecar));
    assert_eq!(wallet.state(), before);
}

/// A link in the place of the temporary file is not followed.
#[test]
fn the_sidecars_temporary_file() {
    let wallet = Wallet::new();
    let victim = wallet.home.path().join("victim");
    fs::write(&victim, b"precious").expect("write");
    symlink(&victim, wallet.temporary()).expect("symlink");
    wallet.audited().expect("open").close().expect("close");
    assert_eq!(fs::read(&victim).expect("read"), b"precious");
    assert!(missing(&wallet.temporary()));
    // One that cannot be removed: the wallet is not opened.
    fs::create_dir(wallet.temporary()).expect("mkdir");
    wallet.refused(Rail::Sidecar);
}

/// `dump` opens without an audit, and what it leaves is what was there.
#[test]
fn reading_only() {
    let wallet = Wallet::new();
    let ours = wallet.state();
    wallet.foreign(UNKNOWN_RECORD);
    let open = wallet.open(None).expect("open");
    assert!(open.copy().is_none() && !open.is_created());
    assert!(wallet.state().open.is_some());
    open.close().expect("close");
    assert_eq!(wallet.state(), ours, "the hash is of what we left");
    assert!(wallet.copies().is_empty());
    let open = wallet.audited().expect("open");
    assert!(open.copy().is_some());
    open.close().expect("close");

    fs::remove_file(wallet.sidecar().path()).expect("remove");
    wallet.open(None).expect("open").close().expect("close");
    assert_eq!(wallet.state().records, None);
}

/// Records that do not load: the wallet is as it was, no copy stays, and Core's text and lines are given.
#[test]
fn an_audit_that_fails() {
    let wallet = Wallet::new();
    wallet.foreign("INSERT INTO main VALUES(X'046E616D650161', X'01')");
    let error = wallet.refused(Rail::Audit(DbErrors::Corrupt));
    let shown = path_text(&wallet.file());
    assert_eq!(error.status, DatabaseStatus::FailedLoad);
    assert_eq!(
        error.text,
        format!("Error loading {shown}: Wallet corrupted")
    );
    assert_eq!(
        wallet.lines.take().last().map(String::as_str),
        Some("DataStream::read(): end of data: iostream error")
    );
    for (sql, result, text) in [
        (
            // Bit 36 of the flags.
            "UPDATE main SET value = X'0000000014000000' WHERE key = X'05666C616773'",
            DbErrors::TooNew,
            format!("Error loading {shown}: Wallet requires newer version of Bitcoin Core"),
        ),
        (
            "INSERT INTO main VALUES(X'04706F6F6C', X'00')",
            DbErrors::UnexpectedLegacyEntry,
            format!(
                "Unexpected legacy entry in descriptor wallet found. Loading wallet {shown}\n\nThe wallet might have been tampered with or created with malicious intent.\n"
            ),
        ),
    ] {
        let wallet = Wallet::new();
        wallet.foreign(sql);
        let error = wallet.refused(Rail::Audit(result));
        assert_eq!(error.text, text.replace(&shown, &path_text(&wallet.file())));
    }
    // Damaged in the same way and ours by the sidecar's hash: not audited. Its load is the one that says so.
    let wallet = Wallet::new();
    let open = wallet.audited().expect("open");
    open.database()
        .batch()
        .expect("batch")
        .write(b"\x04name\x01a", b"\x01", true)
        .expect("write");
    open.close().expect("close");
    wallet.audited().expect("open").close().expect("close");
}

/// What a file brings that is not Core's is refused before `integrity_check`, which would work out the expression of an
/// index or of a column for every record. In each of these the expression does not fit what is stored, so that
/// `integrity_check` would say so if it came first.
#[test]
fn an_expression_in_the_file_is_not_worked_out() {
    for sql in [
        "CREATE INDEX i ON main(length(key));
         PRAGMA writable_schema = ON;
         UPDATE sqlite_schema SET sql = 'CREATE INDEX i ON main(length(value) + 1000)' WHERE name = 'i';",
        "CREATE INDEX i ON main(value) WHERE length(key) > 1000000;
         PRAGMA writable_schema = ON;
         UPDATE sqlite_schema SET sql = 'CREATE INDEX i ON main(value) WHERE length(key) > 0' WHERE name = 'i';",
        "ALTER TABLE main RENAME TO old;
         CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL, g INT NOT NULL AS (length(key)));
         INSERT INTO main(key, value) SELECT key, value FROM old;
         DROP TABLE old;
         PRAGMA writable_schema = ON;
         UPDATE sqlite_schema SET sql = 'CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL, g INT NOT NULL AS (nullif(length(key), length(key))))' WHERE name = 'main';",
    ] {
        let wallet = Wallet::new();
        wallet.foreign("INSERT INTO main VALUES(X'0178', X'01')");
        wallet.foreign(sql);
        let error = wallet.refused(Rail::Hostile);
        assert_eq!(
            error.text, "The wallet file holds something beside Core's table of records",
            "{sql}"
        );
    }
}

/// What Core's checks let through and WF-173 does not, found on the copy.
#[test]
fn a_hostile_file() {
    for sql in [
        "CREATE VIEW v AS SELECT 1",
        "CREATE TRIGGER t AFTER INSERT ON main BEGIN DELETE FROM main; END",
        "INSERT INTO main VALUES('text', X'00')",
        "DROP TABLE main",
    ] {
        let wallet = Wallet::new();
        wallet.foreign(sql);
        wallet.refused(Rail::Hostile);
        // Without an audit the original is opened, and refused then.
        let error = wallet.open(None).expect_err(sql);
        assert_eq!(error.rail, Some(Rail::Hostile));
    }
}

/// Every refusal of the header, before SQLite.
#[test]
fn headers() {
    let expected_id = "SQLiteDatabase: Unexpected application id. Expected 4206867930, got ";
    let cases: [(usize, &[u8], Option<Rail>, &str); 6] = [
        (
            18,
            &[2, 2],
            Some(Rail::Wal),
            "The wallet file is not in SQLite's rollback journal mode. Bitcoin Core does not make such files.",
        ),
        (
            18,
            &[2, 1],
            Some(Rail::Wal),
            "The wallet file is not in SQLite's rollback journal mode. Bitcoin Core does not make such files.",
        ),
        (
            19,
            &[2],
            Some(Rail::Wal),
            "The wallet file is not in SQLite's rollback journal mode. Bitcoin Core does not make such files.",
        ),
        (
            63,
            &[1],
            None,
            "SQLiteDatabase: Unknown sqlite wallet schema version 1. Only version 0 is supported",
        ),
        (71, &[0xdb], None, expected_id),
        (
            0,
            b"X",
            None,
            "SQLiteDatabase: Unable to obtain an exclusive lock on the database, is it being used by another instance of Bitcoin Core?\n",
        ),
    ];
    for (at, with, rule, text) in cases {
        let wallet = Wallet::new();
        let mut bytes = fs::read(wallet.file()).expect("read");
        bytes[at..at + with.len()].copy_from_slice(with);
        fs::write(wallet.file(), &bytes).expect("write");
        let before = wallet.snapshot();
        let error = wallet.audited().expect_err(text);
        assert_eq!(error.rail, rule, "{text}");
        assert!(error.text.starts_with(text), "{}", error.text);
        assert_eq!(wallet.snapshot(), before);
    }
    // The header alone is enough for the first look, and the copy shows that there is nothing behind it.
    for (len, status) in [
        (1, DatabaseStatus::FailedLoad),
        (99, DatabaseStatus::FailedLoad),
        (100, DatabaseStatus::FailedVerify),
        (511, DatabaseStatus::FailedVerify),
        (8192, DatabaseStatus::FailedVerify),
    ] {
        let wallet = Wallet::new();
        let bytes = fs::read(wallet.file()).expect("read");
        fs::write(wallet.file(), &bytes[..len]).expect("write");
        let before = wallet.snapshot();
        let error = wallet.audited().expect_err("short");
        assert_eq!(error.status, status, "{len}: {error}");
        assert_eq!(wallet.snapshot(), before);
    }
}

/// A file of no bytes is a wallet to be made, as in Core.
#[test]
fn an_empty_file() {
    let wallet = Wallet::none();
    fs::create_dir(wallet.dir()).expect("mkdir");
    fs::write(wallet.file(), b"").expect("write");
    let open = wallet.open(None).expect("create");
    assert!(open.is_created());
    open.close().expect("close");
}

#[test]
fn files_that_are_not_regular() {
    let wallet = Wallet::new();
    let there = wallet.home.path().join("there");
    fs::rename(wallet.file(), &there).expect("rename");
    symlink(&there, wallet.file()).expect("symlink");
    wallet.refused(Rail::NotAFile);
    fs::remove_file(wallet.file()).expect("remove");
    fs::create_dir(wallet.file()).expect("mkdir");
    wallet.refused(Rail::NotAFile);
    fs::remove_dir(wallet.file()).expect("remove");
    let socket = UnixListener::bind(wallet.file()).expect("bind");
    wallet.refused(Rail::NotAFile);
    drop(socket);
    fs::remove_file(wallet.file()).expect("remove");
    symlink(wallet.home.path().join("nowhere"), wallet.file()).expect("symlink");
    wallet.refused(Rail::NotAFile);
    assert!(!wallet.home.path().join("nowhere").exists());
}

/// A file that is open in this process, with the text of Core's lock.
#[test]
fn open_twice() {
    let wallet = Wallet::new();
    let open = wallet.audited().expect("open");
    wallet.write(&open);
    let state = wallet.state();
    for audit in [true, false] {
        let error = if audit {
            wallet.audited()
        } else {
            wallet.open(None)
        };
        let error = error.expect_err("open");
        assert_eq!(error.rail, Some(Rail::OpenHere));
        assert!(error.text.contains("exclusive lock"));
    }
    assert_eq!(wallet.state(), state);
    wallet.write(&open);
    open.close().expect("close");
}

/// WF-024 beyond the header: SQLite would read a `-wal` beside a file in rollback mode.
#[test]
fn a_wal_file() {
    let mut wallet = Wallet::new();
    fs::write(wallet.dir().join(WAL_FILE), b"").expect("write");
    wallet.refused(Rail::Wal);
    wallet.rails.force_journal = true;
    wallet.refused(Rail::Wal);
    let wallet = Wallet::none();
    fs::create_dir(wallet.dir()).expect("mkdir");
    fs::write(wallet.dir().join(WAL_FILE), b"").expect("write");
    wallet.refused(Rail::Wal);
}

fn dead_marker(wallet: &Wallet) -> Marker {
    Marker {
        pid: std::process::id(),
        // No process of this number started then.
        start: 1,
        boot: boot_id().expect("boot id"),
        host: rustix::system::uname().nodename().to_bytes().to_vec(),
        path: path_hash(&wallet.file()),
        inode: fs::metadata(wallet.file()).expect("stat").ino(),
    }
}

/// A journal that has nothing to play back.
fn leave_journal(wallet: &Wallet, marker: Option<Marker>) {
    let state = State {
        open: marker,
        ..wallet.state()
    };
    wallet.sidecar().write(&state).expect("write");
    fs::write(wallet.dir().join(JOURNAL_FILE), [0; 512]).expect("write");
}

/// Each condition of the open marker, alone (WF-172).
#[test]
fn journals_that_are_not_ours() {
    let refused = |marker: Option<Marker>, wallet: &Wallet, why: &str| {
        leave_journal(wallet, marker);
        let error = wallet.refused(Rail::Journal);
        assert_eq!(
            error.text,
            format!(
                "{} is there. {why}. Open the wallet there and close it, or, when no Bitcoin Core and no other program has it open, start with -rbwforcejournal=<wallet name>.",
                path_text(&wallet.dir().join(JOURNAL_FILE))
            )
        );
        assert_eq!(
            wallet.open(None).expect_err("too").rail,
            Some(Rail::Journal)
        );
    };
    let wallet = Wallet::new();
    let none = "Another program has it open, or one stopped without closing it";
    refused(None, &wallet, none);
    let dead = dead_marker(&wallet);
    refused(
        Some(Marker {
            host: b"other".to_vec(),
            ..dead.clone()
        }),
        &wallet,
        "The last program that opened it was on another host",
    );
    refused(
        Some(Marker {
            path: [0; 32],
            ..dead.clone()
        }),
        &wallet,
        "It was last opened at another path",
    );
    for inode in [0, dead.inode.wrapping_add(1)] {
        refused(
            Some(Marker {
                inode,
                ..dead.clone()
            }),
            &wallet,
            "It is not the file that was last opened there",
        );
    }
    let this = Marker::of_this_process(&wallet.file()).expect("this process");
    refused(
        Some(this.clone()),
        &wallet,
        "The program that opened it is still running",
    );
    // A damaged sidecar is no marker.
    let text = fs::read_to_string(wallet.sidecar().path()).expect("read");
    fs::write(wallet.sidecar().path(), text.replace("open ", "opened ")).expect("write");
    wallet.refused(Rail::Journal);
    // Anything of that name counts.
    let wallet = Wallet::new();
    symlink("nowhere", wallet.dir().join(JOURNAL_FILE)).expect("symlink");
    wallet.refused(Rail::Journal);

    for marker in [
        dead.clone(),
        // The same process after a boot: its number means nothing.
        Marker {
            boot: "00000000-0000-0000-0000-000000000000".to_owned(),
            ..this.clone()
        },
    ] {
        assert_eq!(marker.is_own_crash(&this), Ok(()));
    }
}

/// Our own crash: the journal is SQLite's to play back, and the copy is taken after it.
#[test]
fn our_own_crash() {
    for (foreign, forced) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut wallet = Wallet::new();
        let ours = wallet.state().records;
        if foreign {
            wallet.foreign(UNKNOWN_RECORD);
        }
        let marker = dead_marker(&wallet);
        leave_journal(&wallet, (!forced).then_some(marker));
        wallet.rails.force_journal = forced;
        let open = wallet.audited().expect("open");
        assert_eq!(open.copy().is_some(), foreign);
        let lines = wallet.lines.take();
        let why = if forced {
            "-rbwforcejournal says that no other program has the wallet open"
        } else {
            "from a process of ours that was stopped"
        };
        assert!(lines[0].contains(why), "{lines:?}");
        assert_eq!(lines.len(), 1 + usize::from(foreign));
        if let Some(copy) = open.copy() {
            let copied = Database::open_copy(copy, copy, settings(&wallet.lines)).expect("open");
            assert_eq!(
                hash_of(&copied).expect("hash"),
                hash_of(open.database()).expect("hash")
            );
        }
        open.close().expect("close");
        assert!(missing(&wallet.dir().join(JOURNAL_FILE)));
        assert_eq!(wallet.state().records == ours, !foreign);
        assert_eq!(wallet.state().open, None);
    }
    // Opened for reading, the wallet is not written to, and all of it stays as it was.
    let wallet = Wallet::new();
    let marker = dead_marker(&wallet);
    leave_journal(&wallet, Some(marker));
    let before = wallet.snapshot();
    for _ in 0..2 {
        wallet.open(None).expect("open").close().expect("close");
        assert_eq!(wallet.snapshot(), before);
    }
    wallet.audited().expect("open").close().expect("close");
    assert!(missing(&wallet.dir().join(JOURNAL_FILE)));
    // What is found after the recovery can be refused too, and then the marker is what it was.
    let wallet = Wallet::new();
    wallet.foreign("INSERT INTO main VALUES(X'046E616D650161', X'01')");
    let marker = dead_marker(&wallet);
    leave_journal(&wallet, Some(marker.clone()));
    let error = wallet.audited().expect_err("corrupt");
    assert_eq!(error.rail, Some(Rail::Audit(DbErrors::Corrupt)));
    assert_eq!(wallet.state().open, Some(marker));
    assert!(wallet.copies().is_empty());
}

/// A journal without a wallet belongs to nothing.
#[test]
fn a_journal_without_a_wallet() {
    let mut wallet = Wallet::none();
    fs::create_dir(wallet.dir()).expect("mkdir");
    fs::write(wallet.dir().join(JOURNAL_FILE), b"x").expect("write");
    wallet.refused(Rail::Journal);
    wallet.rails.force_journal = true;
    wallet.refused(Rail::Journal);
}

/// Changes the wallet while its copy is audited.
struct Meddler<'a> {
    wallet: &'a Wallet,
    done: Cell<bool>,
}

impl DescriptorCheck for Meddler<'_> {
    fn parse(&self, _: &[u8]) -> Result<bool, DescriptorError> {
        if !self.done.replace(true) {
            self.wallet
                .foreign("INSERT INTO main VALUES(X'0678787878787800', X'00')");
        }
        Ok(true)
    }

    fn load(&self, _: &DescriptorId, _: &LoadedDescriptor) -> Result<(), String> {
        Ok(())
    }
}

/// What is opened is what was audited.
#[test]
fn a_change_between_the_audit_and_the_open() {
    let wallet = Wallet::new();
    wallet.foreign(UNKNOWN_RECORD);
    let before = wallet.state();
    let meddler = Meddler {
        wallet: &wallet,
        done: Cell::new(false),
    };
    let error = wallet.audited_with(&meddler).expect_err("changed");
    assert!(meddler.done.get());
    assert_eq!(error.rail, Some(Rail::Copy));
    assert_eq!(wallet.state(), before, "the sidecar is put back");
    assert!(wallet.copies().is_empty());
    wallet.audited().expect("open").close().expect("close");
    // A wallet that had no sidecar has none again.
    let wallet = Wallet::new();
    fs::remove_file(wallet.sidecar().path()).expect("remove");
    let meddler = Meddler {
        wallet: &wallet,
        done: Cell::new(false),
    };
    wallet.audited_with(&meddler).expect_err("changed");
    assert!(missing(&wallet.sidecar().path()));
}

/// The copies cannot be made: the wallet is not opened.
#[test]
fn no_place_for_the_copy() {
    let wallet = Wallet::new();
    let dir = &wallet.rails.copies_dir;
    fs::write(dir, b"").expect("write");
    let before = wallet.snapshot();
    let error = wallet.audited().expect_err("no directory");
    assert_eq!(error.rail, Some(Rail::Copy));
    assert_eq!(wallet.snapshot(), before);
}

/// A journal that is still there after the close: the marker stays.
#[test]
fn a_journal_after_the_close() {
    let wallet = Wallet::new();
    let open = wallet.audited().expect("open");
    fs::create_dir(wallet.dir().join(JOURNAL_FILE)).expect("mkdir");
    let error = open.close().expect_err("still there");
    assert_eq!(error.rail, Some(Rail::Journal));
    assert!(wallet.state().open.is_some());
}

/// Without a close the marker stays, and without a journal that is all.
#[test]
fn dropped_without_a_close() {
    let wallet = Wallet::new();
    let before = wallet.state();
    let open = wallet.audited().expect("open");
    wallet.write(&open);
    drop(open);
    let left = wallet.state();
    assert!(left.open.is_some());
    assert_eq!(left.records, before.records);
    let open = wallet.audited().expect("open");
    assert!(
        open.copy().is_some(),
        "the records are not the ones of the hash"
    );
    open.close().expect("close");
}

/// WF-178 through the rails, and a hash of nothing kept.
#[test]
fn reopening_and_distrust() {
    let wallet = Wallet::new();
    let mut open = wallet.audited().expect("open");
    wallet.write(&open);
    assert!(!missing(&wallet.dir().join(JOURNAL_FILE)));
    open.close_and_reopen().expect("reopen");
    assert!(missing(&wallet.dir().join(JOURNAL_FILE)));
    wallet.write(&open);
    open.distrust();
    open.close().expect("close");
    assert_eq!(wallet.state().records, None);
}

/// A reopening while there is no turn, as none is had on a link.
fn reopen_without_a_turn(wallet: &Wallet, open: &OpenWallet) -> DatabaseError {
    let home = wallet.sidecar().home;
    let aside = home.with_extension("aside");
    fs::rename(&home, &aside).expect("rename");
    symlink(&aside, &home).expect("symlink");
    let error = open.close_and_reopen().expect_err("no turn");
    fs::remove_file(&home).expect("remove");
    fs::rename(&aside, &home).expect("rename");
    error
}

/// WF-178 without a turn: the wallet is closed all the same, since its journal can hold plain keys, and is not opened again.
#[test]
fn reopening_without_a_turn() {
    let wallet = Wallet::new();
    let open = wallet.audited().expect("open");
    wallet.write(&open);
    let journal = wallet.dir().join(JOURNAL_FILE);
    assert!(!missing(&journal));
    let error = reopen_without_a_turn(&wallet, &open);
    assert_eq!(error.rail, Some(Rail::Sidecar), "{error}");
    assert!(missing(&journal));
    assert!(!open.database().is_open());
}

/// A wallet that was not opened again can be another program's by now: a close leaves its sidecar alone.
#[test]
fn a_close_of_a_wallet_that_is_no_longer_open() {
    for trusted in [true, false] {
        let wallet = Wallet::new();
        let mut open = wallet.audited().expect("open");
        if !trusted {
            open.distrust();
        }
        reopen_without_a_turn(&wallet, &open);
        let other = wallet.audited().expect("open");
        let state = wallet.state();
        assert!(state.open.is_some());
        open.close().expect_err("not open");
        assert_eq!(wallet.state(), state, "trusted: {trusted}");
        other.close().expect("close");
    }
}

#[test]
fn network_filesystems() {
    for (f_type, refused) in [
        (0x6969, true),
        (0x517b, true),
        (0xff53_4d42, true),
        (0xfe53_4d42, true),
        (0x0102_1997, true),
        (0x6573_5546, true),
        (0x5346_414f, true),
        (0x00c3_6400, true),
        // Signed, as a 32-bit `f_type` can come.
        (i128::from(0xff53_4d42_u32.cast_signed()), true),
        (0xef53, false),
        (0x9123_683e, false),
        (0x0102_1994, false),
        (0, false),
    ] {
        assert_eq!(refused_filesystem(f_type).is_some(), refused, "{f_type:x}");
    }
    let mut wallet = Wallet::new();
    let not_there = Wallet::none();
    F_TYPE.set(Some(0x6969));
    wallet.audited().expect("allowed").close().expect("close");
    wallet.rails.allow_network_fs = false;
    let error = wallet.refused(Rail::Filesystem);
    assert_eq!(
        error.text,
        format!(
            "{} is on a NFS filesystem. Locks do not keep other programs out there. A wallet on it is opened only with -rbwallownetfs.",
            path_text(&wallet.dir())
        )
    );
    // Nor is one made there, and a path that is not there has Core's text.
    let mut rails = not_there.rails.clone();
    rails.allow_network_fs = false;
    let options = |require_existing| DatabaseOptions {
        require_existing,
        ..DatabaseOptions::default()
    };
    let open = |require_existing| {
        make_database(
            &not_there.dir(),
            &options(require_existing),
            &rails,
            settings(&not_there.lines),
            None,
        )
        .expect_err("refused")
    };
    assert_eq!(open(false).rail, Some(Rail::Filesystem));
    assert_eq!(open(true).status, DatabaseStatus::FailedNotFound);
    assert!(!not_there.dir().exists());
    F_TYPE.set(None);

    // The real ones: of a path that is not there, the directory above.
    check_filesystem(Path::new("/proc/self/none/none"), false).expect("procfs");
    let sys = f_type(Path::new("/sys")).expect("statfs");
    assert_eq!(f_type(Path::new("/sys/none")).expect("statfs"), sys);
}

/// `restorewallet`'s file: checked on a copy that does not stay.
#[test]
fn a_file_to_restore() {
    let wallet = Wallet::new();
    let backup = wallet.home.path().join("backup.bak");
    fs::copy(wallet.file(), &backup).expect("copy");
    let options = load_options();
    let check = |file: &Path, audit: bool| {
        let audit = audit.then_some(Audit {
            options: &options,
            check: &Check,
            refuse_keys: None,
        });
        check_file(file, &wallet.rails, &settings(&wallet.lines), audit)
    };
    let link = wallet.home.path().join("link");
    symlink(&backup, &link).expect("symlink");
    for audit in [false, true] {
        check(&backup, audit).expect("good");
        check(&link, audit).expect("good");
    }
    let tampered = |sql: &str| {
        let conn = Connection::open(&backup).expect("open");
        conn.execute_batch(sql).expect(sql);
    };
    tampered("INSERT INTO main VALUES(X'046E616D650161', X'01')");
    check(&backup, false).expect("the records are not looked at");
    let error = check(&backup, true).expect_err("corrupt");
    assert_eq!(error.rail, Some(Rail::Audit(DbErrors::Corrupt)));
    assert!(error.text.contains(&path_text(&backup)));
    tampered("CREATE VIEW v AS SELECT 1");
    for audit in [false, true] {
        let error = check(&backup, audit).expect_err("hostile");
        assert_eq!(error.rail, Some(Rail::Hostile));
    }
    fs::write(&backup, b"text").expect("write");
    assert!(check(&backup, true).is_err());
    assert!(check(&wallet.home.path().join("none"), true).is_err());
    assert!(check(wallet.home.path(), true).is_err());
    let open = wallet.audited().expect("open");
    let error = check(&wallet.file(), false).expect_err("open");
    assert_eq!(error.rail, Some(Rail::OpenHere));
    open.close().expect("close");
    assert!(wallet.copies().is_empty());
    let left = fs::read_dir(&wallet.rails.copies_dir).expect("list");
    assert_eq!(left.count(), 0);
}

/// A backup, and a directory for what is restored.
fn to_restore() -> (PathBuf, Wallet) {
    let source = Wallet::new();
    let target = Wallet::none();
    let backup = target.home.path().join("backup.bak");
    fs::copy(source.file(), &backup).expect("copy");
    (backup, target)
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("stat").permissions().mode() & 0o7777
}

/// `restorewallet`: the file is put in place and goes the way of one that another program wrote.
#[test]
fn a_backup_is_put_in_place() {
    let (backup, wallet) = to_restore();
    fs::set_permissions(&backup, fs::Permissions::from_mode(0o644)).expect("chmod");
    let bytes = fs::read(&backup).expect("read");
    assert!(!check_restore(&backup, &wallet.dir()).expect("fine"));
    let restored = wallet.restore(&backup).expect("restored");
    assert_eq!(fs::read(wallet.file()).expect("read"), bytes);
    assert_eq!((mode(&wallet.file()), mode(&wallet.dir())), (0o600, 0o700));
    let open = wallet.audited().expect("open");
    assert_eq!(wallet.copies(), [open.copy().expect("kept")]);
    open.close().expect("close");
    assert_eq!(fs::read(&backup).expect("read"), bytes);
    drop(restored);
    assert!(wallet.file().exists());

    // There is a wallet now (`core:test/functional/wallet_backup.py:112-119`).
    let error = wallet.restore(&backup).expect_err("taken");
    assert_eq!(
        (error.status, error.text),
        (
            DatabaseStatus::FailedAlreadyExists,
            format!(
                "Failed to restore wallet. Database file exists in '{}'.",
                path_text(&wallet.file())
            )
        )
    );
    // Beside files that are none (`core:test/functional/wallet_backup.py:132-140`), and what the sidecar says of the wallet that was
    // there is not believed.
    let left = wallet.sidecar().read().expect("a sidecar");
    fs::remove_file(wallet.file()).expect("remove");
    let extra = wallet.dir().join("not_a_wallet.txt");
    fs::write(&extra, b"").expect("write");
    assert!(check_restore(&backup, &wallet.dir()).expect("fine"));
    let restored = wallet.restore(&backup).expect("restored");
    assert!(wallet.sidecar().read().is_none());
    let open = wallet.audited().expect("open");
    assert_eq!(wallet.copies().len(), 2);
    open.close().expect("close");
    assert_eq!(wallet.state(), left);
    drop(restored);
    assert!(extra.exists());
}

/// What was made goes when the wallet cannot be loaded, and nothing else does (`core:src/wallet/wallet.cpp:523-533`).
#[test]
fn what_is_restored_is_taken_away() {
    let (backup, wallet) = to_restore();
    let none = wallet.snapshot();
    let restored = wallet.restore(&backup).expect("restored");
    let open = wallet.audited().expect("open");
    open.close().expect("close");
    restored.remove().expect("removed");
    assert!(!wallet.dir().exists());
    assert_eq!(wallet.snapshot(), none);
    assert!(wallet.copies().is_empty());

    // Also what an open left that did not come to its end.
    let restored = wallet.restore(&backup).expect("restored");
    let open = wallet.audited().expect("open");
    wallet.write(&open);
    drop(open);
    restored.remove().expect("removed");
    assert!(!wallet.dir().exists());
    assert_eq!(wallet.snapshot(), none);

    // A directory that was there stays, with what is in it, and so do the copies of another time.
    fs::create_dir(wallet.dir()).expect("mkdir");
    let extra = wallet.dir().join("hidden_storage.dat");
    fs::write(&extra, b"else").expect("write");
    private_dir(&wallet.rails.copies_dir).expect("mkdir");
    let before = wallet.rails.copies_dir.join("w-20260101T000000Z.sqlite");
    fs::write(&before, b"").expect("write");
    let restored = wallet.restore(&backup).expect("restored");
    wallet.audited().expect("open").close().expect("close");
    restored.remove().expect("removed");
    assert_eq!(wallet.copies(), [before]);
    assert_eq!(wallet.snapshot(), [(extra, Some(b"else".to_vec()))]);

    // A file that is not the one that was made is not removed, and the caller hears of it.
    let restored = wallet.restore(&backup).expect("restored");
    let other = wallet.dir().join("other");
    fs::write(&other, b"another's").expect("write");
    fs::rename(&other, wallet.file()).expect("rename");
    let error = restored.remove().expect_err("another file");
    assert_eq!(
        error.to_string(),
        "wallet.dat is not the file that was made"
    );
    assert_eq!(fs::read(wallet.file()).expect("read"), b"another's");
}

/// A restore that ends half-way and cannot take away all that it made says so in the log.
#[test]
fn what_a_failed_restore_leaves_behind() {
    let (backup, wallet) = to_restore();
    // What is in the sidecar's place can be removed neither by the restore nor by its clean-up.
    fs::create_dir_all(wallet.sidecar().path()).expect("mkdir");
    let error = wallet.restore(&backup).expect_err("refused");
    assert_eq!(error.rail, Some(Rail::Sidecar));
    assert_eq!(
        wallet.lines.take(),
        [format!(
            "What a failed restore made in {} cannot be removed: Is a directory (os error 21)",
            path_text(&wallet.dir())
        )]
    );
    // The rest is gone all the same.
    assert!(!wallet.dir().exists());
}

/// Which copies were there before the restore cannot be told: it is refused. Should the wallet not load, all of them would be
/// taken for copies that its load made, and be deleted.
#[test]
fn a_restore_that_cannot_list_the_copies() {
    let (backup, wallet) = to_restore();
    let dir = &wallet.rails.copies_dir;
    private_dir(dir).expect("mkdir");
    let before = dir.join("w-20260101T000000Z.sqlite");
    fs::write(&before, b"").expect("write");
    // A file is in the place of the directory, for as long as the restore takes.
    let aside = wallet.home.path().join("aside");
    fs::rename(dir, &aside).expect("rename");
    fs::write(dir, b"").expect("write");
    let restored = wallet.restore(&backup);
    // Core's error for a directory that cannot be made comes before ours.
    let under_a_file = backup.join("w");
    let settings = settings(&wallet.lines);
    let error = restore_file(&backup, &under_a_file, &wallet.rails, &settings).expect_err("a file");
    assert!(
        error
            .text
            .contains("cannot create directories: Not a directory"),
        "{error}"
    );
    fs::remove_file(dir).expect("remove");
    fs::rename(&aside, dir).expect("rename");

    let restored = restored.map(|restored| restored.remove().expect("removed"));
    assert_eq!(wallet.copies(), [before.as_path()]);
    let error = restored.expect_err("refused");
    assert_eq!(error.rail, Some(Rail::Copy));
    assert_eq!(
        error.text,
        format!(
            "The copies of the wallet in {} cannot be listed: Not a directory",
            path_text(dir)
        )
    );
    assert!(!wallet.dir().exists());
    let restored = wallet.restore(&backup).expect("restored");
    restored.remove().expect("removed");
    assert_eq!(wallet.copies(), [before.as_path()]);
}

/// The copy that a failed load kept holds the keys of the backup. When it cannot be looked for, the caller hears of it.
#[test]
fn a_clean_up_that_cannot_list_the_copies() {
    let (backup, wallet) = to_restore();
    let restored = wallet.restore(&backup).expect("restored");
    // A file is in the place of the directory.
    fs::write(&wallet.rails.copies_dir, b"").expect("write");
    let error = restored.remove().expect_err("the copies are not listed");
    assert_eq!(error.kind(), io::ErrorKind::NotADirectory);
    // The rest of the restore is gone all the same.
    assert!(!wallet.dir().exists());
}

/// A hostile file is refused before SQLite has it.
#[test]
fn a_hostile_backup_is_not_opened() {
    let (backup, wallet) = to_restore();
    {
        let conn = Connection::open(&backup).expect("open");
        conn.execute_batch("CREATE VIEW v AS SELECT 1")
            .expect("sql");
    }
    let restored = wallet.restore(&backup).expect("restored");
    wallet.refused(Rail::Hostile);
    restored.remove().expect("removed");
    assert!(!wallet.dir().exists());
    assert!(wallet.copies().is_empty());

    // A journal of another time would be played back on it, whoever says what.
    let (backup, mut wallet) = to_restore();
    wallet.rails.force_journal = true;
    fs::create_dir(wallet.dir()).expect("mkdir");
    let journal = wallet.dir().join(JOURNAL_FILE);
    fs::write(&journal, b"old").expect("write");
    let error = wallet.restore(&backup).expect_err("a journal");
    assert_eq!(error.rail, Some(Rail::Journal));
    assert_eq!(wallet.snapshot(), [(journal, Some(b"old".to_vec()))]);
}

/// The order of Core's checks and its texts (`core:src/wallet/wallet.cpp:479-521`).
#[test]
fn what_cannot_be_restored() {
    let (backup, wallet) = to_restore();
    let dir = wallet.dir();
    let home = wallet.home.path();
    let failed = |backup: &Path, dir: &Path| {
        let settings = settings(&wallet.lines);
        let error = restore_file(backup, dir, &wallet.rails, &settings).expect_err("refused");
        (error.status, error.text)
    };
    let unexpected = |text: String| {
        (
            DatabaseStatus::FailedLoad,
            format!("Unexpected exception: filesystem error: {text}"),
        )
    };
    let none = home.join("none.bak");
    let no_backup = (
        DatabaseStatus::FailedInvalidBackupFile,
        "Backup file does not exist".to_owned(),
    );
    assert_eq!(failed(&none, &dir), no_backup);
    assert!(!dir.exists());

    // The place of the wallet is a file.
    let file = home.join("file");
    fs::write(&file, b"").expect("write");
    let shown = path_text(&file);
    assert_eq!(failed(&none, &file), no_backup);
    assert_eq!(
        failed(&backup, &file),
        (
            DatabaseStatus::FailedAlreadyExists,
            format!("Failed to restore wallet. Database file exists '{shown}'.")
        )
    );
    // A part of the way to it is one.
    assert_eq!(
        failed(&backup, &file.join("w")),
        unexpected(format!(
            "cannot create directories: Not a directory [{shown}/w]"
        ))
    );
    // A link to itself.
    let turning = home.join("turning");
    symlink(&turning, &turning).expect("symlink");
    let shown = path_text(&turning);
    assert_eq!(
        failed(&turning, &dir),
        unexpected(format!(
            "status: Too many levels of symbolic links [{shown}]"
        ))
    );
    // What is no file is not copied, and the directory that was made for it goes.
    assert_eq!(
        failed(home, &dir),
        unexpected(format!(
            "cannot copy file: Invalid argument [{}] [{}]",
            path_text(home),
            path_text(&wallet.file())
        ))
    );
    assert!(!dir.exists());
    assert!(!wallet.rails.state_dir.exists());
    // It is not written through a link.
    fs::create_dir(&dir).expect("mkdir");
    symlink(&none, wallet.file()).expect("symlink");
    assert_eq!(
        failed(&backup, &dir),
        unexpected(format!(
            "cannot copy file: File exists [{}] [{}]",
            path_text(&backup),
            path_text(&wallet.file())
        ))
    );
    assert!(!none.exists());
    assert!(fs::symlink_metadata(wallet.file()).is_ok());
}

/// Another program makes the wallet or opens it (WF-172): the restore hears that it is locked, and all of the other's
/// stays, with the marker it has written.
#[test]
fn a_restore_in_the_turn_of_another() {
    let (backup, wallet) = to_restore();
    fs::create_dir(wallet.dir()).expect("mkdir");
    let sidecar = wallet.sidecar();
    let turn = sidecar.turn(Duration::ZERO).expect("turn").expect("free");
    let state = State {
        version: "0.0.1".to_owned(),
        records: None,
        copies: None,
        open: Some(Marker::of_this_process(&wallet.file()).expect("this process")),
    };
    sidecar.write(&state).expect("write");
    let before = wallet.snapshot();
    let locked = Database::cannot_lock(&settings(&wallet.lines));
    assert_eq!(wallet.restore(&backup).expect_err("refused"), locked);
    assert_eq!(wallet.snapshot(), before);
    drop(turn);
    wallet.restore(&backup).expect("restored");
    assert_eq!(sidecar.read(), None);

    // A directory the restore has made is the other's too by then.
    let (backup, wallet) = to_restore();
    let turn = wallet.sidecar().turn(Duration::ZERO).expect("turn");
    assert!(turn.is_some());
    assert_eq!(wallet.restore(&backup).expect_err("refused"), locked);
    assert!(wallet.dir().exists());
    assert!(wallet.snapshot().is_empty());
}

/// The turn of a restore lasts until its copy is whole: nobody who has one finds a part of it.
#[test]
fn the_turn_of_a_restore() {
    const LEN: u64 = 32 << 20;
    let wallet = Wallet::none();
    let backup = wallet.home.path().join("backup.bak");
    let long = File::create(&backup).expect("create");
    long.set_len(LEN).expect("a length");
    let (file, sidecar) = (wallet.file(), wallet.sidecar());
    drop(sidecar.turn(Duration::ZERO).expect("turn"));
    let found = std::thread::spawn(move || {
        let end = Instant::now() + TURN_WAIT;
        while !file.exists() && Instant::now() < end {
            std::thread::yield_now();
        }
        let _turn = sidecar.turn(6 * TURN_WAIT).expect("turn").expect("in time");
        fs::metadata(&file).expect("stat").len()
    });
    wallet.restore(&backup).expect("restored");
    assert_eq!(found.join().expect("found"), LEN);
}

/// A file came to be there after the restore had looked for one: what the sidecar says is of that one.
#[test]
fn a_restore_that_comes_second() {
    let wallet = Wallet::new();
    let backup = wallet.home.path().join("backup.bak");
    fs::rename(wallet.file(), &backup).expect("rename");
    // A look does not see a link that leads nowhere, and no file is made in its place.
    symlink("nowhere", wallet.file()).expect("symlink");
    let before = wallet.snapshot();
    let error = wallet.restore(&backup).expect_err("refused");
    assert!(
        error.text.contains("cannot copy file: File exists"),
        "{error}"
    );
    assert_eq!(wallet.snapshot(), before);
}

/// A restore put its copy there after the look for a wallet and before the turn to make one: no wallet is made in it.
#[test]
fn a_creation_that_comes_second() {
    let wallet = Wallet::new();
    let before = wallet.snapshot();
    let options = DatabaseOptions::default();
    let error = create(
        &wallet.dir(),
        &options,
        &wallet.rails,
        settings(&wallet.lines),
    )
    .expect_err("taken");
    assert_eq!(
        error,
        DatabaseError::core(
            DatabaseStatus::FailedAlreadyExists,
            format!(
                "Failed to create database path '{}'. Database already exists.",
                path_text(&wallet.dir())
            )
        )
    );
    assert_eq!(wallet.snapshot(), before);
}

/// The load of what was restored is refused when another connection has it by then: it is that one's, and stays.
#[test]
fn a_restored_wallet_that_is_open() {
    let (backup, wallet) = to_restore();
    let restored = wallet.restore(&backup).expect("restored");
    let open = wallet.audited().expect("open");
    wallet.write(&open);
    let (state, copies) = (wallet.state(), wallet.copies());
    let error = restored.remove().expect_err("open");
    assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
    assert_eq!((wallet.state(), wallet.copies()), (state, copies));
    assert!(!missing(&wallet.dir().join(JOURNAL_FILE)));
    open.close().expect("close");
    wallet.audited().expect("open").close().expect("close");
}

/// Another program has the turn when what was restored is to go: it is waited for, since it may only be about to hear
/// that it came second.
#[test]
fn the_turn_to_take_a_restore_away() {
    let (backup, wallet) = to_restore();
    let restored = wallet.restore(&backup).expect("restored");
    let turn = wallet.sidecar().turn(Duration::ZERO).expect("turn");
    assert!(turn.is_some());
    let before = wallet.snapshot();
    let at_work = std::thread::spawn(move || restored.remove());
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(wallet.snapshot(), before);
    assert!(!at_work.is_finished());
    drop(turn);
    at_work.join().expect("at work").expect("removed");
    assert!(!wallet.dir().exists());
    assert!(!wallet.sidecar().home.exists());
}

/// The wallet of an import that failed goes, but not when another connection has it by then, or when another file is in its
/// place.
#[test]
fn an_import_that_another_program_has() {
    let wallet = Wallet::new();
    let open = wallet.audited().expect("open");
    let made = open.made();
    open.close().expect("close");

    let other = wallet.audited().expect("open");
    wallet.write(&other);
    let state = wallet.state();
    let error = made.remove().expect_err("open");
    assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
    assert_eq!(wallet.state(), state);
    assert!(!missing(&wallet.dir().join(JOURNAL_FILE)));
    other.close().expect("close");

    let another = wallet.home.path().join("another");
    fs::copy(wallet.file(), &another).expect("copy");
    fs::rename(&another, wallet.file()).expect("rename");
    let before = wallet.snapshot();
    let error = made.remove().expect_err("another file");
    assert_eq!(
        error.to_string(),
        "wallet.dat is not the file that was made"
    );
    assert_eq!(wallet.snapshot(), before);

    // Which file was made is not known.
    let sidecar = wallet.sidecar();
    let unknown = Made {
        sidecar,
        file: None,
    };
    unknown.remove().expect_err("not known");
    assert_eq!(wallet.snapshot(), before);
}

/// Another program has the turn when what an import made is to go: it is waited for.
#[test]
fn the_turn_to_take_an_import_away() {
    let wallet = Wallet::new();
    let open = wallet.audited().expect("open");
    let made = open.made();
    open.close().expect("close");
    let sidecar = wallet.sidecar();
    let turn = sidecar.turn(Duration::ZERO).expect("turn");
    assert!(turn.is_some());
    let before = wallet.snapshot();
    let at_work = std::thread::spawn(move || made.remove());
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(wallet.snapshot(), before);
    assert!(!at_work.is_finished());
    drop(turn);
    at_work.join().expect("at work").expect("removed");
    assert!(!wallet.dir().exists());
    assert!(!sidecar.path().exists());
}

/// A restore that is taken away removes the directory of the sidecar while others wait for their turn: a lock of a
/// directory that is gone is no turn.
#[test]
fn a_turn_waited_for_while_the_directory_goes() {
    let wallet = Wallet::none();
    let sidecar = wallet.sidecar();
    let first = sidecar.turn(Duration::ZERO).expect("turn");
    let waiting = {
        let sidecar = sidecar.clone();
        std::thread::spawn(move || sidecar.turn(TURN_WAIT).expect("turn").expect("in time"))
    };
    std::thread::sleep(Duration::from_millis(300));
    fs::remove_dir(&sidecar.home).expect("remove");
    drop(first);
    let second = waiting.join().expect("waited");
    let is_free = || sidecar.turn(Duration::ZERO).expect("turn").is_some();
    assert!(!is_free());
    drop(second);
    assert!(is_free());
}

/// A turn changes nothing of directories that are as they should be. A full ZFS dataset refuses a `chmod` to the mode that is
/// there too, and a restore that found no room needs its turn to take away what it has copied.
#[test]
fn a_turn_changes_nothing_of_the_directories() {
    let wallet = Wallet::new();
    let sidecar = wallet.sidecar();
    let dirs = [&wallet.rails.state_dir, &sidecar.home];
    let changed = || {
        dirs.map(|dir| {
            let metadata = fs::metadata(dir).expect("stat");
            (metadata.ctime(), metadata.ctime_nsec())
        })
    };
    let before = changed();
    // Longer than a tick of the clock that these times are taken from.
    std::thread::sleep(Duration::from_millis(50));
    assert!(sidecar.turn(Duration::ZERO).expect("turn").is_some());
    assert_eq!(changed(), before);

    // Those that others can enter are closed to them.
    for dir in dirs {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    assert!(sidecar.turn(Duration::ZERO).expect("turn").is_some());
    assert_eq!(dirs.map(|dir| mode(dir)), [0o700; 2]);
}

/// Only a filesystem that has no such lock gives a turn without one.
#[test]
fn what_an_flock_answers() {
    for (lock, given) in [
        (Ok(()), Some(true)),
        (Err(Errno::OPNOTSUPP), Some(true)),
        (Err(Errno::NOSYS), Some(true)),
        (Err(Errno::WOULDBLOCK), Some(false)),
        (Err(Errno::NOLCK), None),
        (Err(Errno::NOMEM), None),
        (Err(Errno::PERM), None),
    ] {
        assert_eq!(gives_turn(lock).ok(), given, "{lock:?}");
    }
}

/// A child that is being started has a copy of every descriptor until it runs its program. The turn ends for the copy too, and
/// the end of the copy is not the end of the turn that comes next.
#[test]
fn a_turn_ends_for_a_child_too() {
    let wallet = Wallet::none();
    let sidecar = wallet.sidecar();
    let turn = || sidecar.turn(Duration::ZERO).expect("turn");
    let first = turn().expect("free");
    let of_the_child = first.home.try_clone().expect("a copy");
    assert!(turn().is_none());
    drop(first);
    let second = turn();
    assert!(second.is_some(), "the first one has ended");
    drop(of_the_child);
    assert!(turn().is_none(), "the second one has not");
    drop(second);
    assert!(turn().is_some());
}

#[test]
fn the_names_of_copies() {
    assert_eq!(escaped("w1.dat_"), "w1.dat_");
    assert_eq!(escaped("a-b/../c %"), "a%2Db%2F..%2Fc%20%25");
    assert_eq!(escaped(""), "");
    assert_eq!(escaped("\u{e9}"), "%C3%A9");
    let long = escaped(&"x".repeat(151));
    assert!(long.starts_with("%s") && long.len() == 66);
    assert_eq!(escaped(&"x".repeat(150)).len(), 150);

    let time = "20261201T120000Z";
    for (file, name, is_one) in [
        (format!("w-{time}.sqlite"), "w", true),
        (format!("w-{time}-1.sqlite"), "w", true),
        (format!("w-{time}-12.sqlite"), "w", true),
        (format!("-{time}.sqlite"), "", true),
        (format!("w-{time}.sqlite"), "", false),
        (format!("w2-{time}.sqlite"), "w", false),
        (format!("w%2D1-{time}.sqlite"), "w", false),
        (format!("w%2D1-{time}.sqlite"), "w-1", true),
        (format!("w-{time}-.sqlite"), "w", false),
        (format!("w-{time}-x.sqlite"), "w", false),
        (format!("w-{time}x.sqlite"), "w", false),
        (format!("w-{time}"), "w", false),
        ("w-20261201X120000Z.sqlite".to_owned(), "w", false),
        ("w-2026120T120000Z.sqlite".to_owned(), "w", false),
        ("w-.sqlite".to_owned(), "w", false),
        ("wallet.dat".to_owned(), "wallet.dat", false),
    ] {
        assert_eq!(
            copied_wallet(file.as_bytes()) == Some(escaped(name).as_bytes()),
            is_one,
            "{file} of {name:?}"
        );
    }
    let none = TempDir::new("copies");
    assert!(
        copies(&none.path().join("none"), "w")
            .expect("list")
            .is_empty()
    );
    let mut rails = rails(&none);
    let mut made = Vec::new();
    for name in ["w", "w-1", "", "a/b", "w"] {
        rails.wallet_name = name.to_owned();
        let (mut copy, _) = new_copy(&rails).expect("make");
        copy.keep = true;
        made.push((name, copy.path.clone()));
    }
    for name in ["w", "w-1", "", "a/b"] {
        let expected = made.iter().filter(|(n, _)| *n == name).count();
        let found = copies(&rails.copies_dir, name).expect("list");
        assert_eq!(found.len(), expected, "{name:?}");
        assert!(
            found
                .iter()
                .all(|f| made.iter().any(|(n, p)| *n == name && p == f))
        );
    }
    // All of them are of one wallet, which had these names. Only what looks like a copy is one.
    let other = rails.copies_dir.join("notes.sqlite");
    let scratch = backup_scratch(&rails.copies_dir).expect("a path");
    for file in [&other, &scratch] {
        fs::write(file, b"").expect("write");
    }
    let (_, kept) = made.pop().expect("one");
    let deleted = delete_copies(&rails.copies_dir, Some(&kept)).expect("delete");
    assert_eq!(deleted.len(), made.len() + 1);
    assert!(made.iter().all(|(_, path)| deleted.contains(path)));
    assert!(kept.exists() && other.exists() && !scratch.exists());
}

/// In the wallet process itself the test of the lock is refused; on a file nobody has it finds no lock.
#[test]
fn the_lock_test_in_one_process() {
    let wallet = Wallet::new();
    assert_eq!(
        lock_self_test(&wallet.file()).expect("test"),
        LockTest::NotEnforced
    );
    let open = wallet.audited().expect("open");
    let error = lock_self_test(&wallet.file()).expect_err("open here");
    assert_eq!(error.rail, Some(Rail::Filesystem));
    wallet.write(&open);
    open.close().expect("close");
    assert!(lock_self_test(&wallet.home.path().join("none")).is_err());
}

/// A wallet is one value under one lock, and the lock goes from thread to thread.
#[test]
fn a_wallet_can_be_sent() {
    fn send<T: Send>() {}
    send::<OpenWallet>();
    send::<Database>();
}

/// The hash is of the records alone, in no order.
#[test]
fn the_records_hash() {
    let hash = |records: &[(&[u8], &[u8])]| {
        let db = Database::in_memory(settings(&Lines::default())).expect("open");
        let mut batch = db.batch().expect("batch");
        for (key, value) in records {
            batch.write(key, value, true).expect("write");
        }
        drop(batch);
        hash_of(&db).expect("hash")
    };
    let a: (&[u8], &[u8]) = (b"a", b"1");
    let b: (&[u8], &[u8]) = (b"ab", b"2");
    assert_eq!(hash(&[a, b]), hash(&[b, a]));
    assert_ne!(hash(&[a]), hash(&[a, b]));
    assert_ne!(hash(&[(b"a", b"12")]), hash(&[(b"a1", b"2")]));
    assert_eq!(hash(&[a, b]), sha256(b"61,31\n6162,32\n"));
    assert_eq!(hash(&[]), sha256(b""));
}

/// Nothing of the process table is believed that is not there.
#[test]
fn processes() {
    let this = start_time("self").expect("this process");
    assert_eq!(start_time(&std::process::id().to_string()), Some(this));
    assert!(this > 1);
    assert_eq!(start_time("4294967295"), None);
    assert_eq!(boot_id().map(|id| id.len()), Some(36));
}

/// A record the copy has is one the original had: the copy of a wallet with every page in use.
#[test]
fn a_large_wallet() {
    let wallet = Wallet::new();
    wallet.foreign(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 3000)
         INSERT INTO main SELECT CAST(X'0578787878780A' || randomblob(20) AS BLOB), randomblob(200) FROM n",
    );
    let open = wallet.audited().expect("open");
    let copy = open.copy().expect("a copy");
    assert!(fs::metadata(copy).expect("stat").len() > 500_000);
    assert_eq!(
        Record::decode(b"\x05xxxxx\x0a", b""),
        Ok(crate::records::Decoded::Unknown)
    );
    open.close().expect("close");
}
