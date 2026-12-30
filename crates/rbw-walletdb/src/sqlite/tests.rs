//! Core's `db_tests.cpp`, the statements and the bytes of a new file, and each refusal of the container.
//!
//! Second processes are in `tests/process.rs`.

use std::collections::BTreeMap;

use rbw_coreutil::hex_str;

use super::*;
use crate::codec::string;
use crate::testing::{Lines, TempDir, settings};

fn create(dir: &TempDir, lines: &Lines) -> Database {
    Database::open(dir.path(), settings(lines), OpenMode::Create).expect("create")
}

fn open(dir: &TempDir, lines: &Lines) -> Result<Database, DatabaseError> {
    Database::open(dir.path(), settings(lines), OpenMode::Existing)
}

/// Changes a closed file with a connection of no rules.
fn tamper(dir: &TempDir, sql: &str) {
    let conn = Connection::open(dir.path().join(DATA_FILE)).expect("open");
    conn.execute_batch(sql).expect(sql);
    conn.close().expect("close");
}

fn statements() -> Vec<String> {
    STATEMENTS.with(|list| std::mem::take(&mut *list.borrow_mut()))
}

fn all(batch: &Batch<'_>) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut out = BTreeMap::new();
    batch
        .for_each(|k, v| {
            assert!(out.insert(k.to_vec(), v.to_vec()).is_none());
            Ok::<_, ()>(())
        })
        .expect("cursor");
    out
}

fn pair(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = string(a);
    out.extend_from_slice(&string(b));
    out
}

#[test]
fn prefix_ranges() {
    for (prefix, end) in [
        (&b""[..], None),
        (b"a", Some(&b"b"[..])),
        (b"a\xff", Some(b"b\x00")),
        (b"P\xfe\xff", Some(b"P\xff\x00")),
        (b"\xff\xff", None),
    ] {
        assert_eq!(prefix_range(prefix), (prefix, end.map(<[u8]>::to_vec)));
    }
}

/// `db_cursor_prefix_range_test`.
#[test]
fn core_cursor_prefix_range() {
    let (dir, lines) = (TempDir::new("range"), Lines::default());
    let db = create(&dir, &lines);
    let mut batch = db.batch().expect("batch");
    let prefixes: [&[u8]; 6] = [
        b"",
        b"FIRST",
        b"SECOND",
        b"P\xfe\xff",
        b"P\xff\x01",
        b"\xff\xff",
    ];
    for i in 0..10_u32 {
        for prefix in prefixes {
            let mut key = string(prefix);
            key.extend_from_slice(&i.to_le_bytes());
            batch.write(&key, &i.to_le_bytes(), true).expect("write");
        }
    }
    for prefix in prefixes {
        let mut seen = 0_u32;
        batch
            .for_each_in_prefix_range(&string(prefix), |key, value| {
                let mut expected = string(prefix);
                expected.extend_from_slice(&seen.to_le_bytes());
                assert_eq!(key, expected);
                assert_eq!(value, seen.to_le_bytes());
                seen += 1;
                Ok::<_, ()>(())
            })
            .expect("cursor");
        assert_eq!(seen, 10);
    }
}

/// `db_cursor_prefix_byte_test`.
#[test]
fn core_cursor_prefix_byte() {
    let (dir, lines) = (TempDir::new("byte"), Lines::default());
    let db = create(&dir, &lines);
    let mut batch = db.batch().expect("batch");
    let records: [(&[u8], &[u8]); 7] = [
        (b"", b"e"),
        (b"prefix", b"p"),
        (b"prefixsuffix", b"ps"),
        (b"\xff", b"f"),
        (b"\xffsuffix", b"fs"),
        (b"\xff\xff", b"ff"),
        (b"\xff\xffsuffix", b"ffs"),
    ];
    for (key, value) in records {
        batch.write(key, value, true).expect("write");
    }
    for (prefix, expected) in [
        (&b""[..], &records[..]),
        (b"prefix", &records[1..3]),
        (b"\xff", &records[3..]),
        (b"\xff\xff", &records[5..]),
    ] {
        let mut seen = Vec::new();
        batch
            .for_each_in_prefix_range(prefix, |k, v| {
                seen.push((k.to_vec(), v.to_vec()));
                Ok::<_, ()>(())
            })
            .expect("cursor");
        seen.sort();
        let mut expected: Vec<_> = expected
            .iter()
            .map(|(k, v)| (k.to_vec(), v.to_vec()))
            .collect();
        expected.sort();
        assert_eq!(seen, expected);
    }
}

/// `db_availability_after_write_error`, and the log line of the write that failed.
#[test]
fn core_availability_after_write_error() {
    let (dir, lines) = (TempDir::new("write"), Lines::default());
    let db = create(&dir, &lines);
    let mut batch = db.batch().expect("batch");
    batch.write(b"key", b"value", true).expect("write");
    assert_eq!(
        batch.write(b"key", b"value_2", false),
        Err(BatchError::Sqlite(
            rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY
        ))
    );
    assert_eq!(
        lines.take(),
        ["Unable to execute write statement: constraint failed"]
    );
    batch.write(b"key", b"value_2", true).expect("overwrite");
    let value = batch.read(b"key").expect("read").expect("there");
    assert_eq!(value.expose(), b"value_2");
    assert_eq!(batch.read(b"key2").expect("read"), None);
}

/// `erase_prefix`.
#[test]
fn core_erase_prefix() {
    let (dir, lines) = (TempDir::new("erase"), Lines::default());
    let db = create(&dir, &lines);
    let mut batch = db.batch().expect("batch");
    for key in [
        pair(b"key", b"value"),
        pair(b"key", b"value_2"),
        pair(b"key2", b"value"),
        pair(b"value", b"key"),
    ] {
        batch.write(&key, &string(b"value"), true).expect("write");
    }
    batch.txn_begin().expect("begin");
    batch.erase_prefix(&string(b"key")).expect("erase");
    batch.txn_commit().expect("commit");
    for (key, there) in [
        (pair(b"key", b"value"), false),
        (pair(b"key", b"value_2"), false),
        (pair(b"key2", b"value"), true),
        (pair(b"value", b"key"), true),
    ] {
        assert_eq!(batch.exists(&key), Ok(there));
    }
    batch.erase(&pair(b"key2", b"value")).expect("erase");
    batch.erase(&pair(b"key2", b"value")).expect("not there");
    assert_eq!(all(&batch).len(), 1);
    batch.erase_prefix(b"").expect("all");
    assert_eq!(all(&batch).len(), 0);
}

/// `txn_close_failure_dangling_txn`, with the log lines and that the file is locked again.
#[test]
fn core_txn_close_failure_dangling_txn() {
    let (dir, lines) = (TempDir::new("dangling"), Lines::default());
    let db = create(&dir, &lines);
    let id = db.file_id();
    let mut batch = db.batch().expect("batch");
    batch.txn_begin().expect("begin");
    batch.write(b"key", b"value", true).expect("write");
    *db.blocked.borrow_mut() = Some("ROLLBACK TRANSACTION");
    drop(batch);
    *db.blocked.borrow_mut() = None;
    assert!(!db.has_active_txn());
    assert_eq!(db.file_id(), id);
    assert_eq!(
        lines.take(),
        [
            "SQLiteBatch: Failed to abort the transaction",
            "SQLiteBatch: Batch closed and failed to abort transaction, resetting db connection.."
        ]
    );
    assert_eq!(
        open(&dir, &lines).expect_err("locked").rail,
        Some(Rail::OpenHere)
    );
    let mut batch = db.batch().expect("batch");
    batch.write(b"key2", b"value", true).expect("write");
    assert_eq!(batch.exists(b"key"), Ok(false));
}

/// A batch that is closed with its transaction open is rolled back, with Core's line.
#[test]
fn an_abandoned_transaction_is_rolled_back() {
    let (dir, lines) = (TempDir::new("abandoned"), Lines::default());
    let db = create(&dir, &lines);
    for by_drop in [true, false] {
        let mut batch = db.batch().expect("batch");
        batch.txn_begin().expect("begin");
        batch.write(b"key", b"value", true).expect("write");
        assert_eq!(batch.exists(b"key"), Ok(true));
        if by_drop {
            drop(batch);
        } else {
            batch.close().expect("close");
        }
        assert_eq!(
            lines.take(),
            [
                "SQLiteBatch: Batch closed unexpectedly without the transaction being explicitly committed or aborted"
            ]
        );
        assert_eq!(db.batch().expect("batch").exists(b"key"), Ok(false));
        assert!(!db.has_active_txn());
    }
    db.batch().expect("batch").close().expect("nothing to do");
    assert!(lines.take().is_empty());
}

/// An in-memory database whose rollback fails cannot be opened again.
#[test]
fn an_in_memory_database_is_not_recovered() {
    let lines = Lines::default();
    let db = Database::in_memory(settings(&lines)).expect("open");
    let mut batch = db.batch().expect("batch");
    batch.txn_begin().expect("begin");
    *db.blocked.borrow_mut() = Some("ROLLBACK TRANSACTION");
    drop(batch);
    assert_eq!(
        lines.take().last().map(String::as_str),
        Some("SQLiteDatabase: Cannot recover in-memory database connection")
    );
}

/// `concurrent_txn_dont_interfere`. Where a second writer waits in Core, it is refused.
#[test]
fn core_concurrent_txn_dont_interfere() {
    let (dir, lines) = (TempDir::new("concurrent"), Lines::default());
    let db = create(&dir, &lines);
    let mut one = db.batch().expect("batch");
    one.txn_begin().expect("begin");
    one.write(b"key", b"value", true).expect("write");
    assert_eq!(one.exists(b"key"), Ok(true));

    let mut two = db.batch().expect("batch");
    assert_eq!(two.exists(b"key"), Ok(true));
    assert_eq!(two.txn_commit(), Err(BatchError::Transaction));
    assert_eq!(two.txn_abort(), Err(BatchError::Transaction));
    assert_eq!(two.txn_begin(), Err(BatchError::Busy));
    assert_eq!(two.write(b"x", b"y", true), Err(BatchError::Busy));
    assert_eq!(two.erase(b"key"), Err(BatchError::Busy));
    assert_eq!(two.erase_prefix(b""), Err(BatchError::Busy));

    assert_eq!(one.txn_begin(), Err(BatchError::Transaction));
    one.txn_commit().expect("commit");
    assert_eq!(one.txn_commit(), Err(BatchError::Transaction));
    let read = two.read(b"key").expect("read").expect("there");
    assert_eq!(read.expose(), b"value");
    one.write(b"key", b"value_2", true).expect("write");
    let read = two.read(b"key").expect("read").expect("there");
    assert_eq!(read.expose(), b"value_2");

    two.txn_begin().expect("begin");
    two.erase(b"key").expect("erase");
    two.txn_abort().expect("abort");
    assert_eq!(one.exists(b"key"), Ok(true));
    assert!(lines.take().is_empty());
}

/// `in_memory_database_cannot_reopen`.
#[test]
fn core_in_memory_database_cannot_reopen() {
    let db = Database::in_memory(settings(&Lines::default())).expect("open");
    db.batch()
        .expect("batch")
        .write(b"key", b"value", true)
        .expect("write");
    db.close().expect("close");
    assert_eq!(
        db.reopen().expect_err("closed").text,
        "SQLiteDatabase: Cannot reopen an in-memory database"
    );
    assert!(!db.is_open());
    assert!(db.batch().is_err());
}

#[test]
fn failed_statements_are_logged_with_cores_lines() {
    let (dir, lines) = (TempDir::new("failed"), Lines::default());
    let db = create(&dir, &lines);
    let mut batch = db.batch().expect("batch");
    *db.blocked.borrow_mut() = Some("BEGIN TRANSACTION");
    assert_eq!(batch.txn_begin(), Err(BatchError::Sqlite(1)));
    *db.blocked.borrow_mut() = Some("COMMIT TRANSACTION");
    batch.txn_begin().expect("begin");
    assert_eq!(batch.txn_commit(), Err(BatchError::Sqlite(1)));
    assert!(batch.has_active_txn());
    *db.blocked.borrow_mut() = None;
    assert_eq!(
        lines.take(),
        [
            "SQLiteBatch: Failed to begin the transaction",
            "SQLiteBatch: Failed to commit the transaction"
        ]
    );
    batch.txn_commit().expect("commit");
}

/// When SQLite ends a transaction by itself, what comes after is not written as if it were in it.
#[test]
fn a_transaction_sqlite_ended_is_over() {
    let (dir, lines) = (TempDir::new("ended"), Lines::default());
    let db = create(&dir, &lines);
    let mut batch = db.batch().expect("batch");
    batch.txn_begin().expect("begin");
    batch.write(b"a", b"1", true).expect("write");
    db.connection(|c| c.execute_batch("ROLLBACK"))
        .expect("rollback");
    assert_eq!(batch.write(b"b", b"2", true), Err(BatchError::Transaction));
    assert_eq!(batch.txn_commit(), Err(BatchError::Transaction));
    batch.txn_abort().expect("over");
    assert_eq!(all(&batch).len(), 0);
    batch.txn_begin().expect("begin again");
    batch.txn_commit().expect("commit");
}

#[test]
fn run_within_txn_commits_or_aborts() {
    let (dir, lines) = (TempDir::new("within"), Lines::default());
    let db = create(&dir, &lines);
    let mut batch = db.batch().expect("batch");
    batch
        .within_txn(|b| b.write(b"a", b"1", true))
        .expect("commit");
    let failed: Result<(), BatchError> = batch.within_txn(|b| {
        b.write(b"b", b"2", true)?;
        b.write(b"a", b"3", false)
    });
    assert!(failed.is_err());
    assert!(!batch.has_active_txn());
    assert_eq!(
        all(&batch),
        BTreeMap::from([(b"a".to_vec(), b"1".to_vec())])
    );
}

/// The empty key and the empty value are byte strings of no bytes (WF-026).
#[test]
fn empty_byte_strings() {
    let (dir, lines) = (TempDir::new("empty"), Lines::default());
    let db = create(&dir, &lines);
    let mut batch = db.batch().expect("batch");
    batch.write(b"", b"", false).expect("write");
    let value = batch.read(b"").expect("read").expect("there");
    assert_eq!(value.expose(), b"");
    let types: (String, String) = db.connection(|c| {
        c.query_row("SELECT typeof(key), typeof(value) FROM main", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .expect("row")
    });
    assert_eq!(types, ("blob".to_owned(), "blob".to_owned()));
    batch.erase(b"").expect("erase");
    assert_eq!(all(&batch).len(), 0);
}

/// Core's statements, in Core's order (`core:src/wallet/sqlite.cpp:256-347`, `:191-246`, `:143-177`).
#[test]
fn the_statements_are_cores() {
    let (dir, lines) = (TempDir::new("statements"), Lines::default());
    let head = [
        "PRAGMA locking_mode = exclusive",
        "BEGIN EXCLUSIVE TRANSACTION",
        "COMMIT",
        "PRAGMA fullfsync = true",
        "SELECT name FROM sqlite_master WHERE type='table' AND name='main'",
    ];
    let verify = [
        "PRAGMA application_id",
        "PRAGMA user_version",
        "PRAGMA integrity_check",
    ];
    statements();
    let db = create(&dir, &lines);
    let mut expected = head.to_vec();
    expected.extend([
        "CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL)",
        "PRAGMA application_id = -88099366",
        "PRAGMA user_version = 0",
    ]);
    assert_eq!(statements(), expected);
    db.verify().expect("verify");
    assert_eq!(statements(), verify);

    let mut batch = db.batch().expect("batch");
    assert_eq!(
        statements(),
        [
            "SELECT value FROM main WHERE key = ?",
            "INSERT INTO main VALUES(?, ?)",
            "INSERT or REPLACE into main values(?, ?)",
            "DELETE FROM main WHERE key = ?",
            "DELETE FROM main WHERE instr(key, ?) = 1",
        ]
    );
    batch.txn_begin().expect("begin");
    batch.write(b"a", b"b", true).expect("write");
    batch.write(b"c", b"d", false).expect("write");
    batch.read(b"a").expect("read");
    batch.erase(b"a").expect("erase");
    batch.erase_prefix(b"c").expect("erase");
    batch.txn_commit().expect("commit");
    batch.txn_begin().expect("begin");
    batch.txn_abort().expect("abort");
    all(&batch);
    let none = |_: &[u8], _: &[u8]| Ok::<_, ()>(());
    batch.for_each_in_prefix_range(b"a", none).expect("cursor");
    batch
        .for_each_in_prefix_range(b"\xff", none)
        .expect("cursor");
    drop(batch);
    assert!(db.rewrite());
    assert_eq!(
        statements(),
        [
            "BEGIN TRANSACTION",
            "INSERT or REPLACE into main values(?, ?)",
            "INSERT INTO main VALUES(?, ?)",
            "SELECT value FROM main WHERE key = ?",
            "DELETE FROM main WHERE key = ?",
            "DELETE FROM main WHERE instr(key, ?) = 1",
            "COMMIT TRANSACTION",
            "BEGIN TRANSACTION",
            "ROLLBACK TRANSACTION",
            "SELECT key, value FROM main",
            "SELECT key, value FROM main WHERE key >= ? AND key < ?",
            "SELECT key, value FROM main WHERE key >= ?",
            "VACUUM",
        ]
    );
    db.close().expect("close");
    db.reopen().expect("reopen");
    assert_eq!(statements(), head);
}

/// The header of a file as `probe:header` measured it on Core 32.1's (`conformance/probes/core-32.1`), and the file's mode.
#[test]
fn the_files_bytes_are_cores() {
    let (dir, lines) = (TempDir::new("header"), Lines::default());
    drop(create(&dir, &lines));
    let path = dir.path().join(DATA_FILE);
    let bytes = fs::read(&path).expect("read");
    // Core's blank wallet, which has four records, is this large too.
    assert_eq!(bytes.len(), 12288);
    for (at, hex, what) in [
        (0, "53514c69746520666f726d6174203300", "magic"),
        (16, "1000", "page size"),
        (18, "0101", "rollback journal"),
        (20, "00", "reserved"),
        (21, "402020", "fractions"),
        (44, "00000004", "schema format"),
        (52, "00000000", "auto_vacuum"),
        (56, "00000001", "UTF-8"),
        (60, "00000000", "user_version"),
        (68, "fabfb5da", "application_id"),
    ] {
        assert_eq!(hex_str(&bytes[at..at + hex.len() / 2]), hex, "{what}");
    }
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(&path).expect("stat").permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(!dir.path().join(JOURNAL_FILE).exists());
}

/// What the connection is set to, as SQLite answers: WF-022 to WF-025, WF-029 and WF-031.
#[test]
fn the_settings_of_a_connection() {
    let (dir, lines) = (TempDir::new("settings"), Lines::default());
    let db = create(&dir, &lines);
    for reopened in [false, true] {
        if reopened {
            db.close().expect("close");
            db.reopen().expect("reopen");
        }
        let ask = |name: &str| {
            db.connection(|c| {
                c.query_row(&format!("PRAGMA {name}"), [], |r| {
                    r.get::<_, rusqlite::types::Value>(0)
                })
                .expect(name)
            })
        };
        use rusqlite::types::Value::{Integer, Text};
        for (name, value) in [
            ("locking_mode", Text("exclusive".to_owned())),
            ("journal_mode", Text("delete".to_owned())),
            ("synchronous", Integer(2)),
            ("fullfsync", Integer(1)),
            ("busy_timeout", Integer(0)),
            ("foreign_keys", Integer(0)),
            ("trusted_schema", Integer(0)),
            ("page_size", Integer(4096)),
            ("encoding", Text("UTF-8".to_owned())),
            ("auto_vacuum", Integer(0)),
            ("temp_store", Integer(2)),
        ] {
            assert_eq!(ask(name), value, "{name}");
        }
        for (option, value) in [
            (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
            (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
            (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false),
            (DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false),
        ] {
            assert_eq!(db.connection(|c| c.db_config(option)).expect("ask"), value);
        }
    }
    // No URI file name, no double-quoted string, no loadable extension.
    db.connection(|c| {
        assert!(
            c.execute_batch("ATTACH 'file:/tmp/none?mode=memory' AS x")
                .is_err()
        );
        assert!(c.prepare("SELECT \"text\"").is_err());
        assert!(c.prepare("SELECT load_extension('x')").is_err());
    });
}

/// WF-028: this build's options pass, and a build without any one of them does not.
#[test]
fn the_build() {
    check_build().expect("built with tools/sqlite-flags.sh");
    let good: Vec<String> = REQUIRED.iter().map(|s| (*s).to_owned()).collect();
    let version = rusqlite::version();
    assert_eq!(check_options(&good, version), Ok(()));
    assert!(check_options(&good, "3.50.4").is_err());
    for missing in REQUIRED {
        let less: Vec<String> = good.iter().filter(|o| *o != missing).cloned().collect();
        assert_eq!(
            check_options(&less, version),
            Err(format!("SQLite was built without {missing}"))
        );
    }
    for refused in REFUSED {
        let mut more = good.clone();
        more.push(format!("{refused}=1"));
        assert_eq!(
            check_options(&more, version),
            Err(format!("SQLite was built with {refused}"))
        );
    }
}

/// One connection per file and process (WF-027), by every name of the file; the first connection keeps working.
#[test]
fn a_second_connection_of_this_process_is_refused() {
    let (dir, lines) = (TempDir::new("second"), Lines::default());
    let db = create(&dir, &lines);
    let link = TempDir::new("second-link");
    std::os::unix::fs::symlink(dir.path(), link.path().join("dir")).expect("symlink");
    let hard = TempDir::new("second-hard");
    fs::hard_link(dir.path().join(DATA_FILE), hard.path().join(DATA_FILE)).expect("link");
    let core = "SQLiteDatabase: Unable to obtain an exclusive lock on the database, is it being used by another instance of Bitcoin Core?\n";
    for (at, mode) in [
        (dir.path().to_path_buf(), OpenMode::Existing),
        (dir.path().to_path_buf(), OpenMode::Create),
        (link.path().join("dir"), OpenMode::Existing),
        (hard.path().to_path_buf(), OpenMode::Existing),
    ] {
        let error = Database::open(&at, settings(&lines), mode).expect_err("open here");
        assert_eq!(
            (error.status, error.text.as_str(), error.rail),
            (DatabaseStatus::FailedLoad, core, Some(Rail::OpenHere))
        );
    }
    db.batch()
        .expect("batch")
        .write(b"key", b"value", true)
        .expect("write");
    drop(db);
    open(&dir, &lines).expect("closed").close().expect("close");
}

/// A file that was removed while it was open is gone once SQLite closes it, and the filesystem can give its device and
/// inode to the next new file at once (a Kata guest's `/tmp` does). No other thread finds it on the list after that: a
/// new wallet that got the inode was refused as one that is open, with Core's text for a lock.
#[test]
fn a_file_removed_while_open_leaves_the_list_with_its_close() {
    let lines = Lines::default();
    let (removed, next) = (TempDir::new("removed"), TempDir::new("removed-next"));
    let db = create(&removed, &lines);
    let id = db.file_id().expect("listed");
    fs::remove_file(removed.path().join(DATA_FILE)).expect("remove");
    let (dir, settings) = (next.path().to_path_buf(), settings(&lines));
    let other = std::sync::Arc::new(std::sync::Mutex::new(None));
    let slot = std::sync::Arc::clone(&other);
    AFTER_CLOSE.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            // Another thread: a new wallet file, with the inode when the filesystem gives it, opened.
            let thread = std::thread::spawn(move || {
                let file = dir.join(DATA_FILE);
                let mut reused = false;
                for _ in 0..100 {
                    drop(File::create(&file).expect("create"));
                    reused = FileId::at(&file).expect("stat") == Some(id);
                    if reused {
                        break;
                    }
                    fs::remove_file(&file).expect("remove");
                    std::thread::sleep(Duration::from_millis(1));
                }
                let opened = Database::open(&dir, settings, OpenMode::Create)
                    .map(drop)
                    .map_err(|e| e.text);
                (reused, opened, open_files().contains(id))
            });
            // Long enough for a thread that nothing holds back.
            std::thread::sleep(Duration::from_millis(500));
            *slot.lock().expect("slot") = Some(thread);
        }));
    });
    drop(db);
    let thread = other
        .lock()
        .expect("slot")
        .take()
        .expect("the close ran it");
    let (reused, opened, listed) = thread.join().expect("join");
    assert_eq!(opened, Ok(()), "inode reused: {reused}");
    // When the new file did not get the inode, a file of another test that runs now may have it and be open. The next
    // test is about the list alone.
    assert!(!(reused && listed), "still on the list");
}

/// As above, but the file is held open here, so that nobody else gets its inode and the list can be asked for it.
#[test]
fn a_file_that_was_closed_is_not_on_the_list() {
    let lines = Lines::default();
    for is_removed in [false, true] {
        let dir = TempDir::new("closed");
        let db = create(&dir, &lines);
        let id = db.file_id().expect("listed");
        let file = dir.path().join(DATA_FILE);
        let held = File::open(&file).expect("hold it");
        if is_removed {
            fs::remove_file(&file).expect("remove");
        }
        assert!(open_files().contains(id), "removed: {is_removed}");
        drop(db);
        assert!(!open_files().contains(id), "removed: {is_removed}");
        drop(held);
    }
}

/// The directory of a wallet may be a symbolic link, as in Core, and its file may not (WF-021).
#[test]
fn symbolic_links() {
    let (dir, lines) = (TempDir::new("links"), Lines::default());
    drop(create(&dir, &lines));
    let other = TempDir::new("links-other");
    let by_dir = other.path().join("dir");
    std::os::unix::fs::symlink(dir.path(), &by_dir).expect("symlink");
    let db = Database::open(&by_dir, settings(&lines), OpenMode::Existing).expect("open");
    assert_eq!(db.file_name(), path_text(&by_dir.join(DATA_FILE)));
    assert_eq!(
        db.files(),
        [by_dir.join(DATA_FILE), by_dir.join(JOURNAL_FILE)]
    );
    drop(db);
    std::os::unix::fs::symlink(dir.path().join(DATA_FILE), other.path().join(DATA_FILE))
        .expect("symlink");
    for mode in [OpenMode::Existing, OpenMode::Create] {
        let error = Database::open(other.path(), settings(&lines), mode).expect_err("a link");
        assert_eq!(error.rail, Some(Rail::NotAFile));
    }
    assert!(dir.path().join(DATA_FILE).exists());
}

#[test]
fn files_that_are_not_wallets() {
    let lines = Lines::default();
    // No file, no directory, a directory that cannot be.
    let dir = TempDir::new("none");
    let error = open(&dir, &lines).expect_err("no file");
    assert_eq!(
        error.text,
        "SQLiteDatabase: Failed to open database: unable to open database file\n"
    );
    fs::write(dir.path().join("file"), b"").expect("write");
    let error = Database::open(
        &dir.path().join("file/sub"),
        settings(&lines),
        OpenMode::Create,
    )
    .expect_err("below a file");
    assert_eq!(
        error.text,
        format!(
            "filesystem error: cannot create directories: Not a directory [{}/file/sub]",
            path_text(dir.path())
        )
    );
    let error = Database::open(
        &dir.path().join("nope"),
        settings(&lines),
        OpenMode::Existing,
    )
    .expect_err("no directory");
    assert_eq!(
        error.text,
        format!("Path {}/nope is not a directory", path_text(dir.path()))
    );
    // Something else in the file: SQLite says so at the first read, which is the lock.
    for contents in [
        &b"not a database, but longer than a header is. "[..],
        &[0; 4096],
    ] {
        let dir = TempDir::new("garbage");
        fs::write(dir.path().join(DATA_FILE), contents.repeat(20)).expect("write");
        let error = open(&dir, &lines).expect_err("garbage");
        assert_eq!(error, Database::cannot_lock(&settings(&lines)));
    }
}

/// W3 of `spec/05`: Core makes its table in a file that has none. Here only in a file that is new.
#[test]
fn no_table_is_made_in_a_file_that_is_there() {
    let (dir, lines) = (TempDir::new("table"), Lines::default());
    drop(create(&dir, &lines));
    tamper(&dir, "DROP TABLE main");
    let before = fs::read(dir.path().join(DATA_FILE)).expect("read");
    let error = open(&dir, &lines).expect_err("no table");
    assert_eq!(error.rail, Some(Rail::Hostile));
    assert_eq!(fs::read(dir.path().join(DATA_FILE)).expect("read"), before);
    // A file of no bytes is as none, as in Core.
    let empty = TempDir::new("table-empty");
    fs::write(empty.path().join(DATA_FILE), b"").expect("write");
    create(&empty, &lines).verify().expect("verify");
}

/// Each check of `Verify` and its text.
#[test]
fn verification_texts() {
    let lines = Lines::default();
    let refused = |sql: &str| {
        let dir = TempDir::new("verify");
        drop(create(&dir, &lines));
        tamper(&dir, sql);
        let error = open(&dir, &lines)
            .expect("open")
            .verify()
            .expect_err("tampered");
        assert_eq!(error.status, DatabaseStatus::FailedVerify);
        error.text
    };
    assert_eq!(
        refused("PRAGMA application_id = 5"),
        "SQLiteDatabase: Unexpected application id. Expected 4206867930, got 5"
    );
    assert_eq!(
        refused("PRAGMA application_id = -104942375"),
        "SQLiteDatabase: Unexpected application id. Expected 4206867930, got 4190024921"
    );
    assert_eq!(
        refused("PRAGMA user_version = 1"),
        "SQLiteDatabase: Unknown sqlite wallet schema version 1. Only version 0 is supported"
    );
    assert_eq!(
        refused("PRAGMA user_version = -1"),
        "SQLiteDatabase: Unknown sqlite wallet schema version -1. Only version 0 is supported"
    );

    // A cell of the table that the index does not have.
    let dir = TempDir::new("integrity");
    let db = create(&dir, &lines);
    let mut batch = db.batch().expect("batch");
    for i in 0..50_u8 {
        batch.write(&[b'k', i], &[i; 40], true).expect("write");
    }
    drop(batch);
    drop(db);
    let path = dir.path().join(DATA_FILE);
    let mut bytes = fs::read(&path).expect("read");
    // Pages 2 and 3 are the table and the index; both hold the keys.
    let at = bytes[4096..8192]
        .windows(3)
        .position(|w| w == [b'k', 7, 7])
        .expect("the record");
    bytes[4096 + at] = b'j';
    fs::write(&path, bytes).expect("write");
    let text = open(&dir, &lines)
        .expect("open")
        .verify()
        .expect_err("damaged")
        .text;
    assert!(
        text.starts_with("Failed to verify database\n") && text.len() > 30,
        "{text}"
    );
}

/// The contents of WF-173, one tampering at a time.
#[test]
fn hostile_contents() {
    let lines = Lines::default();
    for sql in [
        "CREATE TABLE other(x)",
        "CREATE INDEX i ON main(value)",
        "CREATE VIEW v AS SELECT 1",
        "CREATE TRIGGER t AFTER INSERT ON main BEGIN DELETE FROM main; END",
        "INSERT INTO main VALUES('text', X'00')",
        "INSERT INTO main VALUES(X'00', 'text')",
        "INSERT INTO main VALUES(X'00', 5)",
        "INSERT INTO main VALUES(1.5, X'00')",
        "DROP TABLE main; CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL) WITHOUT ROWID",
        "DROP TABLE main; CREATE TABLE main(key BLOB NOT NULL, value BLOB NOT NULL)",
        "DROP TABLE main; CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL, x)",
        "DROP TABLE main; CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value TEXT NOT NULL)",
        "DROP TABLE main; CREATE TABLE \"main\"(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL)",
    ] {
        let dir = TempDir::new("hostile");
        drop(create(&dir, &lines));
        tamper(&dir, sql);
        let db = open(&dir, &lines).expect("open");
        db.verify().expect("Core takes it");
        let error = db.check_contents(false).expect_err(sql);
        assert_eq!(error.rail, Some(Rail::Hostile), "{sql}");
    }
    let dir = TempDir::new("good");
    let db = create(&dir, &lines);
    db.batch()
        .expect("batch")
        .write(b"key", b"value", true)
        .expect("write");
    db.check_contents(false).expect("good");
}

/// A record that is not bytes is an error where it is read, and is not in a range, as in Core.
#[test]
fn records_that_are_not_byte_strings() {
    let (dir, lines) = (TempDir::new("text"), Lines::default());
    drop(create(&dir, &lines));
    tamper(
        &dir,
        "INSERT INTO main VALUES(X'61', 'text'); INSERT INTO main VALUES('b', X'00')",
    );
    let db = open(&dir, &lines).expect("open");
    let batch = db.batch().expect("batch");
    assert_eq!(batch.read(b"a"), Err(BatchError::NotBytes));
    assert_eq!(batch.read(b"b"), Ok(None));
    let each = |_: &[u8], _: &[u8]| Ok::<_, ()>(());
    assert_eq!(
        batch.for_each(each),
        Err(ScanError::Step(BatchError::NotBytes))
    );
    assert_eq!(batch.for_each_in_prefix_range(b"b", each), Ok(()));
}

#[test]
fn scans_stop_when_they_are_told() {
    let (dir, lines) = (TempDir::new("stop"), Lines::default());
    let db = create(&dir, &lines);
    let mut batch = db.batch().expect("batch");
    for i in 0..3 {
        batch.write(&[i], b"", true).expect("write");
    }
    let mut seen = 0;
    assert_eq!(
        batch.for_each(|_, _| {
            seen += 1;
            if seen == 2 { Err("enough") } else { Ok(()) }
        }),
        Err(ScanError::Stopped("enough"))
    );
    assert_eq!(seen, 2);
    let mut sorted = Vec::new();
    batch
        .for_each_sorted(|k, _| {
            sorted.push(k.to_vec());
            Ok::<_, ()>(())
        })
        .expect("cursor");
    assert_eq!(sorted, [[0], [1], [2]]);
}

#[test]
fn a_closed_database() {
    let (dir, lines) = (TempDir::new("closed"), Lines::default());
    let db = create(&dir, &lines);
    let mut batch = db.batch().expect("batch");
    batch.txn_begin().expect("begin");
    db.close().expect("close");
    db.close().expect("closed");
    assert!(!db.is_open() && !db.has_active_txn());
    assert_eq!(batch.read(b""), Err(BatchError::NotOpen));
    assert_eq!(batch.write(b"", b"", true), Err(BatchError::NotOpen));
    assert_eq!(batch.txn_commit(), Err(BatchError::NotOpen));
    assert_eq!(batch.txn_abort(), Err(BatchError::NotOpen));
    drop(batch);
    assert!(lines.take().is_empty());
    assert!(!db.is_open(), "nothing opened it again");
    assert!(db.verify().is_err() && db.check_contents(false).is_err() && db.batch().is_err());
    assert!(!db.rewrite() && !db.backup(&dir.path().join("backup")));
    db.reopen().expect("reopen");
    db.reopen().expect("open");
    assert!(db.is_open());
    db.batch()
        .expect("batch")
        .write(b"a", b"b", false)
        .expect("write");
}

/// WF-178: the journal has the pages from before, until the file is closed.
#[test]
fn a_close_takes_the_journal_away() {
    let (dir, lines) = (TempDir::new("journal"), Lines::default());
    let db = create(&dir, &lines);
    let mut batch = db.batch().expect("batch");
    batch.write(b"key", &[0xa5; 64], true).expect("write");
    batch.write(b"key", &[0x5a; 64], true).expect("write");
    let journal = dir.path().join(JOURNAL_FILE);
    let bytes = fs::read(&journal).expect("exclusive mode keeps it");
    assert!(bytes.windows(64).any(|w| w == [0xa5; 64]), "the old page");
    assert_eq!(bytes[..28], [0; 28], "the header is zeroed");
    batch.txn_begin().expect("begin");
    assert!(db.close_with_journal().is_err(), "in a transaction");
    batch.txn_abort().expect("abort");
    drop(batch);
    db.close_with_journal().expect("close");
    assert!(!journal.exists());
    db.reopen().expect("reopen");
    let batch = db.batch().expect("batch");
    assert_eq!(all(&batch)[&b"key"[..]], [0x5a; 64]);
    drop(batch);

    // Something that stays in its place: the wallet stays closed.
    db.close().expect("close");
    fs::write(&journal, b"").expect("write");
    let error = db.close_with_journal().expect_err("journal");
    assert_eq!(error.rail, Some(Rail::Journal));
    assert!(!db.is_open());
    let error = db.close_with_journal().expect_err("journal");
    assert_eq!(error.rail, Some(Rail::Journal));
    fs::remove_file(&journal).expect("remove");
    db.close_with_journal().expect("nothing is left");
    assert!(!db.is_open());
}

/// WF-179: after a `VACUUM` a deleted record is gone without another one, which a full disk can prevent. Without the first
/// one, copies stay that SQLite has left behind when it moved records between pages.
#[test]
fn what_is_deleted_is_overwritten() {
    let secret = b"the key that nobody is to find again";
    for (overwrites, is_rewritten) in [(false, true), (true, false), (true, true)] {
        let (dir, lines) = (TempDir::new("deleted"), Lines::default());
        let db = create(&dir, &lines);
        let mut batch = db.batch().expect("batch");
        for i in 0..200_u32 {
            batch.write(&i.to_le_bytes(), secret, true).expect("write");
        }
        if overwrites {
            db.overwrite_deleted().expect("a setting");
        }
        assert!(!is_rewritten || db.rewrite());
        batch.txn_begin().expect("a transaction");
        for i in 0..200_u32 {
            batch.erase(&i.to_le_bytes()).expect("erase");
            batch
                .write(&(1_000 + i).to_le_bytes(), &[7; 48], true)
                .expect("write");
        }
        batch.txn_commit().expect("committed");
        drop(batch);
        db.close().expect("closed");
        assert!(!dir.path().join("wallet.dat-journal").exists());
        let file = fs::read(dir.path().join(DATA_FILE)).expect("the file");
        let is_there = file.windows(secret.len()).any(|bytes| bytes == secret);
        assert_eq!(is_there, !(overwrites && is_rewritten));
        assert!(db.overwrite_deleted().is_err());
    }
}

/// `Backup` and WF-006.
#[test]
fn backups() {
    let (dir, lines) = (TempDir::new("backup"), Lines::default());
    let db = create(&dir, &lines);
    let mut batch = db.batch().expect("batch");
    for i in 0..200_u8 {
        batch.write(&[i], &[i; 100], true).expect("write");
    }
    let records = all(&batch);
    let out = TempDir::new("backup-out");
    let check = |name: &str| {
        let dir = TempDir::new("backup-check");
        fs::copy(out.path().join(name), dir.path().join(DATA_FILE)).expect("copy");
        let copy = open(&dir, &lines).expect("open");
        copy.verify().expect("verify");
        copy.check_contents(false).expect("contents");
        assert_eq!(all(&copy.batch().expect("batch")), records);
    };
    let new = out.path().join("new.bak");
    assert!(db.backup(&new));
    check("new.bak");
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(&new).expect("stat").permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // Over an older backup, and over an empty file, as in Core.
    batch.write(b"more", b"", true).expect("write");
    let records = all(&batch);
    assert!(db.backup(&new));
    fs::write(out.path().join("empty"), b"").expect("write");
    assert!(db.backup(&out.path().join("empty")));
    for name in ["new.bak", "empty"] {
        let copy = fs::read(out.path().join(name)).expect("read");
        let dir = TempDir::new("backup-again");
        fs::write(dir.path().join(DATA_FILE), copy).expect("write");
        let copy = open(&dir, &lines).expect("open");
        assert_eq!(all(&copy.batch().expect("batch")), records);
    }
    assert!(lines.take().is_empty());

    // The wallet itself under each of its names, its journal, its directory, and no file at all.
    let wallet = dir.path().join(DATA_FILE);
    let link = out.path().join("link");
    std::os::unix::fs::symlink(&wallet, &link).expect("symlink");
    let hard = out.path().join("hard");
    fs::hard_link(&wallet, &hard).expect("link");
    let journal = dir.path().join(JOURNAL_FILE);
    assert!(journal.exists());
    for path in [
        wallet.as_path(),
        &link,
        &hard,
        &journal,
        dir.path(),
        Path::new(""),
        Path::new(":memory:"),
        &out.path().join("no/directory"),
    ] {
        assert!(!db.backup(path), "{}", path.display());
    }
    // A file that is no database is not written over.
    let text = out.path().join("text");
    fs::write(&text, "some text that is here already".repeat(40)).expect("write");
    assert!(!db.backup(&text));
    assert_eq!(
        fs::read_to_string(&text).expect("read"),
        "some text that is here already".repeat(40)
    );
    assert_eq!(all(&batch), records);
    drop(batch);
    let other = TempDir::new("backup-other");
    let loaded = create(&other, &lines);
    assert!(!db.backup(&other.path().join(DATA_FILE)), "another wallet");
    loaded.verify().expect("verify");
}

/// `Backup` into a file the launcher opened (`spec/06-security.md` SE-053): what SQLite's backup would find wrong with
/// the destination is found first, with Core's warning, and WF-006 holds for the file, whatever its name.
#[test]
fn backups_into_a_handed_file() {
    let (dir, lines) = (TempDir::new("handed"), Lines::default());
    let db = create(&dir, &lines);
    let mut batch = db.batch().expect("batch");
    for i in 0..200_u8 {
        batch.write(&[i], &[i; 100], true).expect("write");
    }
    let out = TempDir::new("handed-out");
    let scratch_dir = TempDir::new("handed-scratch");
    let scratch = scratch_dir.path().join("scratch");
    // As the launcher opens it: read-write, made if missing, never truncated.
    let handed = |path: &Path| {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .expect("open");
        HandedFile::new(std::os::fd::OwnedFd::from(file))
    };
    let read_back = |path: &Path| {
        let copy = TempDir::new("handed-check");
        fs::copy(path, copy.path().join(DATA_FILE)).expect("copy");
        let copy = open(&copy, &lines).expect("open");
        copy.verify().expect("verify");
        copy.check_contents(false).expect("contents");
        all(&copy.batch().expect("batch"))
    };

    // A new file, an earlier backup, one that was longer, and an empty one.
    let new = out.path().join("new.bak");
    assert!(db.backup_into(handed(&new), &scratch));
    assert_eq!(read_back(&new), all(&batch));
    assert!(!scratch.exists());
    batch.write(b"more", b"", true).expect("write");
    let records = all(&batch);
    assert!(db.backup_into(handed(&new), &scratch));
    assert_eq!(read_back(&new), records);
    let longer = out.path().join("longer");
    let mut bytes = fs::read(&new).expect("read");
    bytes.extend_from_slice(&[0xaa; 70_000]);
    fs::write(&longer, &bytes).expect("write");
    assert!(db.backup_into(handed(&longer), &scratch));
    assert_eq!(
        fs::metadata(&longer).expect("stat").len(),
        fs::metadata(&new).expect("stat").len()
    );
    assert_eq!(read_back(&longer), records);
    let empty = out.path().join("empty");
    fs::write(&empty, b"").expect("write");
    assert!(db.backup_into(handed(&empty), &scratch));
    assert_eq!(read_back(&empty), records);
    // One that a backup before left behind is no matter.
    fs::write(&scratch, b"left").expect("write");
    assert!(db.backup_into(handed(&empty), &scratch));
    assert!(!scratch.exists());
    assert!(lines.take().is_empty());

    // A file that is no database is not written over, as SQLite does not (`SQLITE_NOTADB`), nor one shorter than a header.
    for (name, text) in [
        ("text", "some text that is here already".repeat(40)),
        ("short", "SQLite".into()),
    ] {
        let path = out.path().join(name);
        fs::write(&path, &text).expect("write");
        assert!(!db.backup_into(handed(&path), &scratch));
        assert_eq!(fs::read_to_string(&path).expect("read"), text);
        assert_eq!(
            lines.take(),
            ["Unable to continue sqlite backup: file is not a database"]
        );
    }

    // The wallet itself under each of its names, its journal, a directory, the scratch file itself: refused, unwritten.
    let wallet = dir.path().join(DATA_FILE);
    let hard = out.path().join("hard");
    fs::hard_link(&wallet, &hard).expect("link");
    let journal = dir.path().join(JOURNAL_FILE);
    assert!(journal.exists());
    let before = fs::read(&wallet).expect("read");
    for path in [wallet.as_path(), &hard, &journal, &scratch] {
        assert!(
            !db.backup_into(handed(path), &scratch),
            "{}",
            path.display()
        );
    }
    let directory = HandedFile::new(std::os::fd::OwnedFd::from(
        fs::File::open(out.path()).expect("open"),
    ));
    assert!(!db.backup_into(directory, &scratch));
    assert_eq!(fs::read(&wallet).expect("read"), before);
    assert!(lines.take().is_empty());
    // And the wallet is written as before.
    batch.write(b"after", b"", true).expect("write");
    assert_eq!(all(&batch).len(), records.len() + 1);
    drop(batch);
    db.verify().expect("verify");
    let other = TempDir::new("handed-other");
    let loaded = create(&other, &lines);
    assert!(
        !db.backup_into(handed(&other.path().join(DATA_FILE)), &scratch),
        "another wallet"
    );
    loaded.verify().expect("verify");
}

/// A destination without the room for a backup, as on a full disk, keeps the one it holds.
#[test]
fn a_backup_that_finds_no_room() {
    let (dir, lines) = (TempDir::new("no-room"), Lines::default());
    let db = create(&dir, &lines);
    let scratch_dir = TempDir::new("no-room-scratch");
    let scratch = scratch_dir.path().join("scratch");
    // A file in memory that may not grow stands in for the disk.
    let flags = rustix::fs::MemfdFlags::CLOEXEC | rustix::fs::MemfdFlags::ALLOW_SEALING;
    let file = File::from(rustix::fs::memfd_create("backup", flags).expect("a file"));
    let before = [
        &b"SQLite format 3\0"[..],
        b"and the rest of an earlier backup",
    ]
    .concat();
    file.write_all_at(&before, 0).expect("write");
    rustix::fs::fcntl_add_seals(&file, rustix::fs::SealFlags::GROW).expect("seal");
    let handed = HandedFile::new(std::os::fd::OwnedFd::from(file.try_clone().expect("clone")));

    assert!(!db.backup_into(handed, &scratch));
    assert_eq!(file.metadata().expect("stat").len(), before.len() as u64);
    let mut after = vec![0; before.len()];
    file.read_exact_at(&mut after, 0).expect("read");
    assert_eq!(after, before);
    assert_eq!(
        lines.take(),
        ["Unable to continue sqlite backup: disk I/O error"]
    );
    assert!(!scratch.exists());
}

/// Where there is no `fallocate`, what is free for this user and what the earlier backup gives back is the room there is.
#[test]
fn the_room_on_a_disk() {
    let dir = TempDir::new("room");
    let real = rustix::fs::statvfs(dir.path()).expect("statvfs");
    let disk = |size: u64, free: u64| StatVfs {
        f_bsize: 1 << 20,
        f_frsize: 4096,
        f_blocks: size,
        f_bfree: size,
        f_bavail: free,
        ..real
    };
    assert!(has_room(&disk(1000, 10), 0, 40_960));
    assert!(!has_room(&disk(1000, 10), 0, 40_961));
    assert!(has_room(&disk(1000, 10), 8, 45_056));
    assert!(!has_room(&disk(1000, 10), 8, 45_057));
    // A full disk has room for a backup that is not larger than the one before.
    assert!(has_room(&disk(1000, 0), 8, 4096));
    assert!(!has_room(&disk(1000, 0), 8, 4097));
    assert!(!has_room(&disk(1000, 0), 0, 1));
    // One that does not say how large it is.
    assert!(has_room(&disk(0, 0), 0, 1 << 40));
    assert!(has_room(&disk(1000, u64::MAX), u64::MAX, u64::MAX));
}

/// A copy is read and not written, has no journal, and is shown by the name of its wallet.
#[test]
fn copies_are_for_reading() {
    let (dir, lines) = (TempDir::new("copy"), Lines::default());
    let db = create(&dir, &lines);
    db.batch()
        .expect("batch")
        .write(b"key", b"value", true)
        .expect("write");
    drop(db);
    let path = dir.path().join("copy.sqlite");
    fs::copy(dir.path().join(DATA_FILE), &path).expect("copy");
    let before = fs::read(&path).expect("read");
    let shown = Path::new("/wallets/w/wallet.dat");
    let copy = Database::open_copy(&path, shown, settings(&lines)).expect("open");
    copy.verify().expect("verify");
    copy.check_contents(false).expect("contents");
    assert_eq!(copy.file_name(), "/wallets/w/wallet.dat");
    assert!(copy.files().is_empty());
    let mut batch = copy.batch().expect("batch");
    assert_eq!(batch.exists(b"key"), Ok(true));
    assert!(batch.write(b"x", b"y", true).is_err());
    assert!(batch.erase(b"key").is_err());
    drop(batch);
    assert!(Database::open_copy(&path, shown, settings(&lines)).is_err());
    drop(copy);
    assert_eq!(fs::read(&path).expect("read"), before);
    assert!(Database::open_copy(&dir.path().join("none"), shown, settings(&lines)).is_err());
}

#[test]
fn system_texts() {
    assert_eq!(
        os_text(&io::Error::from_raw_os_error(2)),
        "No such file or directory"
    );
    assert_eq!(
        os_text(&io::Error::other("text (os error 2)")),
        "text (os error 2)"
    );
}
