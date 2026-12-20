//! The rewrite that follows `encryptwallet` (`VACUUM`, WF-030) in a process confined as the wallet process is:
//! `rbw_sandbox::confine_wallet_process`, the function `rbw-walletd` calls, with path rules of the wallet process's
//! kind (read-write on the wallet's folder and on the state and copies directories, read-only on `/proc`; `06` §7).
//!
//! The wallet is bigger than SQLite's page cache, so the copy that `VACUUM` makes does not fit in it. With SQLite's
//! default, what does not fit goes to a temporary file in `/var/tmp` or `/tmp`, where the confined process may make
//! no file: the `VACUUM` failed, and the slack of the unencrypted keys stayed in the file. WF-031 keeps SQLite's
//! temporary data in memory. The same wallet is rewritten once without the confinement first, so that a failure is
//! the confinement's.
//!
//! The test has its own `main`, not libtest's: the policy refuses a process with more than one thread. With
//! `RBW_SANDBOX_REQUIRE=1`, which the gate sets, a kernel without Landlock is a failure instead of a note.

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic
)]

use std::env;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{self, Command};

use rbw_sandbox::{Access, Outcome, PathRule, confine_wallet_process};
use rbw_walletdb::dir::DatabaseOptions;
use rbw_walletdb::log::Log;
use rbw_walletdb::network::MessageStart;
use rbw_walletdb::rails::{Rails, make_database};
use rbw_walletdb::sqlite::Settings;

const CHILD: &str = "RBW_WALLETDB_CONFINED_CHILD";
const CONFINE: &str = "RBW_WALLETDB_CONFINED_CONFINE";
const REQUIRE: &str = "RBW_SANDBOX_REQUIRE";

/// 2048 records of 4 KiB: 8 MiB, four times SQLite's default page cache of 2000 KiB.
const RECORDS: u32 = 2048;
const VALUE: usize = 4096;

fn main() {
    match env::var_os(CHILD) {
        Some(dir) => child(Path::new(&dir), env::var_os(CONFINE).is_some()),
        None => process::exit(parent()),
    }
}

// -- the parent: runs the child twice and reads what it says ---------------------------------------------------------

fn parent() -> i32 {
    let base = PathBuf::from(format!("/tmp/rbw-walletdb-confined-{}", process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let base = fs::canonicalize(&base).unwrap();
    let require = env::var_os(REQUIRE).is_some_and(|v| v == "1");
    let mut failures = Vec::new();
    for confine in [false, true] {
        let name = if confine { "confined" } else { "plain" };
        let dir = base.join(name);
        fs::create_dir_all(&dir).unwrap();
        let mut command = Command::new(env::current_exe().unwrap());
        command.env(CHILD, &dir);
        if confine {
            command.env(CONFINE, "1");
        }
        let output = command.output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        for line in stdout.lines() {
            println!("{name}: {line}");
        }
        for line in String::from_utf8_lossy(&output.stderr).lines() {
            eprintln!("{name} (stderr): {line}");
        }
        let said = |prefix: &str| stdout.lines().any(|line| line.starts_with(prefix));
        if confine && !said("probe paths: applied") {
            if require {
                failures.push(format!("{name}: the path rules were not applied"));
            } else {
                println!(
                    "{name}: no Landlock path rules here, so the confined rewrite was not tried"
                );
            }
            continue;
        }
        if !output.status.success() {
            failures.push(format!("{name}: the child exited with {}", output.status));
        } else if !said("rewrite: true") {
            failures.push(format!("{name}: the rewrite failed"));
        }
    }
    let _ = fs::remove_dir_all(&base);
    if failures.is_empty() {
        println!("test result: ok");
        0
    } else {
        for failure in &failures {
            println!("FAILED {failure}");
        }
        1
    }
}

// -- the child: makes the directories, is confined if told so, writes the wallet and rewrites it ---------------------

fn private_dir(dir: &Path) {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .unwrap();
}

fn child(dir: &Path, confine: bool) {
    let wallet = dir.join("wallet");
    let state = dir.join("rbw-wallet-state");
    let copies = dir.join("rbw-wallet-copies");
    // Made before the confinement, as the wallet process's are (`rbw-walletproc` `path_rules`).
    for made in [&wallet, &state, &copies] {
        private_dir(made);
    }
    if confine {
        let rules = [
            PathRule {
                path: &wallet,
                access: Access::ReadWrite,
            },
            PathRule {
                path: &state,
                access: Access::ReadWrite,
            },
            PathRule {
                path: &copies,
                access: Access::ReadWrite,
            },
            PathRule {
                path: Path::new("/proc"),
                access: Access::Read,
            },
        ];
        let confinement = match confine_wallet_process(Some(&rules)) {
            Ok(confinement) => confinement,
            Err(e) => {
                println!("probe confinement: error {e}");
                process::exit(3);
            }
        };
        match &confinement.paths {
            Some(Outcome::Applied(what)) => println!("probe paths: applied, {what}"),
            Some(Outcome::Unavailable(why)) => {
                println!("probe paths: unavailable, {why}");
                return;
            }
            None => {
                println!("probe paths: none");
                return;
            }
        }
    }

    let rails = Rails {
        wallet_name: "w".to_owned(),
        copies_dir: copies,
        state_dir: state,
        version: "test".to_owned(),
        allow_network_fs: true,
        force_journal: false,
    };
    let settings = Settings {
        network: MessageStart::REGTEST,
        client_name: "Bitcoin Core".to_owned(),
        log: Log::new(|_| {}),
    };
    let open = make_database(&wallet, &DatabaseOptions::default(), &rails, settings, None).unwrap();
    let mut batch = open.database().batch().unwrap();
    batch.txn_begin().unwrap();
    for i in 0..RECORDS {
        let key = [b"k".as_slice(), &i.to_be_bytes()].concat();
        batch
            .write(&key, &i.to_be_bytes().repeat(VALUE / 4), true)
            .unwrap();
    }
    batch.txn_commit().unwrap();
    batch.close().unwrap();
    let size = fs::metadata(wallet.join("wallet.dat")).unwrap().len();
    println!("wallet bytes: {size}");
    println!("rewrite: {}", open.database().rewrite());
    open.close().unwrap();
}
