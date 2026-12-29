//! `restorewallet`: `core:test/functional/wallet_backup.py`.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use rbw_ipc::{WalletPlace, WalletStatus};
use rbw_keys::{ExtKey, SecretBytes, key_io};
use rbw_walletdb::Handed;
use rbw_walletdb::flags::WalletFlags;
use rbw_walletdb::log::Log;
use rbw_walletdb::network::MessageStart;
use rbw_walletdb::rails::sidecar_path;
use rbw_walletdb::records::{DescriptorId, WalletDescriptor};
use rbw_walletdb::sqlite::{Database, Settings};
use rbw_walletdb::wallet_batch::WalletBatch;

use super::{
    Fixture, call_handed, done, handed_file, len, new_address, refused, st, text, with_checksum,
};
use crate::played::foreign;

fn params(name: &str, backup: &Path) -> String {
    format!("[{name:?},{:?}]", backup.display().to_string())
}

/// A wallet with a transaction, and its backup. The wallet is not open any more.
fn backup(fixture: &Fixture) -> PathBuf {
    let process = fixture.wallet();
    let (_, script) = new_address(&process, "kept");
    fixture.chain.mine(&script, &[]);
    fixture.chain.deliver();
    let path = fixture.dir.path().join("wallet.bak");
    done(
        &process,
        "backupwallet",
        &format!("[{:?}]", path.display().to_string()),
    );
    process.stop();
    path
}

fn copies(fixture: &Fixture) -> usize {
    let wallets = fs::read_dir(fixture.dir.path().join("rbw-wallet-copies"));
    wallets.map_or(0, |wallets| {
        wallets
            .map(|wallet| fs::read_dir(wallet.unwrap().path()).unwrap().count())
            .sum()
    })
}

fn sidecars(fixture: &Fixture) -> usize {
    fs::read_dir(fixture.dir.path().join("rbw-wallet-state")).map_or(0, Iterator::count)
}

/// `core:test/functional/wallet_backup.py:112-119`, `:237-260`.
#[test]
fn a_backup_is_restored() {
    let fixture = Fixture::new();
    let path = backup(&fixture);
    let bytes = fs::read(&path).unwrap();
    fixture.launcher.told();
    // A block the backup knows nothing of.
    fixture.mine(1);
    let process = fixture.restoring("res0");
    assert_eq!(
        text(&process, "restorewallet", &params("res0", &path)),
        r#"{"name":"res0","warnings":["This wallet was restored from the backup file given to this call; its keys are whatever that file holds. Restore only a backup you made or trust completely"]}"#
    );
    assert_eq!(fixture.launcher.told(), ["opened None"]);
    assert!(text(&process, "getaddressesbylabel", r#"["kept"]"#).contains("receive"));
    let info = done(&process, "getwalletinfo", "[]");
    assert_eq!(st(&info, "walletname"), "res0");
    assert_eq!(len(&done(&process, "listtransactions", "[]")), 1);
    assert_eq!(fs::read(&path).unwrap(), bytes);

    // It is there now, for this process and for another one.
    let taken = format!(
        "-36: Failed to restore wallet. Database file exists in '{}'.",
        fixture.dir.path().join("res0/wallet.dat").display()
    );
    assert_eq!(
        refused(&process, "restorewallet", &params("res0", &path)),
        taken
    );
    let other = fixture.restoring("res0");
    assert_eq!(
        refused(&other, "restorewallet", &params("res0", &path)),
        taken
    );
    done(&process, "unloadwallet", r#"["res0",false]"#);
    assert_eq!(fixture.launcher.told(), ["closed Some(false)"]);
    assert_eq!(
        refused(&other, "restorewallet", &params("res0", &path)),
        taken
    );
    assert!(fixture.dir.path().join("res0/wallet.dat").exists());

    // The third argument is for `settings.json`.
    let process = fixture.restoring("res1");
    let with_setting = format!("[\"res1\",{:?},true]", path.display().to_string());
    done(&process, "restorewallet", &with_setting);
    assert_eq!(fixture.launcher.told(), ["opened Some(true)"]);
}

/// SE-053: the backup the launcher opened is read, whatever the call names; what the launcher found at the path instead
/// is Core's error, as when the process looks itself (`core:src/wallet/wallet.cpp:480-482`, `:512`).
#[test]
fn a_handed_backup_is_restored() {
    let fixture = Fixture::new();
    let path = backup(&fixture);
    fixture.launcher.told();
    // What the call names is the client's: the texts quote it.
    let named = fixture.dir.path().join("outside/w.bak");
    let process = fixture.restoring("res0");
    let restored = call_handed(
        &process,
        "restorewallet",
        &params("res0", &named),
        handed_file(&path, false),
    )
    .unwrap();
    assert_eq!(st(&restored, "name"), "res0");
    assert_eq!(fixture.launcher.told(), ["opened None"]);
    assert_eq!(len(&done(&process, "listtransactions", "[]")), 1);

    let process = fixture.restoring("res1");
    let refused = |handed| {
        call_handed(&process, "restorewallet", &params("res1", &named), handed)
            .unwrap_err()
            .to_string()
    };
    assert_eq!(
        refused(Handed::Status(io::Error::from_raw_os_error(2))),
        "-8: Backup file does not exist"
    );
    let error = refused(Handed::Open(io::Error::from_raw_os_error(22)));
    assert!(
        error.contains(&format!(
            "filesystem error: cannot copy file: Invalid argument [{}]",
            named.display()
        )),
        "{error}"
    );
    let junk = fixture.dir.path().join("junk.bak");
    fs::write(&junk, "invalid_wallet_content").unwrap();
    let error = refused(handed_file(&junk, false));
    assert!(
        error.contains("Data is not in recognized format"),
        "{error}"
    );
    assert!(!fixture.dir.path().join("res1").exists());
    assert_eq!(fixture.launcher.told(), Vec::<String>::new());
}

/// `core:test/functional/wallet_backup.py:94-110`.
#[test]
fn what_is_no_backup() {
    let fixture = Fixture::new();
    let none = fixture.dir.path().join("nonexistent_wallet.bak");
    let process = fixture.restoring("res0");
    let target = fixture.dir.path().join("res0");
    assert_eq!(
        refused(&process, "restorewallet", &params("res0", &none)),
        "-8: Backup file does not exist"
    );
    assert!(!target.exists());
    let invalid = fixture.dir.path().join("invalid_wallet_file.bak");
    fs::write(&invalid, "invalid_wallet_content").unwrap();
    assert_eq!(
        refused(&process, "restorewallet", &params("res0", &invalid)),
        format!(
            "-18: Wallet file verification failed. Failed to load database path '{}'. Data is not in recognized format.",
            target.display()
        )
    );
    assert!(!target.exists());
    assert!(invalid.exists());
    assert_eq!((copies(&fixture), sidecars(&fixture)), (0, 0));
    assert_eq!(fixture.launcher.told(), Vec::<String>::new());
    // The wallet of another chain (`core:test/functional/wallet_crosschain.py:45-46`).
    let path = backup(&fixture);
    let mut config = fixture.config_of("res0");
    config.file.restore_to = Some(target.clone());
    config.file.network = MessageStart::TESTNET4;
    let process = fixture.process_with(config);
    assert!(
        refused(&process, "restorewallet", &params("res0", &path))
            .starts_with("-18: Wallet file verification failed. ")
    );
    assert!(!target.exists());
}

/// A file of a few records that names billions of addresses is refused before one is derived (WF-184).
#[test]
fn a_backup_with_too_many_addresses() {
    let fixture = Fixture::new();
    let master = ExtKey::from_seed(&[7; 32]).unwrap();
    let public = key_io::encode_ext_pub_key(&master.neuter(), &rbw_keys::params::REGTEST).unwrap();
    let text = with_checksum(&format!("wpkh({}/0/*)", public.expose()));
    let made = |name: &str, next_index, range_end| {
        let database = Database::in_memory(Settings {
            network: MessageStart::REGTEST,
            client_name: "Bitcoin Core".to_owned(),
            log: Log::none(),
        })
        .unwrap();
        let mut batch = WalletBatch::new(&database).unwrap();
        let flags = WalletFlags::DESCRIPTORS | WalletFlags::DISABLE_PRIVATE_KEYS;
        batch
            .write_wallet_flags(WalletFlags::new(flags).unwrap())
            .unwrap();
        let value = WalletDescriptor {
            descriptor: SecretBytes::new(text.as_bytes().to_vec()),
            creation_time: 0,
            next_index,
            range_start: 0,
            range_end,
        };
        batch
            .write_descriptor(DescriptorId([1; 32]), &value)
            .unwrap();
        drop(batch);
        let path = fixture.dir.path().join(format!("{name}.dat"));
        assert!(database.backup(&path));
        path
    };
    let few = made("few", 0, 0);
    let process = fixture.restoring("few");
    done(&process, "restorewallet", &params("few", &few));
    process.stop();
    for (name, next, end) in [("range", 0, i32::MAX), ("next", i32::MAX - 5000, 0)] {
        let many = made(name, next, end);
        fixture.lines.clear();
        let process = fixture.restoring(name);
        let error = refused(&process, "restorewallet", &params(name, &many));
        assert!(error.starts_with("-4: "), "{error}");
        assert!(error.ends_with("Wallet corrupted"), "{error}");
        let line = "The descriptors of this wallet have more than 10000000 addresses";
        assert_eq!(fixture.lines.count(line), 1);
        assert!(!fixture.dir.path().join(name).join("wallet.dat").exists());
    }
}

/// `core:test/functional/wallet_backup.py:121-161`.
#[test]
fn a_directory_that_is_there() {
    let fixture = Fixture::new();
    let path = backup(&fixture);
    let dir = fixture.dir.path().join("restored_wallet");
    let file = dir.join("wallet.dat");
    fs::create_dir(&dir).unwrap();
    let restore = || {
        let process = fixture.restoring("restored_wallet");
        done(&process, "restorewallet", &params("restored_wallet", &path));
        done(&process, "unloadwallet", r#"["restored_wallet"]"#);
    };
    restore();
    fs::remove_file(&file).unwrap();
    let extra = dir.join("not_a_wallet.txt");
    fs::write(&extra, "").unwrap();
    restore();
    assert!(extra.exists());

    let before = fs::read(&file).unwrap();
    let process = fixture.restoring("restored_wallet");
    assert_eq!(
        refused(&process, "restorewallet", &params("restored_wallet", &path)),
        format!(
            "-36: Failed to restore wallet. Database file exists in '{}'.",
            file.display()
        )
    );
    assert_eq!(fs::read(&file).unwrap(), before);
    let second = dir.join("hidden_storage.dat");
    fs::rename(&file, &second).unwrap();
    restore();
    assert_eq!(fs::read(&second).unwrap(), before);
}

/// Another process is making a wallet of that name, or opening one (`spec/05` WF-172): Core's text for a wallet that is
/// locked, and what the other one has there stays.
#[test]
fn a_wallet_that_another_process_is_at() {
    let fixture = Fixture::new();
    let path = backup(&fixture);
    let dir = fixture.dir.path().join("res0");
    fs::create_dir(&dir).unwrap();
    let sidecar = sidecar_path(&fixture.dir.path().join("rbw-wallet-state"), &dir).unwrap();
    let home = sidecar.parent().unwrap();
    fs::create_dir(home).unwrap();
    fs::write(&sidecar, "its marker").unwrap();
    let turn = File::open(home).unwrap();
    turn.lock().unwrap();
    let process = fixture.restoring("res0");
    let error = refused(&process, "restorewallet", &params("res0", &path));
    assert_eq!(fs::read_to_string(&sidecar).unwrap(), "its marker");
    assert_eq!(
        error,
        "-4: SQLiteDatabase: Unable to obtain an exclusive lock on the database, is it being used by another instance of Bitcoin Core?\n"
    );
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    drop(turn);
    done(&process, "restorewallet", &params("res0", &path));
}

/// `core:test/functional/wallet_backup.py:163-169`.
#[test]
fn the_unnamed_wallet() {
    let fixture = Fixture::new();
    let path = backup(&fixture);
    let mut config = fixture.config_of("");
    config.file.restore_to = Some(fixture.dir.path().to_owned());
    let process = fixture.process_with(config);
    assert_eq!(
        refused(&process, "restorewallet", &params("", &path)),
        "-8: Wallet name cannot be empty"
    );
    assert!(!fixture.dir.path().join("wallet.dat").exists());
}

/// `core:test/functional/wallet_backup.py:171-194`: a wallet that is opened and cannot be loaded leaves nothing.
#[test]
fn a_backup_from_before_what_is_pruned() {
    let fixture = Fixture::new();
    let path = backup(&fixture);
    let (copies_before, sidecars_before) = (copies(&fixture), sidecars(&fixture));
    for _ in 0..3 {
        fixture.chain.mine(&foreign(1), &[]);
    }
    fixture.chain.deliver();
    fixture.chain.prune(2);
    let process = fixture.restoring("restore_pruned");
    assert_eq!(
        refused(&process, "restorewallet", &params("restore_pruned", &path)),
        "-4: Wallet loading failed. Prune: last wallet synchronisation goes beyond pruned data. You need to -reindex (download the whole blockchain again in case of a pruned node)"
    );
    assert!(process.wallet().is_none());
    assert!(!fixture.dir.path().join("restore_pruned").exists());
    assert_eq!(
        (copies(&fixture), sidecars(&fixture)),
        (copies_before, sidecars_before)
    );
    assert_eq!(fixture.launcher.told(), ["opened None"]);
}

/// What the launcher finds wrong with the name is Core's error after its own checks, and nothing is made before it
/// (`core:src/wallet/wallet.cpp:286-294`, `:374-380`).
#[test]
fn a_name_that_is_none() {
    let fixture = Fixture::new();
    let path = backup(&fixture);
    let target = fixture.dir.path().join("a/../b");
    let refusing = |status: WalletStatus, text: &str| {
        let mut config = fixture.config_of("a/../b");
        config.file.restore_to = Some(target.clone());
        config.file.place = WalletPlace::Refused {
            status,
            text: text.to_owned(),
        };
        fixture.process_with(config)
    };
    let method = "restorewallet";
    let normal = "Wallet name given as a path must be normalized";
    let process = refusing(WalletStatus::BadPath, normal);
    assert_eq!(
        refused(&process, method, &params("a/../b", Path::new("/nowhere"))),
        "-8: Backup file does not exist"
    );
    assert_eq!(
        refused(&process, method, &params("a/../b", &path)),
        format!("-4: Wallet file verification failed. {normal}")
    );
    let process = refusing(WalletStatus::Load, "Wallet already loading.");
    assert_eq!(
        refused(&process, method, &params("a/../b", &path)),
        "-4: Wallet already loading."
    );
    assert!(!fixture.dir.path().join("a").exists());
    assert!(!fixture.dir.path().join("b").exists());
    // A process for something else restores nothing.
    let process = fixture.process_with(fixture.config_of("x"));
    assert!(refused(&process, method, &params("x", &path)).contains("Internal"));
    assert!(!fixture.dir.path().join("x").exists());
}
