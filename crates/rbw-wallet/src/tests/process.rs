//! Opening, closing, and passphrases.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use rbw_descriptor::OutputType;
use rbw_keys::hash::sha256;
use rbw_keys::{Key, key_io, params};
use rbw_walletdb::flags::WalletFlags;

use super::{
    Fixture, call_handed, call_on, combo, done, handed_file, js, json, key, len, new_address,
    refused, st, string, text,
};
use crate::process::Process;
use crate::wallet::{COMMIT_FAILS, MASTER_KEY_FAILS, REWRITES_LEFT};

#[test]
fn create_unload_load() {
    let fixture = Fixture::new();
    let process = fixture.process();
    let none = "-18: No wallet is loaded. Load a wallet using loadwallet or create a new one with createwallet. (Note: A default wallet is no longer automatically created)";
    assert_eq!(refused(&process, "getwalletinfo", "[]"), none);
    assert_eq!(
        call_on(&process, Some("w"), "getwalletinfo", "[]")
            .map(|_| ())
            .unwrap_err()
            .to_string(),
        "-18: Requested wallet does not exist or is not loaded"
    );
    assert_eq!(
        text(&process, "createwallet", r#"["w"]"#),
        r#"{"name":"w"}"#
    );
    assert_eq!(fixture.launcher.told(), ["opened None"]);
    assert_eq!(
        refused(&process, "loadwallet", r#"["w"]"#),
        "-35: Wallet \"w\" is already loaded."
    );
    let (address, _) = new_address(&process, "a label");
    let info = done(&process, "getwalletinfo", "[]");
    let keys: Vec<&str> = info
        .get_keys()
        .unwrap()
        .iter()
        .map(|key| std::str::from_utf8(key).unwrap())
        .collect();
    assert_eq!(
        keys,
        [
            "walletname",
            "walletversion",
            "format",
            "txcount",
            "keypoolsize",
            "keypoolsize_hd_internal",
            "private_keys_enabled",
            "avoid_reuse",
            "scanning",
            "descriptors",
            "external_signer",
            "blank",
            "birthtime",
            "flags",
            "lastprocessedblock",
        ]
    );
    assert_eq!(js(&info, "walletversion"), "169900");
    // Four kinds of ten, one handed out.
    assert_eq!(js(&info, "keypoolsize"), "39");
    assert_eq!(js(&info, "keypoolsize_hd_internal"), "40");
    assert_eq!(
        js(&info, "flags"),
        r#"["last_hardened_xpub_cached","descriptor_wallet"]"#
    );

    assert_eq!(
        refused(&process, "unloadwallet", "[]"),
        "-8: Either the RPC endpoint wallet or the wallet name parameter must be provided"
    );
    assert_eq!(
        refused(&process, "unloadwallet", r#"["other"]"#),
        "-18: Requested wallet does not exist or is not loaded"
    );
    assert_eq!(
        call_on(&process, Some("w"), "unloadwallet", r#"["other"]"#)
            .map(|_| ())
            .unwrap_err()
            .to_string(),
        "-8: The RPC endpoint wallet and the wallet name parameter specify different wallets"
    );
    assert_eq!(text(&process, "unloadwallet", r#"["w",true]"#), "{}");
    assert_eq!(fixture.launcher.told(), ["closed Some(true)"]);
    assert_eq!(refused(&process, "getwalletinfo", "[]"), none);
    assert_eq!(
        refused(&process, "createwallet", r#"["w"]"#),
        format!(
            "-4: Wallet file verification failed. Failed to create database path '{}'. Database already exists.",
            fixture.dir.path().join("w").display()
        )
    );

    // Another process finds what it had.
    process.stop();
    let process = fixture.process();
    assert_eq!(text(&process, "loadwallet", r#"["w"]"#), r#"{"name":"w"}"#);
    assert_eq!(
        text(&process, "getaddressesbylabel", r#"["a label"]"#),
        format!(r#"{{"{address}":{{"purpose":"receive"}}}}"#)
    );
    let again = done(&process, "getwalletinfo", "[]");
    // A wallet that is loaded has its keypool topped up (core:src/wallet/wallet.cpp:3218-3219): the key handed out is
    // replaced.
    assert_eq!(js(&again, "keypoolsize"), "40");
    assert_eq!(
        json(&again),
        json(&info).replace(r#""keypoolsize":39"#, r#""keypoolsize":40"#)
    );
    process.stop();
    process.stop();

    // At the start.
    let process = fixture.process();
    process.open().unwrap();
    assert_eq!(text(&process, "listlabels", "[]"), r#"["a label"]"#);
    process.stop();
}

#[test]
fn settings_that_are_not_written() {
    let fixture = Fixture::new();
    fixture.launcher.read_only.store(true, Ordering::Relaxed);
    let process = fixture.process();
    assert_eq!(
        text(
            &process,
            "createwallet",
            r#"{"wallet_name":"w","load_on_startup":true}"#
        ),
        r#"{"name":"w","warnings":["Wallet load on startup setting could not be updated, so wallet may not be loaded next node startup."]}"#
    );
    assert_eq!(
        text(&process, "unloadwallet", r#"["w",false]"#),
        r#"{"warnings":["Wallet load on startup setting could not be updated, so wallet may still be loaded next node startup."]}"#
    );
}

#[test]
fn a_wallet_that_is_not_there() {
    let fixture = Fixture::new();
    let process = fixture.process();
    let path = fixture.dir.path().join("w");
    assert_eq!(
        refused(&process, "loadwallet", r#"["w"]"#),
        format!(
            "-18: Wallet file verification failed. Failed to load database path '{}'. Path does not exist.",
            path.display()
        )
    );
    assert!(process.open().is_err());
}

/// A wallet of a newer version (`core:src/wallet/wallet.cpp:296-301`): the text is Core's whether the load finds it or
/// the audit before the load, which a wallet another program wrote gets (`spec/05` WF-170).
#[test]
fn a_wallet_of_a_newer_version() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    // No release knows bit 36, and a flag above bit 31 is not to be passed over. The wallet itself writes no such
    // record.
    let flags = WalletFlags::DESCRIPTORS | 1 << 36;
    process.wallet().unwrap().lock_and(|st, _| {
        let mut batch = st.database().batch().unwrap();
        batch
            .write(b"\x05flags", &flags.to_le_bytes(), true)
            .unwrap();
    });
    process.stop();
    let text = format!(
        "Error loading {}: Wallet requires newer version of Bitcoin Core",
        fixture.dir.path().join("w/wallet.dat").display()
    );
    let state = fixture.dir.path().join("rbw-wallet-state");
    for audited in [false, true] {
        if audited {
            fs::remove_dir_all(&state).unwrap();
        }
        let process = fixture.process();
        assert_eq!(
            refused(&process, "loadwallet", r#"["w"]"#),
            format!("-4: Wallet loading failed. {text}"),
            "audited: {audited}"
        );
        // At the start Core's `initError` has the text alone.
        assert_eq!(process.open().unwrap_err(), text);
    }
}

#[test]
fn arguments_of_createwallet() {
    let fixture = Fixture::new();
    let process = fixture.process();
    assert_eq!(
        refused(
            &process,
            "createwallet",
            r#"["w",false,false,"",false,false]"#
        ),
        "-4: descriptors argument must be set to \"true\"; it is no longer possible to create a legacy wallet."
    );
    assert_eq!(
        refused(
            &process,
            "createwallet",
            r#"{"wallet_name":"w","external_signer":true}"#
        ),
        "-4: Private keys must be disabled when using an external signer"
    );
    assert_eq!(
        refused(&process, "createwallet", r#"["w",true,false,"pass"]"#),
        "-4: Passphrase provided but private keys are disabled. A passphrase is only used to encrypt private keys, so cannot be used for wallets with private keys disabled."
    );
    assert_eq!(
        text(&process, "createwallet", r#"["w",false,true,"",true]"#),
        r#"{"name":"w","warnings":["Empty string given as passphrase, wallet will not be encrypted."]}"#
    );
    let info = done(&process, "getwalletinfo", "[]");
    assert_eq!(js(&info, "blank"), "true");
    assert_eq!(js(&info, "avoid_reuse"), "true");
    assert_eq!(js(&info, "keypoolsize"), "0");
    assert_eq!(
        refused(&process, "getnewaddress", "[]"),
        "-4: Error: This wallet has no available keys"
    );
}

#[test]
fn passphrases() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (address, _) = new_address(&process, "");
    for (method, params) in [
        ("walletpassphrase", r#"["pass",10]"#),
        ("walletpassphrasechange", r#"["pass","other"]"#),
        ("walletlock", "[]"),
    ] {
        assert_eq!(
            refused(&process, method, params),
            format!("-15: Error: running with an unencrypted wallet, but {method} was called.")
        );
    }
    assert_eq!(
        refused(&process, "encryptwallet", r#"[""]"#),
        "-8: passphrase cannot be empty"
    );
    let before = done(&process, "listdescriptors", "[]");
    assert_eq!(
        string(&process, "encryptwallet", r#"["pass"]"#),
        "wallet encrypted; The keypool has been flushed and a new HD seed was generated. You need to make a new backup with the backupwallet RPC."
    );
    assert_eq!(
        refused(&process, "encryptwallet", r#"["pass"]"#),
        "-15: Error: running with an encrypted wallet, but encryptwallet was called."
    );
    // The new seed's descriptors are active, the others are kept.
    let after = done(&process, "listdescriptors", "[]");
    assert_eq!(len(super::at(&before, "descriptors")), 8);
    assert_eq!(len(super::at(&after, "descriptors")), 16);
    assert_eq!(
        js(
            &done(&process, "getaddressinfo", &format!("[{address:?}]")),
            "ismine"
        ),
        "true"
    );
    assert_eq!(
        js(&done(&process, "getwalletinfo", "[]"), "unlocked_until"),
        "0"
    );

    let locked = "-13: Error: Please enter the wallet passphrase with walletpassphrase first.";
    for (method, params) in [
        ("listdescriptors", "[true]"),
        ("gethdkeys", r#"[{"private":true}]"#),
        ("keypoolrefill", "[]"),
        ("createwalletdescriptor", r#"["bech32m"]"#),
        ("importdescriptors", "[[]]"),
        ("rescanblockchain", "[]"),
        ("signmessage", r#"["","x"]"#),
    ] {
        assert_eq!(refused(&process, method, params), locked, "{method}");
    }

    assert_eq!(
        refused(&process, "walletpassphrase", r#"["wrong",10]"#),
        "-14: Error: The wallet passphrase entered was incorrect."
    );
    assert!(
        refused(&process, "walletpassphrase", r#"["pass\u0000x",10]"#).starts_with(
            "-14: Error: The wallet passphrase entered is incorrect. It contains a null character"
        )
    );
    assert_eq!(
        refused(&process, "walletpassphrase", r#"["",10]"#),
        "-8: passphrase cannot be empty"
    );
    assert_eq!(
        refused(&process, "walletpassphrase", r#"["pass",-10]"#),
        "-8: Timeout cannot be negative."
    );
    assert_eq!(text(&process, "walletpassphrase", r#"["pass",10]"#), "null");
    assert_eq!(
        js(&done(&process, "getwalletinfo", "[]"), "unlocked_until"),
        (super::NOW + 10).to_string()
    );
    done(&process, "keypoolrefill", "[]");
    // The steady clock, not the time of day.
    fixture.host.now.fetch_add(100, Ordering::Relaxed);
    fixture.host.steady.store(9_999, Ordering::Relaxed);
    process.tick().unwrap();
    done(&process, "keypoolrefill", "[]");
    fixture.host.steady.store(10_000, Ordering::Relaxed);
    process.tick().unwrap();
    assert_eq!(refused(&process, "keypoolrefill", "[]"), locked);
    assert_eq!(
        js(&done(&process, "getwalletinfo", "[]"), "unlocked_until"),
        "0"
    );

    done(&process, "walletpassphrase", r#"["pass",100]"#);
    done(&process, "walletlock", "[]");
    assert_eq!(refused(&process, "keypoolrefill", "[]"), locked);

    // A timeout is a hundred million seconds at most.
    done(&process, "walletpassphrase", r#"["pass",100000001]"#);
    assert_eq!(
        js(&done(&process, "getwalletinfo", "[]"), "unlocked_until"),
        (super::NOW + 100 + 100_000_000).to_string()
    );
    done(&process, "walletlock", "[]");

    assert_eq!(
        refused(&process, "walletpassphrasechange", r#"["wrong","other"]"#),
        "-14: Error: The wallet passphrase entered was incorrect."
    );
    assert_eq!(
        refused(&process, "walletpassphrasechange", r#"["pass",""]"#),
        "-8: passphrase cannot be empty"
    );
    done(&process, "walletpassphrasechange", r#"["pass","other"]"#);
    assert_eq!(refused(&process, "keypoolrefill", "[]"), locked);
    done(&process, "unloadwallet", r#"["w"]"#);
    done(&process, "loadwallet", r#"["w"]"#);
    assert_eq!(refused(&process, "keypoolrefill", "[]"), locked);
    assert!(refused(&process, "walletpassphrase", r#"["pass",10]"#).starts_with("-14:"));
    done(&process, "walletpassphrase", r#"["other",10]"#);
    done(&process, "keypoolrefill", "[]");
    process.stop();
}

/// One that stands in no file.
fn passphrase() -> String {
    format!("of process {}", std::process::id())
}

/// The private key that all descriptors of an unlocked wallet have in common.
fn private_key(process: &Process) -> Key {
    let keys = done(process, "gethdkeys", r#"[{"private":true}]"#);
    let key = key_io::decode_ext_key(st(&keys, "0.xprv"), &params::REGTEST);
    key.unwrap().key
}

/// How often these bytes are in the wallet's file. The wallet must not be loaded: a process that closes a second descriptor
/// of a file loses its lock on it (`spec/06` SE-081).
fn count_in_file(fixture: &Fixture, bytes: &[u8]) -> usize {
    let file = fs::read(fixture.dir.path().join("w/wallet.dat")).unwrap();
    let parts = file.windows(bytes.len());
    parts.filter(|part| *part == bytes).count()
}

/// The name of the record of a private key that is not encrypted.
const PLAIN: &[u8] = b"walletdescriptorkey";

/// A file in the place of a copy that was made before the wallet was opened (`spec/05` WF-170).
fn copy_of_before(fixture: &Fixture) -> PathBuf {
    let folder = fixture.dir.path().join("rbw-wallet-copies/w");
    fs::create_dir_all(&folder).unwrap();
    let copy = folder.join("w-20260101T000000Z.sqlite");
    fs::write(&copy, b"a copy").unwrap();
    copy
}

/// The line in the sidecar for the master key that the wallet has.
fn line_of_key(process: &Process) -> String {
    let wallet = process.wallet().unwrap();
    let guard = wallet.lock();
    let batch = guard.storage.database().batch().unwrap();
    let record = batch.read(b"\x04mkey\x01\0\0\0").unwrap().unwrap();
    let hash = sha256(record.expose());
    let hex: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("copies {hex}")
}

/// The wallet's sidecar, and its line about the copies.
fn sidecar(fixture: &Fixture) -> (PathBuf, Option<String>) {
    let mut all = fs::read_dir(fixture.dir.path().join("rbw-wallet-state")).unwrap();
    let path = all.next().unwrap().unwrap().path().join("state");
    let text = fs::read_to_string(&path).unwrap();
    let line = text.lines().find(|line| line.starts_with("copies "));
    (path, line.map(str::to_owned))
}

/// `spec/05` WF-170: a process is killed when the new master key is in the file, and the copies of before are still there.
#[test]
fn the_next_load_deletes_what_a_killed_process_left() {
    let fixture = Fixture::new();
    let passphrase = passphrase();
    let process = fixture.wallet();
    let copy = copy_of_before(&fixture);
    done(&process, "encryptwallet", &format!("[{passphrase:?}]"));
    assert!(!copy.exists());
    let encrypted = line_of_key(&process);
    let copy = copy_of_before(&fixture);
    let change = format!("[{passphrase:?},\"another {passphrase}\"]");
    done(&process, "walletpassphrasechange", &change);
    assert!(!copy.exists());
    let changed = line_of_key(&process);
    assert_ne!(encrypted, changed);
    done(&process, "unloadwallet", r#"["w"]"#);
    process.stop();
    let (path, line) = sidecar(&fixture);
    assert_eq!(line, None);

    // The same file by its path, which is what the wallet is called then. A key that the file does not have was never written:
    // what is in the copy can be all there is. A deletion that failed is due whatever the key is.
    let by_path = fixture.dir.path().join("w").display().to_string();
    let now = "copies now".to_owned();
    for (name, line, stays) in [
        ("w", &changed, false),
        (&by_path, &changed, false),
        ("w", &encrypted, true),
        (&by_path, &now, false),
    ] {
        let copy = copy_of_before(&fixture);
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, format!("{text}{line}\n")).unwrap();
        let mut config = fixture.config();
        config.wallet = name.as_bytes().to_vec();
        let process = fixture.process_with(config);
        done(&process, "loadwallet", &format!("[{name:?}]"));
        assert_eq!(copy.exists(), stays, "{name} {line}");
        assert_eq!(sidecar(&fixture).1, None);
        done(&process, "unloadwallet", &format!("[{name:?}]"));
        process.stop();
    }
}

/// `spec/05` WF-170: the copies cannot be deleted when the wallet is encrypted, and go when it is loaded again.
#[test]
fn copies_that_stayed_are_due_at_the_next_load() {
    let fixture = Fixture::new();
    let passphrase = passphrase();
    let process = fixture.wallet();
    let copy = copy_of_before(&fixture);
    fs::remove_file(&copy).unwrap();
    fs::create_dir(&copy).unwrap();
    done(&process, "encryptwallet", &format!("[{passphrase:?}]"));
    assert!(copy.exists());
    assert_eq!(sidecar(&fixture).1.unwrap(), "copies now");
    done(&process, "unloadwallet", r#"["w"]"#);
    fs::remove_dir(&copy).unwrap();
    let copy = copy_of_before(&fixture);
    done(&process, "loadwallet", r#"["w"]"#);
    assert!(!copy.exists());
    assert_eq!(sidecar(&fixture).1, None);
    process.stop();
}

/// `spec/05` WF-170: the copies are still there, the sidecar has only the line from before the encryption, and it cannot be
/// written any more. With another key in the wallet the next load would take that line for one of an encryption that never was.
#[test]
fn a_deletion_that_is_due_does_not_go_with_the_key() {
    let fixture = Fixture::new();
    let passphrase = passphrase();
    let process = fixture.wallet();
    let copy = copy_of_before(&fixture);
    fs::remove_file(&copy).unwrap();
    fs::create_dir(&copy).unwrap();
    done(&process, "encryptwallet", &format!("[{passphrase:?}]"));
    let key = line_of_key(&process);
    let (path, line) = sidecar(&fixture);
    assert_eq!(line.unwrap(), "copies now");
    let text = fs::read_to_string(&path).unwrap();
    fs::write(&path, text.replace("copies now", &key)).unwrap();
    let in_the_way = path.with_file_name("state.tmp");
    fs::create_dir(&in_the_way).unwrap();

    let change = format!("[{passphrase:?},\"another {passphrase}\"]");
    let refusal = refused(&process, "walletpassphrasechange", &change);
    assert!(
        refusal.contains("The passphrase was not changed"),
        "{refusal}"
    );
    assert_eq!(line_of_key(&process), key);
    assert_eq!(sidecar(&fixture).1.as_ref(), Some(&key));
    assert!(refused(&process, "listdescriptors", "[true]").starts_with("-13:"));

    fs::remove_dir(&in_the_way).unwrap();
    done(&process, "walletpassphrasechange", &change);
    assert_ne!(line_of_key(&process), key);
    assert_eq!(sidecar(&fixture).1.unwrap(), "copies now");
    process.stop();
}

/// `spec/05` WF-179: a disk without room for a second copy of the file is noticed before anything is changed.
#[test]
fn no_encryption_on_a_full_disk() {
    let fixture = Fixture::new();
    let passphrase = passphrase();
    let encrypt = format!("[{passphrase:?}]");
    let process = fixture.wallet();
    let (address, _) = new_address(&process, "");
    let before = done(&process, "listdescriptors", "[true]");
    REWRITES_LEFT.set(Some(0));
    assert_eq!(
        refused(&process, "encryptwallet", &encrypt),
        "-16: Error: Failed to encrypt the wallet."
    );
    REWRITES_LEFT.set(None);
    assert!(!process.is_broken());
    let after = done(&process, "listdescriptors", "[true]");
    assert_eq!(before.write(), after.write());
    assert_ne!(new_address(&process, "").0, address);
    // With room it can be tried again.
    done(&process, "encryptwallet", &encrypt);
    assert!(refused(&process, "listdescriptors", "[true]").starts_with("-13:"));
    process.stop();
}

/// `spec/05` WF-179: the disk is full only when everything is written. The wallet goes on, encrypted and with its new keys.
#[test]
fn encryption_without_the_last_rewrite() {
    let fixture = Fixture::new();
    let passphrase = passphrase();
    let process = fixture.wallet();
    let key = private_key(&process);
    done(&process, "unloadwallet", r#"["w"]"#);
    assert!(count_in_file(&fixture, key.expose_secret()) >= 1);
    done(&process, "loadwallet", r#"["w"]"#);
    REWRITES_LEFT.set(Some(1));
    done(&process, "encryptwallet", &format!("[{passphrase:?}]"));
    assert_eq!(REWRITES_LEFT.replace(None), Some(0));
    assert!(!process.is_broken());
    assert!(refused(&process, "listdescriptors", "[true]").starts_with("-13:"));
    let (address, _) = new_address(&process, "");
    done(&process, "unloadwallet", r#"["w"]"#);
    done(&process, "loadwallet", r#"["w"]"#);
    let info = done(&process, "getaddressinfo", &format!("[{address:?}]"));
    assert_eq!(js(&info, "ismine"), "true");
    process.stop();
    assert_eq!(count_in_file(&fixture, PLAIN), 0);
    assert_eq!(count_in_file(&fixture, key.expose_secret()), 0);
}

/// `spec/05` WF-179: the keys are encrypted in the file, and the new descriptors cannot be written, as on a full disk.
#[test]
fn encryption_without_new_keys() {
    let fixture = Fixture::new();
    let passphrase = passphrase();
    let encrypt = format!("[{passphrase:?}]");
    let process = fixture.wallet();
    let (address, _) = new_address(&process, "");
    let key = private_key(&process);
    done(&process, "unloadwallet", r#"["w"]"#);
    assert!(count_in_file(&fixture, PLAIN) >= 8);
    assert!(count_in_file(&fixture, key.expose_secret()) >= 8);
    done(&process, "loadwallet", r#"["w"]"#);

    let copy = copy_of_before(&fixture);

    // Somebody has the wallet, and waits for its lock.
    let waiting = process.wallet().unwrap();
    COMMIT_FAILS.set(true);
    assert_eq!(
        refused(&process, "encryptwallet", &encrypt),
        "-1: Internal error: The wallet is encrypted now, but new keys could not be made for it. It still has the keys from before"
    );
    COMMIT_FAILS.set(false);
    assert!(process.is_broken());
    assert!(
        refused(&process, "getnewaddress", "[]").starts_with("-4: The wallet has to be loaded")
    );
    assert!(
        waiting
            .lock_and(|st, state| state.new_destination(st, OutputType::Bech32, b""))
            .is_err()
    );
    drop(waiting);
    assert_eq!(count_in_file(&fixture, PLAIN), 0);
    assert_eq!(count_in_file(&fixture, key.expose_secret()), 0);
    assert!(!fixture.dir.path().join("w/wallet.dat-journal").exists());
    assert!(!copy.exists());
    drop(process);

    // The next process has the wallet of before, encrypted.
    let process = fixture.process();
    done(&process, "loadwallet", r#"["w"]"#);
    assert!(refused(&process, "keypoolrefill", "[]").starts_with("-13:"));
    done(
        &process,
        "walletpassphrase",
        &format!("[{passphrase:?},10]"),
    );
    let private = done(&process, "listdescriptors", "[true]");
    let descriptors = super::at(&private, "descriptors");
    assert_eq!(len(descriptors), 8);
    for descriptor in descriptors.get_values().unwrap() {
        assert_eq!(js(descriptor, "active"), "true");
    }
    let info = done(&process, "getaddressinfo", &format!("[{address:?}]"));
    assert_eq!(js(&info, "ismine"), "true");
    let (next, _) = new_address(&process, "");
    assert_ne!(next, address);
    process.stop();
}

/// When the file is not opened again after the encryption, the log says why: its journal can still be there, with plain keys
/// (`spec/05` WF-178).
#[test]
fn a_file_that_stays_closed_after_the_encryption() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    // The turn to open it is not had on a link.
    let mut sidecars = fs::read_dir(fixture.dir.path().join("rbw-wallet-state")).unwrap();
    let home = sidecars.next().unwrap().unwrap().path();
    let aside = fixture.dir.path().join("aside");
    fs::rename(&home, &aside).unwrap();
    symlink(&aside, &home).unwrap();
    assert_eq!(
        refused(&process, "encryptwallet", r#"["pass"]"#),
        "-1: Internal error: The wallet file could not be opened again after it was encrypted"
    );
    let reason = format!("[w] {} cannot be written: ", home.join("state").display());
    assert_eq!(fixture.lines.count(&reason), 1);
}

#[test]
fn born_encrypted() {
    let fixture = Fixture::new();
    let process = fixture.process();
    assert_eq!(
        text(&process, "createwallet", r#"["w",false,false,"pass"]"#),
        r#"{"name":"w"}"#
    );
    // There is one seed only.
    assert_eq!(
        len(super::at(
            &done(&process, "listdescriptors", "[]"),
            "descriptors"
        )),
        8
    );
    assert!(refused(&process, "listdescriptors", "[true]").starts_with("-13:"));
    new_address(&process, "");
    done(&process, "walletpassphrase", r#"["pass",10]"#);
    let private = done(&process, "listdescriptors", "[true]");
    assert!(st(&private, "descriptors.0.desc").contains("tprv"));
}

/// `spec/10` M1: a private key does not come into a wallet of the main chain.
#[test]
fn no_private_keys_on_main() {
    let fixture = Fixture::on(&params::MAIN);
    let process = fixture.process();
    let refusal = "Private keys are not created or imported on the main chain by this version";
    assert_eq!(
        refused(&process, "createwallet", r#"["w"]"#),
        format!("-4: {refusal}")
    );
    assert_eq!(
        refused(&process, "createwallet", r#"["w",false,false,"pass"]"#),
        format!("-4: {refusal}")
    );
    assert!(!fixture.dir.path().join("w").join("wallet.dat").exists());
    done(&process, "createwallet", r#"["w",false,true]"#);
    let private = format!(
        "combo({})",
        key_io::encode_secret(&key(5), &params::MAIN).expose()
    );
    let private = super::with_checksum(&private);
    let result = done(
        &process,
        "importdescriptors",
        &format!(r#"[[{{"desc":"{private}","timestamp":"now"}}]]"#),
    );
    assert_eq!(js(&result, "0.success"), "false");
    assert_eq!(js(&result, "0.error.code"), "-4");
    assert_eq!(st(&result, "0.error.message"), refusal);
    done(&process, "unloadwallet", r#"["w"]"#);

    // Watching is fine.
    let mut config = fixture.config();
    config.file.place = rbw_ipc::WalletPlace::Folder(fixture.dir.path().join("watch"));
    let process = fixture.process_with(config);
    done(&process, "createwallet", r#"["w",true]"#);
    let public = super::with_checksum(&format!(
        "pkh({})",
        rbw_coreutil::hex_str(key(5).pub_key().as_bytes())
    ));
    let result = done(
        &process,
        "importdescriptors",
        &format!(r#"[[{{"desc":"{public}","timestamp":"now"}}]]"#),
    );
    assert_eq!(js(&result, "0.success"), "true");
    process.stop();
}

/// `spec/06` SE-082: a wallet file that holds a private key is not loaded on the main chain, and is left as it was.
#[test]
fn a_wallet_with_private_keys_is_not_loaded_on_main() {
    // Made on regtest, with a key whose descriptor names no chain.
    let made = Fixture::new();
    let process = made.process();
    done(&process, "createwallet", r#"["w",false,true]"#);
    let private = super::with_checksum(&format!(
        "pkh({})",
        key_io::encode_secret(&key(5), &params::REGTEST).expose()
    ));
    let result = done(
        &process,
        "importdescriptors",
        &format!(r#"[[{{"desc":"{private}","timestamp":"now"}}]]"#),
    );
    assert_eq!(js(&result, "0.success"), "true");
    done(&process, "unloadwallet", r#"["w"]"#);
    process.stop();

    let main = Fixture::on(&params::MAIN);
    let file = main.dir.path().join("w").join("wallet.dat");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::copy(made.dir.path().join("w").join("wallet.dat"), &file).unwrap();
    let before = fs::read(&file).unwrap();
    let process = main.process();
    let refusal = refused(&process, "loadwallet", r#"["w"]"#);
    assert!(
        refusal.contains(
            "The wallet holds private keys, and this experimental version opens none on the main chain."
        ),
        "{refusal}"
    );
    process.stop();
    assert!(fs::read(&file).unwrap() == before);
    // The copy that was looked at had the key too, and it is gone. So is one of a wallet that is refused twice.
    let copies = main.dir.path().join("rbw-wallet-copies");
    let left = || copies_in(&copies);
    assert_eq!(left(), 0);
    let process = main.process();
    assert_eq!(refused(&process, "loadwallet", r#"["w"]"#), refusal);
    process.stop();
    assert_eq!(left(), 0);
}

/// The files in a directory and in those that it has.
fn copies_in(dir: &std::path::Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .map(|entry| entry.unwrap().path())
        .map(|path| if path.is_dir() { copies_in(&path) } else { 1 })
        .sum()
}

/// `walletpassphrasechange` when the new key cannot be written: it says so, the old passphrase stays the one that opens
/// the wallet, now and after the next load, and the wallet is locked or not as it was.
#[test]
fn a_passphrase_that_cannot_be_written() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let old = passphrase();
    let new = format!("another {old}");
    let from_old_to_new = format!("[{old:?},{new:?}]");
    let open_with = |passphrase: &str| format!("[{passphrase:?},10]");
    done(&process, "encryptwallet", &format!("[{old:?}]"));
    let change = |process: &Process| {
        MASTER_KEY_FAILS.set(true);
        assert_eq!(
            refused(process, "walletpassphrasechange", &from_old_to_new),
            "-1: The passphrase was not changed: the new one could not be written to the wallet file"
        );
        MASTER_KEY_FAILS.set(false);
    };
    let only_the_old_one = |process: &Process| {
        assert!(refused(process, "walletpassphrase", &open_with(&new)).starts_with("-14:"));
        done(process, "walletpassphrase", &open_with(&old));
        done(process, "keypoolrefill", "[]");
    };
    change(&process);
    assert!(refused(&process, "keypoolrefill", "[]").starts_with("-13:"));
    only_the_old_one(&process);
    // It is open now, and stays so.
    change(&process);
    done(&process, "keypoolrefill", "[]");
    process.stop();
    let process = fixture.process();
    done(&process, "loadwallet", r#"["w"]"#);
    only_the_old_one(&process);
    done(&process, "walletpassphrasechange", &from_old_to_new);
    done(&process, "walletpassphrase", &open_with(&new));
    process.stop();
}

/// SE-001: what the log is given as public has none of what is secret.
#[test]
fn the_log_has_no_secrets() {
    let fixture = Fixture::new();
    let process = fixture.process();
    done(
        &process,
        "createwallet",
        r#"["w",false,false,"a passphrase"]"#,
    );
    let (address, script) = new_address(&process, "a label");
    done(&process, "walletpassphrase", r#"["a passphrase",100]"#);
    let private = super::with_checksum(&combo(&key(5)));
    done(
        &process,
        "importdescriptors",
        &format!(r#"[[{{"desc":"{private}","timestamp":0,"label":"a label"}}]]"#),
    );
    fixture.chain.mine(&script, &[]);
    fixture.chain.deliver();
    let descriptors = done(&process, "listdescriptors", "[true]");
    done(
        &process,
        "walletpassphrasechange",
        r#"["a passphrase","another one"]"#,
    );
    done(&process, "unloadwallet", r#"["w"]"#);
    done(&process, "loadwallet", r#"["w"]"#);
    process.stop();

    let log = fixture.lines.public();
    assert!(log.contains("[w] "));
    for secret in [
        "a passphrase",
        "another one",
        "a label",
        address.as_str(),
        &rbw_coreutil::hex_str(script.as_bytes()),
        &rbw_coreutil::hex_str(key(5).pub_key().as_bytes()),
        "tprv",
        "tpub",
        "combo(",
        "wpkh(",
    ] {
        assert!(!log.contains(secret), "{secret}");
    }
    for descriptor in super::at(&descriptors, "descriptors").get_values().unwrap() {
        assert!(!log.contains(&st(descriptor, "desc")));
    }
}

#[test]
fn a_node_that_is_away() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    fixture.chain.away.store(true, Ordering::Relaxed);
    assert_eq!(
        refused(&process, "getbalance", "[]"),
        "-28: The node does not answer"
    );
    // What does not ask the node is answered.
    new_address(&process, "");
    assert_eq!(text(&process, "unloadwallet", r#"["w"]"#), "{}");
    assert!(refused(&process, "loadwallet", r#"["w"]"#).contains("The node does not answer"));
    fixture.chain.away.store(false, Ordering::Relaxed);
    done(&process, "loadwallet", r#"["w"]"#);
}

#[test]
fn what_is_not_there() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    assert_eq!(
        refused(&process, "getblockcount", "[]"),
        "-32601: Method not found"
    );
    assert_eq!(
        refused(&process, "nothing", "[]"),
        "-32601: Method not found"
    );
    assert_eq!(
        refused(&process, "getbalance", "1"),
        "-32600: Params must be an array or object"
    );
    process.set_broken();
    assert_eq!(
        refused(&process, "getbalance", "[]"),
        "-4: The wallet has to be loaded again: what is in memory is not what is in its file"
    );
}

/// A node that does not answer does not keep a user from a backup. The copy has the best block that was written last
/// (`spec/04` CS-070).
#[test]
fn a_backup_while_the_node_is_away() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let last = fixture.chain.tip().0;
    let (_, script) = new_address(&process, "");
    let path = |name: &str| fixture.dir.path().join(name);
    let param = |name: &str| format!("[{:?}]", path(name).display().to_string());
    fixture.chain.away.store(true, Ordering::Relaxed);
    done(&process, "backupwallet", &param("own.dat"));
    let handed = call_handed(
        &process,
        "backupwallet",
        &param("handed.dat"),
        handed_file(&path("handed.dat"), true),
    );
    fixture.chain.away.store(false, Ordering::Relaxed);
    assert!(handed.is_ok());
    let line = format!("the last block that the backup knows is {last}");
    assert_eq!(fixture.lines.count(&line), 2);
    process.stop();
    drop(process);

    fixture.chain.mine(&script, &[]);
    fixture.mine(100);
    for name in ["own", "handed"] {
        let folder = path(name);
        fs::create_dir(&folder).unwrap();
        fs::copy(path(&format!("{name}.dat")), folder.join("wallet.dat")).unwrap();
        let mut config = fixture.config();
        config.file.place = rbw_ipc::WalletPlace::Folder(folder);
        let process = fixture.process_with(config);
        done(&process, "loadwallet", r#"["w"]"#);
        assert_eq!(text(&process, "getbalance", "[]"), "50.00000000");
        process.stop();
    }
}
