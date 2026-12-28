//! `exportwatchonlywallet`: `core:test/functional/wallet_exported_watchonly.py`, without what sends.

use std::fs;
use std::io;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;

use rbw_keys::{Script, Transaction, extract_destination, params};
use rbw_walletdb::Handed;

use super::{
    COIN, Fixture, at, call_handed, done, handed_file, js, json, key, key_io, len, new_address,
    refused, st, string, text, with_checksum,
};
use crate::played::{foreign, out, tx};
use crate::process::Process;

const METHOD: &str = "exportwatchonlywallet";

fn path(fixture: &Fixture, name: &str) -> PathBuf {
    fixture.dir.path().join(format!("{name}.dat"))
}

fn argument(fixture: &Fixture, name: &str) -> String {
    format!("[{:?}]", path(fixture, name).display().to_string())
}

/// The wallet that was exported, in a process of its own. The test has one chain for both.
fn export_and_restore(fixture: &Fixture, wallet: &Process, name: &str) -> Process {
    let path = path(fixture, name);
    let result = text(wallet, METHOD, &argument(fixture, name));
    let shown = path.display().to_string();
    assert_eq!(result, format!(r#"{{"exported_file":{shown:?}}}"#));
    let mode = fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let restored = fixture.restoring(name);
    done(&restored, "restorewallet", &format!("[{name:?},{shown:?}]"));
    assert_eq!(
        js(
            &done(&restored, "getwalletinfo", "[]"),
            "private_keys_enabled"
        ),
        "false"
    );
    restored
}

/// SE-053: the file the launcher made is written, and what it found at the path instead is Core's error.
#[test]
fn a_handed_destination_is_written() {
    let fixture = Fixture::new();
    let wallet = fixture.wallet();
    let made = path(&fixture, "made");
    let shown = made.display().to_string();
    let result = call_handed(
        &wallet,
        METHOD,
        &argument(&fixture, "made"),
        handed_file(&made, true),
    )
    .unwrap();
    assert_eq!(json(&result), format!(r#"{{"exported_file":{shown:?}}}"#));
    let restored = fixture.restoring("made");
    done(&restored, "restorewallet", &format!("[\"made\",{shown:?}]"));
    assert_eq!(
        js(
            &done(&restored, "getwalletinfo", "[]"),
            "private_keys_enabled"
        ),
        "false"
    );
    // Nothing of SQLite's copy stays beside the wallet's copies.
    let scratch = fixture
        .dir
        .path()
        .join("rbw-wallet-copies/w/rbw-backup.tmp");
    assert!(!scratch.exists());

    let other = path(&fixture, "other");
    let other_shown = other.display().to_string();
    let refused = |handed| {
        call_handed(&wallet, METHOD, &argument(&fixture, "other"), handed)
            .unwrap_err()
            .to_string()
    };
    assert_eq!(
        refused(Handed::Status(io::Error::from_raw_os_error(17))),
        format!("-4: Error: Export destination '{other_shown}' already exists")
    );
    assert_eq!(
        refused(Handed::Open(io::Error::from_raw_os_error(2))),
        format!("-4: Error: Could not create file '{other_shown}'")
    );
    let error = refused(Handed::Status(io::Error::from_raw_os_error(13)));
    assert!(
        error.starts_with("-1: filesystem error: status: Permission denied"),
        "{error}"
    );
    assert!(!other.exists());
}

fn descriptors(process: &Process) -> String {
    json(at(&done(process, "listdescriptors", "[]"), "descriptors"))
}

fn same(one: &Process, other: &Process, method: &str, params: &str) -> String {
    let answer = text(one, method, params);
    assert_eq!(answer, text(other, method, params), "{method}");
    answer
}

/// A payment of a block that is mined on the tip.
fn pay(fixture: &Fixture, process: &Process, address: &str, amount: i64) -> Transaction {
    let script = super::script_of(process, address);
    let funding = fixture.chain.mine(&foreign(1), &[]);
    let payment = tx(&[out(&funding, 0)], &[(amount, script)]);
    fixture
        .chain
        .mine(&foreign(1), std::slice::from_ref(&payment));
    fixture.chain.deliver();
    payment
}

/// `test_basic_export` (`core:test/functional/wallet_exported_watchonly.py:40-93`), up to what the send is for.
#[test]
fn a_wallet_is_exported() {
    let fixture = Fixture::new();
    let offline = fixture.wallet();
    assert_eq!(
        refused(&offline, METHOD, r#"[""]"#),
        "-4: Error: Export destination cannot be empty"
    );
    assert_eq!(
        refused(&offline, METHOD, r#"["."]"#),
        "-4: Error: Export destination '.' already exists"
    );
    let folder = fixture.dir.path().display().to_string();
    assert_eq!(
        refused(&offline, METHOD, &format!("[{folder:?}]")),
        format!("-4: Error: Export destination '{folder}' already exists")
    );
    let nowhere = format!("{folder}/nowhere/x.dat");
    assert_eq!(
        refused(&offline, METHOD, &format!("[{nowhere:?}]")),
        format!("-4: Error: Could not create file '{nowhere}'")
    );
    // Core makes the file a link names.
    symlink(path(&fixture, "target"), path(&fixture, "link")).unwrap();
    assert_eq!(
        refused(&offline, METHOD, &argument(&fixture, "link")),
        format!(
            "-4: Error: Could not create file '{}'",
            path(&fixture, "link").display()
        )
    );
    assert!(!path(&fixture, "target").exists());
    // A file in a folder that is none.
    fs::write(path(&fixture, "plain"), "").unwrap();
    let below = format!("{}/x", path(&fixture, "plain").display());
    assert_eq!(
        refused(&offline, METHOD, &format!("[{below:?}]")),
        format!("-4: Error: Could not create file '{below}'")
    );

    let online = export_and_restore(&fixture, &offline, "online");
    let online2 = export_and_restore(&fixture, &online, "online2");
    assert_eq!(
        refused(&offline, METHOD, &argument(&fixture, "online")),
        format!(
            "-4: Error: Export destination '{}' already exists",
            path(&fixture, "online").display()
        )
    );
    let address = same(&offline, &online, "getnewaddress", "[]");
    assert_eq!(text(&online2, "getnewaddress", "[]"), address);
    assert_eq!(descriptors(&offline), descriptors(&online));
    assert_eq!(descriptors(&offline), descriptors(&online2));
    assert_eq!(
        refused(&online, "listdescriptors", "[true]"),
        "-4: Can't get private descriptor string for watch-only wallets"
    );
    // SE-001: no private key is in the file.
    let bytes = fs::read(path(&fixture, "online")).unwrap();
    for record in [
        &b"walletdescriptorkey"[..],
        b"walletdescriptorckey",
        b"mkey",
    ] {
        assert!(!bytes.windows(record.len()).any(|part| part == record));
    }
    let listed = done(&offline, "gethdkeys", r#"[{"private":true}]"#);
    let private = st(&listed, "0.xprv");
    assert!(
        !bytes
            .windows(private.len())
            .any(|part| part == private.as_bytes())
    );

    // All of them are still told of the chain.
    let address = string(&offline, "getnewaddress", "[]");
    assert_eq!(string(&online, "getnewaddress", "[]"), address);
    assert_eq!(string(&online2, "getnewaddress", "[]"), address);
    pay(&fixture, &offline, &address, COIN);
    for process in [&offline, &online, &online2] {
        assert_eq!(
            js(&done(process, "getbalances", "[]"), "mine.trusted"),
            "1.00000000"
        );
    }
    // Past the end of the keypool.
    for _ in 0..20 {
        same(&offline, &online, "getnewaddress", "[]");
        same(&offline, &online, "getrawchangeaddress", "[]");
    }
    let lines = fixture.lines.public();
    assert!(lines.contains("[w_watchonly_temp] Wallet completed creation in "));
    assert!(lines.contains("[w_watchonly_temp] Releasing wallet w_watchonly_temp..\n"));
}

/// `test_export_with_address_book` (`core:test/functional/wallet_exported_watchonly.py:95-117`).
#[test]
fn the_address_book_is_exported() {
    let fixture = Fixture::new();
    let offline = fixture.wallet();
    let receive = string(&offline, "getnewaddress", r#"["addrbook_receive"]"#);
    let other = Script::new().op(0).data(&key(9).pub_key().id().0);
    let send = key_io::encode_destination(&extract_destination(&other).1, fixture.params);
    let send = send.as_str();
    done(
        &offline,
        "setlabel",
        &format!(r#"["{send}","addrbook_send"]"#),
    );
    let online = export_and_restore(&fixture, &offline, "addrbook_watchonly");
    for process in [&online, &offline] {
        for (purpose, address) in [("receive", receive.as_str()), ("send", send)] {
            assert_eq!(
                text(process, "listlabels", &format!("[{purpose:?}]")),
                format!(r#"["addrbook_{purpose}"]"#)
            );
            assert_eq!(
                text(
                    process,
                    "getaddressesbylabel",
                    &format!(r#"["addrbook_{purpose}"]"#)
                ),
                format!(r#"{{{address:?}:{{"purpose":{purpose:?}}}}}"#)
            );
        }
    }
}

/// `test_export_with_txs_and_locked_coins` (`core:test/functional/wallet_exported_watchonly.py:119-159`).
#[test]
fn transactions_and_locked_coins_are_exported() {
    let fixture = Fixture::new();
    let offline = fixture.wallet();
    let mut payments = Vec::new();
    for amount in 1..=4 {
        let address = string(&offline, "getnewaddress", r#"["funds"]"#);
        payments.push(pay(&fixture, &offline, &address, amount * COIN));
    }
    let lock = |payment: &Transaction, persistent: bool| {
        let coin = format!(r#"{{"txid":"{}","vout":0}}"#, payment.txid());
        let params = format!("[false,[{coin}],{persistent}]");
        assert_eq!(text(&offline, "lockunspent", &params), "true");
        coin
    };
    let kept = lock(&payments[0], true);
    let temporary = lock(&payments[1], false);
    // The spend of the last one is in no block. Such a coin can be locked; Core's export never ends then.
    let spending = tx(&[out(&payments[3], 0)], &[(COIN, foreign(2))]);
    fixture.chain.add_to_mempool(&spending);
    fixture.chain.deliver();
    fixture
        .chain
        .remove_from_mempool(&spending.txid(), crate::chain::RemovalReason::Expiry);
    fixture.chain.deliver();
    done(
        &offline,
        "abandontransaction",
        &format!("[\"{}\"]", spending.txid()),
    );
    let again = lock(&payments[3], true);

    let online = export_and_restore(&fixture, &offline, "txs_watchonly");
    assert!(!fixture.lines.public().contains("Rescanning last"));
    for payment in payments.iter().chain([&spending]) {
        same(
            &offline,
            &online,
            "gettransaction",
            &format!("[\"{}\"]", payment.txid()),
        );
    }
    same(&offline, &online, "listtransactions", "[]");
    same(&offline, &online, "getbalances", "[]");
    let locked = text(&online, "listlockunspent", "[]");
    assert!(locked.contains(&kept) && locked.contains(&again));
    assert!(!locked.contains(&temporary));
    assert_eq!(len(&done(&offline, "listlockunspent", "[]")), 3);

    // What comes in now is after the others.
    let (address, _) = new_address(&online, "");
    let payment = pay(&fixture, &online, &address, COIN);
    let listed = done(&online, "listtransactions", r#"["*",100]"#);
    let last = len(&listed) - 1;
    assert_eq!(
        st(&listed, &format!("{last}.txid")),
        payment.txid().to_string()
    );
}

/// `test_export_imported_descriptors` (`core:test/functional/wallet_exported_watchonly.py:161-202`).
#[test]
fn imported_descriptors_are_exported() {
    const PRIVATE: &str = "tprv8ZgxMBicQKsPeuVhWwi6wuMQGfPKi9Li5GtX35jVNknACgqe3CY4g5xgkfDDJcmtF7o1QnxWDRYw4H5P26PXq7sbcUkEqeR4fg3Kxp2tigg";
    const PUBLIC: &str = "tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B";
    const H_POINT: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
    let fixture = Fixture::new();
    let offline = fixture.wallet();
    let single = key_io::encode_secret(&key(5), &params::REGTEST);
    let requests = [
        (format!("pkh({})", single.expose()), ""),
        (format!("sh(wpkh({PRIVATE}/0'/*'))"), r#","active":true"#),
        (
            format!("wsh(multi(1,{PUBLIC}/*,{PRIVATE}/*))"),
            r#","active":true,"internal":true"#,
        ),
        (
            format!("tr({H_POINT},{{pk({PUBLIC}/*),pk({PRIVATE}/0h/*)}})"),
            r#","active":true"#,
        ),
        (
            format!("tr({H_POINT},or_b(pk({PUBLIC}/1/2/*),s:pk({PRIVATE}/1h/2/*)))"),
            r#","active":true,"internal":true"#,
        ),
    ]
    .map(|(descriptor, more)| {
        format!(
            r#"{{"desc":{:?},"timestamp":"now"{more}}}"#,
            with_checksum(&descriptor)
        )
    });
    let result = done(
        &offline,
        "importdescriptors",
        &format!("[[{}]]", requests.join(",")),
    );
    for index in 0..requests.len() {
        assert_eq!(js(&result, &format!("{index}.success")), "true");
    }
    let online = export_and_restore(&fixture, &offline, "imports_watchonly");
    assert_eq!(descriptors(&offline), descriptors(&online));
    for address_type in ["legacy", "p2sh-segwit", "bech32", "bech32m"] {
        same(
            &offline,
            &online,
            "getrawchangeaddress",
            &format!("[{address_type:?}]"),
        );
        same(
            &offline,
            &online,
            "getnewaddress",
            &format!(r#"["",{address_type:?}]"#),
        );
    }
    // Of the hardened ones there are no more than there were.
    let hardened = r#"["","p2sh-segwit"]"#;
    for _ in 0..9 {
        done(&online, "getnewaddress", hardened);
    }
    assert_eq!(
        refused(&online, "getnewaddress", hardened),
        "-12: No addresses available"
    );
    string(&offline, "getnewaddress", hardened);
}

/// `test_avoid_reuse` (`core:test/functional/wallet_exported_watchonly.py:217-244`).
#[test]
fn used_addresses_are_exported() {
    let fixture = Fixture::new();
    let offline = fixture.process();
    done(&offline, "createwallet", r#"["w",false,false,"",true]"#);
    let (address, _) = new_address(&offline, "");
    let payment = pay(&fixture, &offline, &address, COIN);
    let spending = tx(&[out(&payment, 0)], &[(COIN, foreign(2))]);
    fixture.chain.mine(&foreign(1), &[spending]);
    fixture.chain.deliver();
    pay(&fixture, &offline, &address, COIN);
    let used = |process: &Process| js(&done(process, "getbalances", "[]"), "mine.used");
    assert_eq!(used(&offline), "1.00000000");
    let online = export_and_restore(&fixture, &offline, "avoidreuse_watchonly");
    assert_eq!(
        js(&done(&online, "getwalletinfo", "[]"), "avoid_reuse"),
        "true"
    );
    assert_eq!(used(&online), "1.00000000");
}

/// `test_encrypted_wallet` (`core:test/functional/wallet_exported_watchonly.py:246-261`).
#[test]
fn a_locked_wallet_is_exported() {
    let fixture = Fixture::new();
    let offline = fixture.process();
    done(&offline, "createwallet", r#"["w",false,false,"pass"]"#);
    assert_eq!(
        js(&done(&offline, "getwalletinfo", "[]"), "unlocked_until"),
        "0"
    );
    let online = export_and_restore(&fixture, &offline, "encrypted_watchonly");
    let info = done(&online, "getwalletinfo", "[]");
    assert!(!info.exists("unlocked_until"));
    assert_eq!(descriptors(&offline), descriptors(&online));
}

/// `test_export_blank_wallet` (`core:test/functional/wallet_exported_watchonly.py:263-279`), and a wallet of keys that are not used.
#[test]
fn a_wallet_without_descriptors() {
    let fixture = Fixture::new();
    for (name, arguments) in [("blank_no_keys", ",true,true"), ("no_keys_only", ",true")] {
        let process = fixture.process_with(fixture.config_of(name));
        done(&process, "createwallet", &format!("[{name:?}{arguments}]"));
        assert_eq!(descriptors(&process), "[]");
        assert_eq!(
            refused(&process, METHOD, &argument(&fixture, "blank_export")),
            "-4: Error: Wallet has no descriptors to export"
        );
        assert!(!path(&fixture, "blank_export").exists());
    }
    let process = fixture.process_with(fixture.config_of("unused"));
    done(&process, "createwallet", r#"["unused",false,true]"#);
    let added = st(&done(&process, "addhdkey", "[]"), "xpub");
    let online = export_and_restore(&fixture, &process, "unused_watchonly");
    assert_eq!(descriptors(&process), descriptors(&online));
    assert!(descriptors(&online).contains(&format!("unused({added})")));
}

/// The main chain, where a wallet only watches.
#[test]
fn a_wallet_of_the_main_chain() {
    let fixture = Fixture::on(&params::MAIN);
    let process = fixture.process();
    done(&process, "createwallet", r#"["w",true]"#);
    let public = with_checksum(&format!(
        "pkh({})",
        rbw_coreutil::hex_str(key(5).pub_key().as_bytes())
    ));
    let result = done(
        &process,
        "importdescriptors",
        &format!(r#"[[{{"desc":"{public}","timestamp":"now","label":"kept"}}]]"#),
    );
    assert_eq!(js(&result, "0.success"), "true");
    let online = export_and_restore(&fixture, &process, "main_watchonly");
    assert_eq!(descriptors(&process), descriptors(&online));
    same(&process, &online, "getaddressesbylabel", r#"["kept"]"#);
}
