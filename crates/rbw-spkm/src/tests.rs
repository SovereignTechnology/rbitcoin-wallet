//! Core's `scriptpubkeyman_tests.cpp`, the descriptors of its `walletload_tests.cpp`, and tests of our own.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rbw_coreutil::hex_str;
use rbw_descriptor::signing_provider::SigningProvider;
use rbw_descriptor::{DescriptorCache, FlatSigningProvider, OutputType, descriptor_checksum};
use rbw_keys::key_io::{encode_destination, encode_ext_key, encode_ext_pub_key, encode_secret};
use rbw_keys::signature_data::SignatureData;
use rbw_keys::signmessage::{MessageVerification, message_verify};
use rbw_keys::{
    Destination, ExtKey, OutPoint, Script, SecretBytes, Transaction, TxIn, TxOut, XOnlyPubKey,
    derive_ext_key, extract_destination, params, script_for_destination,
};
use rbw_psbt::{PartiallySignedTransaction, PsbtError, PsbtVersion, precompute_psbt_data};
use rbw_walletdb::error::DbErrors;
use rbw_walletdb::flags::WalletFlags;
use rbw_walletdb::load::{DescriptorCheck, DescriptorError, LoadOptions, load_wallet};
use rbw_walletdb::log::{Level, Log};
use rbw_walletdb::records::{self, DescriptorId, MasterKey, RecordType};

use crate::crypter::{
    DEFAULT_DERIVE_ITERATIONS, KeyingMaterial, decrypt_master_key, encrypt_master_key,
    encrypt_secret,
};
use crate::testing::{TempDir, TestWallet, key, master, wallet_key};
use crate::{
    CryptedKeyMap, DescriptorScriptPubKeyMan, KeyMap, LoadCheck, PsbtFillOptions, ScriptPubKeyMan,
    SigningError, SpkmError, WalletDescriptor, generate_wallet_descriptor, private_keys_refused,
};

const HARDENED: u32 = 0x8000_0000;
const RAN_OUT: &str = "Error: Keypool ran out, please call keypoolrefill first";

fn xpub(master: &ExtKey) -> String {
    let text = encode_ext_pub_key(&master.neuter(), &params::REGTEST).expect("an xpub");
    text.expose().to_owned()
}

fn xprv(master: &ExtKey) -> String {
    encode_ext_key(master, &params::REGTEST).expose().to_owned()
}

fn with_checksum(text: &str) -> String {
    format!("{text}#{}", descriptor_checksum(text))
}

fn failed<T>(text: &str) -> Result<T, SpkmError> {
    Err(SpkmError::Failed(text.to_owned()))
}

fn exception<T>(text: &str) -> Result<T, SpkmError> {
    Err(SpkmError::Exception(text.to_owned()))
}

/// The P2WPKH address of a path.
fn p2wpkh(master: &ExtKey, path: &[u32]) -> Destination {
    let (key, _) = derive_ext_key(master, path).expect("derives");
    Destination::WitnessV0KeyHash(key.key.pub_key().id().0)
}

/// The external BIP84 address of an index.
fn bip84(master: &ExtKey, index: u32) -> Destination {
    p2wpkh(master, &[84 | HARDENED, 1 | HARDENED, HARDENED, 0, index])
}

/// start, next, end, and the index after the last one with scripts.
fn range(manager: &DescriptorScriptPubKeyMan) -> (i32, i32, i32, i32) {
    let descriptor = manager.get_wallet_descriptor();
    (
        descriptor.start(),
        descriptor.next(),
        descriptor.end(),
        manager.get_end_range(),
    )
}

/// next and end of the only descriptor in the file.
fn written(wallet: &TestWallet) -> (i32, i32) {
    let records = wallet.records();
    let mut found = records.iter().filter(|(key, _)| {
        RecordType::of_key(key).is_some_and(|(kind, _)| kind == RecordType::WalletDescriptor)
    });
    let (_, value) = found.next().expect("a descriptor");
    assert!(found.next().is_none());
    let record = records::WalletDescriptor::decode(value).expect("a record");
    (record.next_index, record.range_end)
}

/// `DescriptorScriptPubKeyManTests` (`core:src/wallet/test/scriptpubkeyman_tests.cpp:19-41`). Core's is on the main chain, where
/// no private key is imported here.
#[test]
fn signing_provider_for_a_pub_key_needs_its_private_key() {
    let wallet = TestWallet::new();
    let script_path = key(1).pub_key();
    let internal = key(2);
    let hex = |bytes: &[u8]| rbw_coreutil::hex_str(bytes);
    let manager = wallet
        .import(
            &format!(
                "tr({},pk({}))",
                encode_secret(&internal, &params::REGTEST).expose(),
                hex(script_path.as_bytes())
            ),
            (0, 1),
            1000,
        )
        .expect("imported");
    assert!(
        manager
            .get_signing_provider_for_pub_key(&wallet, &internal.pub_key())
            .is_some()
    );
    let manager = wallet
        .import(
            &format!(
                "tr({},pk({}))",
                hex(&XOnlyPubKey::NUMS_H.0),
                hex(script_path.as_bytes())
            ),
            (0, 1),
            1000,
        )
        .expect("imported");
    let nums_h = XOnlyPubKey::NUMS_H.even_pub_key();
    assert!(
        manager
            .get_signing_provider_for_pub_key(&wallet, &nums_h)
            .is_none()
    );
}

/// `desc_spkm_topup_fail` (`core:src/wallet/test/scriptpubkeyman_tests.cpp:43-54`).
#[test]
fn a_descriptor_that_cannot_be_topped_up_is_not_made() {
    let wallet = TestWallet::on(&params::MAIN);
    let xpub = encode_ext_pub_key(&master(0).neuter(), &params::MAIN).expect("an xpub");
    let made = wallet.import(&format!("wpkh({}/*h)", xpub.expose()), (0, 1), 1000);
    assert_eq!(
        made.err(),
        exception::<()>("Could not top up scriptPubKeys").err()
    );
    // Core has written nothing either, as the first index fails.
    assert!(wallet.records().is_empty());
}

fn put_descriptor(wallet: &TestWallet, id: [u8; 32], text: &str) {
    let record = records::WalletDescriptor {
        descriptor: SecretBytes::new(text.as_bytes().to_vec()),
        creation_time: 0,
        next_index: 0,
        range_start: 0,
        range_end: 0,
    };
    wallet
        .batch()
        .write_descriptor(DescriptorId(id), &record)
        .expect("written");
}

/// `wallet_load_descriptors` (`core:src/wallet/test/walletload_tests.cpp:47-90`). Core's wallet has no flags record, which is refused
/// here (WF-121).
#[test]
fn wallet_load_descriptors() {
    let options = LoadOptions {
        wallet_name: String::new(),
        external_signer: false,
    };
    let wallet = TestWallet::on(&params::MAIN);
    wallet.write_flags();
    put_descriptor(
        &wallet,
        [0; 32],
        "trx(tpubD6NzVbkrYhZ4Y4S7m6Y5s9GD8FqEMBy56AGphZXuagajudVZEnYyBahZMgHNCTJc2at82YX6s8JiL1Lohu5A3v1Ur76qguNH4QVQ7qYrBQx/86'/1'/0'/0/*)#8pn8tzdt",
    );
    let check = LoadCheck::new(&params::MAIN, 1000);
    let loaded = load_wallet(&wallet.batch(), &options, &check, &Log::none());
    assert_eq!(loaded.err(), Some(DbErrors::UnknownDescriptor));
    assert!(check.into_managers().is_empty());

    let wallet = TestWallet::on(&params::MAIN);
    wallet.write_flags();
    let mut one = [0; 32];
    one[0] = 1;
    put_descriptor(
        &wallet,
        one,
        "wpkh([d34db33f/84h/0h/0h]xpub6DJ2dNUysrn5Vt36jH2KLBT2i1auw1tTSSomg8PhqNiUtx8QX2SvC9nrHu81fT41fvDUnhMjEzQgXnQjKEu3oaqMSzhSrHMxyyoEAmUHQbY/0/*)#cjjspncu",
    );
    let check = LoadCheck::new(&params::MAIN, 1000);
    let loaded = load_wallet(&wallet.batch(), &options, &check, &Log::none()).expect("loads");
    assert_eq!(loaded.result, DbErrors::LoadOk);
    let managers = check.into_managers();
    let (id, manager) = managers.first_key_value().expect("a manager");
    assert_eq!((id.0, manager.get_id().0), (one, one));
    assert_eq!(range(manager), (0, 0, 0, 0));
}

#[test]
fn descriptors_of_a_load() {
    let check = LoadCheck::new(&params::REGTEST, 10);
    let xpub = xpub(&master(1));
    let ranged = with_checksum(&format!("wpkh({xpub}/0/*)"));
    assert_eq!(check.parse(ranged.as_bytes()), Ok(true));
    let single = with_checksum(&format!("wpkh({xpub}/0)"));
    assert_eq!(check.parse(single.as_bytes()), Ok(false));
    let multipath = with_checksum(&format!("wpkh({xpub}/<0;1>/*)"));
    assert_eq!(
        check.parse(multipath.as_bytes()),
        Err(DescriptorError::Multipath)
    );
    let without = format!("wpkh({xpub}/0)");
    assert_eq!(
        check.parse(without.as_bytes()),
        Err(DescriptorError::Invalid("Missing checksum".to_owned()))
    );
    assert_eq!(
        check.parse(b"wpkh(\xff\xfe)#00000000"),
        Err(DescriptorError::Invalid(
            "Invalid characters in payload".to_owned()
        ))
    );
}

/// The positions of all descriptors of a file together have a limit (WF-184), and nothing is derived from a file that
/// is beyond it.
#[test]
fn a_load_has_a_limit() {
    let ranged = with_checksum(&format!("wpkh({}/0/*)", xpub(&master(1))));
    let single = with_checksum(&format!("wpkh({})", hex_str(key(1).pub_key().as_bytes())));
    // What a load with at most ten positions says, and how many managers it made.
    let load = |descriptors: &[(&str, i32, i32, i32)]| {
        let wallet = TestWallet::new();
        wallet.write_flags();
        for (id, (text, next_index, range_start, range_end)) in (0..).zip(descriptors) {
            let record = records::WalletDescriptor {
                descriptor: SecretBytes::new(text.as_bytes().to_vec()),
                creation_time: 0,
                next_index: *next_index,
                range_start: *range_start,
                range_end: *range_end,
            };
            let written = wallet
                .batch()
                .write_descriptor(DescriptorId([id; 32]), &record);
            written.expect("written");
        }
        let options = LoadOptions {
            wallet_name: String::new(),
            external_signer: false,
        };
        let check = LoadCheck::new(&params::REGTEST, 1).with_at_most(10);
        wallet.lines();
        let loaded = load_wallet(&wallet.batch(), &options, &check, &wallet.log);
        let errors: Vec<String> = wallet
            .lines()
            .into_iter()
            .map(|(_, text)| text)
            .filter(|text| text.starts_with("Error"))
            .collect();
        assert_eq!(loaded.is_err(), !errors.is_empty(), "{errors:?}");
        (errors, check.into_managers().len())
    };
    let too_many = "Error: The descriptors of this wallet have more than 10 addresses";
    let no_cache = "Error: Unable to expand wallet descriptor from cache";
    for (next, start, end, error) in [
        (0, 0, 10, Some(no_cache)),
        (0, 0, 11, Some(too_many)),
        (0, 5, 11, Some(too_many)),
        (0, 0, i32::MAX, Some(too_many)),
        (0, i32::MIN, 0, Some(no_cache)),
        // What the next top-up would derive.
        (10, 0, 0, None),
        (11, 0, 0, Some(too_many)),
        (i32::MAX, 0, 0, Some(too_many)),
        (-1, 0, -1, None),
    ] {
        let (errors, managers) = load(&[(&ranged, next, start, end)]);
        assert_eq!(errors, Vec::from_iter(error), "{next} {start} {end}");
        assert_eq!(managers, usize::from(error.is_none()));
    }
    // Together. The range of one that has none counts as one position, whatever the file says (WF-055).
    let whole = load(&[
        (&single, 0, 0, i32::MAX),
        (&ranged, 6, 0, 0),
        (&ranged, 3, 0, 0),
    ]);
    assert_eq!(whole, (Vec::new(), 3));
    // The last one is too much, and nothing was made of the first.
    let more = load(&[(&single, 0, 0, 1), (&ranged, 6, 0, 0), (&ranged, 4, 0, 0)]);
    assert_eq!(more, (vec![too_many.to_owned()], 0));
}

#[test]
fn wallet_descriptor() {
    let wallet = TestWallet::new();
    let xpub = xpub(&master(1));
    let (mut ranged, _) = wallet.parse(&format!("wpkh({xpub}/0h/*)"), (3, 9));
    let (single, _) = wallet.parse(&format!("wpkh({xpub}/0)"), (3, 9));
    assert_eq!((ranged.start(), ranged.next(), ranged.end()), (3, 0, 9));
    assert_eq!((single.start(), single.next(), single.end()), (0, 0, 1));
    ranged.inc_next();
    ranged.inc_next();
    ranged.dec_next();
    assert_eq!(ranged.next(), 1);
    assert_eq!(ranged.set_end(12), Ok(()));
    assert!(single.clone().set_end(12).is_err());
    assert_eq!(single.clone().set_end(1), Ok(()));

    // The record, and back.
    let record = ranged.to_record();
    assert_eq!(
        record.descriptor.expose(),
        with_checksum(&format!("wpkh({xpub}/0h/*)")).as_bytes()
    );
    let read = WalletDescriptor::from_record(&record, &params::REGTEST).expect("reads");
    assert!(read.to_record() == record);
    let mut odd = single.to_record();
    (odd.range_start, odd.range_end) = (5, 7);
    let read = WalletDescriptor::from_record(&odd, &params::REGTEST).expect("reads");
    assert_eq!((read.start(), read.end()), (0, 1));

    // The same with another mark of a hardened step.
    let (mut other, _) = wallet.parse(&format!("wpkh({xpub}/0'/*)"), (1, 2));
    assert!(other.is_canonically_equivalent(&ranged));
    other.update_from(&ranged);
    assert_eq!((other.start(), other.next(), other.end()), (3, 1, 12));
    let text = other.to_record();
    assert_eq!(
        text.descriptor.expose(),
        with_checksum(&format!("wpkh({xpub}/0'/*)")).as_bytes()
    );
    // Another one is not taken.
    assert!(!other.is_canonically_equivalent(&single));
    other.update_from(&single);
    assert_eq!((other.start(), other.next(), other.end()), (3, 1, 12));
}

#[test]
fn generated_descriptors() {
    let master = master(3).neuter();
    for (chain, coin) in [(&params::MAIN, "0h"), (&params::SIGNET, "1h")] {
        let xpub = encode_ext_pub_key(&master, chain).expect("an xpub");
        let xpub = xpub.expose();
        for (output_type, start, purpose, end) in [
            (OutputType::Legacy, "pkh(", "44h", ")"),
            (OutputType::P2shSegwit, "sh(wpkh(", "49h", "))"),
            (OutputType::Bech32, "wpkh(", "84h", ")"),
            (OutputType::Bech32m, "tr(", "86h", ")"),
        ] {
            for (internal, branch) in [(false, 0), (true, 1)] {
                let descriptor =
                    generate_wallet_descriptor(&master, output_type, internal, 77, chain)
                        .expect("generated");
                let text = format!("{start}{xpub}/{purpose}/{coin}/0h/{branch}/*{end}");
                assert_eq!(
                    descriptor.to_record().descriptor.expose(),
                    with_checksum(&text).as_bytes()
                );
                assert_eq!(descriptor.descriptor().output_type(), Some(output_type));
                assert_eq!(descriptor.creation_time, 77);
                assert_eq!(
                    (descriptor.start(), descriptor.next(), descriptor.end()),
                    (0, 0, 0)
                );
            }
        }
        assert!(
            generate_wallet_descriptor(&master, OutputType::Unknown, false, 0, chain).is_none()
        );
    }
}

#[test]
fn the_keypool() {
    let wallet = TestWallet::new();
    wallet
        .flags
        .set(WalletFlags::DESCRIPTORS | WalletFlags::BLANK);
    let master = master(4);
    let manager = wallet
        .generate(&master, OutputType::Bech32, false, 5)
        .expect("generated");
    assert_eq!(wallet.flags.get(), WalletFlags::DESCRIPTORS);
    assert_eq!(range(&manager), (0, 0, 5, 5));
    assert_eq!(written(&wallet), (0, 5));
    assert_eq!(manager.get_key_pool_size(), 5);
    assert_eq!(manager.get_time_first_key(), 1_700_000_000);
    assert!(manager.is_hd_enabled() && manager.can_get_addresses(false));
    assert!(manager.have_private_keys() && !manager.have_crypted_keys());
    assert_eq!(wallet.count(RecordType::WalletDescriptorKey), 1);
    assert_eq!(wallet.count(RecordType::WalletDescriptorCache), 1);
    assert_eq!(wallet.count(RecordType::WalletDescriptorLhCache), 1);
    let scripts: BTreeSet<Script> = (0..5)
        .map(|index| script_for_destination(&bip84(&master, index)))
        .collect();
    assert!(manager.get_script_pub_keys() == scripts);
    assert!(wallet.topped_up.take() == [(scripts, manager.get_id())]);

    for index in 0..3 {
        let address = manager.get_new_destination(&wallet, OutputType::Bech32);
        assert!(address == Ok(bip84(&master, index)));
    }
    // Each one tops up before it takes an address.
    assert_eq!(range(&manager), (0, 3, 7, 7));
    assert_eq!(written(&wallet), (3, 7));
    assert_eq!(manager.get_key_pool_size(), 4);
    assert_eq!(manager.top_up(&wallet, 0), Ok(true));
    assert_eq!(range(&manager), (0, 3, 8, 8));
    assert_eq!(manager.top_up(&wallet, 2), Ok(true));
    assert_eq!(range(&manager), (0, 3, 8, 8));
    // A size that is no `int32_t`.
    assert_eq!(manager.top_up(&wallet, u32::MAX), Ok(true));
    assert_eq!(range(&manager), (0, 3, 8, 8));
    assert_eq!(
        manager
            .get_new_destination(&wallet, OutputType::Legacy)
            .err(),
        exception::<()>("GetNewDestination: Types are inconsistent. Stored type does not match type of newly generated address").err()
    );
    assert_eq!(range(&manager), (0, 3, 8, 8));

    // Reserved, returned, kept. Only the last one is returned.
    let reserved = manager.get_reserved_destination(&wallet, OutputType::Bech32, false);
    let (address, index) = reserved.expect("reserved");
    assert!(address == bip84(&master, 3) && index == 3);
    assert_eq!(written(&wallet), (4, 8));
    let returned = manager.return_destination(&wallet, 1, false, &address);
    assert_eq!((returned, written(&wallet)), (Ok(()), (4, 8)));
    let returned = manager.return_destination(&wallet, index, false, &address);
    assert_eq!((returned, written(&wallet)), (Ok(()), (3, 8)));
    manager.keep_destination(index, OutputType::Bech32);
    assert_eq!(range(&manager), (0, 3, 8, 8));

    // An address that was used.
    wallet.lines();
    let script = script_for_destination(&bip84(&master, 5));
    let marked = manager
        .mark_unused_addresses(&wallet, &script)
        .expect("marked");
    let marked: Vec<Destination> = marked
        .into_iter()
        .map(|marked| {
            assert_eq!(marked.internal, None);
            marked.destination
        })
        .collect();
    assert!(marked == [3, 4, 5].map(|index| bip84(&master, index)));
    assert_eq!(
        wallet.lines(),
        [(
            Level::Info,
            "[w] MarkUnusedAddresses: Detected a used keypool item at index 5, mark all keypool items up to this item as used".to_owned()
        )]
    );
    assert_eq!(range(&manager), (0, 6, 11, 11));
    assert_eq!(written(&wallet), (6, 11));
    // Again, and one of another manager.
    let marked = manager.mark_unused_addresses(&wallet, &script);
    assert!(marked == Ok(Vec::new()));
    let script = script_for_destination(&bip84(&self::master(9), 0));
    assert!(manager.mark_unused_addresses(&wallet, &script) == Ok(Vec::new()));
    assert!(!manager.is_mine(&script));
    assert!(wallet.lines().is_empty());
    assert_eq!(manager.get_script_pub_keys_from(9).len(), 2);
    assert!(wallet.can_get_changes.take().is_empty());
}

#[test]
fn writes_in_the_callers_transaction() {
    let wallet = TestWallet::new();
    let master = master(4);
    let manager = wallet
        .generate(&master, OutputType::Bech32, false, 5)
        .expect("generated");
    let mut batch = wallet.batch();
    batch.txn_begin().expect("a transaction");
    let address = manager.get_new_destination_with_db(&wallet, &mut batch, OutputType::Bech32);
    assert!(address == Ok(bip84(&master, 0)));
    let reserved =
        manager.get_reserved_destination_with_db(&wallet, &mut batch, OutputType::Bech32);
    assert!(reserved == Ok((bip84(&master, 1), 1)));
    manager.return_destination_with_db(&wallet, &mut batch, 1);
    let script = script_for_destination(&bip84(&master, 2));
    let marked = manager.mark_unused_addresses_with_db(&wallet, &mut batch, &script);
    assert_eq!(marked.map(|marked| marked.len()), Ok(2));
    assert_eq!(manager.top_up_with_db(&wallet, &mut batch, 20), Ok(true));
    assert_eq!(manager.write_descriptor_with_db(&mut batch), Ok(()));
    // There is one writer. Nothing is lost by a refusal.
    assert_eq!(manager.top_up(&wallet, 100), Ok(false));
    assert!(matches!(
        manager.get_new_destination(&wallet, OutputType::Bech32),
        Err(SpkmError::Internal(_))
    ));
    assert_eq!(
        manager.write_descriptor(&wallet),
        exception("WriteDescriptor: writing descriptor failed")
    );
    assert_eq!(range(&manager), (0, 3, 23, 23));
    batch.txn_commit().expect("committed");
    drop(batch);
    assert_eq!(written(&wallet), (3, 23));
    assert_eq!(manager.write_descriptor(&wallet), Ok(()));
}

#[test]
fn descriptors_without_addresses() {
    let wallet = TestWallet::new();
    let xpub = xpub(&master(5));
    let combo = wallet
        .import(&format!("combo({xpub}/*)"), (0, 0), 3)
        .expect("imported");
    assert!(!combo.can_get_addresses(false) && combo.is_hd_enabled());
    let refused = combo.get_new_destination(&wallet, OutputType::Bech32);
    assert!(refused == failed("No addresses available"));
    assert_eq!(range(&combo), (0, 0, 3, 3));
    // Four scripts for each index.
    assert_eq!(combo.get_script_pub_keys().len(), 12);
    assert_eq!(combo.get_script_pub_keys_from(1).len(), 8);
    let (key, _) = derive_ext_key(&master(5), &[1]).expect("derives");
    let pub_key = key.key.pub_key();
    let script = script_for_destination(&Destination::WitnessV0KeyHash(pub_key.id().0));
    let marked = combo
        .mark_unused_addresses(&wallet, &script)
        .expect("marked");
    // The first script of an index is the public key's.
    assert_eq!(marked.len(), 2);
    assert!(
        marked
            .last()
            .is_some_and(|marked| marked.destination == Destination::PubKey(pub_key))
    );
    assert_eq!(range(&combo), (0, 2, 5, 5));

    let single = wallet
        .import(&format!("wpkh({xpub}/7)"), (4, 8), 3)
        .expect("imported");
    assert!(!single.can_get_addresses(false) && !single.is_hd_enabled());
    assert_eq!(range(&single), (0, 0, 1, 1));
    assert_eq!(single.top_up(&wallet, 100), Ok(true));
    assert_eq!(range(&single), (0, 0, 1, 1));
    assert_eq!(single.get_script_pub_keys().len(), 1);
    assert!(
        single.get_new_destination(&wallet, OutputType::Bech32) == failed("No addresses available")
    );

    // One without private keys that makes its own keys.
    let watch = wallet
        .import(&format!("wpkh({xpub}/1/*)"), (0, 0), 3)
        .expect("imported");
    assert!(watch.can_get_addresses(false) && !watch.have_private_keys());
    for index in 0..5 {
        let address = watch.get_new_destination(&wallet, OutputType::Bech32);
        assert!(address == Ok(p2wpkh(&master(5), &[1, index])));
    }
    assert!(watch.get_descriptor_string(&wallet, true).is_none());
}

/// A locked wallet with hardened steps: it has what was made ahead.
#[test]
fn the_keypool_of_a_locked_wallet() {
    let wallet = TestWallet::new();
    let master = master(6);
    let manager = wallet
        .import(&format!("wpkh({}/0h/*h)", xprv(&master)), (0, 0), 2)
        .expect("imported");
    assert_eq!(wallet.count(RecordType::WalletDescriptorCache), 2);
    let wallet_key = wallet_key(1);
    wallet.encrypt([&manager], &wallet_key);
    wallet.lock();
    let address = |index| p2wpkh(&master, &[HARDENED, index | HARDENED]);
    for index in 0..2 {
        assert!(manager.get_new_destination(&wallet, OutputType::Bech32) == Ok(address(index)));
    }
    assert_eq!(range(&manager), (0, 2, 2, 2));
    assert!(manager.can_get_addresses(false));
    for _ in 0..2 {
        assert!(manager.get_new_destination(&wallet, OutputType::Bech32) == failed(RAN_OUT));
    }
    assert_eq!(manager.top_up(&wallet, 0), Ok(false));
    wallet.lines();
    let script = script_for_destination(&address(1));
    assert!(manager.mark_unused_addresses(&wallet, &script) == Ok(Vec::new()));
    assert_eq!(
        wallet.lines(),
        [(
            Level::Info,
            "[w] MarkUnusedAddresses: Topping up keypool failed (locked wallet)".to_owned()
        )]
    );
    assert_eq!(written(&wallet), (2, 2));

    wallet.unlock(&wallet_key);
    assert!(manager.get_new_destination(&wallet, OutputType::Bech32) == Ok(address(2)));
    assert_eq!(range(&manager), (0, 3, 4, 4));
    assert_eq!(wallet.count(RecordType::WalletDescriptorCache), 4);
    wallet.lock();
    assert!(manager.get_new_destination(&wallet, OutputType::Bech32) == Ok(address(3)));
    assert!(manager.get_new_destination(&wallet, OutputType::Bech32) == failed(RAN_OUT));
}

/// Whether there are addresses changes when the last one is given out, and when there is one again.
#[test]
fn the_wallet_is_told_when_addresses_run_out() {
    let wallet = TestWallet::new();
    let (mut descriptor, keys) = wallet.parse(&format!("wpkh({}/0h/*h)", xprv(&master(6))), (0, 2));
    for position in 0..2 {
        let mut cache = DescriptorCache::new();
        descriptor
            .descriptor()
            .expand(
                position,
                &keys,
                &mut FlatSigningProvider::default(),
                Some(&mut cache),
            )
            .expect("expands");
        descriptor.cache.merge_and_diff(&cache).expect("merges");
    }
    let manager = DescriptorScriptPubKeyMan::load_from_storage(
        &wallet,
        DescriptorId([7; 32]),
        descriptor,
        2,
        KeyMap::new(),
        CryptedKeyMap::new(),
    )
    .expect("loaded");
    assert_eq!(wallet.topped_up.take().len(), 1);
    for _ in 0..2 {
        assert!(
            manager
                .get_new_destination(&wallet, OutputType::Bech32)
                .is_ok()
        );
    }
    assert!(wallet.can_get_changes.take() == [DescriptorId([7; 32])]);
    let refused = manager.get_new_destination(&wallet, OutputType::Bech32);
    assert!(refused == failed("No addresses available"));
    let returned = manager.return_destination(&wallet, 1, false, &Destination::default());
    assert_eq!(returned, Ok(()));
    assert!(wallet.can_get_changes.take() == [DescriptorId([7; 32])]);
}

/// What a file can hold that is not loaded.
#[test]
fn loads_that_fail() {
    let wallet = TestWallet::new();
    let (descriptor, keys) = wallet.parse(&format!("wpkh({}/0h/*h)", xprv(&master(6))), (0, 2));
    let load = |descriptor: &WalletDescriptor, keys: KeyMap, crypted_keys: CryptedKeyMap| {
        DescriptorScriptPubKeyMan::load_from_storage(
            &wallet,
            DescriptorId([7; 32]),
            descriptor.clone(),
            2,
            keys,
            crypted_keys,
        )
        .err()
    };
    // Private keys do not help: the cache has to be there.
    assert_eq!(
        load(&descriptor, keys.keys.clone(), CryptedKeyMap::new()),
        exception::<()>("Error: Unable to expand wallet descriptor from cache").err()
    );
    // The same key at two indexes.
    let mut twice = descriptor.clone();
    for position in 0..2 {
        twice.cache.cache_derived(0, position, master(1).neuter());
    }
    assert_eq!(
        load(&twice, KeyMap::new(), CryptedKeyMap::new()),
        exception::<()>("Error: Already loaded script at index 1 as being at index 0").err()
    );
    let pub_key = key(1).pub_key();
    let crypted = CryptedKeyMap::from([(pub_key.id(), (pub_key, SecretBytes::new(vec![0; 48])))]);
    assert_eq!(
        load(&descriptor, keys.keys.clone(), crypted),
        exception::<()>("Wallet contains both unencrypted and encrypted keys").err()
    );
    // A range that is not one.
    let negative = WalletDescriptor::new(descriptor.descriptor().clone(), 0, -3, 2, 0);
    assert_eq!(
        load(&negative, KeyMap::new(), CryptedKeyMap::new()),
        exception::<()>("Error: Unable to expand wallet descriptor from cache").err()
    );
    assert!(wallet.topped_up.take().is_empty());
}

/// Nothing stays of a transaction that is not committed.
#[test]
fn a_top_up_that_fails_is_taken_back() {
    let wallet = TestWallet::new();
    let text = format!(
        "wsh(multi(1,{}/0h/*h,{}/0h/*h))",
        xprv(&master(6)),
        xprv(&master(7))
    );
    let (mut descriptor, keys) = wallet.parse(&text, (0, 2));
    for position in 0..5 {
        let mut cache = DescriptorCache::new();
        descriptor
            .descriptor()
            .expand(
                position,
                &keys,
                &mut FlatSigningProvider::default(),
                Some(&mut cache),
            )
            .expect("expands");
        descriptor.cache.merge_and_diff(&cache).expect("merges");
    }
    // The next index has a wrong key and a missing one, so that it is made and does not fit.
    descriptor.cache.cache_derived(0, 5, master(1).neuter());
    let manager = DescriptorScriptPubKeyMan::load_from_storage(
        &wallet,
        DescriptorId([7; 32]),
        descriptor.clone(),
        3,
        keys.keys.clone(),
        CryptedKeyMap::new(),
    )
    .expect("loaded");
    let scripts = manager.get_script_pub_keys();
    wallet.topped_up.take();
    for _ in 0..2 {
        assert_eq!(
            manager.top_up(&wallet, 10),
            exception(
                "MergeAndDiff: New cached derived xpub does not match already cached derived xpub"
            )
        );
        assert_eq!(range(&manager), (0, 0, 2, 2));
        assert!(manager.get_script_pub_keys() == scripts);
        assert!(manager.get_wallet_descriptor().cache == descriptor.cache);
        assert!(wallet.records().is_empty());
    }
    assert!(wallet.topped_up.take().is_empty());
    // What fits in the cache goes on.
    assert!(
        manager
            .get_new_destination(&wallet, OutputType::Bech32)
            .is_ok()
    );
    assert_eq!(range(&manager), (0, 1, 3, 3));
    assert_eq!(written(&wallet), (1, 3));
}

#[test]
fn encryption() {
    let wallet = TestWallet::new();
    let master = master(8);
    let manager = wallet
        .generate(&master, OutputType::Bech32m, false, 2)
        .expect("generated");
    let key_id = master.key.pub_key().id();
    assert!(manager.has_priv_key(&key_id));
    assert!(manager.get_key(&wallet, &key_id).as_ref() == Some(&master.key));
    let (right, wrong) = (wallet_key(1), wallet_key(2));
    // With plain keys no key is the right one.
    assert_eq!(manager.check_decryption_key(&wallet, &right), Ok(false));

    // A record that is in the way: nothing is encrypted.
    let mut batch = wallet.batch();
    batch.txn_begin().expect("a transaction");
    batch
        .write_crypted_descriptor_key(manager.get_id(), master.key.pub_key(), b"x")
        .expect("written");
    assert!(!manager.encrypt(&right, &mut batch));
    batch.txn_abort().expect("aborted");
    drop(batch);
    assert!(!manager.have_crypted_keys());
    assert_eq!(wallet.count(RecordType::WalletDescriptorKey), 1);

    wallet.encrypt([&manager], &right);
    assert!(manager.have_private_keys() && manager.have_crypted_keys());
    assert_eq!(wallet.count(RecordType::WalletDescriptorKey), 0);
    assert_eq!(wallet.count(RecordType::WalletDescriptorCryptedKey), 1);
    // The encrypted key is what Core makes of it: the IV is of the public key.
    let pub_key = master.key.pub_key();
    let secret = KeyingMaterial::new(master.key.expose_secret().to_vec());
    let crypted = encrypt_secret(&right, &secret, &pub_key.hash()).expect("encrypts");
    assert!(
        wallet
            .records()
            .iter()
            .any(|(_, value)| value.len() == 49 && value.ends_with(&crypted))
    );
    assert!(!manager.encrypt(&right, &mut wallet.batch()));

    assert!(manager.has_priv_key(&key_id));
    assert!(manager.get_key(&wallet, &key_id).as_ref() == Some(&master.key));
    assert!(manager.get_key(&wallet, &key(1).pub_key().id()).is_none());
    assert_eq!(manager.check_decryption_key(&wallet, &wrong), Ok(false));
    assert_eq!(manager.check_decryption_key(&wallet, &right), Ok(true));
    wallet.lock();
    assert!(manager.get_key(&wallet, &key_id).is_none());
    assert!(manager.has_priv_key(&key_id));
    let address = manager.get_new_destination(&wallet, OutputType::Bech32m);
    assert!(address.is_ok());
    // Only the wrong key in memory: no key, and no panic.
    wallet.unlock(&wrong);
    assert!(manager.get_key(&wallet, &key_id).is_none());
    assert_eq!(manager.top_up(&wallet, 5), Ok(true));
}

#[test]
fn some_keys_decrypt_and_some_do_not() {
    let wallet = TestWallet::new();
    let right = wallet_key(1);
    let (descriptor, _) = wallet.parse(&format!("wpkh({}/0)", xpub(&master(1))), (0, 1));
    let mut keys: Vec<_> = [key(1), key(2)]
        .iter()
        .map(|key| {
            let pub_key = key.pub_key();
            let secret = KeyingMaterial::new(key.expose_secret().to_vec());
            let crypted = encrypt_secret(&right, &secret, &pub_key.hash()).expect("encrypts");
            (pub_key.id(), (pub_key, SecretBytes::new(crypted)))
        })
        .collect();
    keys.sort_by_key(|(id, _)| *id);
    let manager = |broken: Option<usize>| {
        let mut keys = keys.clone();
        if let Some((_, (_, secret))) = broken.and_then(|index| keys.get_mut(index)) {
            *secret = SecretBytes::new(vec![0; 48]);
        }
        let mut descriptor = descriptor.clone();
        let mut cache = DescriptorCache::new();
        descriptor
            .descriptor()
            .expand(
                0,
                &FlatSigningProvider::default(),
                &mut FlatSigningProvider::default(),
                Some(&mut cache),
            )
            .expect("expands");
        descriptor.cache = cache;
        DescriptorScriptPubKeyMan::load_from_storage(
            &wallet,
            DescriptorId([1; 32]),
            descriptor,
            1,
            KeyMap::new(),
            keys.into_iter().collect(),
        )
        .expect("loaded")
    };
    wallet.lines();
    assert_eq!(
        manager(None).check_decryption_key(&wallet, &right),
        Ok(true)
    );
    assert!(wallet.lines().is_empty());
    assert_eq!(
        manager(Some(1)).check_decryption_key(&wallet, &right),
        exception(
            "Error unlocking wallet: some keys decrypt but not all. Your wallet file may be corrupt."
        )
    );
    assert_eq!(
        wallet.lines(),
        [(
            Level::Warning,
            "The wallet is probably corrupted: Some keys decrypt but not all.".to_owned()
        )]
    );
    // The first one that fails ends it, so that this looks like a wrong passphrase, as in Core.
    assert_eq!(
        manager(Some(0)).check_decryption_key(&wallet, &right),
        Ok(false)
    );
    // Without keys every passphrase is right.
    let watch = wallet
        .import(&format!("wpkh({}/*)", xpub(&master(1))), (0, 0), 1)
        .expect("imported");
    assert_eq!(watch.check_decryption_key(&wallet, &right), Ok(true));
}

#[test]
fn imports_into_an_encrypted_wallet() {
    let wallet = TestWallet::new();
    let wallet_key = wallet_key(1);
    wallet.unlock(&wallet_key);
    wallet.lock();
    let text = format!("wpkh({}/*)", xprv(&master(9)));
    assert_eq!(
        wallet.import(&text, (0, 0), 2).err(),
        exception::<()>("UpdateWithSigningProvider: writing descriptor private key failed").err()
    );
    assert_eq!(
        wallet
            .generate(&master(9), OutputType::Bech32, false, 2)
            .err(),
        exception::<()>("GenerateNewSingleSig: writing descriptor master private key failed").err()
    );
    assert!(wallet.records().is_empty());
    wallet.unlock(&wallet_key);
    let manager = wallet.import(&text, (0, 0), 2).expect("imported");
    assert!(manager.have_crypted_keys());
    assert_eq!(wallet.count(RecordType::WalletDescriptorCryptedKey), 1);
    assert_eq!(wallet.count(RecordType::WalletDescriptorKey), 0);
    let key = &master(9).key;
    let key_id = key.pub_key().id();
    assert!(manager.get_key(&wallet, &key_id).as_ref() == Some(key));
    assert_eq!(manager.check_decryption_key(&wallet, &wallet_key), Ok(true));
}

/// `spec/10` M1.
#[test]
fn private_keys_on_the_main_chain() {
    assert!(private_keys_refused(&params::MAIN));
    for chain in [
        &params::TESTNET,
        &params::TESTNET4,
        &params::SIGNET,
        &params::REGTEST,
    ] {
        assert!(!private_keys_refused(chain));
    }
    let wallet = TestWallet::on(&params::MAIN);
    let refused = wallet.generate(&master(1), OutputType::Bech32, false, 2);
    assert_eq!(refused.err(), Some(SpkmError::PrivateKeysRefused));
    let wif = encode_secret(&key(1), &params::MAIN);
    let refused = wallet.import(&format!("wpkh({})", wif.expose()), (0, 1), 2);
    assert_eq!(refused.err(), Some(SpkmError::PrivateKeysRefused));
    assert!(wallet.records().is_empty());
    let xpub = encode_ext_pub_key(&master(1).neuter(), &params::MAIN).expect("an xpub");
    let watch = wallet
        .import(&format!("wpkh({}/*)", xpub.expose()), (0, 0), 2)
        .expect("imported");
    let (_, keys) = wallet.parse(&format!("wpkh({})", wif.expose()), (0, 1));
    let before = wallet.records();
    assert_eq!(
        watch.update_wallet_descriptor(&wallet, &watch.get_wallet_descriptor(), &keys),
        Err(SpkmError::PrivateKeysRefused)
    );
    assert!(wallet.records() == before);

    // Where Core asserts.
    let wallet = TestWallet::new();
    wallet
        .flags
        .set(WalletFlags::DESCRIPTORS | WalletFlags::DISABLE_PRIVATE_KEYS);
    let refused = wallet.generate(&master(1), OutputType::Bech32, false, 2);
    assert!(matches!(refused, Err(SpkmError::Internal(_))));
    wallet.flags.set(0);
    let refused = wallet.generate(&master(1), OutputType::Bech32, false, 2);
    assert!(matches!(refused, Err(SpkmError::Internal(_))));
    let refused = wallet.generate(&master(1), OutputType::Unknown, false, 2);
    assert!(matches!(refused, Err(SpkmError::Internal(_))));
}

/// `core:src/wallet/external_signer_scriptpubkeyman.cpp:29-52`.
#[test]
fn descriptors_of_an_external_signer() {
    let wallet = TestWallet::new();
    let make = |text: &str| {
        let (descriptor, _) = wallet.parse(text, (0, 0));
        let mut batch = wallet.batch();
        batch.txn_begin().expect("a transaction");
        let made = DescriptorScriptPubKeyMan::create_for_external_signer(
            &wallet,
            &mut batch,
            4,
            Arc::clone(descriptor.descriptor()),
            1_700_000_000,
        );
        if made.is_ok() {
            batch.txn_commit().expect("committed");
        }
        made
    };
    let text = format!("wpkh([01020304/84h/1h/0h]{}/0/*)", xpub(&master(1)));
    // Where Core asserts.
    for flags in [
        0,
        WalletFlags::DESCRIPTORS,
        WalletFlags::EXTERNAL_SIGNER,
        WalletFlags::DISABLE_PRIVATE_KEYS | WalletFlags::EXTERNAL_SIGNER,
    ] {
        wallet.flags.set(flags);
        assert!(matches!(make(&text), Err(SpkmError::Internal(_))));
    }
    assert!(wallet.records().is_empty());

    wallet.flags.set(
        WalletFlags::DESCRIPTORS
            | WalletFlags::DISABLE_PRIVATE_KEYS
            | WalletFlags::EXTERNAL_SIGNER
            | WalletFlags::BLANK,
    );
    let manager = make(&text).expect("made");
    assert_eq!(wallet.flags.get() & WalletFlags::BLANK, 0);
    assert_eq!(manager.get_script_pub_keys().len(), 4);
    let descriptor = manager.get_wallet_descriptor();
    assert_eq!(
        (descriptor.creation_time, descriptor.next()),
        (1_700_000_000, 0)
    );
    assert_eq!((descriptor.start(), descriptor.end()), (0, 4));
    assert!(!manager.have_private_keys());
    // What is in the file is what a load makes of it, but for the flag that says whose it is.
    let loaded = {
        let mut loading = wallet.flags.get();
        loading &= !WalletFlags::EXTERNAL_SIGNER;
        wallet.flags.set(loading);
        wallet.write_flags();
        wallet.load(4)
    };
    assert_eq!(loaded.keys().collect::<Vec<_>>(), [&manager.get_id()]);
    assert_eq!(wallet.count(RecordType::WalletDescriptorKey), 0);

    // A private key the signer tells is not kept. One without a range has one script, with three there are three.
    wallet
        .flags
        .set(wallet.flags.get() | WalletFlags::EXTERNAL_SIGNER);
    let secret = make(&format!("wpkh({}/1/*)", xprv(&master(2)))).expect("made");
    assert!(!secret.have_private_keys());
    assert_eq!(wallet.count(RecordType::WalletDescriptorKey), 0);
    let fixed = make(&format!("wpkh({}/1/1)", xpub(&master(3)))).expect("made");
    assert_eq!(fixed.get_script_pub_keys().len(), 1);
}

#[test]
fn updates() {
    let wallet = TestWallet::new();
    let xpub = xpub(&master(10));
    let text = format!("wpkh([01020304/7h]{xpub}/0/*)");
    let manager = wallet.import(&text, (0, 10), 5).expect("imported");
    assert_eq!(range(&manager), (0, 0, 10, 10));
    let none = FlatSigningProvider::default();
    let update = |text: &str, range, time| {
        let (mut descriptor, _) = wallet.parse(text, range);
        descriptor.creation_time = time;
        manager.update_wallet_descriptor(&wallet, &descriptor, &none)
    };
    let matching = "can only update matching descriptor";
    assert_eq!(
        update(&format!("wpkh({xpub}/1/*)"), (0, 10), 1),
        failed(matching)
    );
    let include = "new range must include current range = [0,9]";
    assert_eq!(update(&text, (0, 9), 1), failed(include));
    assert_eq!(update(&text, (1, 20), 1), failed(include));
    assert_eq!(range(&manager), (0, 0, 10, 10));
    assert!(wallet.first_key_times.take().is_empty());

    // Another mark of the hardened step.
    let other = format!("wpkh([01020304/7']{xpub}/0/*)");
    let (descriptor, _) = wallet.parse(&other, (0, 20));
    assert!(manager.has_wallet_descriptor(&descriptor));
    assert_eq!(update(&other, (0, 20), 5), Ok(()));
    assert_eq!(range(&manager), (0, 0, 20, 20));
    assert_eq!(manager.get_script_pub_keys().len(), 20);
    assert_eq!(manager.get_time_first_key(), 5);
    assert!(wallet.first_key_times.take() == [(manager.get_id(), 5)]);
    assert_eq!(written(&wallet), (0, 20));
    assert_eq!(
        manager
            .get_wallet_descriptor()
            .to_record()
            .descriptor
            .expose(),
        with_checksum(&text).as_bytes()
    );

    // A key whose record is there: everything stays as it was, in memory and in the file.
    let key = key(3);
    let key_id = key.pub_key().id();
    wallet
        .batch()
        .write_descriptor_key(manager.get_id(), &key)
        .expect("written");
    let before = wallet.records();
    let scripts = manager.get_script_pub_keys();
    let (descriptor, _) = wallet.parse(&text, (0, 30));
    let mut provider = FlatSigningProvider::default();
    provider.keys.insert(key_id, key.clone());
    let error = exception("UpdateWithSigningProvider: writing descriptor private key failed");
    assert_eq!(
        manager.update_wallet_descriptor(&wallet, &descriptor, &provider),
        error
    );
    let mut batch = wallet.batch();
    batch.txn_begin().expect("a transaction");
    assert_eq!(
        manager.update_wallet_descriptor_with_db(&wallet, &mut batch, &descriptor, &provider),
        error
    );
    batch.txn_abort().expect("aborted");
    assert!(wallet.records() == before);
    assert!(manager.get_script_pub_keys() == scripts);
    assert_eq!(range(&manager), (0, 0, 20, 20));
    assert!(!manager.has_priv_key(&key_id));
    assert!(wallet.first_key_times.take().is_empty());

    // With a key.
    let other_key = self::key(4);
    let mut provider = FlatSigningProvider::default();
    provider
        .keys
        .insert(other_key.pub_key().id(), other_key.clone());
    assert_eq!(
        manager.update_wallet_descriptor_with_db(&wallet, &mut batch, &descriptor, &provider),
        Ok(())
    );
    assert!(manager.has_priv_key(&other_key.pub_key().id()));
    assert_eq!(range(&manager), (0, 0, 30, 30));
}

#[test]
fn the_cache_of_an_old_wallet_is_upgraded() {
    let wallet = TestWallet::new();
    let master = master(11);
    let generated = wallet
        .generate(&master, OutputType::Bech32, false, 3)
        .expect("generated");
    let full = generated.get_wallet_descriptor();
    let mut old = full.clone();
    old.cache = DescriptorCache::new();
    for (&key_index, key) in full.cache.parents() {
        old.cache.cache_parent(key_index, key.clone());
    }
    let keys = KeyMap::from([(master.key.pub_key().id(), master.key.clone())]);

    let wallet = TestWallet::new();
    let load = || {
        DescriptorScriptPubKeyMan::load_from_storage(
            &wallet,
            generated.get_id(),
            old.clone(),
            3,
            keys.clone(),
            CryptedKeyMap::new(),
        )
        .expect("loaded")
    };
    let manager = load();
    // Not when it was done, not when the wallet is locked.
    wallet
        .flags
        .set(WalletFlags::DESCRIPTORS | WalletFlags::LAST_HARDENED_XPUB_CACHED);
    assert_eq!(manager.upgrade_descriptor_cache(&wallet), Ok(()));
    wallet.flags.set(WalletFlags::DESCRIPTORS);
    wallet.encrypted.set(true);
    assert_eq!(manager.upgrade_descriptor_cache(&wallet), Ok(()));
    wallet.encrypted.set(false);
    assert!(wallet.records().is_empty());
    assert!(manager.get_wallet_descriptor().cache == old.cache);

    assert_eq!(manager.upgrade_descriptor_cache(&wallet), Ok(()));
    assert!(manager.get_wallet_descriptor().cache == full.cache);
    assert_eq!(wallet.count(RecordType::WalletDescriptorLhCache), 1);
    assert_eq!(wallet.records().len(), 1);
    // A second time there is nothing to do.
    let before = wallet.records();
    assert_eq!(manager.upgrade_descriptor_cache(&wallet), Ok(()));
    assert!(wallet.records() == before);

    // In the caller's transaction, with the flag.
    let manager = load();
    let mut batch = wallet.batch();
    batch.txn_begin().expect("a transaction");
    assert_eq!(
        manager.upgrade_descriptor_cache_with_db(&wallet, &mut batch),
        Ok(())
    );
    batch.txn_commit().expect("committed");
    assert!(manager.get_wallet_descriptor().cache == full.cache);

    // Without the private key there is nothing to make it from.
    let manager = DescriptorScriptPubKeyMan::load_from_storage(
        &wallet,
        generated.get_id(),
        old.clone(),
        3,
        KeyMap::new(),
        CryptedKeyMap::new(),
    )
    .expect("loaded");
    assert_eq!(
        manager.upgrade_descriptor_cache(&wallet),
        exception("Unable to expand descriptor")
    );
    assert!(manager.get_wallet_descriptor().cache == old.cache);
}

#[test]
fn texts_and_metadata() {
    let wallet = TestWallet::new();
    let master = master(12);
    let manager = wallet
        .generate(&master, OutputType::Bech32, false, 2)
        .expect("generated");
    let private = with_checksum(&format!("wpkh({}/84h/1h/0h/0/*)", xprv(&master)));
    let (account, origin) =
        derive_ext_key(&master, &[84 | HARDENED, 1 | HARDENED, HARDENED]).expect("derives");
    let normalized = with_checksum(&format!(
        "wpkh([{}/84h/1h/0h]{}/0/*)",
        rbw_coreutil::hex_str(&origin.fingerprint),
        xpub(&account)
    ));
    let text = |private| {
        manager
            .get_descriptor_string(&wallet, private)
            .map(|text| text.expose().to_owned())
    };
    assert!(text(true).as_ref() == Some(&private));
    assert!(text(false).as_ref() == Some(&normalized));
    wallet.encrypt([&manager], &wallet_key(1));
    assert!(text(true).as_ref() == Some(&private));
    wallet.lock();
    assert!(text(true).is_none());
    assert!(text(false).as_ref() == Some(&normalized));

    let metadata = manager.get_metadata(&bip84(&master, 1)).expect("metadata");
    assert_eq!(metadata.create_time, 1_700_000_000);
    assert!(metadata.key_origin.fingerprint == origin.fingerprint);
    assert!(metadata.key_origin.path == [84 | HARDENED, 1 | HARDENED, HARDENED, 0, 1]);
    assert!(manager.get_metadata(&bip84(&master, 2)).is_none());
    // A script with several keys has no single origin.
    let multi = wallet
        .import(
            &format!(
                "wsh(multi(1,{}/0,{}/0))",
                xpub(&self::master(1)),
                xpub(&self::master(2))
            ),
            (0, 1),
            1,
        )
        .expect("imported");
    let script = multi.get_script_pub_keys().pop_first().expect("a script");
    let (_, destination) = extract_destination(&script);
    assert!(multi.get_metadata(&destination).is_none());
}

#[test]
fn signing_providers() {
    let wallet = TestWallet::new();
    let master = master(13);
    let manager = wallet
        .generate(&master, OutputType::Bech32, true, 2)
        .expect("generated");
    let path = |index| [84 | HARDENED, 1 | HARDENED, HARDENED, 1, index];
    let (derived, _) = derive_ext_key(&master, &path(1)).expect("derives");
    let (pub_key, script) = (
        derived.key.pub_key(),
        script_for_destination(&p2wpkh(&master, &path(1))),
    );
    let key_id = pub_key.id();
    // Twice: the second time from the cache.
    for _ in 0..2 {
        let solving = manager.get_solving_provider(&script).expect("a provider");
        assert!(solving.get_pub_key(&key_id) == Some(pub_key));
        assert!(solving.keys.is_empty());
        let signing = manager
            .get_signing_provider(&wallet, &script, true)
            .expect("a provider");
        assert!(signing.get_key(&key_id).as_ref() == Some(&derived.key));
        assert!(signing.keys.len() == 1);
        let signing = manager
            .get_signing_provider_for_pub_key(&wallet, &pub_key)
            .expect("a provider");
        assert!(signing.get_key(&key_id).as_ref() == Some(&derived.key));
    }
    assert!(manager.can_provide(&script, &mut SignatureData::default()));
    let none = manager.get_signing_provider(&wallet, &script, false);
    assert!(none.is_some_and(|provider| provider.keys.is_empty()));
    wallet.encrypt([&manager], &wallet_key(1));
    wallet.lock();
    let locked = manager.get_signing_provider(&wallet, &script, true);
    assert!(locked.is_some_and(|provider| provider.keys.is_empty()));
    assert!(
        manager
            .get_signing_provider_for_pub_key(&wallet, &pub_key)
            .is_none()
    );
    // What is not the manager's.
    let script = script_for_destination(&p2wpkh(&master, &path(2)));
    assert!(manager.get_solving_provider(&script).is_none());
    assert!(!manager.can_provide(&script, &mut SignatureData::default()));
    assert!(
        manager
            .get_signing_provider_for_pub_key(&wallet, &key(1).pub_key())
            .is_none()
    );
}

#[test]
fn messages() {
    let wallet = TestWallet::new();
    let manager = wallet
        .generate(&master(14), OutputType::Legacy, false, 2)
        .expect("generated");
    let address = manager
        .get_new_destination(&wallet, OutputType::Legacy)
        .expect("an address");
    let Destination::PubKeyHash(hash) = &address else {
        panic!("not P2PKH");
    };
    let signature = manager
        .sign_message(&wallet, b"a message", hash)
        .expect("signed");
    let text = encode_destination(&address, &params::REGTEST);
    assert_eq!(
        message_verify(&text, &signature, b"a message", &params::REGTEST),
        MessageVerification::Verified
    );
    assert_eq!(
        manager.sign_message(&wallet, b"a message", &[1; 20]),
        Err(SigningError::PrivateKeyNotAvailable)
    );
    wallet.encrypt([&manager], &wallet_key(1));
    assert!(manager.sign_message(&wallet, b"a message", hash) == Ok(signature));
    wallet.lock();
    assert_eq!(
        manager.sign_message(&wallet, b"a message", hash),
        Err(SigningError::PrivateKeyNotAvailable)
    );
    assert_eq!(
        SigningError::PrivateKeyNotAvailable.to_string(),
        "Private key not available"
    );
    assert_eq!(SigningError::SigningFailed.to_string(), "Sign failed");
}

/// `SignTransaction` and `FillPSBT` sign for the manager's own scripts, of every type, and for no other.
#[test]
fn signing() {
    let wallet = TestWallet::new();
    for output_type in [
        OutputType::Legacy,
        OutputType::P2shSegwit,
        OutputType::Bech32,
        OutputType::Bech32m,
    ] {
        let manager = wallet
            .generate(&master(15), output_type, false, 2)
            .expect("generated");
        let other = wallet
            .generate(&master(16), output_type, false, 2)
            .expect("generated");
        let script = manager
            .get_script_pub_keys()
            .into_iter()
            .next()
            .expect("a script");
        let funding = Transaction {
            inputs: vec![TxIn::default()],
            outputs: vec![TxOut {
                value: 1000,
                script_pub_key: script,
            }],
            ..Transaction::default()
        };
        let coin = funding.outputs.first().expect("an output").clone();
        let prevout = OutPoint {
            txid: funding.txid(),
            index: 0,
        };
        let unsigned = Transaction {
            inputs: vec![TxIn {
                prevout,
                ..TxIn::default()
            }],
            outputs: vec![coin.clone()],
            ..Transaction::default()
        };
        let coins = BTreeMap::from([(prevout, coin.clone())]);

        // What a PSBT without a hash type is signed with.
        let hash_type = i32::from(output_type != OutputType::Bech32m);
        // Another manager leaves an error, which the right one takes away.
        let mut transaction = unsigned.clone();
        let mut errors = BTreeMap::new();
        assert!(!other.sign_transaction(&wallet, &mut transaction, &coins, hash_type, &mut errors));
        assert_eq!(errors.len(), 1);
        assert!(transaction == unsigned);
        assert!(manager.sign_transaction(
            &wallet,
            &mut transaction,
            &coins,
            hash_type,
            &mut errors
        ));
        assert!(errors.is_empty());

        let data_of = |psbt: &PartiallySignedTransaction| precompute_psbt_data(psbt).expect("data");
        let fill = |manager: &DescriptorScriptPubKeyMan,
                    psbt: &mut PartiallySignedTransaction,
                    options| {
            let data = data_of(psbt);
            manager.fill_psbt(&wallet, psbt, &data, &options)
        };
        let mut psbt = PartiallySignedTransaction::new(&unsigned, PsbtVersion::V2);
        // No output to spend is known.
        assert_eq!(fill(&manager, &mut psbt, PsbtFillOptions::default()), Ok(0));
        psbt.inputs.first_mut().expect("an input").non_witness_utxo =
            Some(Arc::new(Transaction::default()));
        assert_eq!(
            fill(&manager, &mut psbt, PsbtFillOptions::default()),
            Err(PsbtError::MissingInputs)
        );
        psbt.inputs.first_mut().expect("an input").non_witness_utxo =
            Some(Arc::new(funding.clone()));
        assert_eq!(fill(&other, &mut psbt, PsbtFillOptions::default()), Ok(0));
        // Without signing: where the keys come from.
        let update = PsbtFillOptions {
            sign: false,
            ..PsbtFillOptions::default()
        };
        assert_eq!(fill(&manager, &mut psbt, update), Ok(1));
        let input = psbt.inputs.first().expect("an input");
        assert!(!input.is_signed() && input.partial_sigs.is_empty());
        let origins = input.hd_keypaths.len() + input.tap_bip32_paths.len();
        assert_eq!(origins, 1);
        let output = psbt.outputs.first().expect("an output");
        assert_eq!(output.hd_keypaths.len() + output.tap_bip32_paths.len(), 1);
        assert_eq!(fill(&manager, &mut psbt, PsbtFillOptions::default()), Ok(1));
        let input = psbt.inputs.first().expect("an input");
        assert!(input.is_signed());
        // It is the same signature, and what is signed is not signed again.
        let signed = transaction.inputs.first().expect("an input");
        assert!(input.final_script_sig == signed.script_sig);
        assert!(input.final_script_witness == signed.witness);
        assert_eq!(fill(&manager, &mut psbt, PsbtFillOptions::default()), Ok(0));
    }
}

/// A wallet in a file: made, encrypted, closed, opened by the load, unlocked and used.
#[test]
fn a_wallet_file() {
    const KEYPOOL: i64 = 4;
    let dir = TempDir::new("file");
    let master = master(16);
    let mut addresses = BTreeMap::new();
    let mut scripts = BTreeMap::new();

    let wallet = TestWallet::in_dir(dir.path());
    wallet.flags.set(
        WalletFlags::DESCRIPTORS | WalletFlags::LAST_HARDENED_XPUB_CACHED | WalletFlags::BLANK,
    );
    wallet.write_flags();
    let mut managers = Vec::new();
    for output_type in [
        OutputType::Legacy,
        OutputType::P2shSegwit,
        OutputType::Bech32,
        OutputType::Bech32m,
    ] {
        for internal in [false, true] {
            let manager = wallet
                .generate(&master, output_type, internal, KEYPOOL)
                .expect("generated");
            let mut own = Vec::new();
            for _ in 0..2 {
                let address = manager.get_new_destination(&wallet, output_type);
                own.push(address.expect("an address"));
            }
            addresses.insert(manager.get_id(), (output_type, own));
            scripts.insert(manager.get_id(), manager.get_script_pub_keys());
            managers.push(manager);
        }
    }
    let watch = wallet
        .import(
            &format!("wpkh({}/0/*)", xpub(&self::master(17))),
            (0, 3),
            KEYPOOL,
        )
        .expect("imported");
    scripts.insert(watch.get_id(), watch.get_script_pub_keys());
    let hardened = wallet
        .import(
            &format!("pkh({}/1h/*h)", xprv(&self::master(18))),
            (0, 3),
            KEYPOOL,
        )
        .expect("imported");
    scripts.insert(hardened.get_id(), hardened.get_script_pub_keys());
    managers.extend([watch, hardened]);

    // Plain keys first.
    let loaded = wallet.load(KEYPOOL);
    assert_eq!(loaded.len(), 10);
    for (id, manager) in &loaded {
        assert!(Some(&manager.get_script_pub_keys()) == scripts.get(id));
        assert!(!manager.have_crypted_keys());
    }
    drop(loaded);

    // As `EncryptWallet` (`core:src/wallet/wallet.cpp:850-923`).
    let wallet_key = wallet_key(3);
    let mut record = MasterKey {
        crypted_key: SecretBytes::new(Vec::new()),
        salt: vec![1, 2, 3, 4, 5, 6, 7, 8],
        derivation_method: 0,
        derive_iterations: DEFAULT_DERIVE_ITERATIONS,
        other_derivation_parameters: Vec::new(),
    };
    let mut clock = || std::time::Duration::ZERO;
    assert!(encrypt_master_key(
        b"a passphrase",
        &wallet_key,
        &mut record,
        &mut clock
    ));
    wallet
        .batch()
        .write_master_key(1, &record)
        .expect("written");
    wallet.encrypt(&managers, &wallet_key);
    wallet.lock();
    assert_eq!(wallet.count(RecordType::WalletDescriptorKey), 0);
    assert_eq!(wallet.count(RecordType::WalletDescriptorCryptedKey), 9);
    wallet.close_and_reopen();
    drop(managers);
    wallet.close();

    // No plain key is in the file, as text or as bytes.
    let file = std::fs::read(dir.path().join("wallet").join("wallet.dat")).expect("the file");
    for secret in [&master.key, &self::master(18).key] {
        assert!(!file.windows(32).any(|part| part == secret.expose_secret()));
    }

    for round in 0..2_usize {
        let wallet = TestWallet::in_dir(dir.path());
        wallet.encrypted.set(true);
        let managers = wallet.load(KEYPOOL);
        assert_eq!(managers.len(), 10);
        let right = decrypt_master_key(b"a passphrase", &record).expect("decrypts");
        assert!(right == wallet_key);
        for (id, manager) in &managers {
            assert!(Some(&manager.get_script_pub_keys()) == scripts.get(id));
            assert_eq!(manager.check_decryption_key(&wallet, &right), Ok(true));
            let Some((output_type, own)) = addresses.get_mut(id) else {
                continue;
            };
            assert_eq!(
                manager.check_decryption_key(&wallet, &self::wallet_key(4)),
                Ok(false)
            );
            let (_, next, end, _) = range(manager);
            assert_eq!(usize::try_from(next), Ok(own.len()));
            assert_eq!(end, next + 3);
            // Locked: what is not hardened below the cached key goes on.
            let address = manager
                .get_new_destination(&wallet, *output_type)
                .expect("an address");
            assert!(!own.contains(&address));
            own.push(address);
        }
        wallet.unlock(&right);
        for (id, manager) in &managers {
            let key_id = master.key.pub_key().id();
            if addresses.contains_key(id) {
                assert!(manager.get_key(&wallet, &key_id).as_ref() == Some(&master.key));
            }
            // Each script is signed for with the private key at its index.
            for script in manager.get_script_pub_keys() {
                let provider = manager
                    .get_signing_provider(&wallet, &script, true)
                    .expect("a provider");
                assert_eq!(provider.keys.is_empty(), !manager.have_private_keys());
            }
            if round == 1 {
                assert_eq!(manager.top_up(&wallet, 10), Ok(true));
            }
            scripts.insert(*id, manager.get_script_pub_keys());
        }
        drop(managers);
        wallet.close();
    }

    // What was given out is what the paths say.
    let (_, bech32) = addresses
        .values()
        .find(|(output_type, own)| {
            *output_type == OutputType::Bech32 && own.first() == Some(&bip84(&master, 0))
        })
        .expect("the external addresses");
    assert!(*bech32 == [0, 1, 2, 3].map(|index| bip84(&master, index)));
}

#[test]
fn nothing_is_shown() {
    let wallet = TestWallet::new();
    let manager = wallet
        .generate(&master(19), OutputType::Bech32, false, 2)
        .expect("generated");
    let address = manager
        .get_new_destination(&wallet, OutputType::Bech32)
        .expect("an address");
    assert_eq!(
        format!("{manager:?}"),
        "DescriptorScriptPubKeyMan(<redacted>)"
    );
    assert_eq!(
        format!("{:?}", manager.get_wallet_descriptor()),
        "WalletDescriptor(<redacted>)"
    );
    assert_eq!(
        format!("{:?}", manager.get_metadata(&address).expect("metadata")),
        "KeyMetadata(<redacted>)"
    );
    let marked = manager
        .mark_unused_addresses(&wallet, &script_for_destination(&bip84(&master(19), 1)))
        .expect("marked");
    assert_eq!(format!("{marked:?}"), "[WalletDestination(<redacted>)]");
    assert_eq!(
        format!("{:?}", LoadCheck::new(&params::REGTEST, 1)),
        "LoadCheck(<redacted>)"
    );
    // No line has anything in it but the wallet's name and an index.
    let address = encode_destination(&address, &params::REGTEST);
    for (_, line) in wallet.lines() {
        assert!(!line.contains(&address) && !line.contains("pub") && !line.contains("prv"));
    }
    // The base class.
    struct Other;
    impl ScriptPubKeyMan for Other {
        fn get_id(&self) -> DescriptorId {
            DescriptorId([0; 32])
        }
    }
    let refused = Other.get_new_destination(&wallet, OutputType::Bech32);
    assert!(refused == failed("Not supported"));
    let refused = Other.get_reserved_destination(&wallet, OutputType::Bech32, false);
    assert!(refused == failed("Not supported"));
    assert!(!Other.encrypt(&wallet_key(1), &mut wallet.batch()));
    assert_eq!(Other.top_up(&wallet, 0), Ok(false));
}
