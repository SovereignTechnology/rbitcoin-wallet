//! The loading of a legacy wallet's records, and what its manager says is its own. Keys are throwaway ones made here.

use std::sync::{Arc, Mutex};

use rbw_bdb::Records;
use rbw_keys::destination::{Destination, script_for_destination};
use rbw_keys::hash::hash256;
use rbw_keys::key::Key;
use rbw_keys::params;
use rbw_keys::pubkey::PubKey;
use rbw_keys::script::Script;
use rbw_keys::serialize::write_compact_size;
use rbw_keys::solver::script_for_raw_pub_key;
use rbw_walletdb::error::DbErrors;
use rbw_walletdb::log::Log;

use crate::legacy::{self, LegacyData, Loaded, VERSION_HD_CHAIN_SPLIT};

fn key(byte: u8, compressed: bool) -> Key {
    Key::from_slice(&[byte; 32], compressed).unwrap()
}

/// The bytes after their `CompactSize` length: an uncompressed key's DER is longer than one byte can say.
fn compact(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write_compact_size(&mut out, u64::try_from(bytes.len()).unwrap());
    out.extend_from_slice(bytes);
    out
}

fn record_key(name: &str, rest: &[u8]) -> Vec<u8> {
    let mut out = compact(name.as_bytes());
    out.extend_from_slice(rest);
    out
}

/// A `key` record, with the hash of the pair or without it.
fn key_record(private: &Key, pub_key: &PubKey, with_hash: bool) -> (Vec<u8>, Vec<u8>) {
    let der = private.to_der();
    let mut value = compact(der.expose());
    if with_hash {
        let mut both = pub_key.as_bytes().to_vec();
        both.extend_from_slice(der.expose());
        value.extend_from_slice(&hash256(&both));
    }
    (record_key("key", &compact(pub_key.as_bytes())), value)
}

fn ckey_record(pub_key: &PubKey, secret: &[u8], checksum: Option<[u8; 32]>) -> (Vec<u8>, Vec<u8>) {
    let mut value = compact(secret);
    if let Some(checksum) = checksum {
        value.extend_from_slice(&checksum);
    }
    (record_key("ckey", &compact(pub_key.as_bytes())), value)
}

/// A `keymeta` record of version 10 with a path string.
fn keymeta_record(pub_key: &PubKey, path: &str, seed: [u8; 20]) -> (Vec<u8>, Vec<u8>) {
    let mut value = 10i32.to_le_bytes().to_vec();
    value.extend_from_slice(&1_600_000_000i64.to_le_bytes());
    value.extend_from_slice(&compact(path.as_bytes()));
    value.extend_from_slice(&seed);
    (record_key("keymeta", &compact(pub_key.as_bytes())), value)
}

fn hdchain_record(
    version: i32,
    external: u32,
    seed: [u8; 20],
    internal: u32,
) -> (Vec<u8>, Vec<u8>) {
    let mut value = version.to_le_bytes().to_vec();
    value.extend_from_slice(&external.to_le_bytes());
    value.extend_from_slice(&seed);
    value.extend_from_slice(&internal.to_le_bytes());
    (record_key("hdchain", &[]), value)
}

struct Lines(Arc<Mutex<Vec<String>>>);

impl Lines {
    fn new() -> (Self, Log) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        let log = Log::new(move |line| sink.lock().unwrap().push(line.text));
        (Self(lines), log)
    }

    fn all(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

fn load(
    pairs: Vec<(Vec<u8>, Vec<u8>)>,
    encrypted: bool,
) -> (Result<Loaded, DbErrors>, Vec<String>) {
    let (lines, log) = Lines::new();
    let loaded = legacy::load(
        &Records::from_pairs(pairs),
        encrypted,
        &params::REGTEST,
        &log,
    );
    (loaded, lines.all())
}

fn loaded(pairs: Vec<(Vec<u8>, Vec<u8>)>) -> LegacyData {
    let (loaded, _) = load(pairs, false);
    let loaded = loaded.unwrap();
    assert_eq!(loaded.result, DbErrors::LoadOk);
    loaded.data
}

fn p2pkh(pub_key: &PubKey) -> Script {
    script_for_destination(&Destination::pub_key_hash(pub_key))
}

fn p2wpkh(pub_key: &PubKey) -> Script {
    script_for_destination(&Destination::witness_v0_key_hash(pub_key))
}

fn p2sh(script: &Script) -> Script {
    script_for_destination(&Destination::script_hash(script))
}

#[test]
fn a_compressed_key_owns_its_four_scripts() {
    let private = key(0x11, true);
    let pub_key = private.pub_key();
    let data = loaded(vec![key_record(&private, &pub_key, true)]);
    let wpkh = p2wpkh(&pub_key);
    for script in [
        script_for_raw_pub_key(&pub_key),
        p2pkh(&pub_key),
        wpkh.clone(),
        p2sh(&wpkh),
    ] {
        assert!(data.is_mine(&script));
    }
    assert_eq!(data.script_pub_keys().len(), 4);
    assert!(data.not_mine_script_pub_keys().is_empty());
    assert!(data.get_key(&pub_key.id()).is_some());
}

#[test]
fn an_uncompressed_key_has_no_segwit_scripts() {
    let private = key(0x12, false);
    let pub_key = private.pub_key();
    let data = loaded(vec![key_record(&private, &pub_key, false)]);
    assert!(data.is_mine(&p2pkh(&pub_key)));
    assert!(data.is_mine(&script_for_raw_pub_key(&pub_key)));
    assert!(!data.is_mine(&p2wpkh(&pub_key)));
    assert_eq!(data.script_pub_keys().len(), 2);
}

#[test]
fn key_records_are_checked_as_core_checks_them() {
    let private = key(0x13, true);
    let pub_key = private.pub_key();
    let other = key(0x14, true);
    // A wrong hash.
    let (k, mut v) = key_record(&private, &pub_key, true);
    let last = v.len() - 1;
    v[last] ^= 1;
    let (result, lines) = load(vec![(k, v)], false);
    assert_eq!(result.unwrap().result, DbErrors::Corrupt);
    assert!(lines.contains(&"Error reading wallet database: CPubKey/CPrivKey corrupt".to_owned()));
    // Another key's private key, without a hash: Core's check fails.
    let (k, _) = key_record(&private, &pub_key, false);
    let (_, v) = key_record(&other, &other.pub_key(), false);
    let (result, lines) = load(vec![(k.clone(), v)], false);
    assert_eq!(result.unwrap().result, DbErrors::Corrupt);
    assert!(lines.contains(&"Error reading wallet database: CPrivKey corrupt".to_owned()));
    // With a hash that is right for the wrong pair: ours.
    let der = other.to_der();
    let mut both = pub_key.as_bytes().to_vec();
    both.extend_from_slice(der.expose());
    let mut v = compact(der.expose());
    v.extend_from_slice(&hash256(&both));
    let (result, lines) = load(vec![(k, v)], false);
    assert_eq!(result.unwrap().result, DbErrors::Corrupt);
    assert!(
        lines
            .iter()
            .any(|line| line.contains("does not belong to its public key"))
    );
    // A public key that is not one.
    let (_, v) = key_record(&private, &pub_key, true);
    let (result, lines) = load(vec![(record_key("key", &compact(&[2; 10])), v)], false);
    assert_eq!(result.unwrap().result, DbErrors::Corrupt);
    assert!(lines.contains(&"Error reading wallet database: CPubKey corrupt".to_owned()));
}

#[test]
fn crypted_keys_are_checked_and_never_mixed_with_plain_ones() {
    let private = key(0x15, true);
    let pub_key = private.pub_key();
    let secret = [7u8; 48];
    let (result, _) = load(
        vec![ckey_record(&pub_key, &secret, Some(hash256(&secret)))],
        true,
    );
    let data = result.unwrap();
    assert_eq!(data.result, DbErrors::LoadOk);
    assert!(data.data.have_key(&pub_key.id()));
    // Locked: the key is not there to be had.
    assert!(data.data.get_key(&pub_key.id()).is_none());
    let (result, lines) = load(vec![ckey_record(&pub_key, &secret, Some([1; 32]))], true);
    assert_eq!(result.unwrap().result, DbErrors::Corrupt);
    assert!(lines.contains(&"Error reading wallet database: Encrypted key corrupt".to_owned()));
    let other = key(0x16, true);
    let (result, lines) = load(
        vec![
            key_record(&other, &other.pub_key(), true),
            ckey_record(&pub_key, &secret, None),
        ],
        true,
    );
    assert_eq!(result.unwrap().result, DbErrors::Corrupt);
    assert!(
        lines
            .iter()
            .any(|line| line.contains("unencrypted and encrypted keys"))
    );
}

#[test]
fn key_metadata_makes_the_inactive_hd_chains() {
    let seed = [9u8; 20];
    let active_seed = [8u8; 20];
    let a = key(0x21, true).pub_key();
    let b = key(0x22, true).pub_key();
    let c = key(0x23, true).pub_key();
    let data = loaded(vec![
        hdchain_record(2, 4, active_seed, 1),
        keymeta_record(&a, "m/0'/0'/5'", seed),
        keymeta_record(&b, "m/0'/1'/2'", seed),
        keymeta_record(&c, "m/0'/0'/1'", active_seed),
    ]);
    assert_eq!(data.hd_chain().seed_id, active_seed);
    assert_eq!(data.hd_chain().external_counter, 4);
    let inactive = data.inactive_hd_chains();
    assert_eq!(inactive.len(), 1);
    let chain = &inactive[&seed];
    assert_eq!(chain.version, VERSION_HD_CHAIN_SPLIT);
    assert_eq!((chain.external_counter, chain.internal_counter), (6, 3));

    let (result, lines) = load(vec![keymeta_record(&a, "m/1'/0'/0'", seed)], false);
    assert_eq!(result.unwrap().result, DbErrors::NonCriticalError);
    assert!(
        lines.contains(
            &"Unexpected path index of 0x80000001 (expected 0x80000000) for the element at index 0"
                .to_owned()
        )
    );
    let (result, lines) = load(vec![keymeta_record(&a, "m/0'/0'", seed)], false);
    assert_eq!(result.unwrap().result, DbErrors::NonCriticalError);
    assert!(
        lines.contains(
            &"Error reading wallet database: keymeta found with unexpected path".to_owned()
        )
    );
    let (result, lines) = load(vec![keymeta_record(&a, "m/0'/0'/1", seed)], false);
    assert_eq!(result.unwrap().result, DbErrors::NonCriticalError);
    assert!(lines.contains(
        &"Unexpected path index of 0x00000001 (expected to be greater than or equal to 0x80000000)".to_owned()
    ));
    let (result, lines) = load(vec![keymeta_record(&a, "x/y", seed)], false);
    assert_eq!(result.unwrap().result, DbErrors::NonCriticalError);
    assert!(
        lines
            .contains(&"Error reading wallet database: keymeta with invalid HD keypath".to_owned())
    );
}

#[test]
fn watched_scripts_and_old_records() {
    let watched = key(0x31, true).pub_key();
    let p2pk = script_for_raw_pub_key(&watched);
    let data = loaded(vec![
        (record_key("watchs", &compact(p2pk.as_bytes())), vec![b'1']),
        (
            record_key("watchs", &compact(p2pkh(&watched).as_bytes())),
            vec![b'0'],
        ),
    ]);
    assert!(data.is_mine(&p2pk));
    // A watched P2PK makes its key known, and with it the P2WPKH script, which is not watched.
    assert!(data.get_pub_key(&watched.id()).is_some());
    assert!(!data.is_mine(&p2pkh(&watched)));
    assert_eq!(data.not_mine_script_pub_keys().len(), 0);
    assert!(data.get_key(&watched.id()).is_none());

    let (result, lines) = load(vec![(record_key("wkey", &[1]), vec![0])], false);
    assert_eq!(result.unwrap().result, DbErrors::LoadFail);
    assert!(
        lines
            .contains(&"Found unsupported 'wkey' record, try loading with version 0.18".to_owned())
    );
    let (result, lines) = load(
        vec![(record_key("defaultkey", &[]), compact(&[5; 33]))],
        false,
    );
    assert_eq!(result.unwrap().result, DbErrors::Corrupt);
    assert!(lines.contains(&"Error reading wallet database: Default Key corrupt".to_owned()));
    // An exception that no record function catches ends the load.
    let (result, lines) = load(
        vec![(record_key("cscript", &[1; 20]), vec![0x30, 1])],
        false,
    );
    assert_eq!(result.map(|_| ()).unwrap_err(), DbErrors::Corrupt);
    assert_eq!(
        lines,
        vec!["DataStream::read(): end of data: iostream error".to_owned()]
    );
}

#[test]
fn the_summary_line_counts_the_keys() {
    let private = key(0x41, true);
    let pub_key = private.pub_key();
    let (result, lines) = load(
        vec![
            key_record(&private, &pub_key, true),
            keymeta_record(&pub_key, "", [0; 20]),
        ],
        false,
    );
    assert_eq!(result.unwrap().result, DbErrors::LoadOk);
    assert_eq!(
        lines,
        vec!["Legacy Wallet Keys: 1 plaintext, 0 encrypted, 1 w/ metadata, 1 total.".to_owned()]
    );
}

#[test]
fn a_single_key_becomes_a_combo_descriptor() {
    let private = key(0x51, true);
    let pub_key = private.pub_key();
    let data = loaded(vec![key_record(&private, &pub_key, true)]);
    let plan = data.migrate_to_descriptor(false, &params::REGTEST).unwrap();
    assert_eq!(plan.descriptors.len(), 1);
    let planned = &plan.descriptors[0];
    let text = planned.descriptor.to_string();
    let hex: String = pub_key
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(text.expose().starts_with(&format!("combo({hex})#")));
    assert!(planned.keys.keys.contains_key(&pub_key.id()));
    assert!(plan.watch_descriptors.is_empty());
    assert!(plan.master_key.is_none());
    // With metadata, the key is its own origin.
    let (k, v) = keymeta_record(&pub_key, "", [0; 20]);
    let data = loaded(vec![key_record(&private, &pub_key, true), (k, v)]);
    let plan = data.migrate_to_descriptor(false, &params::REGTEST).unwrap();
    let fingerprint: String = pub_key
        .id()
        .fingerprint()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(
        plan.descriptors[0]
            .descriptor
            .to_string()
            .expose()
            .starts_with(&format!("combo([{fingerprint}]{hex})#"))
    );
    assert_eq!(plan.descriptors[0].creation_time, 1_600_000_000);
}

#[test]
fn a_watched_script_goes_to_the_watchonly_wallet_unless_keys_are_disabled() {
    let other = key(0x52, true).pub_key();
    let watched = p2pkh(&other);
    let data = loaded(vec![(
        record_key("watchs", &compact(watched.as_bytes())),
        vec![b'1'],
    )]);
    let plan = data.migrate_to_descriptor(false, &params::REGTEST).unwrap();
    assert!(plan.descriptors.is_empty());
    assert_eq!(plan.watch_descriptors.len(), 1);
    let plan = data.migrate_to_descriptor(true, &params::REGTEST).unwrap();
    assert_eq!(plan.descriptors.len(), 1);
    assert!(plan.watch_descriptors.is_empty());
}

#[test]
fn a_locked_wallet_gives_no_plan() {
    let pub_key = key(0x53, true).pub_key();
    let secret = [7u8; 48];
    let (result, _) = load(
        vec![ckey_record(&pub_key, &secret, Some(hash256(&secret)))],
        true,
    );
    let data = result.unwrap().data;
    assert_eq!(
        data.migrate_to_descriptor(false, &params::REGTEST)
            .map(|_| ())
            .unwrap_err(),
        legacy::MigrateError::Locked
    );
}
