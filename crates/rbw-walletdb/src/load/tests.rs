use std::cell::RefCell;

use super::*;
use crate::records::Record;
use crate::sqlite::Database;
use crate::testing::{
    Check, Lines, Random, descriptor, key, load_options, master_key, records, secret, settings,
    transaction, wallet_tx, xpub,
};
use crate::wallet_tx::WalletTx;

const ID: DescriptorId = DescriptorId([0x1d; 32]);

struct Wallet {
    db: Database,
    lines: Lines,
}

impl Wallet {
    /// With flags and nothing else.
    fn empty(flags: u64) -> Self {
        let lines = Lines::default();
        let db = Database::in_memory(settings(&lines)).expect("open");
        let wallet = Self { db, lines };
        let flags = WalletFlags::new(flags).expect("known");
        wallet.batch().write_wallet_flags(flags).expect("write");
        wallet
    }

    fn new() -> Self {
        Self::empty(WalletFlags::DESCRIPTORS)
    }

    /// With one ranged descriptor too.
    fn with_descriptor(flags: u64) -> Self {
        let wallet = Self::empty(WalletFlags::DESCRIPTORS | flags);
        wallet.put(&Record::WalletDescriptor {
            id: ID,
            value: descriptor("wpkh(*)"),
        });
        wallet
    }

    fn batch(&self) -> WalletBatch<'_> {
        WalletBatch::new(&self.db).expect("batch")
    }

    fn put(&self, record: &Record) {
        self.batch().put(record).expect("write");
    }

    fn raw(&self, key: &[u8], value: &[u8]) {
        self.batch().raw().write(key, value, true).expect("write");
    }

    fn load_with(&self, options: &LoadOptions) -> Result<LoadedWallet, DbErrors> {
        load_wallet(&self.batch(), options, &Check, &self.lines.log())
    }

    fn load(&self) -> Result<LoadedWallet, DbErrors> {
        self.load_with(&load_options())
    }

    /// The load fails with this result, and a line of the log has this text.
    #[track_caller]
    fn refused(&self, result: DbErrors, text: &str) {
        self.lines.take();
        assert_eq!(self.load().map(|_| ()), Err(result));
        let lines = self.lines.take();
        assert!(lines.iter().any(|l| l.contains(text)), "{lines:?}");
    }

    #[track_caller]
    fn corrupt(&self, text: &str) {
        self.refused(DbErrors::Corrupt, text);
    }
}

fn changed(record: &Record, change: impl FnOnce(&mut Vec<u8>, &mut Vec<u8>)) -> (Vec<u8>, Vec<u8>) {
    let mut key = record.key();
    let mut value = record.value().expect("encodes").expose().to_vec();
    change(&mut key, &mut value);
    (key, value)
}

fn plain_key(n: u8) -> Record {
    let pub_key = key(n).pub_key();
    Record::DescriptorKey {
        id: ID,
        pub_key,
        value: DescriptorKey::new(&pub_key, &key(n)),
    }
}

fn crypted_key(n: u8) -> Record {
    Record::DescriptorCryptedKey {
        id: ID,
        pub_key: key(n).pub_key(),
        secret: secret(&[1; 48]),
    }
}

fn mkey(id: u32) -> Record {
    Record::MasterKey {
        id,
        value: master_key(),
    }
}

/// `walletload_tests.cpp`, `wallet_load_descriptors`.
#[test]
fn core_wallet_load_descriptors() {
    let wallet = Wallet::new();
    wallet.put(&Record::WalletDescriptor {
        id: DescriptorId([0; 32]),
        value: descriptor("bad"),
    });
    // OutputType::UNKNOWN, which is 4, and no descriptor of that identifier.
    wallet.raw(b"\x11activeexternalspk\x04", &[0; 32]);
    wallet.refused(DbErrors::UnknownDescriptor, "Unrecognized descriptor");

    let wallet = Wallet::new();
    wallet.put(&Record::WalletDescriptor {
        id: DescriptorId(BlockHash::ONE.0),
        value: descriptor("wpkh(*)"),
    });
    assert!(wallet.load().is_ok());
}

/// At most ten positions, and which descriptors were loaded.
#[derive(Default)]
struct Ten(RefCell<Vec<u8>>);

impl DescriptorCheck for Ten {
    fn parse(&self, descriptor: &[u8]) -> Result<bool, DescriptorError> {
        Check.parse(descriptor)
    }

    fn load(&self, id: &DescriptorId, descriptor: &LoadedDescriptor) -> Result<(), String> {
        self.0.borrow_mut().push(id.0[0]);
        Check.load(id, descriptor)
    }

    fn most_positions(&self) -> Option<u64> {
        Some(10)
    }
}

/// WF-184: the positions of all descriptors are counted before the first one is loaded.
#[test]
fn the_positions_have_a_limit() {
    let load = |descriptors: &[(&str, i32, i32)]| {
        let wallet = Wallet::new();
        for (id, (text, next_index, range_end)) in (0..).zip(descriptors) {
            wallet.put(&Record::WalletDescriptor {
                id: DescriptorId([id; 32]),
                value: WalletDescriptor {
                    next_index: *next_index,
                    range_start: 0,
                    range_end: *range_end,
                    ..descriptor(text)
                },
            });
        }
        wallet.lines.take();
        let check = Ten::default();
        let loaded = load_wallet(
            &wallet.batch(),
            &load_options(),
            &check,
            &wallet.lines.log(),
        );
        let lines = wallet.lines.take();
        let is_named = lines
            .iter()
            .any(|line| line.contains("have more than 10 addresses"));
        (loaded.map(|_| ()).err(), is_named, check.0.into_inner())
    };
    let (one, many) = ("wpkh(k)", "wpkh(*)");
    let refused = (Some(DbErrors::Corrupt), true, vec![]);
    assert_eq!(load(&[(many, 0, 10)]), (None, false, vec![0]));
    assert_eq!(load(&[(many, 10, 0)]), (None, false, vec![0]));
    assert_eq!(load(&[(many, 0, 11)]), refused);
    assert_eq!(load(&[(many, 11, 0)]), refused);
    // Each one is few enough.
    assert_eq!(load(&[(one, 0, 1), (many, 0, 10)]), refused);
    let nearly = load(&[(one, 0, 1), (many, 0, 4), (many, 5, 2)]);
    assert_eq!(nearly, (None, false, vec![0, 1, 2]));
    // One without a range has one position (WF-055), and one below zero does not make room for others.
    assert_eq!(load(&[(one, 0, i32::MAX)]), (None, false, vec![0]));
    assert_eq!(load(&[(many, -9, -9), (many, 0, 11)]), refused);
    // As many as there can be do not overflow.
    assert_eq!(load(&[(many, i32::MAX, 0); 3]), refused);
    // What is no descriptor counts nothing, and is refused as ever.
    let bad = load(&[("bad", 0, i32::MAX), (many, 0, 10)]);
    assert_eq!(bad, (Some(DbErrors::UnknownDescriptor), false, vec![1]));
}

/// `walletdb_tests.cpp`, `walletdb_readkeyvalue`: reading a hash from nothing is the stream error.
#[test]
fn core_readkeyvalue() {
    let error = whole(b"", |r| r.array::<32>()).expect_err("empty");
    assert_eq!(
        error.to_string(),
        "DataStream::read(): end of data: iostream error"
    );
}

/// Everything in its place, and the log lines of a load.
#[test]
fn a_whole_wallet() {
    let wallet = Wallet::with_descriptor(WalletFlags::AVOID_REUSE);
    let mut random = Random::new(1);
    let id = DescriptorId([2; 32]);
    wallet.put(&Record::WalletDescriptor {
        id,
        value: descriptor("single"),
    });
    wallet.put(&plain_key(1));
    wallet.put(&plain_key(2));
    for (key_index, derivation_index) in [(0, None), (1, None), (1, Some(7)), (1, Some(8))] {
        wallet.put(&Record::DescriptorCache {
            id: ID,
            key_index,
            derivation_index,
            xpub: crate::records::ExtKeyValue(xpub(1)),
        });
    }
    wallet.put(&Record::DescriptorLastHardened {
        id: ID,
        key_index: 1,
        xpub: crate::records::ExtKeyValue(xpub(2)),
    });
    for (internal, output_type, id) in [
        (false, OutputType::Bech32, ID),
        (true, OutputType::Bech32, id),
        (false, OutputType::Legacy, id),
    ] {
        wallet.put(&Record::ActiveSpk {
            internal,
            output_type,
            id,
        });
    }
    let mut batch = wallet.batch();
    batch.write_name("a", b"label").expect("write");
    batch.write_purpose("a", Purpose::Receive).expect("write");
    wallet.raw(b"\x07purpose\x01b", b"\x05other");
    batch
        .write_address_previously_spent("a", true)
        .expect("write");
    batch
        .write_address_receive_request("a", "5", b"request")
        .expect("write");
    wallet.raw(b"\x08destdata\x01a\x05other", b"\x01x");
    let mut tx = wallet_tx(&mut random);
    let mut variant = tx.tx().clone();
    variant.inputs[0].witness = vec![vec![1; 10]];
    tx.add_variant(variant).expect("a variant");
    batch.write_full_tx(&tx).expect("write");
    let lone = wallet_tx(&mut random);
    batch.write_tx_metadata(&lone).expect("write");
    let point = OutPoint {
        txid: tx.txid(),
        index: 4,
    };
    batch.write_locked_utxo(point).expect("write");
    batch.write_order_pos_next(77).expect("write");
    let locator = Locator(vec![BlockHash([5; 32])]);
    batch.write_best_block(&locator).expect("write");
    batch.write_version(310_000).expect("write");
    // What Core does not read is not looked at.
    for record_type in [
        RecordType::AcEntry,
        RecordType::MinVersion,
        RecordType::Settings,
    ] {
        wallet.raw(&record_type.prefix(), b"x");
    }
    wallet.raw(b"\x06keyfoo", b"x");
    wallet.raw(b"no type", b"x");

    let loaded = wallet.load().expect("loads");
    assert_eq!(loaded.result, DbErrors::LoadOk);
    assert_eq!(loaded.last_client, Some(310_000));
    assert!(loaded.flags.has(WalletFlags::AVOID_REUSE));
    assert_eq!(loaded.descriptors.len(), 2);
    let ranged = &loaded.descriptors[&ID];
    assert_eq!(ranged.value, descriptor("wpkh(*)"));
    assert_eq!(
        ranged.keys,
        BTreeMap::from([(key(1).pub_key(), key(1)), (key(2).pub_key(), key(2))])
    );
    assert_eq!(
        ranged.cache.parents,
        BTreeMap::from([(0, xpub(1)), (1, xpub(1))])
    );
    assert_eq!(
        ranged.cache.derived,
        BTreeMap::from([(1, BTreeMap::from([(7, xpub(1)), (8, xpub(1))]))])
    );
    assert_eq!(ranged.cache.last_hardened, BTreeMap::from([(1, xpub(2))]));
    let single = &loaded.descriptors[&id].value;
    assert_eq!((single.range_start, single.range_end), (0, 1), "WF-055");
    assert_eq!(
        loaded.active,
        BTreeMap::from([
            ((OutputType::Bech32, false), ID),
            ((OutputType::Bech32, true), id),
            ((OutputType::Legacy, false), id),
        ])
    );
    assert_eq!(
        loaded.address_book,
        AddressBook {
            names: vec![(secret(b"a"), secret(b"label"))],
            purposes: vec![(secret(b"a"), Some(Purpose::Receive)), (secret(b"b"), None)],
            dest_data: vec![
                (
                    secret(b"a"),
                    DestData::ReceiveRequest {
                        id: secret(b"5"),
                        request: secret(b"request")
                    }
                ),
                (secret(b"a"), DestData::PreviouslySpent),
                (
                    secret(b"a"),
                    DestData::Other {
                        key: secret(b"other"),
                        value: secret(b"x")
                    }
                ),
            ],
        }
    );
    assert_eq!(
        loaded.txs,
        BTreeMap::from([(tx.txid(), tx), (lone.txid(), lone)])
    );
    assert_eq!(loaded.locked, BTreeSet::from([point]));
    assert_eq!(loaded.order_pos_next, 77);
    assert_eq!(loaded.best_block, Some(locator));
    assert!(loaded.have_plain_keys() && !loaded.have_crypted_keys());

    let shown = wallet.lines.take_lines();
    let lines: Vec<_> = shown
        .iter()
        .filter(|l| !l.private)
        .map(|l| l.text.as_str())
        .collect();
    assert_eq!(
        lines,
        [
            "Last client version = 310000",
            "Descriptors: 2, Descriptor Keys: 2 plaintext, 0 encrypted, 2 total.",
        ]
    );
    let private: Vec<_> = shown.iter().filter(|l| l.private).collect();
    assert_eq!(private.len(), 4);
    assert_eq!(
        private[0].text,
        "Warning: nonstandard purpose string 'other' for address 'b'"
    );
    assert_eq!(
        private[1].text,
        format!("Setting spkMan to active: id = {id}, type = legacy, internal = false")
    );
    let debug = format!("{loaded:?}");
    for text in ["label", "wpkh"] {
        assert!(!debug.contains(text), "{debug}");
    }
}

#[test]
fn flags() {
    let wallet = Wallet::new();
    wallet
        .batch()
        .raw()
        .erase(&RecordType::Flags.prefix())
        .expect("erase");
    wallet.corrupt("No wallet flags found");
    let set = |bits: u64| wallet.raw(b"\x05flags", &bits.to_le_bytes());
    for bit in 36..64 {
        set(WalletFlags::DESCRIPTORS | 1 << bit);
        wallet.refused(
            DbErrors::TooNew,
            "Error reading wallet database: Unknown non-tolerable wallet flags found",
        );
    }
    // Unknown bits below 32 are kept.
    set(WalletFlags::DESCRIPTORS | 1 << 31);
    assert!(wallet.load().expect("loads").flags.has(1 << 31));
    set(0);
    assert_eq!(wallet.load().map(|_| ()), Err(DbErrors::LegacyWallet));
    set(WalletFlags::DESCRIPTORS | WalletFlags::EXTERNAL_SIGNER);
    wallet.refused(
        DbErrors::ExternalSignerSupportRequired,
        "Error: External signer wallet being loaded without external signer support compiled",
    );
    let mut with = load_options();
    with.external_signer = true;
    assert!(wallet.load_with(&with).is_ok());
    // Too few bytes is none, as in Core; too many is refused.
    wallet.raw(b"\x05flags", &[0; 7]);
    wallet.corrupt("No wallet flags found");
    wallet.raw(b"\x05flags", &[0; 9]);
    wallet.corrupt("longer than its fields");
}

#[test]
fn versions() {
    let wallet = Wallet::new();
    assert_eq!(wallet.load().expect("loads").last_client, None);
    wallet.raw(b"\x07version", b"\x01");
    assert_eq!(wallet.load().expect("loads").last_client, None);
    wallet.raw(b"\x07version", b"\x01\x00\x00\x00\x00");
    wallet.corrupt("longer than its fields");
}

/// Each legacy type in a descriptor wallet, with its own name only.
#[test]
fn legacy_records() {
    for record_type in RecordType::LEGACY {
        let wallet = Wallet::new();
        let mut key = record_type.prefix();
        key.push(7);
        wallet.raw(&key, b"x");
        wallet.refused(
            DbErrors::UnexpectedLegacyEntry,
            "Error: Unexpected legacy entry found in descriptor wallet w. The wallet might have been tampered with or created with malicious intent.",
        );
        let wallet = Wallet::new();
        let mut name = record_type.name().to_owned();
        name.push('x');
        wallet.raw(&key_of(&name, &[]), b"x");
        assert!(wallet.load().is_ok(), "{name}");
    }
    // It is worse than a descriptor that is not understood, and both are looked for.
    let wallet = Wallet::new();
    wallet.raw(&RecordType::Pool.prefix(), b"x");
    wallet.put(&Record::WalletDescriptor {
        id: ID,
        value: descriptor("bad"),
    });
    wallet.refused(DbErrors::UnexpectedLegacyEntry, "Unrecognized descriptor");
}

#[test]
fn descriptors_that_are_not_understood() {
    let newer = "The wallet might have been created on a newer version. ";
    let other = "The database might be corrupted or the software version is not compatible with one of your wallet descriptors. ";
    for (text, version, why, details) in [
        (
            "bad",
            None,
            other,
            "Invalid descriptor: not a descriptor: iostream error",
        ),
        (
            "bad",
            Some(CLIENT_VERSION),
            other,
            "Invalid descriptor: not a descriptor: iostream error",
        ),
        (
            "bad",
            Some(CLIENT_VERSION + 1),
            newer,
            "Invalid descriptor: not a descriptor: iostream error",
        ),
        (
            "two",
            None,
            other,
            "Can't load a multipath descriptor from databases: iostream error",
        ),
    ] {
        let wallet = Wallet::new();
        wallet.put(&Record::WalletDescriptor {
            id: ID,
            value: descriptor(text),
        });
        if let Some(version) = version {
            wallet.put(&Record::Version(version));
        }
        // A worse thing later on is not looked for.
        wallet.raw(b"\x04mkey", b"");
        assert_eq!(wallet.load().map(|_| ()), Err(DbErrors::UnknownDescriptor));
        let line = wallet.lines.take_lines().pop().expect("a line");
        assert!(line.private);
        assert_eq!(
            line.text,
            format!(
                "Error: Unrecognized descriptor found in wallet w. {why}Please try running the latest software version\nDetails: {details}"
            )
        );
    }
    // A record that ends early is one too, as in Core.
    let wallet = Wallet::new();
    wallet.raw(&key_of("walletdescriptor", &[&ID.0]), b"\x03abc");
    wallet.refused(
        DbErrors::UnknownDescriptor,
        "Details: DataStream::read(): end of data: iostream error",
    );
    // What follows the fields, in the key or in the value, is ours to refuse.
    let record = Record::WalletDescriptor {
        id: ID,
        value: descriptor("single"),
    };
    for in_key in [true, false] {
        let wallet = Wallet::new();
        let (k, v) = changed(&record, |k, v| if in_key { k.push(0) } else { v.push(0) });
        wallet.raw(&k, &v);
        wallet.corrupt("longer than its fields");
    }
    let wallet = Wallet::new();
    wallet.put(&Record::WalletDescriptor {
        id: ID,
        value: descriptor("unexpandable"),
    });
    wallet.corrupt("DescriptorScriptPubKeyMan::Load: Unable to expand");
    let wallet = Wallet::new();
    wallet.raw(&key_of("walletdescriptor", &[&[1; 31]]), b"");
    wallet.corrupt("DataStream::read(): end of data: iostream error");
}

#[test]
fn descriptor_keys() {
    let refused = |record: &Record, change: &dyn Fn(&mut Vec<u8>, &mut Vec<u8>), text: &str| {
        let wallet = Wallet::with_descriptor(0);
        // So that an encrypted key alone is not what is refused.
        if record.record_type() == RecordType::WalletDescriptorCryptedKey {
            wallet.put(&mkey(1));
        }
        wallet.put(record);
        assert!(wallet.load().is_ok());
        let wallet = Wallet::with_descriptor(0);
        if record.record_type() == RecordType::WalletDescriptorCryptedKey {
            wallet.put(&mkey(1));
        }
        let (k, v) = changed(record, change);
        wallet.raw(&k, &v);
        wallet.corrupt(text);
    };
    let prefix = "Error reading wallet database: descriptor ";
    let plain = plain_key(1);
    // The type and its length, the identifier, the length of the key, the key.
    refused(
        &plain,
        &|k, _| k[1 + 19 + 32 + 1] = 5,
        &format!("{prefix}unencrypted key CPubKey corrupt"),
    );
    refused(
        &plain,
        &|_, v| v[100] ^= 1,
        &format!("{prefix}unencrypted key CPubKey/CPrivKey corrupt"),
    );
    refused(&plain, &|k, _| k.push(0), "longer than its fields");
    refused(&plain, &|_, v| v.push(0), "longer than its fields");
    refused(&plain, &|_, v| v.truncate(10), "end of data");
    let pub_key = key(2).pub_key();
    for (der, text) in [
        (
            key(1).to_der(),
            "unencrypted key does not belong to its public key",
        ),
        (secret(b"x"), "unencrypted key CPrivKey corrupt"),
    ] {
        let wallet = Wallet::with_descriptor(0);
        wallet.put(&Record::DescriptorKey {
            id: ID,
            pub_key,
            value: DescriptorKey {
                hash: key_pair_hash(&pub_key, der.expose()),
                der,
            },
        });
        wallet.corrupt(&format!("{prefix}{text}"));
    }
    let crypted = crypted_key(1);
    refused(
        &crypted,
        &|k, _| k[1 + 20 + 32 + 1] = 5,
        &format!("{prefix}encrypted key CPubKey corrupt"),
    );
    refused(&crypted, &|k, _| k.push(0), "longer than its fields");
    refused(&crypted, &|_, v| v.push(0), "longer than its fields");
    refused(&crypted, &|_, v| v.truncate(10), "end of data");
    // A key whose identifier ends where the range begins.
    for name in ["walletdescriptorkey", "walletdescriptorckey"] {
        let wallet = Wallet::with_descriptor(0);
        wallet.raw(&key_of(name, &[&ID.0]), b"");
        wallet.corrupt("end of data");
    }
    let both = Wallet::with_descriptor(0);
    both.put(&plain);
    both.put(&crypted);
    both.put(&mkey(1));
    both.corrupt("Wallet contains both unencrypted and encrypted keys");
    // Also when the encrypted one is a record WF-040 refuses: Core's `wallet_descriptor.py` writes one with the value of an
    // unencrypted key, which Core reads as an encrypted key and more.
    let mixed = Wallet::with_descriptor(0);
    mixed.put(&plain);
    mixed.put(&mkey(1));
    let longer: &dyn Fn(&mut Vec<u8>, &mut Vec<u8>) = &|_, v| v.push(0);
    let (k, v) = changed(&crypted, longer);
    mixed.raw(&k, &v);
    mixed.corrupt("Wallet contains both unencrypted and encrypted keys");
    // Keys of a descriptor that is not there are not read, as in Core.
    let wallet = Wallet::new();
    wallet.put(&plain);
    assert!(wallet.load().expect("loads").descriptors.is_empty());
}

#[test]
fn caches() {
    for record in [
        Record::DescriptorCache {
            id: ID,
            key_index: 1,
            derivation_index: None,
            xpub: crate::records::ExtKeyValue(xpub(1)),
        },
        Record::DescriptorCache {
            id: ID,
            key_index: 1,
            derivation_index: Some(1),
            xpub: crate::records::ExtKeyValue(xpub(1)),
        },
        Record::DescriptorLastHardened {
            id: ID,
            key_index: 1,
            xpub: crate::records::ExtKeyValue(xpub(1)),
        },
    ] {
        let refused = |change: &dyn Fn(&mut Vec<u8>, &mut Vec<u8>), text: &str| {
            let wallet = Wallet::with_descriptor(0);
            let (k, v) = changed(&record, change);
            wallet.raw(&k, &v);
            wallet.corrupt(text);
        };
        let not_a_key = "A descriptor cache record does not hold an extended public key";
        refused(&|_, v| v[1 + 41] = 9, not_a_key);
        refused(&|_, v| v[0] = 73, "longer than its fields");
        refused(&|_, v| v.push(0), "longer than its fields");
        refused(&|k, _| k.push(0), "longer than its fields");
        refused(&|_, v| v.truncate(5), "end of data");
        // The identifier, and one byte of the position.
        let len = record.record_type().prefix().len() + 32 + 1;
        refused(&|k, _| k.truncate(len), "end of data");
    }
}

#[test]
fn the_address_book() {
    for (key, value, text) in [
        (&b"\x04name\x01a"[..], &b"\x01"[..], "end of data"),
        (b"\x04name\x01a", b"\x01bc", "longer"),
        (b"\x04name\x01ab", b"\x00", "longer"),
        (b"\x04name\x02a", b"\x00", "end of data"),
        (b"\x07purpose\x01a", b"\x01", "end of data"),
        (b"\x07purpose\x01a", b"\x01bc", "longer"),
        (b"\x07purpose\x01ab", b"\x00", "longer"),
        (b"\x08destdata\x01a", b"\x00", "end of data"),
        (b"\x08destdata\x01a\x01b", b"\x01", "end of data"),
        (b"\x08destdata\x01a\x01b", b"\x00c", "longer"),
        (b"\x08destdata\x01a\x01bc", b"\x00", "longer"),
    ] {
        let wallet = Wallet::new();
        wallet.raw(key, value);
        wallet.corrupt(text);
    }
}

#[test]
fn active_descriptors() {
    let wallet = Wallet::with_descriptor(0);
    wallet.raw(b"\x11activeexternalspk\x02", &ID.0);
    wallet.raw(b"\x11activeinternalspk\x02", &ID.0);
    let loaded = wallet.load().expect("loads");
    assert_eq!(
        loaded.active,
        BTreeMap::from([((OutputType::Bech32, true), ID)]),
        "the last one counts, as in Core"
    );
    for (key, value, text) in [
        (
            &b"\x11activeexternalspk\x04"[..],
            &ID.0[..],
            UNKNOWN_OUTPUT_TYPE,
        ),
        (
            b"\x11activeinternalspk\x00",
            &[9; 32],
            "An active descriptor is not in the wallet",
        ),
        (b"\x11activeinternalspk", &ID.0, "end of data"),
        (b"\x11activeinternalspk\x00", &[9; 31], "end of data"),
        (b"\x11activeinternalspk\x00", &[0x1d; 33], "longer"),
        (b"\x11activeinternalspk\x00\x01", &ID.0, "longer"),
        // A second key of one type can only be a longer one.
        (
            b"\x11activeexternalspk\x02\x00",
            &ID.0,
            "Multiple ScriptpubKeyMans specified for a single type",
        ),
    ] {
        let wallet = Wallet::with_descriptor(0);
        wallet.raw(b"\x11activeexternalspk\x02", &ID.0);
        wallet.raw(key, value);
        wallet.corrupt(text);
    }
}

#[test]
fn encryption() {
    let refused = |records: &[Record], text: &str| {
        let wallet = Wallet::with_descriptor(0);
        for record in records {
            wallet.put(record);
        }
        wallet.corrupt(text);
    };
    let wallet = Wallet::with_descriptor(0);
    wallet.put(&crypted_key(1));
    wallet.put(&mkey(1));
    wallet.put(&mkey(2));
    let loaded = wallet.load().expect("loads");
    assert_eq!(
        loaded.master_keys,
        BTreeMap::from([(1, master_key()), (2, master_key())])
    );
    assert!(loaded.have_crypted_keys() && !loaded.have_plain_keys());
    assert_eq!(
        wallet.lines.take()[0],
        "Descriptors: 1, Descriptor Keys: 0 plaintext, 1 encrypted, 1 total."
    );
    refused(
        &[crypted_key(1)],
        "The wallet has encrypted keys and no master key",
    );
    refused(
        &[plain_key(1), mkey(1)],
        "The wallet has a master key and keys that are not encrypted",
    );
    // One descriptor of each kind.
    let second = DescriptorId([2; 32]);
    refused(
        &[
            plain_key(1),
            mkey(1),
            Record::WalletDescriptor {
                id: second,
                value: descriptor("x"),
            },
            Record::DescriptorCryptedKey {
                id: second,
                pub_key: key(3).pub_key(),
                secret: secret(&[1; 48]),
            },
        ],
        "The wallet has a master key and keys that are not encrypted",
    );
    // Without private keys both are there in wallets of older versions, and Core removes the master key (W7).
    let wallet = Wallet::with_descriptor(WalletFlags::DISABLE_PRIVATE_KEYS);
    wallet.put(&mkey(1));
    wallet.put(&plain_key(1));
    assert!(wallet.load().is_ok());
    wallet.put(&Record::WalletDescriptor {
        id: second,
        value: descriptor("x"),
    });
    wallet.put(&Record::DescriptorCryptedKey {
        id: second,
        pub_key: key(3).pub_key(),
        secret: secret(&[1; 48]),
    });
    wallet.corrupt("The wallet has a master key and keys that are not encrypted");

    for (key, change, text) in [
        (&b"\x04mkey\x01\x00\x00\x00"[..], 0, "end of data"),
        (b"\x04mkey\x01\x00\x00\x00", 2, "longer"),
        (b"\x04mkey\x01\x00\x00", 1, "end of data"),
        (b"\x04mkey\x01\x00\x00\x00\x00", 1, "longer"),
    ] {
        let wallet = Wallet::new();
        let mut value = master_key().encode().expose().to_vec();
        match change {
            0 => {
                value.pop();
            }
            2 => value.push(0),
            _ => {}
        }
        wallet.raw(key, &value);
        wallet.corrupt(text);
    }
    let wallet = Wallet::new();
    wallet.put(&mkey(1));
    wallet.raw(
        b"\x04mkey\x01\x00\x00\x00\x00",
        master_key().encode().expose(),
    );
    wallet.corrupt("Error reading wallet database: duplicate CMasterKey id 1");
    let wallet = Wallet::new();
    wallet.put(&Record::MasterKey {
        id: 1,
        value: MasterKey {
            derivation_method: 1,
            ..master_key()
        },
    });
    wallet.corrupt("A master key has an unknown derivation method");
}

#[test]
fn transactions() {
    let mut random = Random::new(2);
    let tx = wallet_tx(&mut random);
    let other = wallet_tx(&mut random);
    let key = Record::Tx(Box::new(tx.clone())).key();
    let wallet = || {
        let wallet = Wallet::new();
        wallet.batch().write_full_tx(&tx).expect("write");
        wallet
    };
    assert_eq!(
        wallet().load().expect("loads").txs,
        BTreeMap::from([(tx.txid(), tx.clone())])
    );
    let bad = "Error: Corrupt tx record found: ";
    let refused = |key: &[u8], value: &[u8], text: &str| {
        let wallet = wallet();
        wallet.raw(key, value);
        wallet.corrupt(text);
    };
    let value = tx.encode();
    refused(
        &key,
        &value[..60],
        &format!("{bad}DataStream::read(): end of data"),
    );
    refused(&key, b"", &format!("{bad}DataStream::read(): end of data"));
    refused(
        &key,
        &[&value[..], b"\x00"].concat(),
        &format!("{bad}A record is longer than its fields"),
    );
    refused(
        &[&key[..], b"\x00"].concat(),
        &value,
        "longer than its fields",
    );
    refused(&key[..20], &value, "DataStream::read(): end of data");
    // Another transaction's record, whose variants are then not its own.
    refused(
        &key,
        &other.encode(),
        &format!("{bad}variant txid does not match wallet txid"),
    );
    let lone = Wallet::new();
    lone.raw(&key, &other.encode());
    lone.corrupt(&format!("{bad}{TX_KEY}"));
    let twice = Wallet::new();
    twice.batch().write_tx_metadata(&other).expect("write");
    let other_key = Record::Tx(Box::new(other.clone())).key();
    // Of two keys of one transaction the second one is refused with Core's text.
    let mut last = other_key.clone();
    *last.last_mut().unwrap() = 0xff;
    if last == other_key {
        last[10] = 0xff;
    }
    twice.raw(&last, &other.encode());
    twice.corrupt("Error: Corrupt transaction found. This can be fixed by removing transactions from wallet and rescanning.");

    let variant = |txid: &Txid, wtxid: &Wtxid| crate::records::variant_key(txid, wtxid);
    let own = variant(&tx.txid(), &tx.wtxid());
    refused(
        &own,
        b"\x00",
        &format!("{bad}DataStream::read(): end of data"),
    );
    refused(
        &own,
        &other.tx().to_bytes(),
        &format!("{bad}{VARIANT_TXID}"),
    );
    refused(
        &own,
        &[&tx.tx().to_bytes()[..], b"\x00"].concat(),
        &format!("{bad}A record is longer than its fields"),
    );
    refused(
        &variant(&tx.txid(), &Wtxid([0; 32])),
        &tx.tx().to_bytes(),
        &format!("{bad}{VARIANT_WTXID}"),
    );
    refused(
        &[&own[..], b"\x00"].concat(),
        &tx.tx().to_bytes(),
        &format!("{bad}Duplicate witness variant"),
    );
    // A variant of a transaction that is not there is not read, as in Core.
    let stray = Wallet::new();
    stray.batch().write_wtx_variant(other.tx()).expect("write");
    assert!(stray.load().expect("loads").txs.is_empty());

    refused(b"\x0alockedutxo\x01", b"1", "end of data");
    let locked = Record::LockedUtxo(OutPoint {
        txid: tx.txid(),
        index: 1,
    });
    refused(
        &[&locked.key()[..], b"\x00"].concat(),
        b"1",
        "longer than its fields",
    );
}

/// The one result that loads with a warning.
#[test]
fn a_noncritical_error() {
    let wallet = Wallet::new();
    wallet.raw(b"\x0corderposnext", b"\x01");
    let mut loaded = wallet.load().expect("loads");
    assert_eq!(loaded.result, DbErrors::NonCriticalError);
    assert_eq!(
        wallet.lines.take().last().map(String::as_str),
        Some("DataStream::read(): end of data: iostream error")
    );
    // After it nothing is written.
    loaded.flags = loaded.flags.with(WalletFlags::DISABLE_PRIVATE_KEYS);
    loaded.master_keys.insert(1, master_key());
    let mut batch = wallet.batch();
    write_version(&mut batch, &mut loaded).expect("nothing");
    remove_extraneous_master_keys(&mut batch, &mut loaded, &wallet.lines.log()).expect("nothing");
    assert_eq!((loaded.last_client, loaded.master_keys.len()), (None, 1));

    for (key, value) in [
        (&b"\x0corderposnext"[..], &[0; 9][..]),
        (b"\x0corderposnext\x00", &[0; 8]),
    ] {
        let wallet = Wallet::new();
        wallet.raw(key, value);
        wallet.corrupt("longer than its fields");
    }
}

/// The highest result wins, wherever it comes from.
#[test]
fn the_highest_result_wins() {
    let wallet = Wallet::new();
    wallet.raw(b"\x0corderposnext", b"\x01");
    wallet.raw(&RecordType::Pool.prefix(), b"x");
    wallet.refused(DbErrors::UnexpectedLegacyEntry, "end of data");
    wallet.put(&mkey(1));
    wallet.raw(b"\x04mkey", b"");
    wallet.refused(DbErrors::Corrupt, "Unexpected legacy entry");
}

/// A value that is not bytes ends the walk of its type.
#[test]
fn a_record_that_is_not_bytes() {
    let wallet = Wallet::new();
    wallet.db.connection(|c| {
        c.execute_batch("INSERT INTO main VALUES(X'046E616D650161', 'text')")
            .expect("insert");
    });
    wallet.corrupt("Error reading next 'name' record for wallet database");
    let wallet = Wallet::new();
    wallet.db.connection(|c| {
        c.execute_batch("INSERT INTO main VALUES(X'0776657273696F6E', 'text')")
            .expect("insert");
    });
    wallet.corrupt("Error reading 'version' record");
}

#[test]
fn best_blocks() {
    let wallet = Wallet::new();
    assert_eq!(wallet.load().expect("loads").best_block, None);
    let (old, new) = (
        Locator(vec![BlockHash([1; 32])]),
        Locator(vec![BlockHash([2; 32])]),
    );
    wallet.put(&Record::BestBlockNoMerkle(new.clone()));
    assert_eq!(wallet.load().expect("loads").best_block, Some(new.clone()));
    wallet.put(&Record::BestBlock(Locator::default()));
    assert_eq!(wallet.load().expect("loads").best_block, Some(new));
    wallet.put(&Record::BestBlock(old.clone()));
    assert_eq!(wallet.load().expect("loads").best_block, Some(old));
    wallet.raw(b"\x09bestblock", &[0; 6]);
    wallet.corrupt("longer than its fields");
}

/// Damage anywhere is a result, never a panic.
#[test]
fn damaged_wallets() {
    let mut random = Random::new(3);
    let mut results = BTreeSet::new();
    for _ in 0..400 {
        let wallet = Wallet::with_descriptor(0);
        for record in records(&mut random) {
            let record_type = record.record_type();
            // What stays whole is what the rest hangs on.
            let keep = record_type == RecordType::Flags || random.below(3) != 0;
            let (mut k, mut v) = changed(&record, |_, _| {});
            if record_type == RecordType::Flags {
                continue;
            }
            if !keep {
                let bytes = if random.below(2) == 0 { &mut k } else { &mut v };
                let len = u64::try_from(bytes.len()).unwrap();
                let at = usize::try_from(random.below(len)).unwrap();
                match random.below(3) {
                    0 => bytes.truncate(at),
                    1 => bytes.push(0),
                    _ => {
                        if let Some(byte) = bytes.get_mut(at) {
                            *byte ^= 1 << random.below(8);
                        }
                    }
                }
            }
            wallet.raw(&k, &v);
        }
        results.insert(wallet.load().map_or_else(|e| e, |w| w.result));
    }
    assert!(results.contains(&DbErrors::Corrupt), "{results:?}");
}

fn simple(random: &mut Random, received: u32, order_pos: i64) -> WalletTx {
    let mut tx = WalletTx::new(
        transaction(random, true),
        TxState::Inactive { abandoned: false },
    );
    tx.time_received = received;
    tx.order_pos = order_pos;
    tx
}

#[test]
fn the_version_is_written() {
    let wallet = Wallet::new();
    let mut loaded = wallet.load().expect("loads");
    let mut batch = wallet.batch();
    write_version(&mut batch, &mut loaded).expect("write");
    assert_eq!(loaded.last_client, Some(CLIENT_VERSION));
    assert_eq!(
        wallet.load().expect("loads").last_client,
        Some(CLIENT_VERSION)
    );
    // The same is not written again, a newer one is replaced as Core replaces it.
    batch.raw().erase(b"\x07version").expect("erase");
    write_version(&mut batch, &mut loaded).expect("nothing");
    assert_eq!(wallet.load().expect("loads").last_client, None);
    batch.write_version(CLIENT_VERSION + 1).expect("write");
    let mut loaded = wallet.load().expect("loads");
    write_version(&mut batch, &mut loaded).expect("write");
    assert_eq!(
        wallet.load().expect("loads").last_client,
        Some(CLIENT_VERSION)
    );
}

/// `ReorderTransactions`: new positions go in by time, and the ones after them move up.
#[test]
fn transactions_are_reordered() {
    let mut random = Random::new(4);
    let wallet = Wallet::new();
    let txs = [
        simple(&mut random, 10, 0),
        simple(&mut random, 20, -1),
        simple(&mut random, 30, 1),
        simple(&mut random, 40, -1),
        simple(&mut random, 50, 2),
    ];
    let mut batch = wallet.batch();
    for tx in &txs {
        batch.write_full_tx(tx).expect("write");
    }
    batch.write_order_pos_next(3).expect("write");
    let mut loaded = wallet.load().expect("loads");
    assert!(loaded.any_unordered());
    reorder_transactions(&mut batch, &mut loaded).expect("write");
    assert!(!loaded.any_unordered());
    let positions = |wallet: &LoadedWallet| -> Vec<i64> {
        txs.iter()
            .map(|tx| wallet.txs[&tx.txid()].order_pos)
            .collect()
    };
    // Only what was there at 1 moves past the first insertion, so two share the last position, as in Core.
    assert_eq!(positions(&loaded), [0, 1, 2, 3, 3]);
    assert_eq!(loaded.order_pos_next, 4);
    assert_eq!(
        wallet.load().expect("loads"),
        loaded,
        "as it is in the file"
    );

    // Positions of an hour of the same time are by identifier, so the same each time.
    let wallet = Wallet::new();
    let mut batch = wallet.batch();
    let mut txs: Vec<_> = (0..5).map(|_| simple(&mut random, 7, -1)).collect();
    for tx in &txs {
        batch.write_full_tx(tx).expect("write");
    }
    let mut loaded = wallet.load().expect("loads");
    reorder_transactions(&mut batch, &mut loaded).expect("write");
    txs.sort_by_key(WalletTx::txid);
    for (position, tx) in (0..).zip(&txs) {
        assert_eq!(loaded.txs[&tx.txid()].order_pos, position);
    }
    let lines = wallet.lines.take();
    assert!(!lines.iter().any(|l| l.contains("SQLite")), "{lines:?}");
}

#[test]
fn extraneous_master_keys_are_removed() {
    let wallet = Wallet::with_descriptor(WalletFlags::DISABLE_PRIVATE_KEYS);
    wallet.put(&mkey(1));
    wallet.put(&mkey(4));
    let mut loaded = wallet.load().expect("loads");
    wallet.lines.take();
    let log = wallet.lines.log();
    remove_extraneous_master_keys(&mut wallet.batch(), &mut loaded, &log).expect("write");
    assert!(loaded.master_keys.is_empty());
    assert_eq!(
        wallet.lines.take(),
        [
            "Detected extraneous encryption keys in this wallet without private keys. Removing extraneous encryption keys."
        ]
    );
    assert_eq!(wallet.batch().is_encrypted(), Ok(false));
    remove_extraneous_master_keys(&mut wallet.batch(), &mut loaded, &log).expect("nothing");
    assert!(wallet.lines.take().is_empty());

    // A wallet with private keys keeps its own.
    let wallet = Wallet::with_descriptor(0);
    wallet.put(&mkey(1));
    let mut loaded = wallet.load().expect("loads");
    remove_extraneous_master_keys(&mut wallet.batch(), &mut loaded, &log).expect("nothing");
    assert_eq!(wallet.batch().is_encrypted(), Ok(true));
    // So does one that has encrypted ones.
    let wallet = Wallet::with_descriptor(WalletFlags::DISABLE_PRIVATE_KEYS);
    wallet.put(&mkey(1));
    wallet.put(&crypted_key(1));
    let mut loaded = wallet.load().expect("loads");
    remove_extraneous_master_keys(&mut wallet.batch(), &mut loaded, &log).expect("nothing");
    assert_eq!(wallet.batch().is_encrypted(), Ok(true));
}

/// A coinbase in no block is abandoned, with all that spends it, and nothing else is.
#[test]
fn coinbases_are_abandoned() {
    let mut random = Random::new(5);
    let inactive = TxState::Inactive { abandoned: false };
    let confirmed = TxState::Confirmed {
        block: BlockHash([6; 32]),
        height: -1,
        position: 0,
    };
    let coinbase = |random: &mut Random, state| {
        let mut tx = transaction(random, false);
        tx.inputs.truncate(1);
        tx.inputs[0].prevout = OutPoint::default();
        WalletTx::new(tx, state)
    };
    let spend = |random: &mut Random, of: &WalletTx, state| {
        let mut tx = transaction(random, true);
        tx.inputs[0].prevout = OutPoint {
            txid: of.txid(),
            index: 0,
        };
        WalletTx::new(tx, state)
    };
    let orphan = coinbase(&mut random, inactive);
    let child = spend(&mut random, &orphan, inactive);
    let grandchild = spend(&mut random, &child, inactive);
    let in_block = spend(&mut random, &orphan, confirmed);
    let good = coinbase(&mut random, confirmed);
    let good_child = spend(&mut random, &good, inactive);
    let gone = coinbase(&mut random, TxState::Inactive { abandoned: true });
    let gone_child = spend(&mut random, &gone, inactive);
    let wallet = Wallet::new();
    let mut batch = wallet.batch();
    for tx in [
        &orphan,
        &child,
        &grandchild,
        &in_block,
        &good,
        &good_child,
        &gone,
        &gone_child,
    ] {
        batch.write_full_tx(tx).expect("write");
    }
    let mut loaded = wallet.load().expect("loads");
    assert_eq!(abandon_coinbases(&mut batch, &mut loaded), Ok(true));
    let abandoned = |tx: &WalletTx| loaded.txs[&tx.txid()].is_abandoned();
    for tx in [&orphan, &child, &grandchild, &gone] {
        assert!(abandoned(tx));
    }
    for tx in [&in_block, &good, &good_child, &gone_child] {
        assert!(!abandoned(tx));
    }
    assert_eq!(
        wallet.load().expect("loads"),
        loaded,
        "as it is in the file"
    );
    assert_eq!(abandon_coinbases(&mut batch, &mut loaded), Ok(false));
}
