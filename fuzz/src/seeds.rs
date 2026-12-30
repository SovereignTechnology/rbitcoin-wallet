//! What each target starts from: Core's vectors as the crates' tests have them, and what our own writers make. No key,
//! no password and no descriptor is written down here: they are Core's, or made of Core's.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use rbw_bdb::writer::Layout;
use rbw_coreutil::{decode_base64, encode_base64, hex_str, try_parse_hex};
use rbw_descriptor::{DescriptorCache, FlatSigningProvider, infer_descriptor, parse};
use rbw_json::Value;
use rbw_keys::params::MAIN;
use rbw_keys::serialize::Reader;
use rbw_keys::{ExtKey, Key, OutPoint, Script, SecretBytes, Transaction};
use rbw_signerlink::{Fingerprint, Request, request_frame};
use rbw_walletdb::flags::WalletFlags;
use rbw_walletdb::records::{
    DescriptorId, DescriptorKey, ExtKeyValue, Locator, MasterKey, OutputType, Record,
    WalletDescriptor,
};
use rbw_walletdb::wallet_tx::{BlockHash, TxState, WalletTx};

use crate::joined;

/// A target: its name, its function, its seeds.
pub type Target = (&'static str, fn(&[u8]), Vec<Vec<u8>>);

/// Every target but the negative control.
pub fn all() -> Vec<Target> {
    vec![
        ("address", crate::address, address()),
        ("bdb", crate::bdb, bdb()),
        ("descriptor", crate::descriptor, descriptor()),
        ("dump", crate::dump, dump()),
        ("filter", crate::filter, filter()),
        ("http", crate::http, http()),
        ("infer", crate::infer, infer()),
        ("json", crate::json, json()),
        ("message", crate::message, message()),
        ("psbt", crate::psbt, psbt()),
        ("record", crate::record, record()),
        ("signer_reply", crate::signer_reply, signer_reply()),
        ("signer_request", crate::signer_request, signer_request()),
        ("transaction", crate::transaction, transaction()),
        ("wallet", crate::wallet, wallets()),
    ]
}

fn read(path: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crates")
        .join(path);
    fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// A file of Core's test vectors, a list of lists: its rows.
fn rows(path: &str) -> Vec<Vec<Value>> {
    let all = Value::read(read(path)).expect("a file of vectors");
    all.values()
        .iter()
        .map(|row| row.values().to_vec())
        .collect()
}

/// The hexadecimal strings in one column.
fn column(path: &str, at: usize) -> Vec<Vec<u8>> {
    rows(path)
        .iter()
        .filter_map(|row| row.get(at)?.get_str().ok().and_then(try_parse_hex))
        .filter(|bytes| !bytes.is_empty())
        .collect()
}

/// What stands between two quotation marks in a file of Rust source, on either side of a string.
fn quoted(path: &str) -> Vec<String> {
    let text = String::from_utf8(read(path)).expect("a source file");
    text.split('"').map(str::to_owned).collect()
}

const KEYS: &str = "rbw-keys/tests/data/core-32.1/test-data";

/// The private key of the first address in Core's vectors that is one: 32 bytes.
fn private_key() -> Vec<u8> {
    rows(&format!("{KEYS}/key_io_valid.json"))
        .iter()
        .filter(|row| {
            row.get(2)
                .is_some_and(|about| about.find_value("isPrivkey").get_bool() == Ok(true))
        })
        .find_map(|row| try_parse_hex(row.get(1)?.get_str().ok()?))
        .expect("a private key of Core's")
}

fn address() -> Vec<Vec<u8>> {
    let texts = |name: &str| rows(&format!("{KEYS}/{name}.json"));
    let mut seeds: Vec<Vec<u8>> = [texts("key_io_valid"), texts("key_io_invalid")]
        .concat()
        .iter()
        .filter_map(|row| Some(row.first()?.get_str().ok()?.as_bytes().to_vec()))
        .collect();
    let key = ExtKey::from_seed(&private_key()).expect("a seed");
    let public = rbw_keys::key_io::encode_ext_pub_key(&key.neuter(), &MAIN).expect("a key");
    seeds.push(public.expose().as_bytes().to_vec());
    let private = rbw_keys::key_io::encode_ext_key(&key, &MAIN);
    seeds.push(private.expose().as_bytes().to_vec());
    seeds
}

fn descriptor() -> Vec<Vec<u8>> {
    let is_descriptor = |text: &&String| {
        let name = text.split('(').next().unwrap_or_default();
        let is_name = |name: &str| !name.is_empty() && name.chars().all(|c| c.is_ascii_lowercase());
        text.contains('(') && is_name(name) && text.len() < 2000 && !text.contains([' ', '\n'])
    };
    let seeds: Vec<Vec<u8>> = [
        "descriptor_vectors",
        "wallet_miniscript",
        "descriptor_tests",
    ]
    .iter()
    .flat_map(|name| quoted(&format!("rbw-descriptor/tests/suite/{name}.rs")))
    .filter(|text| is_descriptor(&text))
    .map(String::into_bytes)
    .collect();
    assert!(seeds.len() > 100, "Core's descriptors were not found");
    seeds
}

fn infer() -> Vec<Vec<u8>> {
    let mut seeds = column(&format!("{KEYS}/key_io_valid.json"), 1);
    seeds.extend(
        column(&format!("{KEYS}/sighash.json"), 1)
            .into_iter()
            .take(100),
    );
    seeds
}

fn json() -> Vec<Vec<u8>> {
    let folder = "rbw-json/tests/data/core-32.1/univalue";
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crates")
        .join(folder);
    let mut seeds: Vec<Vec<u8>> = fs::read_dir(path)
        .expect("Core's files")
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.ends_with(".json"))
        .map(|name| read(&format!("{folder}/{name}")))
        .collect();
    seeds.sort();
    seeds
}

fn psbt() -> Vec<Vec<u8>> {
    let seeds: Vec<Vec<u8>> = ["analysis", "core_unit", "errors"]
        .iter()
        .flat_map(|name| quoted(&format!("rbw-psbt/tests/suite/{name}.rs")))
        .map(|text| {
            text.split_whitespace()
                .collect::<String>()
                .replace('\\', "")
        })
        .filter(|text| text.starts_with("cHNidP8"))
        .filter_map(|text| decode_base64(&text))
        .collect();
    assert!(seeds.len() > 10, "Core's PSBTs were not found");
    seeds
}

fn http() -> Vec<Vec<u8>> {
    let login = encode_base64(format!("u:{}", hex_str(&private_key())).as_bytes());
    let call = format!(
        "POST /wallet/w HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {login}\r\nContent-Length: 2\r\n\r\n{{}}"
    );
    let call = call.as_bytes();
    let chunked = b"POST / HTTP/1.1\nHost: x\nTransfer-Encoding: chunked\n\n5;a=b\nhello\n3\r\nyou\r\n0\r\nT: v\r\n\r\n";
    let rest = b"GET /rest/chaininfo.json?a=b&c=%20 HTTP/1.0\r\nConnection: keep-alive\r\n\r\n";
    vec![
        joined(&[call]),
        joined(&[&call[..30], &call[30..], rest]),
        joined(&[chunked]),
        joined(&[&chunked[..60], &chunked[60..], call]),
        joined(&[rest]),
    ]
}

fn message() -> Vec<Vec<u8>> {
    let text = String::from_utf8(read("rbw-ipc/tests/codec.rs")).expect("a source file");
    let mut payloads: Vec<&str> = text
        .split("r#\"")
        .filter_map(|part| part.split("\"#").next())
        .filter(|payload| payload.starts_with("{\"type\""))
        .collect();
    payloads.push(r#"{"type":"shutdown"}"#);
    assert!(payloads.len() > 5, "our messages were not found");
    payloads
        .iter()
        .map(|payload| {
            let len = u32::try_from(payload.len()).expect("a short message");
            [&len.to_be_bytes(), payload.as_bytes()].concat()
        })
        .collect()
}

/// For each PSBT that says whose keys it wants, a signer of that fingerprint that gives it back.
fn signer_reply() -> Vec<Vec<u8>> {
    let seeds: Vec<Vec<u8>> = psbt()
        .iter()
        .filter_map(|bytes| {
            let psbt = rbw_psbt::decode_raw_psbt(bytes).ok()?;
            let mut origins = psbt.inputs.iter().flat_map(|i| i.hd_keypaths.values());
            let fingerprint = hex_str(&origins.next()?.fingerprint);
            let list = format!(r#"[{{"fingerprint":"{fingerprint}","model":"m"}}]"#);
            let signed = format!(r#"{{"psbt":"{}"}}"#, encode_base64(bytes));
            Some(joined(&[list.as_bytes(), bytes, signed.as_bytes()]))
        })
        .collect();
    assert!(!seeds.is_empty(), "no PSBT names a key");
    seeds
}

fn signer_request() -> Vec<Vec<u8>> {
    let fingerprint = || Fingerprint::new(b"00abcdef").expect("a fingerprint");
    let script = Script::from(infer().swap_remove(0));
    let descriptor = infer_descriptor(&script, &FlatSigningProvider::default(), &MAIN);
    let requests = [
        Request::Enumerate,
        Request::DisplayAddress {
            fingerprint: fingerprint(),
            descriptor: descriptor.to_string().expose().to_owned(),
        },
        Request::GetDescriptors {
            fingerprint: fingerprint(),
            account: 7,
        },
        Request::SignTransaction {
            fingerprint: fingerprint(),
            psbt: psbt().swap_remove(0),
        },
    ];
    let frames: Vec<Vec<u8>> = requests
        .iter()
        .map(|request| request_frame(request).expect("a request"))
        .collect();
    let all = frames.concat();
    frames.into_iter().chain([all]).collect()
}

const BLOCKS: &str = "rbw-chainlink/tests/data/core-32.1/test-data/blockfilters.json";

fn transaction() -> Vec<Vec<u8>> {
    let mut seeds = column(&format!("{KEYS}/tx_valid.json"), 1);
    seeds.extend(column(&format!("{KEYS}/tx_invalid.json"), 1));
    // Blocks.
    seeds.extend(column(BLOCKS, 2).into_iter().filter(|b| b.len() < 50_000));
    seeds
}

fn filter() -> Vec<Vec<u8>> {
    let scripts = infer();
    column(BLOCKS, 5)
        .iter()
        .filter(|filter| filter.len() < 50_000)
        .zip(scripts.chunks(5))
        .map(|(filter, scripts)| {
            let mut pieces = vec![filter.as_slice()];
            pieces.extend(scripts.iter().map(Vec::as_slice));
            joined(&pieces)
        })
        .collect()
}

fn secret(bytes: &[u8]) -> SecretBytes {
    SecretBytes::new(bytes.to_vec())
}

/// Records of all kinds: a descriptor of one key with the key, one of many with its caches, both active, two payments,
/// labels, and one record of each other kind. A wallet has some of them, see [`wallets`].
fn records() -> Vec<Record> {
    let mut found = vec![
        Record::Flags(WalletFlags::load(WalletFlags::DESCRIPTORS).expect("a flag")),
        Record::Version(320_100),
        Record::BestBlock(Locator::default()),
        Record::BestBlockNoMerkle(Locator(vec![BlockHash([3; 32]), BlockHash::ONE])),
        Record::OrderPosNext(2),
        Record::MasterKey {
            id: 1,
            value: MasterKey {
                crypted_key: secret(&[9; 48]),
                salt: vec![8; 8],
                derivation_method: 0,
                derive_iterations: 25_000,
                other_derivation_parameters: Vec::new(),
            },
        },
        Record::LockedUtxo(OutPoint {
            txid: rbw_keys::Txid([4; 32]),
            index: 1,
        }),
    ];

    let key = Key::from_slice(&private_key(), true).expect("a key");
    let parent = ExtKey::from_seed(&private_key()).expect("a seed").neuter();
    let parent = rbw_keys::key_io::encode_ext_pub_key(&parent, &MAIN).expect("a key");
    let texts = [
        format!("wpkh({})", hex_str(key.pub_key().as_bytes())),
        format!("tr({}/0/*)", parent.expose()),
    ];
    for (text, output_type) in texts.iter().zip([OutputType::Bech32, OutputType::Bech32m]) {
        let mut provider = FlatSigningProvider::default();
        let parsed = parse(text, &MAIN, &mut provider, false).expect("a descriptor");
        let one = parsed.first().expect("a descriptor");
        let id = DescriptorId(one.compat_hash());
        found.push(Record::WalletDescriptor {
            id,
            value: WalletDescriptor {
                descriptor: secret(one.to_string().expose().as_bytes()),
                creation_time: 1_700_000_000,
                next_index: 0,
                range_start: 0,
                range_end: 1,
            },
        });
        found.push(Record::ActiveSpk {
            internal: false,
            output_type,
            id,
        });
        let mut cache = DescriptorCache::default();
        let mut out = FlatSigningProvider::default();
        let _ = one.expand(0, &provider, &mut out, Some(&mut cache));
        for (key_index, xpub) in cache.parents() {
            found.push(Record::DescriptorCache {
                id,
                key_index: *key_index,
                derivation_index: None,
                xpub: ExtKeyValue(xpub.clone()),
            });
        }
        if !one.is_range() {
            let pub_key = key.pub_key();
            let value = DescriptorKey::new(&pub_key, &key);
            found.push(Record::DescriptorKey { id, pub_key, value });
        }
    }

    for (i, bytes) in transaction().iter().take(2).enumerate() {
        let tx = Transaction::unserialize(&mut Reader::new(bytes), true);
        let tx = tx.expect("a transaction");
        let state = [
            TxState::Inactive { abandoned: false },
            TxState::from_stored(BlockHash([3; 32]), 1),
        ];
        let mut tx = WalletTx::new(tx, state[i]);
        tx.order_pos = i64::try_from(i).expect("a small number");
        tx.comment = Some(b"for what".to_vec());
        found.push(Record::Tx(Box::new(tx)));
    }

    let address = secret(b"an address");
    found.extend([
        Record::Name {
            address: address.clone(),
            label: secret(b"a label"),
        },
        Record::Purpose {
            address: address.clone(),
            purpose: secret(b"receive"),
        },
        Record::DestData {
            address,
            key: secret(b"used"),
            value: secret(b"1"),
        },
    ]);
    found
}

/// The same, as keys and values.
fn pairs() -> BTreeMap<Vec<u8>, Vec<u8>> {
    records()
        .iter()
        .filter_map(|record| Some((record.key(), record.value()?.expose().to_vec())))
        .collect()
}

fn record() -> Vec<Vec<u8>> {
    pairs()
        .iter()
        .map(|(key, value)| joined(&[key, value]))
        .collect()
}

/// Two that load, one with a plain key and one with an encrypted key, and one with a master key beside a plain key, which
/// does not.
fn wallets() -> Vec<Vec<u8>> {
    let whole = |keep: fn(Record) -> Option<Record>| {
        let pairs: Vec<_> = records()
            .into_iter()
            .filter_map(keep)
            .filter_map(|record| Some((record.key(), record.value()?.expose().to_vec())))
            .collect();
        let pieces: Vec<&[u8]> = pairs
            .iter()
            .flat_map(|(key, value)| [key.as_slice(), value.as_slice()])
            .collect();
        joined(&pieces)
    };
    let plain = whole(|record| (!matches!(record, Record::MasterKey { .. })).then_some(record));
    let encrypted = whole(|record| {
        Some(match record {
            Record::DescriptorKey { id, pub_key, .. } => Record::DescriptorCryptedKey {
                id,
                pub_key,
                secret: secret(&[7; 48]),
            },
            record => record,
        })
    });
    vec![plain, encrypted, whole(Some)]
}

fn dump() -> Vec<Vec<u8>> {
    let mut text = "BITCOIN_CORE_WALLET_DUMP,1\nformat,sqlite\n".to_owned();
    let head = text.clone();
    for (key, value) in pairs() {
        text.push_str(&format!("{},{}\n", hex_str(&key), hex_str(&value)));
    }
    vec![text.into_bytes(), head.into_bytes()]
}

fn bdb() -> Vec<Vec<u8>> {
    let mut records = pairs();
    // More than one page, one record of several, and a key of the old kind.
    records.insert(b"\x04pool".to_vec(), vec![1; 5000]);
    let many = |count: u16| (0..count).map(|n| (n.to_be_bytes().to_vec(), vec![2; 40]));
    let small = Layout {
        page_size: 512,
        big_endian: false,
    };
    let other = Layout {
        page_size: 1024,
        big_endian: true,
    };
    let write = rbw_bdb::writer::write;
    vec![
        write(&BTreeMap::new(), small),
        write(&records, small),
        write(&records, other),
        write(&records, Layout::default()),
        write(&many(200).collect(), small),
    ]
}
