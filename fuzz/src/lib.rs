//! What each fuzz target does with its bytes (`spec/09` §11, `spec/06` SE-030). A parser may refuse them. It must not panic,
//! overflow, hang or take more memory than its input is worth, and what it takes has to survive the way back: written out
//! and read again it is the same.
//!
//! The functions are plain ones, so that `tests/seeds.rs` can call them with the seeds and no fuzzer.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use rbw_bdb::writer::Layout;
use rbw_chainlink::{BasicFilter, HEADER_SIZE, RawBlock, sha256d, txid_of};
use rbw_coreutil::{hex_str, trim_bytes, try_parse_hex};
use rbw_descriptor::{Descriptor, DescriptorCache, FlatSigningProvider, infer_descriptor, parse};
use rbw_http::{Connection, ReadOutcome};
use rbw_ipc::Message;
use rbw_json::{Span, Top, Value, scan_members, scan_top};
use rbw_keys::key_io::{
    decode_destination, decode_ext_key, decode_ext_pub_key, decode_secret, encode_destination,
    encode_ext_key, encode_ext_pub_key, encode_secret,
};
use rbw_keys::params::{MAIN, REGTEST, TESTNET};
use rbw_keys::serialize::Reader;
use rbw_keys::{AddressParams, Destination, PubKey, Script, Transaction};
use rbw_psbt::{analyze_psbt, decode_raw_psbt};
use rbw_rpc_util::ExternalSigner;
use rbw_sign::PsbtInputSigner;
use rbw_signerlink::{Received, Reply, Request, RequestReader, request_frame};
use rbw_spkm::LoadCheck;
use rbw_walletdb::dump::create_from_dump;
use rbw_walletdb::load::{LoadOptions, load_wallet};
use rbw_walletdb::log::Log;
use rbw_walletdb::network::MessageStart;
use rbw_walletdb::rails::Rails;
use rbw_walletdb::records::{Decoded, Record};
use rbw_walletdb::sqlite::{Database, Settings};
use rbw_walletdb::wallet_batch::WalletBatch;

pub mod seeds;

/// The input cut into pieces: each is two bytes of length, little endian, and as many bytes, or what is left.
pub fn pieces(mut data: &[u8]) -> Vec<&[u8]> {
    let mut found = Vec::new();
    while let Some((len, rest)) = data.split_first_chunk::<2>() {
        let len = usize::from(u16::from_le_bytes(*len)).min(rest.len());
        let (piece, rest) = rest.split_at(len);
        found.push(piece);
        data = rest;
    }
    found
}

/// The way back of [`pieces`].
pub fn joined(pieces: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for piece in pieces {
        let len = u16::try_from(piece.len()).expect("a short piece");
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(piece);
    }
    out
}

/// A legacy wallet file. The records that were read, laid out by our writer, are read again.
pub fn bdb(data: &[u8]) {
    let Ok(records) = rbw_bdb::parse(data) else {
        return;
    };
    let pairs = |records: &rbw_bdb::Records| -> BTreeMap<Vec<u8>, Vec<u8>> {
        records
            .iter()
            .map(|(key, value)| (key.to_vec(), value.to_vec()))
            .collect()
    };
    let read = pairs(&records);
    let size: usize = read
        .iter()
        .map(|(key, value)| key.len() + value.len())
        .sum();
    assert!(size <= data.len(), "more bytes than the file has");
    let again = rbw_bdb::parse(&rbw_bdb::writer::write(&read, Layout::default()));
    assert!(pairs(&again.expect("our own file")) == read);
}

/// JSON: the reader and the scanner of spans take the same texts and fail at the same place, and what was read is written
/// as a text that reads the same.
pub fn json(data: &[u8]) {
    match Value::read(data) {
        Ok(tree) => {
            spans(data, &tree);
            assert_eq!(Value::read(tree.write()).expect("our own text"), tree);
        }
        Err(error) => assert_eq!(scan_top(data).expect_err("the reader refuses it"), error),
    }
}

/// Each span of a document is a document of its own, and the one that the tree holds there.
fn spans(text: &[u8], tree: &Value) {
    let children: Vec<Span> = match scan_top(text).expect("the reader takes it") {
        Top::Object(members) => {
            let whole = Span {
                start: 0,
                end: text.len(),
            };
            assert_eq!(scan_members(text, whole).expect("an object"), members);
            members.iter().map(|member| member.value).collect()
        }
        Top::Array(elements) => elements.iter().map(|(span, _)| *span).collect(),
        Top::Scalar(kind) => {
            assert_eq!(kind, tree.vtype());
            Vec::new()
        }
    };
    assert_eq!(children.len(), tree.len());
    for (i, span) in children.into_iter().enumerate() {
        let part = span.get(text).expect("a span of the text");
        assert_eq!(&Value::read(part).expect("a document"), tree.at(i));
    }
}

/// A descriptor: its public text is taken again, checksum and all, and gives the same text; the scripts at a position are
/// those that its cache gives without the keys.
pub fn descriptor(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut provider = FlatSigningProvider::default();
    let Ok(parsed) = parse(text, &MAIN, &mut provider, false) else {
        return;
    };
    for one in &parsed {
        same_descriptor(one);
        let mut cache = DescriptorCache::default();
        let mut out = FlatSigningProvider::default();
        if let Some(scripts) = one.expand(1, &provider, &mut out, Some(&mut cache)) {
            let mut from_cache = FlatSigningProvider::default();
            let cached = one.expand_from_cache(1, &cache, &mut from_cache);
            assert!(cached == Some(scripts), "the cache gives other scripts");
        }
    }
}

fn same_descriptor(one: &Descriptor) {
    assert!(is_taken_again(one), "our own descriptor");
}

/// Whether its text is a descriptor. If it is, it is the same one.
fn is_taken_again(one: &Descriptor) -> bool {
    let text = one.to_string();
    let mut provider = FlatSigningProvider::default();
    let Ok(again) = parse(text.expose(), &MAIN, &mut provider, true) else {
        return false;
    };
    assert_eq!(again.len(), 1);
    assert!(again.iter().all(|again| again.to_string() == text));
    true
}

/// Any script has a descriptor, and that one is of this script. Its text is taken again, but for three kinds that Core
/// gives and does not take either: `raw()` of an empty script, a bare multisig of more than three keys, and a key that is
/// no point of the curve, of which Core looks at the first byte and the length only.
pub fn infer(data: &[u8]) {
    let script = Script::from(data.to_vec());
    let provider = FlatSigningProvider::default();
    let one = infer_descriptor(&script, &provider, &MAIN);
    let mut out = FlatSigningProvider::default();
    let scripts = one.expand(0, &provider, &mut out, None);
    assert!(scripts.is_some_and(|scripts| scripts.contains(&script)));
    let text = one.to_string();
    let keys: Vec<PubKey> = text
        .expose()
        .split(['(', ',', ')'])
        .filter_map(try_parse_hex)
        .map(|bytes| PubKey::from_slice(&bytes))
        .filter(PubKey::is_valid)
        .collect();
    let is_refused =
        script.is_empty() || keys.len() > 3 || !keys.iter().all(PubKey::is_fully_valid);
    assert!(is_taken_again(&one) || is_refused, "our own descriptor");
}

/// A PSBT: what was read is written as one that reads the same.
pub fn psbt(data: &[u8]) {
    let Ok(psbt) = decode_raw_psbt(data) else {
        return;
    };
    let bytes = psbt.to_bytes().expect("a PSBT that was read");
    // This runs the scripts and the signatures of each input.
    let _ = analyze_psbt(psbt, &PsbtInputSigner::default());
    let again = decode_raw_psbt(&bytes).expect("our own PSBT");
    assert!(again.to_bytes().expect("a PSBT that was read") == bytes);
}

/// What a connection made of its bytes: each request, and why it was closed.
fn requests(chunks: &[&[u8]]) -> Vec<String> {
    let mut connection = Connection::new();
    let mut found = Vec::new();
    for chunk in chunks {
        connection.receive(chunk);
        loop {
            match connection.try_read_request(0, 0) {
                ReadOutcome::Complete(request) => {
                    found.push(format!("{:?} {:?}", request.uri(), request.body()));
                    connection.reply_queued(true);
                }
                ReadOutcome::Incomplete => break,
                ReadOutcome::Rejected(rejection) => {
                    found.push(format!("{:?}", rejection.error));
                    return found;
                }
                outcome => panic!("nothing is held and nobody is busy: {outcome:?}"),
            }
        }
    }
    found
}

/// HTTP requests, one after the other on one connection: however the bytes are cut, they are the same requests.
pub fn http(data: &[u8]) {
    let chunks = pieces(data);
    let whole = chunks.concat();
    assert_eq!(requests(&chunks), requests(&[&whole]));
}

/// A frame between two of our processes: a message has one encoding (SE-017).
pub fn message(data: &[u8]) {
    if let Ok(message) = Message::decode(data) {
        assert!(message.encode().expect("a message that was read") == data);
    }
}

/// What the wallet process asks of an external signer: a request that is taken is the one that its frame says.
pub fn signer_request(data: &[u8]) {
    let mut reader = RequestReader::new();
    let mut stream = data;
    let mut at = 0;
    loop {
        match reader.read(&mut stream) {
            Ok(Received::Request(request)) => {
                let end = data.len() - stream.len();
                let frame = request_frame(&request).expect("a request that was read");
                assert!(data.get(at..end) == Some(frame.as_slice()));
                at = end;
            }
            Ok(Received::Part) => {}
            Ok(Received::Nothing | Received::End) | Err(_) => return,
        }
    }
}

/// What an external signer answers: the list of signers, a PSBT of ours and what came back for it. The one that is taken
/// is of our transaction (SE-033).
pub fn signer_reply(data: &[u8]) {
    let pieces = pieces(data);
    let [list, psbt, signed, ..] = pieces.as_slice() else {
        return;
    };
    let says = |request: &Request| {
        Ok(match request {
            Request::Enumerate => Reply::Enumerated {
                command: b"signer".to_vec(),
                line: list.to_vec(),
            },
            _ => Reply::Line(signed.to_vec()),
        })
    };
    let Ok(signers) = ExternalSigner::enumerate(&says) else {
        return;
    };
    let Ok(psbt) = decode_raw_psbt(psbt) else {
        return;
    };
    for signer in &signers {
        if let Ok(Ok(signed)) = signer.sign_transaction(&psbt, false) {
            assert!(signed.unsigned_tx() == psbt.unsigned_tx());
        }
    }
}

/// A transaction: our two readers, the wallet's and the one that walks over a block, take the same bytes. And a block.
pub fn transaction(data: &[u8]) {
    let mut reader = Reader::new(data);
    let read = Transaction::unserialize(&mut reader, true)
        .ok()
        .filter(|_| reader.is_empty());
    let walked = txid_of(data);
    assert_eq!(
        read.as_ref().map(|tx| tx.txid().0),
        walked.map(|txid| *txid.as_bytes())
    );
    if let Some(tx) = read {
        assert!(tx.to_bytes() == data);
    }

    let Some(header) = data.get(..HEADER_SIZE) else {
        return;
    };
    let hash = rbw_chainlink::BlockHash::from_bytes(sha256d(&[header]));
    let _ = RawBlock::checked(data.to_vec(), &hash);
    if let Some(block) = RawBlock::unchecked(data.to_vec(), &hash) {
        let ids = block.txids();
        let transactions = block.transactions();
        assert_eq!(ids.map(|ids| ids.len()), transactions.map(|txs| txs.len()));
    }
}

/// A block's filter, from the node: any bytes; and one of ours, which has every script that it was made of.
pub fn filter(data: &[u8]) {
    let pieces = pieces(data);
    let Some((raw, scripts)) = pieces.split_first() else {
        return;
    };
    let block = rbw_chainlink::BlockHash::from_bytes([7; 32]);
    if let Some(filter) = BasicFilter::checked(raw.to_vec(), &block) {
        assert!(filter.bytes() == *raw);
        let _ = filter.match_any(scripts.iter().copied());
    }
    let ours = BasicFilter::of_scripts(scripts.iter().copied(), &block);
    for script in scripts {
        assert!(ours.match_any([*script]));
    }
    assert!(BasicFilter::checked(ours.bytes().to_vec(), &block) == Some(ours));
}

/// An address or a key as text, on each chain.
pub fn address(data: &[u8]) {
    for params in [&MAIN, &TESTNET, &REGTEST] {
        one_address(data, params);
    }
}

fn one_address(data: &[u8], params: &'static AddressParams) {
    if let Ok(destination) = decode_destination(data, params) {
        let text = encode_destination(&destination, params);
        // As in Core there may be white space around one in base58, and none around one in bech32.
        let given = match &destination {
            Destination::PubKeyHash(_) | Destination::ScriptHash(_) => trim_bytes(data),
            _ => data,
        };
        assert!(text.as_bytes().eq_ignore_ascii_case(given));
        assert_eq!(decode_destination(&text, params), Ok(destination));
    }
    if let Some(key) = decode_secret(data, params) {
        assert!(encode_secret(&key, params).expose().as_bytes() == trim_bytes(data));
    }
    if let Some(key) = decode_ext_key(data, params) {
        assert!(encode_ext_key(&key, params).expose().as_bytes() == trim_bytes(data));
    }
    if let Some(key) = decode_ext_pub_key(data, params) {
        let text = encode_ext_pub_key(&key, params).expect("a key that was read");
        assert!(text.expose().as_bytes() == trim_bytes(data));
    }
}

/// One record of a wallet: what is read is written as a record that reads the same.
pub fn record(data: &[u8]) {
    let pieces = pieces(data);
    let [key, value, ..] = pieces.as_slice() else {
        return;
    };
    if let Ok(Decoded::Record(record)) = Record::decode(key, value) {
        let Some(value) = record.value() else {
            return;
        };
        let again = Record::decode(&record.key(), value.expose());
        assert!(again.is_ok_and(|again| again == Decoded::Record(record)));
    }
}

fn settings() -> Settings {
    Settings {
        network: MessageStart::MAIN,
        client_name: "Bitcoin Core".to_owned(),
        log: Log::none(),
    }
}

/// The records of a whole wallet, any at all: keys and values in turn.
pub fn wallet(data: &[u8]) {
    let _ = loads(data);
}

/// Whether they are a wallet.
pub fn loads(data: &[u8]) -> bool {
    let database = Database::in_memory(settings()).expect("a database");
    let mut batch = WalletBatch::new(&database).expect("a batch");
    let pieces = pieces(data);
    for [key, value] in pieces.as_chunks::<2>().0 {
        batch.raw().write(key, value, true).expect("a record");
    }
    let options = LoadOptions {
        wallet_name: "w".to_owned(),
        external_signer: true,
    };
    // Each address costs time and memory, as in Core. For a file of another program there is a limit (`spec/05` WF-184); here it
    // is lower, for the sake of the many runs.
    let check = LoadCheck::new(&MAIN, 1).with_at_most(10_000);
    load_wallet(&batch, &options, &check, &Log::none()).is_ok()
}

/// A folder of this process, for what is not read from memory.
fn folder() -> PathBuf {
    thread_local! {
        static FOLDER: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    }
    FOLDER.with_borrow_mut(|folder| {
        folder
            .get_or_insert_with(|| {
                let id = std::process::id();
                let thread = format!("{:?}", std::thread::current().id());
                let thread: String = thread.chars().filter(char::is_ascii_digit).collect();
                let path = std::env::temp_dir().join(format!("rbw-fuzz-{id}-{thread}"));
                fs::create_dir_all(&path).expect("a folder");
                path
            })
            .clone()
    })
}

/// A dump without its last line, the checksum.
pub fn dump(data: &[u8]) {
    let _ = makes(data);
}

/// Whether it is made into a wallet.
pub fn makes(data: &[u8]) -> bool {
    let folder = folder();
    let file = folder.join("dump");
    let mut text = data.to_vec();
    if !text.ends_with(b"\n") {
        text.push(b'\n');
    }
    let checksum = hex_str(&sha256d(&[&text]));
    text.extend_from_slice(format!("checksum,{checksum}\n").as_bytes());
    fs::write(&file, text).expect("the dump");
    let wallet = folder.join("w");
    let rails = Rails {
        wallet_name: "w".to_owned(),
        copies_dir: folder.join("copies"),
        state_dir: folder.join("state"),
        version: "fuzz".to_owned(),
        allow_network_fs: true,
        force_journal: false,
    };
    let file = file.to_str().expect("a path of ours");
    let made = create_from_dump(file, "w", &wallet, &rails, settings()).is_ok();
    assert_eq!(made, wallet.exists(), "a wallet that was not made is gone");
    for path in [wallet, folder.join("copies"), folder.join("state")] {
        let _ = fs::remove_dir_all(path);
    }
    made
}

/// Fails for one input, which no blind search finds. The first three bytes need the fuzzer to see which code it reached,
/// the other eight which values were compared. When it does not find them in seconds, it sees neither, and it means nothing
/// that the other targets found nothing.
pub fn control(data: &[u8]) {
    let [b'f', rest @ ..] = data else { return };
    let [b'u', rest @ ..] = rest else { return };
    let [b'z', rest @ ..] = rest else { return };
    assert!(
        !rest.starts_with(b"found me"),
        "the negative control was found"
    );
}
