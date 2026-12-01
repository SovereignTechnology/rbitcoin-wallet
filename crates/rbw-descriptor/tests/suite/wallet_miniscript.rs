//! `core:test/functional/wallet_miniscript.py` as far as no node is needed: every descriptor of it is parsed, printed, expanded and
//! inferred, and its signing test is made here with the keys, `Satisfy` and the interpreter, without a PSBT or a wallet.
//!
//! The descriptors are read out of Core's file (`tests/data/core-32.1/functional/PROVENANCE.md`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use rbw_coreutil::{hex_str, try_parse_hex};
use rbw_descriptor::{
    Descriptor, FlatSigningProvider, ScriptId, SigningProvider, descriptor_checksum,
    infer_descriptor, parse,
};
use rbw_keys::hash::sha256;
use rbw_keys::params::REGTEST;
use rbw_keys::serialize::{SizeCounter, write_bytes};
use rbw_keys::sighash::{
    PrecomputedTransactionData, SIGHASH_ALL, SIGHASH_DEFAULT, Tapscript, schnorr_signature_hash,
    witness_v0_signature_hash,
};
use rbw_keys::taproot::tapleaf_hash;
use rbw_keys::{KeyId, OutPoint, PubKey, Script, Transaction, TxIn, TxOut, XOnlyPubKey};
use rbw_miniscript::{Availability, Context, FromScriptContext, MiniscriptContext, Satisfier};
use rbw_script::{SignatureChecker, TransactionSignatureChecker, VerifyFlags, verify_script};

/// The file's sha256 in Core's v32.1 tree.
const SHA256: &str = "9745729019ac17319ac815769fed762c1d592e9713f52b9feb3d28c73c9f88ca";

const AMOUNT: i64 = 1_000_000;

/// An entry of `DESCS_PRIV`.
#[derive(Clone, Default)]
struct Signing {
    descriptor: String,
    sequence: Option<u32>,
    lock_time: Option<u32>,
    signatures: usize,
    stack_size: Option<usize>,
    preimages: BTreeMap<Vec<u8>, Vec<u8>>,
}

/// What is read out of the file.
struct File {
    lists: BTreeMap<&'static str, Vec<String>>,
    watch_only: Vec<String>,
    signing: Vec<Signing>,
}

/// The text in the first quotes of a line.
fn quoted(line: &str) -> &str {
    let (_, rest) = line.split_once('"').expect("a text");
    rest.rsplit_once('"').expect("a text").0
}

/// The value of a Python f-string: names with an index, and `replace`.
fn format_string(text: &str, lists: &BTreeMap<&str, Vec<String>>) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find(['{', '}']) {
        out += &rest[..at];
        let brace = &rest[at..=at];
        rest = &rest[at + 1..];
        if let Some(after) = rest.strip_prefix(brace) {
            out += brace;
            rest = after;
            continue;
        }
        assert_eq!(brace, "{");
        let (expression, after) = rest.split_once('}').expect("an expression");
        rest = after;
        let (name, expression) = expression.split_once('[').expect("an index");
        let (index, method) = expression.split_once(']').expect("an index");
        let value = &lists[name][index.parse::<usize>().unwrap()];
        if method.is_empty() {
            out += value;
        } else {
            assert_eq!(method, ".replace('multi', 'multi_a')");
            out += &value.replace("multi", "multi_a");
        }
    }
    out + rest
}

/// A number of a dictionary.
fn entry(line: &str, name: &str) -> Option<Option<u32>> {
    let value = line.strip_prefix(&format!("\"{name}\": "))?;
    let value = value.strip_suffix(',').unwrap();
    Some((value != "None").then(|| value.parse().unwrap()))
}

fn load() -> File {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/core-32.1/functional/wallet_miniscript.py");
    let bytes = fs::read(path).expect("a vendored file");
    assert_eq!(hex_str(&sha256(&bytes)), SHA256, "the file is not Core's");
    let text = String::from_utf8(bytes).unwrap();
    let mut file = File {
        lists: BTreeMap::new(),
        watch_only: Vec::new(),
        signing: Vec::new(),
    };
    let mut section = "";
    for line in text.lines() {
        let (head, line) = (!line.starts_with(' '), line.trim());
        if head {
            section = [
                "TPRVS",
                "TPUBS",
                "PUBKEYS",
                "P2WSH_MINISCRIPTS",
                "DESCS",
                "DESCS_PRIV",
            ]
            .into_iter()
            .find(|name| line == format!("{name} = ["))
            .unwrap_or_default();
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        match section {
            "TPRVS" | "TPUBS" | "PUBKEYS" => {
                let list = file.lists.entry(section).or_default();
                list.push(quoted(line).to_owned());
            }
            "P2WSH_MINISCRIPTS" => {
                let value = format_string(quoted(line), &file.lists);
                file.lists.entry(section).or_default().push(value);
            }
            "DESCS" if line.starts_with("*[") => {
                assert_eq!(line, "*[f\"wsh({ms})\" for ms in P2WSH_MINISCRIPTS],");
                let list = &file.lists["P2WSH_MINISCRIPTS"];
                let all = list.iter().map(|miniscript| format!("wsh({miniscript})"));
                file.watch_only.extend(all);
            }
            "DESCS" => file
                .watch_only
                .push(format_string(quoted(line), &file.lists)),
            "DESCS_PRIV" if line == "{" => file.signing.push(Signing::default()),
            "DESCS_PRIV" => {
                let last = file.signing.last_mut().unwrap();
                if let Some(text) = line.strip_prefix("\"desc\": ") {
                    last.descriptor = format_string(quoted(text), &file.lists);
                } else if let Some(sequence) = entry(line, "sequence") {
                    last.sequence = sequence;
                } else if let Some(lock_time) = entry(line, "locktime") {
                    last.lock_time = lock_time;
                } else if let Some(count) = entry(line, "sigs_count") {
                    last.signatures = usize::try_from(count.unwrap()).unwrap();
                } else if let Some(size) = entry(line, "stack_size") {
                    last.stack_size = size.map(|size| usize::try_from(size).unwrap());
                } else if let Some((hash, preimage)) = line.split_once("\": \"") {
                    last.preimages.insert(
                        try_parse_hex(&hash[1..]).unwrap(),
                        try_parse_hex(preimage.trim_end_matches('"')).unwrap(),
                    );
                }
            }
            _ => {}
        }
    }
    file
}

fn parsed(text: &str) -> (Descriptor, FlatSigningProvider) {
    let mut keys = FlatSigningProvider::new();
    let with_checksum = format!("{text}#{}", descriptor_checksum(text));
    match parse(&with_checksum, &REGTEST, &mut keys, true) {
        Ok(mut list) => {
            assert_eq!(list.len(), 1);
            (list.remove(0), keys)
        }
        Err(error) => panic!("{}", error.message()),
    }
}

fn error(text: &str) -> String {
    let mut keys = FlatSigningProvider::new();
    let error = parse(text, &REGTEST, &mut keys, false).unwrap_err();
    error.message().to_owned()
}

/// The one script of a descriptor at a position, with what it needs to be solved.
fn expanded(
    descriptor: &Descriptor,
    keys: &FlatSigningProvider,
    position: u32,
) -> (Script, FlatSigningProvider) {
    let mut out = FlatSigningProvider::new();
    let mut scripts = descriptor
        .expand(position, keys, &mut out, None)
        .expect("a script");
    assert_eq!(scripts.len(), 1);
    (scripts.remove(0), out)
}

#[test]
fn file_is_read() {
    let file = load();
    let lengths: Vec<usize> = ["TPRVS", "TPUBS", "PUBKEYS", "P2WSH_MINISCRIPTS"]
        .iter()
        .map(|name| file.lists[name].len())
        .collect();
    assert_eq!(lengths, [3, 7, 7, 4]);
    assert_eq!(file.watch_only.len(), 8);
    assert_eq!(file.signing.len(), 17);
    assert_eq!(
        file.signing
            .iter()
            .filter(|case| case.stack_size.is_none())
            .count(),
        3
    );
    assert_eq!(
        file.signing
            .iter()
            .filter(|case| !case.preimages.is_empty())
            .count(),
        1
    );
}

/// `watchonly_test`.
#[test]
fn watch_only() {
    for text in load().watch_only {
        let (descriptor, keys) = parsed(&text);
        assert!(keys.keys.is_empty());
        assert!(descriptor.is_solvable() && descriptor.is_range());
        assert!(descriptor.warnings().is_empty());
        assert_eq!(
            descriptor.to_string().expose(),
            format!("{text}#{}", descriptor_checksum(&text))
        );
        for position in [0, 1] {
            let (script, out) = expanded(&descriptor, &keys, position);
            let inferred = infer_descriptor(&script, &out, &REGTEST);
            assert!(inferred.is_solvable());
            assert!(expanded(&inferred, &keys, 0).0 == script);
            let kind = text.split('(').next().unwrap();
            assert!(inferred.to_string().expose().starts_with(kind));
        }
    }
}

/// Signs for one script: `WshSatisfier` and `TapSatisfier` (`core:src/script/sign.cpp:415-543`).
struct Signer<'a> {
    kind: MiniscriptContext,
    script: &'a Script,
    case: &'a Signing,
    provider: &'a FlatSigningProvider,
    transaction: &'a Transaction,
    data: &'a PrecomputedTransactionData,
    /// The keys that have signed.
    signed: BTreeSet<Vec<u8>>,
}

impl Signer<'_> {
    fn checker(&self) -> TransactionSignatureChecker<'_> {
        TransactionSignatureChecker::new(self.transaction, 0, AMOUNT, Some(self.data))
    }
}

impl Context for Signer<'_> {
    /// The bytes that are pushed.
    type Key = Vec<u8>;

    fn ms_context(&self) -> MiniscriptContext {
        self.kind
    }

    fn key_compare(&self, a: &Vec<u8>, b: &Vec<u8>) -> bool {
        a < b
    }
}

impl FromScriptContext for Signer<'_> {
    fn key_from_pk_bytes(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
        let good = if self.kind.is_tapscript() {
            bytes.len() == 32
        } else {
            PubKey::from_slice(bytes).is_valid()
        };
        good.then(|| bytes.to_vec())
    }

    fn key_from_pkh_bytes(&mut self, hash: &[u8]) -> Option<Vec<u8>> {
        let id = KeyId(hash.try_into().unwrap());
        let key = self.provider.get_pub_key(&id)?;
        Some(if self.kind.is_tapscript() {
            XOnlyPubKey::from_pub_key(&key)?.0.to_vec()
        } else {
            key.as_bytes().to_vec()
        })
    }
}

impl Satisfier for Signer<'_> {
    fn to_pk_bytes(&self, key: &Vec<u8>) -> Vec<u8> {
        key.clone()
    }

    fn sign(&mut self, key: &Vec<u8>) -> (Availability, Vec<u8>) {
        let signature = if self.kind.is_tapscript() {
            let x_only = XOnlyPubKey(key.as_slice().try_into().unwrap());
            let private = x_only
                .key_ids()
                .iter()
                .find_map(|id| self.provider.get_key(id));
            private.map(|private| {
                let leaf = Tapscript::new(tapleaf_hash(0xc0, self.script.as_bytes()));
                let hash = schnorr_signature_hash(
                    self.transaction,
                    0,
                    SIGHASH_DEFAULT,
                    self.data,
                    None,
                    Some(&leaf),
                );
                let signature = private.sign_schnorr(&hash.unwrap(), None, &[0; 32]);
                signature.unwrap().to_vec()
            })
        } else {
            let private = self.provider.get_key(&PubKey::from_slice(key).id());
            private.map(|private| {
                let hash = witness_v0_signature_hash(
                    self.script,
                    self.transaction,
                    0,
                    i32::from(SIGHASH_ALL),
                    AMOUNT,
                    Some(self.data),
                );
                let mut signature = private.sign(&hash.unwrap()).unwrap();
                signature.push(SIGHASH_ALL);
                signature
            })
        };
        match signature {
            Some(signature) => {
                self.signed.insert(key.clone());
                (Availability::Yes, signature)
            }
            None => (Availability::No, Vec::new()),
        }
    }

    fn check_after(&mut self, value: u32) -> bool {
        self.checker().check_lock_time(i64::from(value))
    }

    fn check_older(&mut self, value: u32) -> bool {
        self.checker().check_sequence(i64::from(value))
    }

    fn sat_sha256(&mut self, hash: &[u8]) -> (Availability, Vec<u8>) {
        match self.case.preimages.get(hash) {
            Some(preimage) => (Availability::Yes, preimage.clone()),
            None => (Availability::No, Vec::new()),
        }
    }

    fn sat_ripemd160(&mut self, _hash: &[u8]) -> (Availability, Vec<u8>) {
        (Availability::No, Vec::new())
    }

    fn sat_hash256(&mut self, _hash: &[u8]) -> (Availability, Vec<u8>) {
        (Availability::No, Vec::new())
    }

    fn sat_hash160(&mut self, _hash: &[u8]) -> (Availability, Vec<u8>) {
        (Availability::No, Vec::new())
    }
}

/// `signing_test`: the number of signatures that can be made, and the witness, which is valid.
fn signing_test(case: &Signing) {
    let (descriptor, keys) = parsed(&case.descriptor);
    let answer = descriptor.to_private_string(&keys);
    assert!(answer.has_private_key);
    assert!(answer.text.unwrap().expose().starts_with(&case.descriptor));
    let (script_pub_key, mut provider) = expanded(&descriptor, &keys, 0);
    descriptor.expand_private(0, &keys, &mut provider);
    let spent = TxOut {
        value: AMOUNT,
        script_pub_key: script_pub_key.clone(),
    };
    let transaction = Transaction {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: rbw_keys::Txid([7; 32]),
                index: 0,
            },
            script_sig: Script::new(),
            sequence: case.sequence.unwrap_or(0xffff_fffd),
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: 900_000,
            script_pub_key: Script::new().int(0).data(&[3; 20]),
        }],
        lock_time: case.lock_time.unwrap_or(0),
    };
    let data = PrecomputedTransactionData::new(&transaction, vec![spent], true).unwrap();

    // Each script with what comes after it in the witness.
    let mut scripts: Vec<(Script, Vec<Vec<u8>>)> = Vec::new();
    let kind = match script_pub_key.witness_program() {
        Some((0, program)) => {
            let id = ScriptId(rbw_keys::hash::ripemd160(program));
            scripts.push((provider.get_cscript(&id).unwrap(), Vec::new()));
            MiniscriptContext::P2wsh
        }
        Some((1, program)) => {
            let output = XOnlyPubKey(program.try_into().unwrap());
            let spend_data = provider.get_taproot_spend_data(&output).unwrap();
            for ((script, _), controls) in spend_data.scripts {
                let control = controls.into_iter().next().unwrap();
                scripts.push((Script::from(script.0), vec![control.0]));
            }
            MiniscriptContext::Tapscript
        }
        _ => panic!("no witness program"),
    };

    let mut signatures = 0;
    let mut best: Option<(usize, Vec<Vec<u8>>)> = None;
    for (script, tail) in &scripts {
        let mut signer = Signer {
            kind,
            script,
            case,
            provider: &provider,
            transaction: &transaction,
            data: &data,
            signed: BTreeSet::new(),
        };
        let node = rbw_miniscript::from_script(script, &mut signer).expect("a miniscript");
        assert!(node.is_sane());
        let satisfaction = node.satisfy(&mut signer, true).unwrap();
        signatures += signer.signed.len();
        if satisfaction.available != Availability::Yes {
            continue;
        }
        let mut witness = satisfaction.stack;
        assert!(witness.len() <= usize::try_from(node.stack_size().unwrap()).unwrap());
        witness.push(script.as_bytes().to_vec());
        witness.extend(tail.clone());
        let mut size = SizeCounter(0);
        for element in &witness {
            write_bytes(&mut size, element);
        }
        if best.as_ref().is_none_or(|(smallest, _)| size.0 < *smallest) {
            best = Some((size.0, witness));
        }
    }
    assert_eq!(signatures, case.signatures);
    assert_eq!(
        best.as_ref().map(|(_, witness)| witness.len()),
        case.stack_size
    );
    if let Some((size, witness)) = best {
        let checker = TransactionSignatureChecker::new(&transaction, 0, AMOUNT, Some(&data));
        assert_eq!(
            verify_script(
                &Script::new(),
                &script_pub_key,
                &witness,
                VerifyFlags::STANDARD,
                &checker
            ),
            Ok(())
        );
        // What coin selection counts on.
        if kind == MiniscriptContext::P2wsh {
            let limit = descriptor.max_satisfaction_weight(true).unwrap();
            assert!(i64::try_from(size).unwrap() <= limit);
            let elements = descriptor.max_satisfaction_elems().unwrap();
            assert!(i64::try_from(witness.len()).unwrap() <= elements);
        }
    }
}

#[test]
fn signing() {
    for case in load().signing {
        signing_test(&case);
    }
}

/// The descriptors that are refused (`core:test/functional/wallet_miniscript.py:333-362`).
#[test]
fn refused() {
    assert_eq!(
        error("wsh(and_b(ripemd160(1fd9b55a054a2b3f658d97e6b84cf3ee00be429a),a:1))"),
        "and_b(ripemd160(1fd9b55a054a2b3f658d97e6b84cf3ee00be429a),a:1) is not sane: witnesses without signature exist"
    );
    assert_eq!(error("wsh(0)"), "0 is not satisfiable");
}

/// The largest script there can be in a leaf, and one byte more (`core:test/functional/wallet_miniscript.py:380-403`).
#[test]
fn largest_tapscript() {
    let lists = load().lists;
    let (private, public) = (&lists["TPRVS"][0], &lists["PUBKEYS"][0]);
    let miniscript = format!("{}:pk({private}/*)", "n".repeat(329_482 - 33 - 1));
    signing_test(&Signing {
        descriptor: format!("tr({public},{miniscript})"),
        signatures: 1,
        stack_size: Some(3),
        ..Signing::default()
    });
    let message = error(&format!("tr({public},n{miniscript})"));
    assert!(message.ends_with("' is not a valid descriptor function"));
}
