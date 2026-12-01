//! `core:src/test/sighash_tests.cpp`, test by test, and checks of real signatures from `tx_valid.json`.

use std::collections::BTreeMap;

use rbw_coreutil::hex_str;
use rbw_keys::opcode::*;
use rbw_keys::serialize::{Reader, Sink};
use rbw_keys::sighash::{
    PrecomputedTransactionData, SIGHASH_ALL, SIGHASH_ANYONECANPAY, SIGHASH_NONE, SIGHASH_SINGLE,
    Tapscript, annex_hash, find_and_delete, legacy_signature_hash, schnorr_signature_hash,
    sighash_from_str, witness_v0_signature_hash,
};
use rbw_keys::solver::{TxoutType, solve};
use rbw_keys::transaction::SEQUENCE_FINAL;
use rbw_keys::{OutPoint, PubKey, Script, Transaction, TxIn, TxOut, Txid};

use crate::rng::Rng;
use crate::vectors::{elements, hex, load, text};

/// `uint256::ONE`.
fn one() -> [u8; 32] {
    let mut one = [0; 32];
    one[0] = 1;
    one
}

/// `SignatureHashOld` (`core:src/test/sighash_tests.cpp:27-84`): "Old script.cpp SignatureHash function", which changes a
/// copy of the transaction.
fn signature_hash_old(script: &Script, of: &Transaction, input: usize, hash_type: i32) -> [u8; 32] {
    if input >= of.inputs.len() {
        return one();
    }
    let mut transaction = of.clone();
    let (script, _) = find_and_delete(script, &Script::new().op(OP_CODESEPARATOR));
    for other in &mut transaction.inputs {
        other.script_sig = Script::new();
    }
    transaction.inputs[input].script_sig = script;
    let kind = hash_type & 0x1f;
    if kind == i32::from(SIGHASH_NONE) {
        transaction.outputs.clear();
    } else if kind == i32::from(SIGHASH_SINGLE) {
        if input >= transaction.outputs.len() {
            return one();
        }
        transaction.outputs.truncate(input + 1);
        for output in &mut transaction.outputs[..input] {
            *output = TxOut::default();
        }
    }
    if kind == i32::from(SIGHASH_NONE) || kind == i32::from(SIGHASH_SINGLE) {
        for (index, other) in transaction.inputs.iter_mut().enumerate() {
            if index != input {
                other.sequence = 0;
            }
        }
    }
    if hash_type & i32::from(SIGHASH_ANYONECANPAY) != 0 {
        transaction.inputs = vec![transaction.inputs[input].clone()];
    }
    let mut hasher = rbw_keys::hash::HashWriter::new();
    hasher.put(&transaction.to_bytes_without_witness());
    hasher.put(&hash_type.to_le_bytes());
    hasher.get_hash()
}

fn random_script(rng: &mut Rng) -> Script {
    let opcodes = [
        OP_0,
        OP_1,
        OP_2,
        OP_3,
        OP_CHECKSIG,
        OP_IF,
        OP_VERIF,
        OP_RETURN,
        OP_CODESEPARATOR,
    ];
    let mut script = Script::new();
    for _ in 0..rng.below(10) {
        script = script.op(*rng.pick(&opcodes));
    }
    script
}

fn random_u32(rng: &mut Rng) -> u32 {
    u32::from_le_bytes(rng.array())
}

fn random_transaction(rng: &mut Rng, single: bool) -> Transaction {
    let mut transaction = Transaction {
        version: random_u32(rng),
        ..Transaction::default()
    };
    transaction.lock_time = if rng.one_in(2) { random_u32(rng) } else { 0 };
    let inputs = rng.below(4) + 1;
    let outputs = if single { inputs } else { rng.below(4) + 1 };
    for _ in 0..inputs {
        transaction.inputs.push(TxIn {
            prevout: OutPoint {
                txid: Txid(rng.array()),
                index: u32::try_from(rng.below(4)).unwrap(),
            },
            script_sig: random_script(rng),
            sequence: if rng.one_in(2) {
                random_u32(rng)
            } else {
                SEQUENCE_FINAL
            },
            witness: Vec::new(),
        });
    }
    for _ in 0..outputs {
        transaction.outputs.push(TxOut {
            value: i64::try_from(rng.next() % 2_100_000_000_000_001).unwrap(),
            script_pub_key: random_script(rng),
        });
    }
    transaction
}

#[test]
fn sighash_test() {
    let mut rng = Rng::new(122);
    // Core runs 50000 of them.
    for i in 0..20_000 {
        let hash_type = i32::from_le_bytes(rng.array());
        // Core always gives a SINGLE an output; here now and then not.
        let single = hash_type & 0x1f == i32::from(SIGHASH_SINGLE) && !rng.one_in(4);
        let transaction = random_transaction(&mut rng, single);
        let script = random_script(&mut rng);
        let input = rng.below(transaction.inputs.len());
        assert_eq!(
            legacy_signature_hash(&script, &transaction, input, hash_type),
            Some(signature_hash_old(&script, &transaction, input, hash_type)),
            "{i}"
        );
        assert_eq!(
            legacy_signature_hash(&script, &transaction, transaction.inputs.len(), hash_type),
            None
        );
    }
    // Every byte as a type, at every input and with fewer outputs than inputs.
    let mut transaction = random_transaction(&mut rng, true);
    while transaction.inputs.len() < 3 {
        transaction = random_transaction(&mut rng, true);
    }
    transaction.outputs.truncate(1);
    let script = Script::new()
        .op(OP_CODESEPARATOR)
        .op(OP_1)
        .op(OP_CODESEPARATOR);
    for hash_type in 0..=255 {
        for input in 0..transaction.inputs.len() {
            let hash = legacy_signature_hash(&script, &transaction, input, hash_type).unwrap();
            assert_eq!(
                hash,
                signature_hash_old(&script, &transaction, input, hash_type),
                "{hash_type} {input}"
            );
            // The SIGHASH_SINGLE bug.
            assert_eq!(hash == one(), hash_type & 0x1f == 3 && input > 0);
        }
    }
}

#[test]
fn sighash_from_data() {
    let tests = load("sighash.json");
    let mut count = 0;
    for (i, test) in elements(&tests).iter().enumerate() {
        if test.len() == 1 {
            continue;
        }
        let bytes = hex(text(test.at(0)));
        let mut reader = Reader::new(&bytes);
        let transaction = Transaction::unserialize(&mut reader, true).unwrap();
        assert!(reader.is_empty());
        let script = Script::from(hex(text(test.at(1))));
        let input = usize::try_from(test.at(2).get_int::<i64>().unwrap()).unwrap();
        let hash_type = test.at(3).get_int::<i32>().unwrap();
        let mut hash = legacy_signature_hash(&script, &transaction, input, hash_type).unwrap();
        // `GetHex` writes the last byte first.
        hash.reverse();
        assert_eq!(hex_str(&hash), text(test.at(4)), "{i}");
        count += 1;
    }
    assert_eq!(count, 500);
}

// The rest is ours.

#[test]
fn a_script_that_cannot_be_read_to_its_end() {
    // `core:src/script/interpreter.cpp:1282-1302`: the length that is written is that of all bytes, and the bytes end where
    // reading did. Scripts with an opcode cut short cannot run, but the hash of one can be asked for.
    let mut rng = Rng::new(1282);
    let transaction = random_transaction(&mut rng, false);
    let expected = |length: u8, body: &[u8]| {
        let mut hasher = rbw_keys::hash::HashWriter::new();
        hasher.put(&transaction.version.to_le_bytes());
        hasher.put(&[1]);
        let own = &transaction.inputs[0];
        own.prevout.serialize(&mut hasher);
        hasher.put(&[length]);
        hasher.put(body);
        hasher.put(&own.sequence.to_le_bytes());
        hasher.put(&[0]);
        hasher.put(&transaction.lock_time.to_le_bytes());
        hasher.put(&0x82i32.to_le_bytes());
        Some(hasher.get_hash())
    };
    for (script, length, body) in [
        (vec![OP_1, OP_2], 2, vec![OP_1, OP_2]),
        // A push of three bytes of which there is one.
        (vec![OP_1, 3, 9], 3, vec![OP_1, 3]),
        (vec![OP_1, OP_CODESEPARATOR, 3, 9], 3, vec![OP_1, 3]),
        // A length cut short, and one that is there.
        (vec![OP_1, OP_PUSHDATA2, 9], 3, vec![OP_1, OP_PUSHDATA2]),
        (vec![OP_PUSHDATA1, 9, 1, 1], 4, vec![OP_PUSHDATA1, 9]),
        // A separator that is data.
        (
            vec![1, OP_CODESEPARATOR, OP_CODESEPARATOR],
            2,
            vec![1, OP_CODESEPARATOR],
        ),
    ] {
        assert_eq!(
            legacy_signature_hash(&Script::from(script), &transaction, 0, 0x82),
            expected(length, &body)
        );
    }
}

#[test]
fn names_of_hash_types() {
    for (name, hash_type) in [
        ("DEFAULT", 0),
        ("ALL", 1),
        ("ALL|ANYONECANPAY", 0x81),
        ("NONE", 2),
        ("NONE|ANYONECANPAY", 0x82),
        ("SINGLE", 3),
        ("SINGLE|ANYONECANPAY", 0x83),
    ] {
        assert_eq!(sighash_from_str(name), Ok(hash_type));
    }
    for name in ["", "all", "ALL ", "DEFAULT|ANYONECANPAY", "ALL|SINGLE"] {
        assert_eq!(
            sighash_from_str(name),
            Err(format!("'{name}' is not a valid sighash parameter."))
        );
    }
    assert_eq!(SIGHASH_ALL, 1);
}

#[test]
fn the_cache_changes_no_segwit_hash() {
    let mut rng = Rng::new(143);
    for _ in 0..500 {
        let mut transaction = random_transaction(&mut rng, false);
        let script = random_script(&mut rng);
        let amount = i64::from_le_bytes(rng.array());
        let hash_type = if rng.one_in(2) {
            i32::from_le_bytes(rng.array())
        } else {
            *rng.pick(&[1, 2, 3, 0x81, 0x82, 0x83])
        };
        let cache = PrecomputedTransactionData::new(&transaction, Vec::new(), true).unwrap();
        assert!(cache.is_bip143_ready() && !cache.is_bip341_ready());
        for input in 0..transaction.inputs.len() {
            let hash = |cache| {
                witness_v0_signature_hash(&script, &transaction, input, hash_type, amount, cache)
            };
            assert!(hash(None).is_some());
            assert_eq!(hash(None), hash(Some(&cache)));
        }
        assert_eq!(
            witness_v0_signature_hash(
                &script,
                &transaction,
                transaction.inputs.len(),
                hash_type,
                amount,
                None
            ),
            None
        );
        // Without `force` and without a witness, nothing is computed (`core:src/script/interpreter.cpp:1423-1443`).
        let idle = PrecomputedTransactionData::new(&transaction, Vec::new(), false).unwrap();
        assert!(!idle.is_bip143_ready() && !idle.is_bip341_ready());
        // A witness for an output nothing is known of counts as version 0.
        transaction.inputs[0].witness.push(vec![1]);
        let seen = PrecomputedTransactionData::new(&transaction, Vec::new(), false).unwrap();
        assert!(seen.is_bip143_ready() && !seen.is_bip341_ready());
        // And one of the size and the first byte of taproot as that.
        let spent = vec![
            TxOut {
                value: 1,
                script_pub_key: Script::new().op(OP_1).data(&[2; 32]),
            };
            transaction.inputs.len()
        ];
        let seen = PrecomputedTransactionData::new(&transaction, spent, false).unwrap();
        assert!(!seen.is_bip143_ready() && seen.is_bip341_ready());
    }
}

#[test]
fn what_a_taproot_hash_commits_to() {
    let mut rng = Rng::new(341);
    let mut transaction = random_transaction(&mut rng, true);
    while transaction.inputs.len() < 2 {
        transaction = random_transaction(&mut rng, true);
    }
    let spent: Vec<TxOut> = transaction
        .inputs
        .iter()
        .map(|_| TxOut {
            value: 5,
            script_pub_key: random_script(&mut rng),
        })
        .collect();
    fn hash(
        transaction: &Transaction,
        spent: &[TxOut],
        hash_type: u8,
        annex: Option<&[u8; 32]>,
        tapscript: Option<&Tapscript>,
    ) -> [u8; 32] {
        let cache = PrecomputedTransactionData::new(transaction, spent.to_vec(), true).unwrap();
        schnorr_signature_hash(transaction, 0, hash_type, &cache, annex, tapscript).unwrap()
    }
    for hash_type in [0, 1, 2, 3, 0x81, 0x82, 0x83] {
        let plain = hash(&transaction, &spent, hash_type, None, None);
        let any = hash_type & 0x80 != 0;
        let outputs = hash_type & 3;

        let annex = annex_hash(&[0x50, 1]);
        let leaf = Tapscript::new([4; 32]);
        let mut later = leaf;
        later.code_separator_position = 7;
        let mut all = vec![
            plain,
            hash(&transaction, &spent, hash_type, Some(&annex), None),
            hash(&transaction, &spent, hash_type, None, Some(&leaf)),
            hash(&transaction, &spent, hash_type, Some(&annex), Some(&leaf)),
            hash(&transaction, &spent, hash_type, None, Some(&later)),
        ];
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), 5);

        let mut other = transaction.clone();
        other.inputs[1].sequence ^= 1;
        assert_eq!(hash(&other, &spent, hash_type, None, None) == plain, any);
        let mut other = transaction.clone();
        other.inputs[0].sequence ^= 1;
        assert_ne!(hash(&other, &spent, hash_type, None, None), plain);
        let mut other_spent = spent.clone();
        other_spent[1].value += 1;
        assert_eq!(
            hash(&transaction, &other_spent, hash_type, None, None) == plain,
            any
        );
        let mut other_spent = spent.clone();
        other_spent[0].value += 1;
        assert_ne!(
            hash(&transaction, &other_spent, hash_type, None, None),
            plain
        );
        let mut other = transaction.clone();
        other.outputs[1].value ^= 1;
        assert_eq!(
            hash(&other, &spent, hash_type, None, None) == plain,
            outputs > 1
        );
        let mut other = transaction.clone();
        other.outputs[0].value ^= 1;
        assert_eq!(
            hash(&other, &spent, hash_type, None, None) == plain,
            outputs == 2
        );
        // Script signatures and witnesses are no part of it.
        let mut other = transaction.clone();
        other.inputs[0].script_sig = Script::new().op(OP_1);
        other.inputs[0].witness = vec![vec![1]];
        assert_eq!(hash(&other, &spent, hash_type, None, None), plain);
    }
}

/// `ParseScript` (`core:src/core_io.cpp:92`), as far as the scripts looked at here need it: raw bytes, numbers and names.
fn parse_script(text: &str) -> Option<Script> {
    let mut bytes = Vec::new();
    for word in text.split_ascii_whitespace() {
        if let Some(raw) = word.strip_prefix("0x") {
            bytes.extend(hex(raw));
        } else if let Ok(number) = word.parse::<i64>() {
            bytes.extend(Script::new().int(number).into_bytes());
        } else {
            let name = word.strip_prefix("OP_").unwrap_or(word);
            bytes.push(
                (OP_NOP..=MAX_OPCODE)
                    .find(|&opcode| op_name(opcode).strip_prefix("OP_") == Some(name))?,
            );
        }
    }
    Some(Script::from(bytes))
}

/// The bytes a script pushes.
fn pushes(script: &Script) -> Vec<Vec<u8>> {
    let mut ops = script.ops();
    let mut out = Vec::new();
    while let Some((_, data)) = ops.get_op() {
        out.push(data.to_vec());
    }
    out
}

/// How a signature's hash is computed.
#[derive(Clone, Copy)]
enum Kind {
    Legacy,
    WitnessV0 { amount: i64 },
}

/// Whether a signature with its hash type byte is one of a key for an input: `CheckECDSASignature`
/// (`core:src/script/interpreter.cpp:1701-1724`).
fn check(
    signature: &[u8],
    key: &[u8],
    script_code: &Script,
    transaction: &Transaction,
    input: usize,
    kind: Kind,
) -> bool {
    let Some((&hash_type, der)) = signature.split_last() else {
        return false;
    };
    let key = PubKey::from_slice(key);
    let hash_type = i32::from(hash_type);
    let hash = match kind {
        Kind::Legacy => {
            // What `CHECKSIG` does before it (`core:src/script/interpreter.cpp:340`).
            let (script, _) = find_and_delete(script_code, &Script::new().data(signature));
            legacy_signature_hash(&script, transaction, input, hash_type)
        }
        Kind::WitnessV0 { amount } => {
            witness_v0_signature_hash(script_code, transaction, input, hash_type, amount, None)
        }
    };
    hash.is_some_and(|hash| key.verify(&hash, der))
}

/// Checks the signatures of an input whose script is of a kind that can be checked without running it. `stack` is what the
/// input pushes. The number of signatures.
fn check_input(
    script: &Script,
    stack: &[Vec<u8>],
    transaction: &Transaction,
    input: usize,
    kind: Kind,
) -> usize {
    let (script_type, solutions) = solve(script);
    let verify =
        |signature: &[u8], key: &[u8]| check(signature, key, script, transaction, input, kind);
    match (script_type, stack) {
        (TxoutType::PubKey, [.., signature]) => {
            assert!(verify(signature, &solutions[0]), "{input}");
            1
        }
        (TxoutType::PubKeyHash, [.., signature, key]) => {
            assert!(verify(signature, key), "{input}");
            1
        }
        (TxoutType::Multisig, _) => {
            let keys = &solutions[1..solutions.len() - 1];
            let required = usize::from(solutions[0][0]);
            let signatures = &stack[stack.len() - required..];
            for signature in signatures {
                assert!(keys.iter().any(|key| verify(signature, key)), "{input}");
            }
            signatures.len()
        }
        _ => 0,
    }
}

#[test]
fn real_signatures() {
    let mut legacy = 0;
    let mut segwit = 0;
    for test in elements(&load("tx_valid.json")) {
        if !test.at(0).is_array() {
            continue;
        }
        let flags = text(test.at(2));
        let bytes = hex(text(test.at(1)));
        let transaction = Transaction::unserialize(&mut Reader::new(&bytes), true).unwrap();
        let mut spent = BTreeMap::new();
        for output in elements(test.at(0)) {
            let txid = Txid::from_hex(text(output.at(0))).unwrap();
            let index =
                u32::try_from(output.at(1).get_int::<i64>().unwrap() & 0xffff_ffff).unwrap();
            let amount = if output.len() > 3 {
                output.at(3).get_int::<i64>().unwrap()
            } else {
                0
            };
            spent.insert((txid.0, index), (parse_script(text(output.at(2))), amount));
        }
        for (index, input) in transaction.inputs.iter().enumerate() {
            let Some((Some(script), amount)) =
                spent.get(&(input.prevout.txid.0, input.prevout.index))
            else {
                continue;
            };
            // What a script that does more than push leaves is not looked for here.
            if !input.script_sig.is_push_only() {
                continue;
            }
            let kind = Kind::WitnessV0 { amount: *amount };
            let mut script = script.clone();
            let mut stack = pushes(&input.script_sig);
            if solve(&script).0 == TxoutType::ScriptHash && !flags.contains("P2SH") {
                let redeem = stack.pop().unwrap();
                script = Script::from(redeem);
                if script.witness_program().is_none() {
                    legacy += check_input(&script, &stack, &transaction, index, Kind::Legacy);
                    continue;
                }
            }
            let Some((version, program)) = script.witness_program() else {
                legacy += check_input(&script, &stack, &transaction, index, Kind::Legacy);
                continue;
            };
            if version != 0 || flags.contains("WITNESS,") || flags.ends_with("WITNESS") {
                continue;
            }
            let mut witness = input.witness.clone();
            let script = if program.len() == 20 {
                // "BIP143: script code is that of P2PKH".
                Script::new()
                    .op(OP_DUP)
                    .op(OP_HASH160)
                    .data(program)
                    .op(OP_EQUALVERIFY)
                    .op(OP_CHECKSIG)
            } else {
                let Some(script) = witness.pop() else {
                    continue;
                };
                Script::from(script)
            };
            segwit += check_input(&script, &witness, &transaction, index, kind);
        }
    }
    // 23 P2PKH and at least the three bare multisignatures; 23 P2WPKH, one of them in P2SH more, and BIP143's six of six.
    assert!(legacy >= 26, "{legacy}");
    assert!(segwit >= 30, "{segwit}");
}
