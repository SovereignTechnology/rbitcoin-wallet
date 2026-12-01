//! Taproot (BIP341) and tapscript (BIP342) through `verify_script`, and the vectors of `bip341_wallet_vectors.json`.
//!
//! Core's `bip341_keypath_test_vectors` (`core:src/test/script_tests.cpp:1633-1704`) signs; that half is in `rbw-keys`. Here the
//! signed transaction and the control blocks of the file are verified.

use std::slice::from_ref;

use rbw_json::Value;
use rbw_keys::opcode::*;
use rbw_keys::script::is_op_success;
use rbw_keys::sighash::{
    PrecomputedTransactionData, SIGHASH_ALL, Tapscript, annex_hash, schnorr_signature_hash,
};
use rbw_keys::taproot::{LEAF_TAPSCRIPT, tapbranch_hash, tapleaf_hash};
use rbw_keys::transaction::decode_hex_tx;
use rbw_keys::{Key, Script, Transaction, TxOut, XOnlyPubKey};
use rbw_script::{
    BaseSignatureChecker, ScriptError, TransactionSignatureChecker, VerifyFlags, verify_script,
};

use crate::rng::Rng;
use crate::support::{Stack, crediting, p2sh, p2wsh, parse_script, random_key, spending};
use crate::vectors::{array, elements, hex, load, text};

/// The flags that a taproot output needs.
const FLAGS: VerifyFlags = VerifyFlags::P2SH
    .union(VerifyFlags::WITNESS)
    .union(VerifyFlags::TAPROOT);

/// The output whose only leaf is this script at the end of this path, with an internal key that nobody has, and the
/// control block that leads there.
pub fn output_of_path(leaf_version: u8, script: &[u8], path: &[[u8; 32]]) -> (Script, Vec<u8>) {
    let root = path
        .iter()
        .fold(tapleaf_hash(leaf_version, script), |node, other| {
            tapbranch_hash(&node, other)
        });
    let internal = XOnlyPubKey::NUMS_H;
    let (output, parity) = internal.create_tap_tweak(Some(&root)).unwrap();
    let mut control = vec![leaf_version | u8::from(parity)];
    control.extend_from_slice(&internal.0);
    control.extend_from_slice(&path.concat());
    (Script::new().op(OP_1).data(&output.0), control)
}

/// The output with only this leaf.
pub fn output_of_leaf(leaf_version: u8, script: &[u8]) -> (Script, Vec<u8>) {
    output_of_path(leaf_version, script, &[])
}

/// The witness of a script path.
pub fn script_path(stack: &[Vec<u8>], script: &[u8], control: &[u8]) -> Stack {
    let mut witness = stack.to_vec();
    witness.push(script.to_vec());
    witness.push(control.to_vec());
    witness
}

/// Verifies without a transaction.
fn verify(output: &Script, witness: &[Vec<u8>], flags: VerifyFlags) -> Result<(), ScriptError> {
    verify_script(
        &Script::new(),
        output,
        witness,
        flags,
        &BaseSignatureChecker,
    )
}

/// Runs a script as the only leaf, with a stack and an annex.
fn run_leaf(
    script: &[u8],
    stack: &[Vec<u8>],
    annex: Option<&[u8]>,
    flags: VerifyFlags,
) -> Result<(), ScriptError> {
    let (output, control) = output_of_leaf(LEAF_TAPSCRIPT, script);
    let mut witness = script_path(stack, script, &control);
    witness.extend(annex.map(<[u8]>::to_vec));
    verify(&output, &witness, flags)
}

/// The signed transaction of `keyPathSpending` and the outputs it spends.
fn signed_vector() -> (Transaction, Vec<TxOut>, Value) {
    let tests = load("bip341_wallet_vectors.json");
    let vectors = elements(tests.find_value("keyPathSpending"));
    assert_eq!(vectors.len(), 1);
    let vector = vectors[0].clone();
    let signed = text(vector.find_value("auxiliary").find_value("fullySignedTx"));
    let transaction = decode_hex_tx(signed, true, true).unwrap();
    let spent: Vec<TxOut> = elements(vector.find_value("given").find_value("utxosSpent"))
        .iter()
        .map(|output| TxOut {
            value: output.find_value("amountSats").get_int::<i64>().unwrap(),
            script_pub_key: Script::from(hex(text(output.find_value("scriptPubKey")))),
        })
        .collect();
    (transaction, spent, vector)
}

/// Verifies an input, with the data of its transaction.
fn verify_input(
    transaction: &Transaction,
    spent: &[TxOut],
    index: usize,
    flags: VerifyFlags,
) -> Result<(), ScriptError> {
    let data = PrecomputedTransactionData::new(transaction, spent.to_vec(), false).unwrap();
    let input = &transaction.inputs[index];
    verify_script(
        &input.script_sig,
        &spent[index].script_pub_key,
        &input.witness,
        flags,
        &TransactionSignatureChecker::new(transaction, index, spent[index].value, Some(&data)),
    )
}

#[test]
fn bip341_signed_transaction() {
    let (transaction, spent, vector) = signed_vector();
    assert_eq!(transaction.inputs.len(), 9);
    let mut taproot = Vec::new();
    for input in elements(vector.find_value("inputSpending")) {
        let given = input.find_value("given");
        let index = given.find_value("txinIndex").get_int::<i64>().unwrap();
        let index = usize::try_from(index).unwrap();
        let witness = elements(input.find_value("expected").find_value("witness"));
        let witness: Stack = witness.iter().map(|element| hex(text(element))).collect();
        assert!(transaction.inputs[index].witness == witness, "{index}");
        let hash_type = given.find_value("hashType").get_int::<i64>().unwrap();
        taproot.push((index, hash_type));
    }
    assert_eq!(taproot.len(), 7);

    // All of it, the two inputs that are not taproot's included.
    for index in 0..9 {
        let result = verify_input(&transaction, &spent, index, VerifyFlags::STANDARD);
        assert_eq!(result, Ok(()), "{index}");
    }
    for (index, hash_type) in taproot {
        let verify = |transaction: &Transaction, spent: &[TxOut]| {
            verify_input(transaction, spent, index, VerifyFlags::STANDARD)
        };
        let expected = |changes: bool| {
            if changes {
                Err(ScriptError::SchnorrSig)
            } else {
                Ok(())
            }
        };
        let anyone = hash_type & 0x80 != 0;
        // A bit of each half of the signature.
        for byte in [0, 63] {
            let mut damaged = transaction.clone();
            damaged.inputs[index].witness[0][byte] ^= 1;
            assert_eq!(verify(&damaged, &spent), expected(true));
        }
        // What the signature covers: the spent outputs of all inputs or of this one, the outputs, the lock time.
        let other = (index + 1) % 9;
        let mut changed = spent.clone();
        changed[other].value += 1;
        assert_eq!(verify(&transaction, &changed), expected(!anyone));
        let mut changed = spent.clone();
        changed[index].value += 1;
        assert_eq!(verify(&transaction, &changed), expected(true));
        let mut changed = transaction.clone();
        changed.inputs[other].sequence ^= 1;
        assert_eq!(verify(&changed, &spent), expected(!anyone));
        let mut changed = transaction.clone();
        changed.lock_time ^= 1;
        assert_eq!(verify(&changed, &spent), expected(true));
        for output in 0..transaction.outputs.len() {
            let mut changed = transaction.clone();
            changed.outputs[output].value += 1;
            let signed = match hash_type & 3 {
                2 => false,
                3 => output == index,
                _ => true,
            };
            assert_eq!(verify(&changed, &spent), expected(signed), "{index}");
        }
        // An annex is signed, and nothing but the signature refuses it.
        let mut changed = transaction.clone();
        changed.inputs[index].witness.push(vec![0x50]);
        assert_eq!(verify(&changed, &spent), expected(true));
        // Another hash type.
        let mut changed = transaction.clone();
        let signature = &mut changed.inputs[index].witness[0];
        signature.truncate(64);
        signature.push(if hash_type == 1 { 2 } else { 1 });
        assert_eq!(verify(&changed, &spent), expected(true));
        // Without the flag nothing is looked at.
        changed.inputs[index].witness.clear();
        let flags = VerifyFlags::STANDARD & !VerifyFlags::TAPROOT;
        assert_eq!(verify_input(&changed, &spent, index, flags), Ok(()));
        assert_eq!(
            verify(&changed, &spent),
            Err(ScriptError::WitnessProgramWitnessEmpty)
        );
        changed.inputs[index].script_sig = Script::new().int(1);
        assert_eq!(verify(&changed, &spent), Err(ScriptError::WitnessMalleated));
        assert_eq!(
            verify_input(&changed, &spent, index, flags),
            Err(ScriptError::WitnessMalleated)
        );
    }
}

/// The leaves of a script tree by number: the version and the script.
fn leaves(node: &Value, out: &mut Vec<(i64, u8, Vec<u8>)>) {
    if node.is_object() {
        let number = |name| node.find_value(name).get_int::<i64>().unwrap();
        out.push((
            number("id"),
            u8::try_from(number("leafVersion")).unwrap(),
            hex(text(node.find_value("script"))),
        ));
    } else {
        for child in elements(node) {
            leaves(child, out);
        }
    }
}

#[test]
fn bip341_script_paths() {
    let tests = load("bip341_wallet_vectors.json");
    let (mut tapscripts, mut others) = (0, 0);
    for vector in elements(tests.find_value("scriptPubKey")) {
        let tree = vector.find_value("given").find_value("scriptTree");
        if tree.is_null() {
            continue;
        }
        let expected = vector.find_value("expected");
        let output = Script::from(hex(text(expected.find_value("scriptPubKey"))));
        let controls = elements(expected.find_value("scriptPathControlBlocks"));
        let mut tree_leaves = Vec::new();
        leaves(tree, &mut tree_leaves);
        tree_leaves.sort();
        assert_eq!(tree_leaves.len(), controls.len());
        for ((_, version, script), control) in tree_leaves.iter().zip(controls) {
            let control = hex(text(control));
            let run = |stack: &[Vec<u8>], flags| {
                verify(&output, &script_path(stack, script, &control), flags)
            };
            if *version != LEAF_TAPSCRIPT {
                others += 1;
                assert_eq!(run(&[], FLAGS), Ok(()));
                assert_eq!(
                    run(&[], VerifyFlags::STANDARD),
                    Err(ScriptError::DiscourageUpgradableTaprootVersion)
                );
            } else if script.last() == Some(&OP_CHECKSIG) {
                tapscripts += 1;
                // A key and `CHECKSIG`: nobody has signed, and an empty signature leaves false.
                assert_eq!(script.len(), 34);
                let flags = VerifyFlags::STANDARD;
                assert_eq!(run(&[vec![]], flags), Err(ScriptError::EvalFalse));
                assert_eq!(run(&[], flags), Err(ScriptError::InvalidStackOperation));
                let signature = vec![1; 64];
                assert_eq!(run(&[signature], flags), Err(ScriptError::UnknownError));
            } else {
                tapscripts += 1;
                // A push.
                assert_eq!(run(&[], VerifyFlags::STANDARD), Ok(()));
                assert_eq!(run(&[vec![]], FLAGS), Err(ScriptError::CleanStack));
            }
            // Every byte counts, of the control block and of the script.
            for at in 0..control.len() {
                for bit in [1, 0x80] {
                    let mut damaged = control.clone();
                    damaged[at] ^= bit;
                    assert_eq!(
                        verify(&output, &script_path(&[], script, &damaged), FLAGS),
                        Err(ScriptError::WitnessProgramMismatch)
                    );
                }
            }
            for at in 0..script.len() {
                let mut damaged = script.clone();
                damaged[at] ^= 1;
                assert_eq!(
                    verify(&output, &script_path(&[], &damaged, &control), FLAGS),
                    Err(ScriptError::WitnessProgramMismatch)
                );
            }
            let mut damaged = output.as_bytes().to_vec();
            damaged[33] ^= 1;
            assert_eq!(
                verify(
                    &Script::from(damaged),
                    &script_path(&[], script, &control),
                    FLAGS
                ),
                Err(ScriptError::WitnessProgramMismatch)
            );
        }
    }
    assert_eq!((tapscripts, others), (11, 1));
}

/// A leaf of one key, signed and verified.
struct Signed {
    key: Key,
    script: Vec<u8>,
    output: Script,
    control: Vec<u8>,
}

impl Signed {
    /// A leaf of a script in which `KEY` is the key.
    fn new(rng: &mut Rng, script: &str) -> Self {
        let key = random_key(rng, true);
        let public = XOnlyPubKey::from_pub_key(&key.pub_key()).unwrap();
        let mut bytes = Vec::new();
        for word in script.split(' ') {
            if word == "KEY" {
                bytes.extend_from_slice(Script::new().data(&public.0).as_bytes());
            } else {
                bytes.extend_from_slice(parse_script(word).as_bytes());
            }
        }
        let (output, control) = output_of_leaf(LEAF_TAPSCRIPT, &bytes);
        Self {
            key,
            script: bytes,
            output,
            control,
        }
    }

    /// The transaction that spends it.
    fn spend(&self) -> Transaction {
        spending(&Script::new(), &[vec![]], &crediting(&self.output, 7))
    }

    fn spent(&self) -> Vec<TxOut> {
        vec![TxOut {
            value: 7,
            script_pub_key: self.output.clone(),
        }]
    }

    /// A signature for a position of a code separator.
    fn sign(&self, position: u32, annex: Option<&[u8]>) -> Vec<u8> {
        let transaction = self.spend();
        let data = PrecomputedTransactionData::new(&transaction, self.spent(), true).unwrap();
        let mut tapscript = Tapscript::new(tapleaf_hash(LEAF_TAPSCRIPT, &self.script));
        tapscript.code_separator_position = position;
        let hash = schnorr_signature_hash(
            &transaction,
            0,
            SIGHASH_ALL,
            &data,
            annex.map(annex_hash).as_ref(),
            Some(&tapscript),
        )
        .unwrap();
        let mut signature = self
            .key
            .sign_schnorr(&hash, None, &[0; 32])
            .unwrap()
            .to_vec();
        signature.push(SIGHASH_ALL);
        signature
    }

    fn verify(&self, stack: &[Vec<u8>], annex: Option<&[u8]>) -> Result<(), ScriptError> {
        let mut transaction = self.spend();
        let witness = &mut transaction.inputs[0].witness;
        *witness = script_path(stack, &self.script, &self.control);
        witness.extend(annex.map(<[u8]>::to_vec));
        verify_input(&transaction, &self.spent(), 0, VerifyFlags::STANDARD)
    }
}

#[test]
fn signatures_in_tapscript() {
    let mut rng = Rng::new(13);
    let none = u32::MAX;
    // 0xba is `CHECKSIGADD`, whose name Core's parser of scripts does not know.
    for script in ["KEY CHECKSIG", "KEY CHECKSIGVERIFY 1", "0 KEY 0xba"] {
        let leaf = Signed::new(&mut rng, script);
        let good = leaf.sign(none, None);
        assert_eq!(leaf.verify(from_ref(&good), None), Ok(()), "{script}");
        // With the annex it was made for, and no other.
        let annex = [0x50, 1, 2];
        let with_annex = leaf.sign(none, Some(&annex));
        let schnorr = Err(ScriptError::SchnorrSig);
        assert_eq!(leaf.verify(from_ref(&with_annex), Some(&annex)), Ok(()));
        assert_eq!(leaf.verify(from_ref(&with_annex), Some(&[0x50])), schnorr);
        assert_eq!(leaf.verify(&[with_annex], None), schnorr);
        assert_eq!(leaf.verify(from_ref(&good), Some(&annex)), schnorr);
        assert_eq!(leaf.verify(&[leaf.sign(0, None)], None), schnorr);
        // Encodings.
        let size = Err(ScriptError::SchnorrSigSize);
        assert_eq!(leaf.verify(&[good[..63].to_vec()], None), size);
        assert_eq!(leaf.verify(&[[&good[..], &[1]].concat()], None), size);
        for hash_type in [0, 4, 0x80] {
            assert_eq!(
                leaf.verify(&[[&good[..64], &[hash_type]].concat()], None),
                Err(ScriptError::SchnorrSigHashType)
            );
        }
        // Another leaf's key.
        let other = Signed::new(&mut rng, script);
        assert_eq!(leaf.verify(&[other.sign(none, None)], None), schnorr);
        // Empty.
        let expected = if script.contains("VERIFY") {
            ScriptError::CheckSigVerify
        } else {
            ScriptError::EvalFalse
        };
        assert_eq!(leaf.verify(&[vec![]], None), Err(expected));
    }
    // The position of the last code separator that was executed.
    for (script, position) in [
        ("CODESEPARATOR KEY CHECKSIG", 0),
        ("KEY CODESEPARATOR CHECKSIG", 1),
        ("KEY CHECKSIG CODESEPARATOR", none),
        ("0 IF CODESEPARATOR ENDIF KEY CHECKSIG", none),
        ("NOP CODESEPARATOR 1 IF CODESEPARATOR ENDIF KEY CHECKSIG", 4),
    ] {
        let leaf = Signed::new(&mut rng, script);
        for signed in [0, 1, 2, 3, 4, 5, none] {
            let expected = if signed == position {
                Ok(())
            } else {
                Err(ScriptError::SchnorrSig)
            };
            let result = leaf.verify(&[leaf.sign(signed, None)], None);
            assert_eq!(result, expected, "{script} {signed}");
        }
    }
}

/// 2 of 3 with `CHECKSIGADD`.
#[test]
fn multisig_of_tapscript() {
    let mut rng = Rng::new(14);
    let keys: Vec<Key> = (0..3).map(|_| random_key(&mut rng, true)).collect();
    let mut script = Script::new();
    for (i, key) in keys.iter().enumerate() {
        let public = XOnlyPubKey::from_pub_key(&key.pub_key()).unwrap();
        script = script
            .data(&public.0)
            .op(if i == 0 { OP_CHECKSIG } else { OP_CHECKSIGADD });
    }
    let script = script.int(2).op(OP_NUMEQUAL).into_bytes();
    let (output, control) = output_of_leaf(LEAF_TAPSCRIPT, &script);
    for signers in 0..8u8 {
        let mut leaf = Signed {
            key: keys[0].clone(),
            script: script.clone(),
            output: output.clone(),
            control: control.clone(),
        };
        // The signature of the first key is the top of the stack.
        let mut stack = Vec::new();
        for (i, key) in keys.iter().enumerate().rev() {
            leaf.key = key.clone();
            let signs = signers & 1 << i != 0;
            stack.push(if signs {
                leaf.sign(u32::MAX, None)
            } else {
                Vec::new()
            });
        }
        let expected = if signers.count_ones() == 2 {
            Ok(())
        } else {
            Err(ScriptError::EvalFalse)
        };
        assert_eq!(leaf.verify(&stack, None), expected, "{signers}");
        stack.reverse();
        if signers == 3 {
            assert_eq!(leaf.verify(&stack, None), Err(ScriptError::SchnorrSig));
        }
    }
}

/// `OP_SUCCESS` (BIP342): the list, and that it comes before everything else.
#[test]
fn op_success() {
    let discouraged = FLAGS | VerifyFlags::DISCOURAGE_OP_SUCCESS;
    let error = Err(ScriptError::DiscourageOpSuccess);
    for opcode in 0..=u8::MAX {
        let listed = matches!(
            opcode,
            80 | 98 | 126..=129 | 131..=134 | 137..=138 | 141..=142 | 149..=153 | 187..=254
        );
        assert_eq!(is_op_success(opcode), listed, "{opcode}");
        // In a branch that is not executed, with a `RETURN` before it and a push that is cut off after it.
        let script = [OP_RETURN, OP_0, OP_IF, opcode, 75];
        if listed {
            assert_eq!(run_leaf(&script, &[], None, FLAGS), Ok(()), "{opcode}");
            assert_eq!(run_leaf(&script, &[], None, discouraged), error);
        } else if opcode > OP_PUSHDATA4 {
            let result = run_leaf(&script, &[], None, discouraged);
            assert_eq!(result, Err(ScriptError::BadOpcode), "{opcode}");
        }
    }
    // Stacks that are too large.
    let many: Stack = vec![vec![]; 1001];
    let long: Stack = vec![vec![0; 521]];
    for stack in [&many, &long] {
        assert_eq!(run_leaf(&[OP_RESERVED], stack, None, FLAGS), Ok(()));
        assert!(run_leaf(&[OP_1], stack, None, FLAGS).is_err());
    }
    // A push that is cut off before it comes first, and what is pushed is no opcode.
    let script = [OP_PUSHDATA1, 3, OP_RESERVED];
    let result = run_leaf(&script, &[], None, discouraged);
    assert_eq!(result, Err(ScriptError::BadOpcode));
    let script = [1, OP_RESERVED];
    assert_eq!(run_leaf(&script, &[], None, discouraged), Ok(()));
    // Only in tapscript: not in P2WSH.
    let script = Script::new().op(OP_RESERVED);
    let result = verify(&p2wsh(&script), &[script.as_bytes().to_vec()], FLAGS);
    assert_eq!(result, Err(ScriptError::BadOpcode));
    // And not in a leaf of another version.
    let (output, control) = output_of_leaf(0xc2, &[OP_RESERVED]);
    let witness = script_path(&[], &[OP_RESERVED], &control);
    assert_eq!(verify(&output, &witness, discouraged), Ok(()));
}

/// The weight of the witness pays for the signatures: 50 each, and 50 to begin with. The signatures are for a key of an
/// unknown version, so that none has to be made.
#[test]
fn validation_weight_of_the_witness() {
    let run = |signatures: usize, padding: usize, annex: Option<&[u8]>| {
        let mut script = vec![OP_NOP; padding];
        for _ in 0..signatures {
            script.extend_from_slice(&[OP_DUP, 1, 7, OP_CHECKSIGVERIFY]);
        }
        run_leaf(&script, &[vec![1]], annex, FLAGS)
    };
    let over = Err(ScriptError::TapscriptValidationWeight);
    assert_eq!(run(1, 0, None), Ok(()));
    // The number of elements is 1 byte, the signature 2, the script 1 and 8 and the padding, the control block 34: 46 and
    // the padding, and 100 with the 50 and a padding of 4.
    assert_eq!(run(2, 3, None), over);
    assert_eq!(run(2, 4, None), Ok(()));
    // The annex counts.
    assert_eq!(run(2, 1, Some(&[0x50])), over);
    assert_eq!(run(2, 2, Some(&[0x50])), Ok(()));
    assert_eq!(run(2, 0, Some(&[0x50, 0, 0])), Ok(()));
    // Beyond a size that takes three bytes to write: 40 and the script.
    for signatures in [7, 10] {
        let script = 4 * signatures;
        let padding = 50 * signatures - 50 - 40 - script;
        assert!(script + padding > 253);
        assert_eq!(run(signatures, padding - 1, None), over, "{signatures}");
        assert_eq!(run(signatures, padding, None), Ok(()), "{signatures}");
    }
}

#[test]
fn annexes() {
    let annex = vec![0x50, 7];
    let script = vec![OP_1];
    let (output, control) = output_of_leaf(LEAF_TAPSCRIPT, &script);
    let path = script_path(&[], &script, &control);
    let with = |extra: &[Vec<u8>]| verify(&output, &[&path[..], extra].concat(), FLAGS);
    assert_eq!(with(&[]), Ok(()));
    assert_eq!(with(from_ref(&annex)), Ok(()));
    assert_eq!(with(&[vec![0x50]]), Ok(()));
    // Only the last is one, and only with its first byte. Others are control blocks of the wrong size.
    let size = Err(ScriptError::TaprootWrongControlSize);
    assert_eq!(with(&[annex.clone(), annex.clone()]), size);
    assert_eq!(with(&[vec![0x51]]), size);
    assert_eq!(with(&[vec![]]), size);
    // A witness of one element has none: it is a signature.
    let size = Err(ScriptError::SchnorrSigSize);
    let verify_by = |witness: &[Vec<u8>]| {
        let transaction = spending(&Script::new(), witness, &crediting(&output, 0));
        verify_input(
            &transaction,
            &[TxOut {
                value: 0,
                script_pub_key: output.clone(),
            }],
            0,
            FLAGS,
        )
    };
    assert_eq!(verify_by(from_ref(&annex)), size);
    assert_eq!(verify_by(&[annex.clone(), annex.clone()]), size);
    let mut long = annex.clone();
    long.resize(64, 1);
    assert_eq!(verify_by(&[long]), Err(ScriptError::SchnorrSig));
    // P2WSH has none.
    let script = Script::from(annex.as_slice());
    assert_eq!(
        verify(&p2wsh(&script), &[annex], FLAGS),
        Err(ScriptError::BadOpcode)
    );
}

/// How a tapscript ends, and the rules of BIP342 that it has from the start.
#[test]
fn results() {
    let run = |script: &str, stack: &[Vec<u8>]| {
        run_leaf(parse_script(script).as_bytes(), stack, None, FLAGS)
    };
    assert_eq!(run("1", &[]), Ok(()));
    assert_eq!(run("", &[vec![1]]), Ok(()));
    assert_eq!(run("", &[vec![0, 0x80]]), Err(ScriptError::EvalFalse));
    assert_eq!(run("0", &[]), Err(ScriptError::EvalFalse));
    assert_eq!(run("", &[]), Err(ScriptError::CleanStack));
    assert_eq!(run("1 1", &[]), Err(ScriptError::CleanStack));
    assert_eq!(run("0 0", &[]), Err(ScriptError::CleanStack));
    assert_eq!(run("1", &[vec![1]]), Err(ScriptError::CleanStack));
    assert_eq!(run("RETURN", &[]), Err(ScriptError::OpReturn));
    assert_eq!(
        run("IF 1 ENDIF", &[vec![2]]),
        Err(ScriptError::TapscriptMinimalIf)
    );
    assert_eq!(
        run("CHECKMULTISIG", &[vec![], vec![], vec![]]),
        Err(ScriptError::TapscriptCheckMultiSig)
    );
    assert_eq!(
        run("0 CHECKSIG", &[vec![1]]),
        Err(ScriptError::TapscriptEmptyPubKey)
    );
}

/// The versions of a leaf: all but 0xc0 are free, whatever their script.
#[test]
fn leaf_versions() {
    for version in (0..=u8::MAX).step_by(2) {
        let script = [OP_RETURN];
        let (output, control) = output_of_leaf(version, &script);
        let witness = script_path(&[vec![7; 600]], &script, &control);
        let flags = FLAGS | VerifyFlags::DISCOURAGE_UPGRADABLE_TAPROOT_VERSION;
        if version == LEAF_TAPSCRIPT {
            let error = Err(ScriptError::PushSize);
            assert_eq!(verify(&output, &witness, FLAGS), error);
            continue;
        }
        // A control block of version 0x50 may be taken for an annex, and then the script is the control block.
        if control[0] == 0x50 {
            let error = Err(ScriptError::TaprootWrongControlSize);
            assert_eq!(verify(&output, &witness, FLAGS), error);
            continue;
        }
        assert_eq!(verify(&output, &witness, FLAGS), Ok(()), "{version}");
        assert_eq!(
            verify(&output, &witness, flags),
            Err(ScriptError::DiscourageUpgradableTaprootVersion)
        );
    }
}

/// What is taproot and what is not: a program of version 1 with 32 bytes that is not in P2SH.
#[test]
fn witness_programs() {
    let upgradable = VerifyFlags::DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM;
    let error = Err(ScriptError::DiscourageUpgradableWitnessProgram);
    let witness = [vec![7; 600]];
    for version in 0..=16u8 {
        for size in 2..=40 {
            let here = format!("{version} of {size}");
            let program = vec![7; size];
            let output = Script::new().int(i64::from(version)).data(&program);
            let bare = |flags| verify(&output, &witness, flags);
            let nested = |flags| {
                verify_script(
                    &Script::new().data(output.as_bytes()),
                    &p2sh(&output),
                    &witness,
                    flags,
                    &BaseSignatureChecker,
                )
            };
            match (version, size) {
                (0, 20 | 32) => {
                    let error = Err(ScriptError::WitnessProgramMismatch);
                    assert_eq!(bare(FLAGS), error, "{here}");
                    assert_eq!(nested(FLAGS), error, "{here}");
                }
                (0, _) => {
                    let error = Err(ScriptError::WitnessProgramWrongLength);
                    assert_eq!(bare(FLAGS | upgradable), error, "{here}");
                    assert_eq!(nested(FLAGS | upgradable), error, "{here}");
                }
                (1, 32) => {
                    // The signature is refused by a checker that gives no reason.
                    assert_eq!(bare(FLAGS | upgradable), Err(ScriptError::Ok));
                    let without = !VerifyFlags::TAPROOT;
                    assert_eq!(bare((FLAGS | upgradable) & without), Ok(()));
                    assert_eq!(nested(FLAGS), Ok(()));
                    assert_eq!(nested(FLAGS | upgradable), error);
                }
                _ => {
                    assert_eq!(bare(FLAGS), Ok(()), "{here}");
                    assert_eq!(nested(FLAGS), Ok(()), "{here}");
                    assert_eq!(bare(FLAGS | upgradable), error, "{here}");
                    assert_eq!(nested(FLAGS | upgradable), error, "{here}");
                }
            }
            // Before segwit it is two pushes.
            assert_eq!(bare(VerifyFlags::P2SH), Ok(()), "{here}");
            assert_eq!(nested(VerifyFlags::P2SH), Ok(()), "{here}");
        }
    }
    // P2A is known, and only as it is.
    for (version, program, known) in [
        (1, &[0x4e, 0x73][..], true),
        (1, &[0x4e, 0x74], false),
        (1, &[0x4f, 0x73], false),
        (1, &[0x4e, 0x73, 0], false),
        (2, &[0x4e, 0x73], false),
    ] {
        let output = Script::new().int(version).data(program);
        let expected = if known { Ok(()) } else { error };
        for witness in [&[][..], &witness] {
            assert_eq!(verify(&output, witness, FLAGS | upgradable), expected);
            assert_eq!(verify(&output, witness, FLAGS), Ok(()));
        }
        let nested = verify_script(
            &Script::new().data(output.as_bytes()),
            &p2sh(&output),
            &[],
            FLAGS | upgradable,
            &BaseSignatureChecker,
        );
        assert_eq!(nested, error);
    }
}

/// A checker that refuses without a reason: in a key path the error is the `SCRIPT_ERR_OK` that the scriptPubKey left, and
/// in a tapscript the one that `EvalScript` starts with.
#[test]
fn refused_without_a_reason() {
    let output = Script::new().op(OP_1).data(&XOnlyPubKey::NUMS_H.0);
    let signature = vec![1; 64];
    assert_eq!(
        verify(&output, from_ref(&signature), FLAGS),
        Err(ScriptError::Ok)
    );
    let transaction = spending(&Script::new(), from_ref(&signature), &crediting(&output, 0));
    let without = crate::support::verify_input(&transaction, &output, 0, FLAGS);
    assert_eq!(without, Err(ScriptError::Ok));
    let script = [&[32][..], &[7; 32], &[OP_CHECKSIG]].concat();
    assert_eq!(
        run_leaf(&script, &[signature], None, FLAGS),
        Err(ScriptError::UnknownError)
    );
}

/// A key path whose key is no point on the curve.
#[test]
fn output_key_is_no_point() {
    let no_point: [u8; 32] =
        array("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    let output = Script::new().op(OP_1).data(&no_point);
    let transaction = spending(&Script::new(), &[vec![1; 64]], &crediting(&output, 0));
    let spent = [TxOut {
        value: 0,
        script_pub_key: output.clone(),
    }];
    assert_eq!(
        verify_input(&transaction, &spent, 0, FLAGS),
        Err(ScriptError::SchnorrSig)
    );
    // And an internal key that is none.
    let script = [OP_1];
    let (output, mut control) = output_of_leaf(LEAF_TAPSCRIPT, &script);
    control[1..33].copy_from_slice(&no_point);
    assert_eq!(
        verify(&output, &script_path(&[], &script, &control), FLAGS),
        Err(ScriptError::WitnessProgramMismatch)
    );
}
