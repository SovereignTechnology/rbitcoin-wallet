//! What Core's tests share: the text form of scripts and flags, the two transactions of a test, keys.

use rbw_keys::opcode::{MAX_OPCODE, OP_NOP, OP_RESERVED, op_name};
use rbw_keys::sighash::{SIGHASH_ALL, legacy_signature_hash, witness_v0_signature_hash};
use rbw_keys::transaction::SEQUENCE_FINAL;
use rbw_keys::{Key, OutPoint, PubKey, Script, Transaction, TxIn, TxOut};
use rbw_script::{
    BaseSignatureChecker, ExecutionData, ScriptError, SigVersion, TransactionSignatureChecker,
    VerifyFlags, eval_script, verify_script,
};

use crate::rng::Rng;
use crate::vectors::hex;

/// A stack.
pub type Stack = Vec<Vec<u8>>;

/// `ParseOpCode` (`core:src/core_io.cpp:51-88`). Its highest opcode is `OP_NOP10`.
fn parse_opcode(name: &str) -> u8 {
    (0..=MAX_OPCODE)
        .filter(|opcode| *opcode >= OP_NOP || *opcode == OP_RESERVED)
        .find(|opcode| {
            let known = op_name(*opcode);
            known != "OP_UNKNOWN" && (known == name || known.strip_prefix("OP_") == Some(name))
        })
        .unwrap_or_else(|| panic!("unknown opcode {name}"))
}

/// `ParseScript` (`core:src/core_io.cpp:92-131`).
pub fn parse_script(text: &str) -> Script {
    let mut script = Script::new();
    for word in text.split([' ', '\t', '\n']) {
        let digits = word.strip_prefix('-').unwrap_or(word);
        if word.is_empty() {
        } else if !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()) {
            let number: i64 = word.parse().expect("a number");
            assert!(number.abs() <= 0xffff_ffff, "{word} is out of range");
            script = script.int(number);
        } else if let Some(raw) = word.strip_prefix("0x")
            && rbw_coreutil::is_hex(raw)
        {
            let mut bytes = script.into_bytes();
            bytes.extend_from_slice(&hex(raw));
            script = Script::from(bytes);
        } else if word.len() >= 2 && word.starts_with('\'') && word.ends_with('\'') {
            script = script.data(&word.as_bytes()[1..word.len() - 1]);
        } else {
            script = script.op(parse_opcode(word));
        }
    }
    script
}

/// `ParseScriptFlags` (`core:src/test/transaction_tests.cpp:58-73`).
pub fn parse_flags(text: &str) -> VerifyFlags {
    if text.is_empty() || text == "NONE" {
        return VerifyFlags::NONE;
    }
    text.split(',')
        .map(|name| VerifyFlags::from_name(name).unwrap_or_else(|| panic!("unknown flag {name}")))
        .fold(VerifyFlags::NONE, VerifyFlags::union)
}

/// `IsValidFlagCombination` (`core:src/test/util/script.cpp`).
pub fn is_valid_combination(flags: VerifyFlags) -> bool {
    let p2sh = flags.any(VerifyFlags::P2SH);
    let witness = flags.any(VerifyFlags::WITNESS);
    (!flags.any(VerifyFlags::CLEANSTACK) || (p2sh && witness)) && (!witness || p2sh)
}

/// Some flags, any of them.
pub fn random_flags(rng: &mut Rng) -> VerifyFlags {
    VerifyFlags::from_bits(rng.next() & ((1 << VerifyFlags::BITS) - 1))
}

/// `BuildCreditingTransaction` (`core:src/test/util/transaction_utils.cpp`).
pub fn crediting(script_pub_key: &Script, value: i64) -> Transaction {
    Transaction {
        version: 1,
        inputs: vec![TxIn {
            prevout: OutPoint::default(),
            script_sig: Script::new().int(0).int(0),
            sequence: SEQUENCE_FINAL,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value,
            script_pub_key: script_pub_key.clone(),
        }],
        lock_time: 0,
    }
}

/// `BuildSpendingTransaction` (`core:src/test/util/transaction_utils.cpp`).
pub fn spending(script_sig: &Script, witness: &[Vec<u8>], credit: &Transaction) -> Transaction {
    Transaction {
        version: 1,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: credit.txid(),
                index: 0,
            },
            script_sig: script_sig.clone(),
            sequence: SEQUENCE_FINAL,
            witness: witness.to_vec(),
        }],
        outputs: vec![TxOut {
            value: credit.outputs[0].value,
            script_pub_key: Script::new(),
        }],
        lock_time: 0,
    }
}

/// Verifies the first input of a transaction, without precomputed data.
pub fn verify_input(
    transaction: &Transaction,
    script_pub_key: &Script,
    value: i64,
    flags: VerifyFlags,
) -> Result<(), ScriptError> {
    let input = &transaction.inputs[0];
    verify_script(
        &input.script_sig,
        script_pub_key,
        &input.witness,
        flags,
        &TransactionSignatureChecker::new(transaction, 0, value, None),
    )
}

/// The stack and the result of a script that is run without a transaction.
pub fn run(
    script: &Script,
    stack: &[&[u8]],
    flags: VerifyFlags,
    sig_version: SigVersion,
) -> (Stack, Result<(), ScriptError>) {
    let mut stack: Stack = stack.iter().map(|element| element.to_vec()).collect();
    let result = eval_script(
        &mut stack,
        script,
        flags,
        &BaseSignatureChecker,
        sig_version,
        &mut ExecutionData::default(),
    );
    (stack, result)
}

/// The error of a failure. `Ok` of a success, as Core's `ScriptError` is after one.
pub fn error_of(result: Result<(), ScriptError>) -> ScriptError {
    result.err().unwrap_or(ScriptError::Ok)
}

/// The keys of Core's `KeyData` (`core:src/test/script_tests.cpp:183-212`): the private key is 1, 256 and 65536.
pub fn core_key(n: usize, compressed: bool) -> Key {
    let mut bytes = [0; 32];
    bytes[31 - n] = 1;
    Key::from_slice(&bytes, compressed).unwrap()
}

/// `GenerateRandomKey`, from the deterministic generator.
pub fn random_key(rng: &mut Rng, compressed: bool) -> Key {
    Key::generate(compressed, |bytes| {
        *bytes = rng.array();
        Ok::<(), ()>(())
    })
    .unwrap()
}

/// A signature of a script that is not in a witness, with its hash type byte.
pub fn sign_legacy(
    key: &Key,
    script_code: &Script,
    transaction: &Transaction,
    index: usize,
    hash_type: u8,
) -> Vec<u8> {
    let hash = legacy_signature_hash(script_code, transaction, index, i32::from(hash_type));
    let mut signature = key.sign(&hash.unwrap()).unwrap();
    signature.push(hash_type);
    signature
}

/// A signature of a witness v0 script, with its hash type byte.
pub fn sign_witness_v0(
    key: &Key,
    script_code: &Script,
    transaction: &Transaction,
    index: usize,
    hash_type: u8,
    value: i64,
) -> Vec<u8> {
    let hash = witness_v0_signature_hash(
        script_code,
        transaction,
        index,
        i32::from(hash_type),
        value,
        None,
    );
    let mut signature = key.sign(&hash.unwrap()).unwrap();
    signature.push(hash_type);
    signature
}

/// `sign_multisig` (`core:src/test/script_tests.cpp:1032-1054`): the dummy element and a signature of each key.
pub fn sign_multisig(script_code: &Script, keys: &[&Key], transaction: &Transaction) -> Script {
    keys.iter().fold(Script::new().op(0), |script, key| {
        script.data(&sign_legacy(key, script_code, transaction, 0, SIGHASH_ALL))
    })
}

/// `OP_HASH160 <id> OP_EQUAL`.
pub fn p2sh(redeem_script: &Script) -> Script {
    Script::new()
        .op(rbw_keys::opcode::OP_HASH160)
        .data(&redeem_script.id())
        .op(rbw_keys::opcode::OP_EQUAL)
}

/// `0 <sha256>`.
pub fn p2wsh(witness_script: &Script) -> Script {
    Script::new().op(0).data(&witness_script.witness_id())
}

/// The script of P2PKH.
pub fn p2pkh(key: &PubKey) -> Script {
    use rbw_keys::opcode::{OP_CHECKSIG, OP_DUP, OP_EQUALVERIFY, OP_HASH160};
    Script::new()
        .op(OP_DUP)
        .op(OP_HASH160)
        .data(&key.id().0)
        .op(OP_EQUALVERIFY)
        .op(OP_CHECKSIG)
}

/// `0 <hash160>`.
pub fn p2wpkh(key: &PubKey) -> Script {
    Script::new().op(0).data(&key.id().0)
}

/// `m <keys> n OP_CHECKMULTISIG`.
pub fn multisig(required: i64, keys: &[PubKey]) -> Script {
    let script = keys
        .iter()
        .fold(Script::new().int(required), |script, key| {
            script.data(key.as_bytes())
        });
    script
        .int(i64::try_from(keys.len()).unwrap())
        .op(rbw_keys::opcode::OP_CHECKMULTISIG)
}

#[test]
fn scripts_from_text() {
    use rbw_keys::opcode::{OP_1, OP_1NEGATE, OP_ADD, OP_NOP};
    for (text, script) in [
        ("", vec![]),
        ("0", vec![0]),
        ("1 -1 16", vec![OP_1, OP_1NEGATE, 0x60]),
        ("17 -2", vec![1, 17, 1, 0x82]),
        ("ADD  OP_ADD\tNOP", vec![OP_ADD, OP_ADD, OP_NOP]),
        ("0x4c 0x0102", vec![0x4c, 1, 2]),
        ("'Az' ''", vec![2, b'A', b'z', 0]),
        ("RESERVED", vec![OP_RESERVED]),
    ] {
        assert_eq!(parse_script(text).as_bytes(), script, "{text}");
    }
}
