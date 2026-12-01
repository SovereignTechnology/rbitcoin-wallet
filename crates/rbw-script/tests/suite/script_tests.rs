//! `core:src/test/script_tests.cpp`: `script_tests.json` in full and the cases about running scripts.
//!
//! Not ported: `script_build`, whose scripts are all in the JSON file, which it only proves; `script_combineSigs` and
//! `sign_*`, which are about signing; `script_size_and_capacity`, `script_GetScriptAsm` and
//! `script_byte_array_u8_vector_equivalence`, which are about code that is not here. `script_FindAndDelete`,
//! `script_HasValidOps`, `script_IsPushOnly_on_invalid_scripts`, `script_CheckMinimalPush_boundary`, `compute_tapbranch` and
//! `compute_tapleaf` are in the tests of `rbw-keys`, `bip341_keypath_test_vectors` there and in `taproot`,
//! `formatscriptflags` in `flags`.

use std::collections::BTreeSet;
use std::thread;

use rbw_json::Value;
use rbw_keys::amount::parse_amount;
use rbw_keys::opcode::{OP_1, OP_CHECKLOCKTIMEVERIFY, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4};
use rbw_keys::script::MAX_SCRIPT_ELEMENT_SIZE;
use rbw_keys::taproot::{LEAF_TAPSCRIPT, tapleaf_hash};
use rbw_keys::{Script, XOnlyPubKey};
use rbw_script::{BaseSignatureChecker, ScriptError, SigVersion, VerifyFlags, verify_script};

use crate::rng::Rng;
use crate::support::{
    Stack, core_key, crediting, error_of, is_valid_combination, multisig, parse_flags,
    parse_script, random_flags, random_key, run, sign_multisig, spending, verify_input,
};
use crate::vectors::{elements, hex, load, text};

/// `gFlags` (`core:src/test/script_tests.cpp:43`).
const G_FLAGS: VerifyFlags = VerifyFlags::P2SH.union(VerifyFlags::STRICTENC);

/// The names of the errors in the file: `script_errors` (`core:src/test/script_tests.cpp:53-98`).
const ERRORS: &[(&str, ScriptError)] = &[
    ("OK", ScriptError::Ok),
    ("EVAL_FALSE", ScriptError::EvalFalse),
    ("OP_RETURN", ScriptError::OpReturn),
    ("SCRIPT_SIZE", ScriptError::ScriptSize),
    ("PUSH_SIZE", ScriptError::PushSize),
    ("OP_COUNT", ScriptError::OpCount),
    ("STACK_SIZE", ScriptError::StackSize),
    ("SIG_COUNT", ScriptError::SigCount),
    ("PUBKEY_COUNT", ScriptError::PubKeyCount),
    ("VERIFY", ScriptError::Verify),
    ("EQUALVERIFY", ScriptError::EqualVerify),
    ("CHECKMULTISIGVERIFY", ScriptError::CheckMultiSigVerify),
    ("CHECKSIGVERIFY", ScriptError::CheckSigVerify),
    ("NUMEQUALVERIFY", ScriptError::NumEqualVerify),
    ("BAD_OPCODE", ScriptError::BadOpcode),
    ("DISABLED_OPCODE", ScriptError::DisabledOpcode),
    (
        "INVALID_STACK_OPERATION",
        ScriptError::InvalidStackOperation,
    ),
    (
        "INVALID_ALTSTACK_OPERATION",
        ScriptError::InvalidAltstackOperation,
    ),
    ("UNBALANCED_CONDITIONAL", ScriptError::UnbalancedConditional),
    ("NEGATIVE_LOCKTIME", ScriptError::NegativeLockTime),
    ("UNSATISFIED_LOCKTIME", ScriptError::UnsatisfiedLockTime),
    ("SIG_HASHTYPE", ScriptError::SigHashType),
    ("SIG_DER", ScriptError::SigDer),
    ("MINIMALDATA", ScriptError::MinimalData),
    ("SIG_PUSHONLY", ScriptError::SigPushOnly),
    ("SIG_HIGH_S", ScriptError::SigHighS),
    ("SIG_NULLDUMMY", ScriptError::SigNullDummy),
    ("PUBKEYTYPE", ScriptError::PubKeyType),
    ("CLEANSTACK", ScriptError::CleanStack),
    ("MINIMALIF", ScriptError::MinimalIf),
    ("NULLFAIL", ScriptError::SigNullFail),
    (
        "DISCOURAGE_UPGRADABLE_NOPS",
        ScriptError::DiscourageUpgradableNops,
    ),
    (
        "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM",
        ScriptError::DiscourageUpgradableWitnessProgram,
    ),
    (
        "WITNESS_PROGRAM_WRONG_LENGTH",
        ScriptError::WitnessProgramWrongLength,
    ),
    (
        "WITNESS_PROGRAM_WITNESS_EMPTY",
        ScriptError::WitnessProgramWitnessEmpty,
    ),
    (
        "WITNESS_PROGRAM_MISMATCH",
        ScriptError::WitnessProgramMismatch,
    ),
    ("WITNESS_MALLEATED", ScriptError::WitnessMalleated),
    ("WITNESS_MALLEATED_P2SH", ScriptError::WitnessMalleatedP2sh),
    ("WITNESS_UNEXPECTED", ScriptError::WitnessUnexpected),
    ("WITNESS_PUBKEYTYPE", ScriptError::WitnessPubKeyType),
    ("TAPSCRIPT_EMPTY_PUBKEY", ScriptError::TapscriptEmptyPubKey),
    ("OP_CODESEPARATOR", ScriptError::OpCodeSeparator),
    ("SIG_FINDANDDELETE", ScriptError::SigFindAndDelete),
    ("SCRIPTNUM", ScriptError::ScriptNum),
];

/// One line of `script_tests.json`.
struct Case {
    line: usize,
    script_sig: Script,
    script_pub_key: Script,
    witness: Stack,
    value: i64,
    flags: VerifyFlags,
    expected: ScriptError,
}

/// The output key of a tree with one tapscript leaf, with Core's key 1 inside, and the leaf's control block.
fn one_leaf(script: &[u8]) -> (XOnlyPubKey, Vec<u8>) {
    let internal = XOnlyPubKey::from_pub_key(&core_key(0, true).pub_key()).unwrap();
    let leaf = tapleaf_hash(LEAF_TAPSCRIPT, script);
    let (output, parity) = internal.create_tap_tweak(Some(&leaf)).unwrap();
    let mut control = vec![LEAF_TAPSCRIPT | u8::from(parity)];
    control.extend_from_slice(&internal.0);
    (output, control)
}

/// Reads a line, as `script_json_test` does (`core:src/test/script_tests.cpp:920-977`). `None` for a comment.
fn case(line: usize, test: &Value) -> Option<Case> {
    let mut members = elements(test);
    let mut witness = Stack::new();
    let mut value = 0;
    let mut output = None;
    if let Some((first, rest)) = members.split_first()
        && first.is_array()
    {
        let (amount, stack) = elements(first).split_last().unwrap();
        for element in stack {
            let element = text(element);
            if let Some(script) = element.strip_prefix("#SCRIPT#") {
                witness.push(parse_script(script).into_bytes());
            } else if element == "#CONTROLBLOCK#" {
                let (key, control) = one_leaf(witness.last().unwrap());
                output = Some(key);
                witness.push(control);
            } else {
                witness.push(hex(element));
            }
        }
        value = parse_amount(amount.val_str().unwrap()).unwrap();
        members = rest;
    }
    let [script_sig, script_pub_key, flags, expected, ..] = members else {
        assert_eq!(elements(test).len(), 1, "line {line}");
        return None;
    };
    let script_pub_key = match text(script_pub_key) {
        "0x51 0x20 #TAPROOTOUTPUT#" => Script::new().op(OP_1).data(&output.unwrap().0),
        script => parse_script(script),
    };
    let (_, expected) = ERRORS
        .iter()
        .find(|(name, _)| *name == text(expected))
        .unwrap();
    Some(Case {
        line,
        script_sig: parse_script(text(script_sig)),
        script_pub_key,
        witness,
        value,
        flags: parse_flags(text(flags)),
        expected: *expected,
    })
}

/// `DoTest` (`core:src/test/script_tests.cpp:124-146`).
fn do_test(case: &Case) {
    let passes = case.expected == ScriptError::Ok;
    let mut flags = case.flags;
    if flags.any(VerifyFlags::CLEANSTACK) {
        flags = flags | VerifyFlags::P2SH | VerifyFlags::WITNESS;
    }
    let credit = crediting(&case.script_pub_key, case.value);
    let transaction = spending(&case.script_sig, &case.witness, &credit);
    let verify = |flags| verify_input(&transaction, &case.script_pub_key, case.value, flags);
    let line = case.line;
    assert_eq!(error_of(verify(flags)), case.expected, "line {line}");

    // Fewer flags change nothing for a script that passes, and more flags for one that fails.
    let mut rng = Rng::new(u64::try_from(line).unwrap());
    for _ in 0..256 {
        let extra = random_flags(&mut rng);
        let combined = if passes {
            flags & !extra
        } else {
            flags | extra
        };
        if is_valid_combination(combined) {
            assert_eq!(
                verify(combined).is_ok(),
                passes,
                "line {line} with {combined:?}"
            );
        }
    }
}

#[test]
fn script_json_test() {
    let file = load("script_tests.json");
    let lines = elements(&file);
    let cases: Vec<Case> = lines
        .iter()
        .enumerate()
        .filter_map(|(line, test)| case(line, test))
        .collect();
    assert_eq!(lines.len(), 1292);
    assert_eq!(cases.len(), 1237);
    let passing = cases
        .iter()
        .filter(|case| case.expected == ScriptError::Ok)
        .count();
    assert_eq!(passing, 677);
    // Two errors of the table are not in the file; `tx_invalid.json` and `opcodes` have them.
    let expected: BTreeSet<ScriptError> = cases.iter().map(|case| case.expected).collect();
    let missing: Vec<&str> = ERRORS
        .iter()
        .filter(|(_, error)| !expected.contains(error))
        .map(|(name, _)| *name)
        .collect();
    assert_eq!(missing, ["OP_CODESEPARATOR", "SIG_FINDANDDELETE"]);

    // 256 runs of each: some seconds on one processor.
    let threads = thread::available_parallelism().map_or(1, usize::from);
    let share = cases.len().div_ceil(threads);
    thread::scope(|scope| {
        for part in cases.chunks(share) {
            scope.spawn(|| part.iter().for_each(do_test));
        }
    });
}

#[test]
fn script_push_data() {
    let flags = VerifyFlags::P2SH;
    let base = SigVersion::Base;
    let direct = run(&Script::from(vec![1, 0x5a]), &[], flags, base);
    assert_eq!(direct, (vec![vec![0x5a]], Ok(())));
    for (script, len) in [
        (vec![OP_PUSHDATA1, 1, 0x5a], 2),
        (vec![OP_PUSHDATA2, 1, 0, 0x5a], 3),
        (vec![OP_PUSHDATA4, 1, 0, 0, 0, 0x5a], 5),
    ] {
        assert_eq!(run(&Script::from(script.clone()), &[], flags, base), direct);
        let truncated = Script::from(&script[..len]);
        let (_, result) = run(&truncated, &[], flags, base);
        assert_eq!(result, Err(ScriptError::BadOpcode));
    }
}

#[test]
fn script_cltv_truncated() {
    let (_, result) = run(
        &Script::new().op(OP_CHECKLOCKTIMEVERIFY),
        &[],
        VerifyFlags::CHECKLOCKTIMEVERIFY,
        SigVersion::Base,
    );
    assert_eq!(result, Err(ScriptError::InvalidStackOperation));
}

#[test]
fn script_checkmultisig12() {
    let mut rng = Rng::new(12);
    let key1 = random_key(&mut rng, true);
    let key2 = random_key(&mut rng, false);
    let key3 = random_key(&mut rng, true);
    let script = multisig(1, &[key1.pub_key(), key2.pub_key()]);
    let credit = crediting(&script, 0);
    let mut transaction = spending(&Script::new(), &[], &credit);

    let verify = |transaction: &rbw_keys::Transaction, script_sig: Script| {
        let mut transaction = transaction.clone();
        transaction.inputs[0].script_sig = script_sig;
        error_of(verify_input(&transaction, &script, 0, G_FLAGS))
    };
    let good = sign_multisig(&script, &[&key1], &transaction);
    assert_eq!(verify(&transaction, good.clone()), ScriptError::Ok);
    transaction.outputs[0].value = 2;
    assert_eq!(verify(&transaction, good), ScriptError::EvalFalse);

    let good = sign_multisig(&script, &[&key2], &transaction);
    assert_eq!(verify(&transaction, good), ScriptError::Ok);

    let bad = sign_multisig(&script, &[&key3], &transaction);
    assert_eq!(verify(&transaction, bad), ScriptError::EvalFalse);
}

#[test]
fn script_checkmultisig23() {
    let mut rng = Rng::new(23);
    let key1 = random_key(&mut rng, true);
    let key2 = random_key(&mut rng, false);
    let key3 = random_key(&mut rng, true);
    let key4 = random_key(&mut rng, false);
    let script = multisig(2, &[key1.pub_key(), key2.pub_key(), key3.pub_key()]);
    let transaction = spending(&Script::new(), &[], &crediting(&script, 0));
    for (keys, expected) in [
        (vec![&key1, &key2], ScriptError::Ok),
        (vec![&key1, &key3], ScriptError::Ok),
        (vec![&key2, &key3], ScriptError::Ok),
        // "Can't reuse sig".
        (vec![&key2, &key2], ScriptError::EvalFalse),
        // "sigs must be in correct order".
        (vec![&key2, &key1], ScriptError::EvalFalse),
        (vec![&key3, &key2], ScriptError::EvalFalse),
        // "sigs must match pubkeys".
        (vec![&key4, &key2], ScriptError::EvalFalse),
        (vec![&key1, &key4], ScriptError::EvalFalse),
        // "Must have signatures".
        (vec![], ScriptError::InvalidStackOperation),
    ] {
        let mut transaction = transaction.clone();
        transaction.inputs[0].script_sig = sign_multisig(&script, &keys, &transaction);
        assert_eq!(
            error_of(verify_input(&transaction, &script, 0, G_FLAGS)),
            expected
        );
    }
}

#[test]
fn script_standard_push() {
    let verify = |script: &Script| {
        assert!(script.is_push_only());
        verify_script(
            script,
            &Script::new().op(OP_1),
            &[],
            VerifyFlags::MINIMALDATA,
            &BaseSignatureChecker,
        )
    };
    for i in 0..67000 {
        assert_eq!(verify(&Script::new().int(i)), Ok(()), "number {i}");
    }
    for len in 0..=MAX_SCRIPT_ELEMENT_SIZE {
        let data = vec![0o111; len];
        assert_eq!(verify(&Script::new().data(&data)), Ok(()), "length {len}");
    }
}
