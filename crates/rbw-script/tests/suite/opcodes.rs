//! Every opcode by itself: what it does with the stack, what it leaves on the stack when it fails, and with which error.
//!
//! In the tables a stack is written as the hexadecimal of its elements, the top last, with `_` for an empty one.

use std::cell::RefCell;

use rbw_keys::opcode::*;
use rbw_keys::{Script, XOnlyPubKey};
use rbw_script::{
    Annex, BaseSignatureChecker, ExecutionData, ScriptError, SigVersion, SignatureChecker,
    VerifyFlags, check_pub_key_encoding, check_signature_encoding, eval_script,
};

use crate::rng::Rng;
use crate::support::{Stack, parse_script, random_key, run};
use crate::vectors::hex;

/// The versions that have scripts.
pub const VERSIONS: [SigVersion; 3] = [
    SigVersion::Base,
    SigVersion::WitnessV0,
    SigVersion::Tapscript,
];

/// A stack of a table.
fn stack_of(text: &str) -> Stack {
    text.split_whitespace()
        .map(|word| if word == "_" { Vec::new() } else { hex(word) })
        .collect()
}

fn run_text(
    script: &Script,
    stack: &str,
    flags: VerifyFlags,
    sig_version: SigVersion,
) -> (Stack, Result<(), ScriptError>) {
    let stack = stack_of(stack);
    let stack: Vec<&[u8]> = stack.iter().map(Vec::as_slice).collect();
    run(script, &stack, flags, sig_version)
}

/// Every flag there is.
fn all_flags() -> VerifyFlags {
    VerifyFlags::from_bits((1 << VerifyFlags::BITS) - 1)
}

/// Scripts that succeed: the script, the stack before and the stack after.
const SUCCESSES: &[(&str, &str, &str)] = &[
    // Constants.
    ("", "07", "07"),
    ("0", "", "_"),
    ("-1", "", "81"),
    ("1 2 3 4 5 6 7 8", "", "01 02 03 04 05 06 07 08"),
    ("9 10 11 12 13 14 15 16", "", "09 0a 0b 0c 0d 0e 0f 10"),
    ("17 -2 128 'az'", "", "11 82 8000 617a"),
    // Control.
    ("NOP", "07", "07"),
    ("IF 2 ELSE 3 ENDIF", "09 01", "09 02"),
    ("IF 2 ELSE 3 ENDIF", "09 _", "09 03"),
    ("NOTIF 2 ELSE 3 ENDIF", "09 01", "09 03"),
    ("NOTIF 2 ELSE 3 ENDIF", "09 _", "09 02"),
    ("IF ELSE ENDIF", "01", ""),
    ("IF 2 ELSE 3 ELSE 4 ELSE 5 ENDIF", "01", "02 04"),
    ("IF 2 ELSE 3 ELSE 4 ELSE 5 ENDIF", "_", "03 05"),
    ("IF IF 2 ELSE 3 ENDIF 4 ENDIF", "_ 01", "03 04"),
    // A branch that is not executed takes nothing from the stack, and its `ELSE` changes nothing.
    ("IF IF 2 ELSE 3 ENDIF 4 ENDIF", "07 _", "07"),
    ("IF NOTIF 2 ELSE 3 ENDIF ELSE 4 ENDIF", "07 _", "07 04"),
    (
        "IF RETURN VERIFY 2DROP RESERVED VER RESERVED1 ELSE 1 ENDIF",
        "_",
        "01",
    ),
    ("VERIFY", "07 01", "07"),
    ("VERIFY", "07 8000", "07"),
    // The stack.
    ("TOALTSTACK 5 FROMALTSTACK", "03 04", "03 05 04"),
    (
        "TOALTSTACK TOALTSTACK FROMALTSTACK FROMALTSTACK",
        "03 04",
        "03 04",
    ),
    ("2DROP", "03 04 05", "03"),
    ("2DUP", "02 03 04", "02 03 04 03 04"),
    ("3DUP", "02 03 04 05", "02 03 04 05 03 04 05"),
    ("2OVER", "01 02 03 04 05", "01 02 03 04 05 02 03"),
    ("2ROT", "01 02 03 04 05 06 07", "01 04 05 06 07 02 03"),
    ("2SWAP", "01 02 03 04 05", "01 04 05 02 03"),
    ("IFDUP", "07 02", "07 02 02"),
    ("IFDUP", "07 _", "07 _"),
    ("IFDUP", "07 80", "07 80"),
    ("DEPTH", "", "_"),
    ("DEPTH DEPTH", "09 09", "09 09 02 03"),
    ("DROP", "03 04", "03"),
    ("DUP", "03 04", "03 04 04"),
    ("NIP", "03 04 05", "03 05"),
    ("OVER", "03 04 05", "03 04 05 04"),
    ("PICK", "03 04 05 _", "03 04 05 05"),
    ("PICK", "03 04 05 02", "03 04 05 03"),
    ("ROLL", "03 04 05 _", "03 04 05"),
    ("ROLL", "03 04 05 02", "04 05 03"),
    ("ROT", "01 02 03 04", "01 03 04 02"),
    ("SWAP", "03 04 05", "03 05 04"),
    ("TUCK", "03 04 05", "03 05 04 05"),
    ("SIZE", "03 _", "03 _ _"),
    ("SIZE", "03 ffffff", "03 ffffff 03"),
    // Bytes.
    ("EQUAL", "09 03 03", "09 01"),
    ("EQUAL", "09 03 0300", "09 _"),
    ("EQUAL", "09 _ 80", "09 _"),
    ("EQUALVERIFY", "09 03 03", "09"),
    // Numbers; `numbers` has all of them.
    ("1ADD", "09 04", "09 05"),
    ("1SUB", "09 01", "09 _"),
    ("NEGATE", "09 04", "09 84"),
    ("ABS", "09 84", "09 04"),
    ("NOT", "09 04", "09 _"),
    ("0NOTEQUAL", "09 84", "09 01"),
    ("ADD", "09 04 06", "09 0a"),
    ("SUB", "09 04 06", "09 82"),
    ("BOOLAND", "09 04 06", "09 01"),
    ("BOOLOR", "09 _ 06", "09 01"),
    ("NUMEQUAL", "09 04 0400", "09 01"),
    ("NUMEQUALVERIFY", "09 04 0400", "09"),
    ("NUMNOTEQUAL", "09 04 05", "09 01"),
    ("LESSTHAN", "09 04 05", "09 01"),
    ("GREATERTHAN", "09 04 05", "09 _"),
    ("LESSTHANOREQUAL", "09 05 05", "09 01"),
    ("GREATERTHANOREQUAL", "09 05 05", "09 01"),
    ("MIN", "09 04 05", "09 04"),
    ("MAX", "09 04 05", "09 05"),
    ("WITHIN", "09 04 04 05", "09 01"),
    ("WITHIN", "09 05 04 05", "09 _"),
    // Hashes, of nothing and of `abc`. Published test vectors, and their combinations.
    (
        "RIPEMD160",
        "09 _",
        "09 9c1185a5c5e9fc54612808977ee8f548b2258d31",
    ),
    (
        "RIPEMD160",
        "09 616263",
        "09 8eb208f7e05d987a9b044a8e98c6b087f15a0bfc",
    ),
    (
        "SHA1",
        "09 _",
        "09 da39a3ee5e6b4b0d3255bfef95601890afd80709",
    ),
    (
        "SHA1",
        "09 616263",
        "09 a9993e364706816aba3e25717850c26c9cd0d89d",
    ),
    (
        "SHA256",
        "09 _",
        "09 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "SHA256",
        "09 616263",
        "09 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    ),
    (
        "HASH160",
        "09 _",
        "09 b472a266d0bd89c13706a4132ccfb16f7c3b9fcb",
    ),
    (
        "HASH160",
        "09 616263",
        "09 bb1be98c142444d7a56aa3981c3942a978e4dc33",
    ),
    (
        "HASH256",
        "09 _",
        "09 5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456",
    ),
    (
        "HASH256",
        "09 616263",
        "09 4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358",
    ),
    ("CODESEPARATOR", "07", "07"),
];

#[test]
fn successes() {
    for (script, before, after) in SUCCESSES {
        for version in VERSIONS {
            let (stack, result) =
                run_text(&parse_script(script), before, VerifyFlags::NONE, version);
            assert_eq!(result, Ok(()), "{script}");
            assert!(stack == stack_of(after), "{script} of {before}");
        }
    }
}

/// Scripts that fail: the script, the stack before, the stack that is left and the error.
const FAILURES: &[(&str, &str, &str, ScriptError)] = &[
    ("VERIFY 1", "07 _", "07 _", ScriptError::Verify),
    ("VERIFY 1", "07 80", "07 80", ScriptError::Verify),
    ("VERIFY 1", "07 000080", "07 000080", ScriptError::Verify),
    ("RETURN 1", "07", "07", ScriptError::OpReturn),
    ("IF 1", "01", "01", ScriptError::UnbalancedConditional),
    ("IF 1 ELSE 2", "_", "02", ScriptError::UnbalancedConditional),
    ("IF IF 1 ENDIF", "_", "", ScriptError::UnbalancedConditional),
    ("ELSE 1", "07", "07", ScriptError::UnbalancedConditional),
    ("ENDIF 1", "07", "07", ScriptError::UnbalancedConditional),
    (
        "IF ENDIF ENDIF",
        "01",
        "",
        ScriptError::UnbalancedConditional,
    ),
    ("IF 1 ENDIF", "", "", ScriptError::InvalidStackOperation),
    ("NOTIF 1 ENDIF", "", "", ScriptError::InvalidStackOperation),
    (
        "FROMALTSTACK 1",
        "07",
        "07",
        ScriptError::InvalidAltstackOperation,
    ),
    (
        "EQUALVERIFY 1",
        "07 01 02",
        "07 _",
        ScriptError::EqualVerify,
    ),
    (
        "NUMEQUALVERIFY 1",
        "07 01 02",
        "07 _",
        ScriptError::NumEqualVerify,
    ),
    // The number is gone, whatever is wrong with it, unless it is no number.
    (
        "PICK",
        "03 04 02",
        "03 04",
        ScriptError::InvalidStackOperation,
    ),
    (
        "PICK",
        "03 04 81",
        "03 04",
        ScriptError::InvalidStackOperation,
    ),
    (
        "PICK",
        "03 04 ffffff7f",
        "03 04",
        ScriptError::InvalidStackOperation,
    ),
    (
        "PICK",
        "03 04 0100000000",
        "03 04 0100000000",
        ScriptError::ScriptNum,
    ),
    (
        "ROLL",
        "03 04 02",
        "03 04",
        ScriptError::InvalidStackOperation,
    ),
    (
        "ROLL",
        "03 04 81",
        "03 04",
        ScriptError::InvalidStackOperation,
    ),
    (
        "ROLL",
        "03 04 ffffffff",
        "03 04",
        ScriptError::InvalidStackOperation,
    ),
    (
        "ROLL",
        "03 04 0100000000",
        "03 04 0100000000",
        ScriptError::ScriptNum,
    ),
    ("RESERVED", "07", "07", ScriptError::BadOpcode),
    ("VER", "07", "07", ScriptError::BadOpcode),
    ("VERIF", "01", "01", ScriptError::BadOpcode),
    ("VERNOTIF", "01", "01", ScriptError::BadOpcode),
    ("RESERVED1", "07", "07", ScriptError::BadOpcode),
    ("RESERVED2", "07", "07", ScriptError::BadOpcode),
    // Pushes of which something is missing.
    ("0x02 0x01", "07", "07", ScriptError::BadOpcode),
    ("0x4c", "07", "07", ScriptError::BadOpcode),
    ("0x4c 0x02 0x01", "07", "07", ScriptError::BadOpcode),
    ("0x4d 0x01", "07", "07", ScriptError::BadOpcode),
    ("0x4d 0x0100", "07", "07", ScriptError::BadOpcode),
    ("0x4e 0x010000", "07", "07", ScriptError::BadOpcode),
    ("0x4e 0x01000000", "07", "07", ScriptError::BadOpcode),
    ("0x4e 0xffffffff 0x01", "07", "07", ScriptError::BadOpcode),
];

#[test]
fn failures() {
    for (script, before, after, error) in FAILURES {
        for version in VERSIONS {
            let (stack, result) =
                run_text(&parse_script(script), before, VerifyFlags::NONE, version);
            assert_eq!(result, Err(*error), "{script} of {before}");
            assert!(stack == stack_of(after), "{script} of {before}");
        }
    }
}

/// How many elements each opcode needs.
const DEPTHS: &[(u8, usize)] = &[
    (OP_IF, 1),
    (OP_NOTIF, 1),
    (OP_VERIFY, 1),
    (OP_TOALTSTACK, 1),
    (OP_2DROP, 2),
    (OP_2DUP, 2),
    (OP_3DUP, 3),
    (OP_2OVER, 4),
    (OP_2ROT, 6),
    (OP_2SWAP, 4),
    (OP_IFDUP, 1),
    (OP_DROP, 1),
    (OP_DUP, 1),
    (OP_NIP, 2),
    (OP_OVER, 2),
    (OP_PICK, 2),
    (OP_ROLL, 2),
    (OP_ROT, 3),
    (OP_SWAP, 2),
    (OP_TUCK, 2),
    (OP_SIZE, 1),
    (OP_EQUAL, 2),
    (OP_EQUALVERIFY, 2),
    (OP_1ADD, 1),
    (OP_1SUB, 1),
    (OP_NEGATE, 1),
    (OP_ABS, 1),
    (OP_NOT, 1),
    (OP_0NOTEQUAL, 1),
    (OP_ADD, 2),
    (OP_SUB, 2),
    (OP_BOOLAND, 2),
    (OP_BOOLOR, 2),
    (OP_NUMEQUAL, 2),
    (OP_NUMEQUALVERIFY, 2),
    (OP_NUMNOTEQUAL, 2),
    (OP_LESSTHAN, 2),
    (OP_GREATERTHAN, 2),
    (OP_LESSTHANOREQUAL, 2),
    (OP_GREATERTHANOREQUAL, 2),
    (OP_MIN, 2),
    (OP_MAX, 2),
    (OP_WITHIN, 3),
    (OP_RIPEMD160, 1),
    (OP_SHA1, 1),
    (OP_SHA256, 1),
    (OP_HASH160, 1),
    (OP_HASH256, 1),
    (OP_CHECKSIG, 2),
    (OP_CHECKSIGVERIFY, 2),
];

#[test]
fn short_stacks() {
    for (opcode, depth) in DEPTHS {
        let script = Script::new().op(*opcode);
        let full: Vec<&[u8]> = vec![&[]; 8];
        for have in 0..=*depth {
            for version in VERSIONS {
                let (stack, result) = run(&script, &full[..have], VerifyFlags::NONE, version);
                let short = have < *depth;
                assert_eq!(
                    result == Err(ScriptError::InvalidStackOperation),
                    short,
                    "{opcode} of {have}"
                );
                if short {
                    assert!(stack == full[..have], "{opcode} of {have}");
                }
            }
        }
    }
    // With their flags, the two lock times.
    let flags = VerifyFlags::CHECKLOCKTIMEVERIFY | VerifyFlags::CHECKSEQUENCEVERIFY;
    for opcode in [OP_CHECKLOCKTIMEVERIFY, OP_CHECKSEQUENCEVERIFY] {
        let script = Script::new().op(opcode);
        for (stack, error) in [
            (&[][..], ScriptError::InvalidStackOperation),
            (&[&[1u8][..]], ScriptError::UnsatisfiedLockTime),
        ] {
            let (_, result) = run(&script, stack, flags, SigVersion::Base);
            assert_eq!(result, Err(error));
        }
    }
    // `CHECKSIGADD` is of tapscript.
    let script = Script::new().op(OP_CHECKSIGADD);
    for have in 0..3 {
        let full: Vec<&[u8]> = vec![&[]; have];
        let (_, result) = run(&script, &full, VerifyFlags::NONE, SigVersion::Tapscript);
        assert_eq!(result, Err(ScriptError::InvalidStackOperation));
    }
}

/// Every byte that is no push, executed and not executed, with more than enough on the stack.
#[test]
fn every_opcode() {
    let disabled = [
        OP_CAT, OP_SUBSTR, OP_LEFT, OP_RIGHT, OP_INVERT, OP_AND, OP_OR, OP_XOR, OP_2MUL, OP_2DIV,
        OP_MUL, OP_DIV, OP_MOD, OP_LSHIFT, OP_RSHIFT,
    ];
    let conditionals = [OP_IF, OP_NOTIF, OP_ELSE, OP_ENDIF];
    let known: Vec<u8> = DEPTHS.iter().map(|(opcode, _)| *opcode).collect();
    for opcode in OP_PUSHDATA4 + 1..=u8::MAX {
        for version in VERSIONS {
            let here = format!("{opcode} in {version:?}");
            let script = Script::new().op(opcode);
            let (stack, executed) = run(&script, &[&[1][..]; 8], VerifyFlags::NONE, version);
            let (_, skipped) = run(
                &Script::new().op(OP_IF).op(opcode).op(OP_ENDIF),
                &[&[]],
                VerifyFlags::NONE,
                version,
            );
            if disabled.contains(&opcode) {
                assert_eq!(executed, Err(ScriptError::DisabledOpcode), "{here}");
                assert_eq!(skipped, Err(ScriptError::DisabledOpcode), "{here}");
                assert!(stack == [[1]; 8], "{here}");
                continue;
            }
            let expected = match opcode {
                OP_VERIF | OP_VERNOTIF => Err(ScriptError::BadOpcode),
                OP_IF | OP_NOTIF | OP_ENDIF => Err(ScriptError::UnbalancedConditional),
                _ => Ok(()),
            };
            assert_eq!(skipped, expected, "{here}");
            let unknown = !known.contains(&opcode)
                && !(OP_1NEGATE..=OP_16).contains(&opcode)
                && !(OP_NOP1..=OP_NOP10).contains(&opcode)
                && !conditionals.contains(&opcode)
                && ![
                    OP_NOP,
                    OP_RETURN,
                    OP_FROMALTSTACK,
                    OP_DEPTH,
                    OP_CODESEPARATOR,
                    OP_CHECKMULTISIG,
                    OP_CHECKMULTISIGVERIFY,
                ]
                .contains(&opcode)
                && !(opcode == OP_CHECKSIGADD && version == SigVersion::Tapscript);
            let unknown = unknown || opcode == OP_RESERVED;
            assert_eq!(executed == Err(ScriptError::BadOpcode), unknown, "{here}");
            if unknown {
                assert!(stack == [[1]; 8], "{here}");
            }
        }
    }
}

#[test]
fn upgradable_nops() {
    let discourage = VerifyFlags::DISCOURAGE_UPGRADABLE_NOPS;
    let error = Err(ScriptError::DiscourageUpgradableNops);
    for opcode in OP_NOP1..=OP_NOP10 {
        let lock_time = matches!(opcode, OP_CHECKLOCKTIMEVERIFY | OP_CHECKSEQUENCEVERIFY);
        let script = Script::new().op(opcode);
        let skipped = Script::new().op(OP_IF).op(opcode).op(OP_ENDIF);
        for version in VERSIONS {
            let with = |flags| run(&script, &[], flags, version).1;
            assert_eq!(with(VerifyFlags::NONE), Ok(()));
            // The two that have been upgraded are no longer discouraged, with their flags or not.
            let expected = if lock_time { Ok(()) } else { error };
            assert_eq!(with(discourage), expected, "{opcode}");
            assert_eq!(run(&skipped, &[&[]], discourage, version).1, Ok(()));
        }
    }
    let nop = Script::new().op(OP_NOP);
    assert_eq!(run(&nop, &[], discourage, SigVersion::Base).1, Ok(()));
}

/// `MINIMALDATA` of pushes: only of those that are executed.
#[test]
fn minimal_pushes() {
    for (script, after) in [
        ("0x01 0x05", "05"),
        ("0x01 0x10", "10"),
        ("0x01 0x81", "81"),
        ("0x4c 0x00", "_"),
        ("0x4c 0x01 0x11", "11"),
        ("0x4d 0x0100 0x11", "11"),
        ("0x4e 0x01000000 0x11", "11"),
    ] {
        let skipped = parse_script(&format!("IF {script} ENDIF"));
        let script = parse_script(script);
        for version in VERSIONS {
            let (stack, result) = run_text(&script, "", VerifyFlags::NONE, version);
            assert!(result == Ok(()) && stack == stack_of(after));
            let (stack, result) = run_text(&script, "", VerifyFlags::MINIMALDATA, version);
            assert!(result == Err(ScriptError::MinimalData) && stack.is_empty());
            let (_, result) = run_text(&skipped, "_", VerifyFlags::MINIMALDATA, version);
            assert_eq!(result, Ok(()));
        }
    }
}

/// Every number that is read: with five bytes it is none, and with `MINIMALDATA` it has to be a short one.
#[test]
fn numbers_that_are_read() {
    let mut cases: Vec<(u8, usize, usize)> = Vec::new();
    for (opcode, depth) in DEPTHS {
        match *opcode {
            OP_1ADD..=OP_0NOTEQUAL | OP_ADD..=OP_WITHIN => {
                cases.extend((1..=*depth).map(|n| (*opcode, *depth, n)));
            }
            OP_PICK | OP_ROLL => cases.push((*opcode, 2, 1)),
            _ => {}
        }
    }
    // Of no keys and no signatures.
    cases.push((OP_CHECKMULTISIG, 3, 1));
    cases.push((OP_CHECKMULTISIG, 3, 2));
    cases.push((OP_CHECKSIGADD, 3, 2));
    assert_eq!(cases.len(), 6 + 13 * 2 + 3 + 2 + 3);
    for (opcode, depth, position) in cases {
        let version = if opcode == OP_CHECKSIGADD {
            SigVersion::Tapscript
        } else {
            SigVersion::Base
        };
        let script = Script::new().op(opcode);
        let with = |number: &[u8], flags| {
            let mut stack: Vec<&[u8]> = vec![&[]; depth];
            stack[depth - position] = number;
            if opcode == OP_CHECKSIGADD {
                stack[2] = &[7; 32];
            }
            run(&script, &stack, flags, version).1
        };
        let error = Err(ScriptError::ScriptNum);
        for (number, always, minimal) in [
            (&[][..], false, false),
            (&[0], false, true),
            (&[0x80], false, true),
            (&[0, 0, 0, 0], false, true),
            (&[0, 0, 0, 0, 0], true, true),
        ] {
            let here = format!("{opcode} at {position} of {number:?}");
            assert_eq!(with(number, VerifyFlags::NONE) == error, always, "{here}");
            let result = with(number, VerifyFlags::MINIMALDATA);
            assert_eq!(result == error, minimal, "{here}");
        }
    }
}

/// `MINIMALIF` is policy in witness v0, consensus in tapscript, and nothing elsewhere.
#[test]
fn minimal_if() {
    for opcode in [OP_IF, OP_NOTIF] {
        let script = Script::new().op(opcode).op(OP_ENDIF);
        for (value, minimal) in [
            ("_", true),
            ("01", true),
            ("00", false),
            ("02", false),
            ("80", false),
            ("81", false),
            ("0100", false),
            ("0000", false),
        ] {
            for flags in [VerifyFlags::NONE, VerifyFlags::MINIMALIF] {
                for version in VERSIONS {
                    let (stack, result) = run_text(&script, value, flags, version);
                    let expected = match version {
                        SigVersion::Tapscript if !minimal => Err(ScriptError::TapscriptMinimalIf),
                        SigVersion::WitnessV0 if !minimal && flags != VerifyFlags::NONE => {
                            Err(ScriptError::MinimalIf)
                        }
                        _ => Ok(()),
                    };
                    assert_eq!(result, expected, "{value} in {version:?}");
                    assert_eq!(stack.len(), usize::from(result.is_err()));
                }
            }
        }
        // Not in a branch that is not executed.
        let skipped = Script::new().op(OP_IF).op(opcode).op(OP_ENDIF).op(OP_ENDIF);
        for version in VERSIONS {
            let (_, result) = run_text(&skipped, "05 _", VerifyFlags::MINIMALIF, version);
            assert_eq!(result, Ok(()));
        }
    }
}

/// What a [`Known`] was asked for an ECDSA signature.
#[derive(Clone, PartialEq, Eq)]
struct Question {
    signature: Vec<u8>,
    pub_key: Vec<u8>,
    script_code: Vec<u8>,
    sig_version: SigVersion,
}

/// What a [`Known`] was asked for a Schnorr signature: the signature, the key and what it saw of the execution.
type SchnorrQuestion = (Vec<u8>, [u8; 32], ExecutionData);

/// A checker that is told which signatures are valid and which lock times are reached, and remembers what it was asked.
#[derive(Default)]
struct Known {
    valid: Vec<(Vec<u8>, Vec<u8>)>,
    lock_time: Option<i64>,
    sequence: Option<i64>,
    schnorr_error: Option<ScriptError>,
    questions: RefCell<Vec<Question>>,
    schnorr: RefCell<Vec<SchnorrQuestion>>,
    times: RefCell<Vec<i64>>,
}

impl Known {
    /// A checker for which each of these signatures is valid for the key next to it.
    fn new(valid: &[(&[u8], &[u8])]) -> Self {
        Self {
            valid: valid
                .iter()
                .map(|(signature, key)| (signature.to_vec(), key.to_vec()))
                .collect(),
            ..Self::default()
        }
    }

    fn run(
        &self,
        script: &Script,
        stack: &[&[u8]],
        flags: VerifyFlags,
        sig_version: SigVersion,
    ) -> (Stack, Result<(), ScriptError>) {
        self.run_with(script, stack, flags, sig_version, &mut enough_weight())
    }

    fn run_with(
        &self,
        script: &Script,
        stack: &[&[u8]],
        flags: VerifyFlags,
        sig_version: SigVersion,
        data: &mut ExecutionData,
    ) -> (Stack, Result<(), ScriptError>) {
        let mut stack: Stack = stack.iter().map(|element| element.to_vec()).collect();
        let result = eval_script(&mut stack, script, flags, self, sig_version, data);
        (stack, result)
    }

    /// The signatures and keys it was asked for.
    fn asked(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.questions
            .borrow()
            .iter()
            .map(|question| (question.signature.clone(), question.pub_key.clone()))
            .collect()
    }

    /// The last script code it was asked for.
    fn script_code(&self) -> Vec<u8> {
        self.questions.borrow().last().unwrap().script_code.clone()
    }
}

fn enough_weight() -> ExecutionData {
    ExecutionData {
        validation_weight_left: Some(1_000_000),
        ..ExecutionData::default()
    }
}

impl SignatureChecker for Known {
    fn check_ecdsa_signature(
        &self,
        signature: &[u8],
        pub_key: &[u8],
        script_code: &Script,
        sig_version: SigVersion,
    ) -> bool {
        self.questions.borrow_mut().push(Question {
            signature: signature.to_vec(),
            pub_key: pub_key.to_vec(),
            script_code: script_code.as_bytes().to_vec(),
            sig_version,
        });
        self.valid
            .iter()
            .any(|(known, key)| known == signature && key == pub_key)
    }

    fn check_schnorr_signature(
        &self,
        signature: &[u8],
        pub_key: &XOnlyPubKey,
        sig_version: SigVersion,
        execution_data: &ExecutionData,
    ) -> Result<(), Option<ScriptError>> {
        assert_eq!(sig_version, SigVersion::Tapscript);
        self.schnorr
            .borrow_mut()
            .push((signature.to_vec(), pub_key.0, execution_data.clone()));
        if self
            .valid
            .iter()
            .any(|(known, key)| known == signature && key == &pub_key.0)
        {
            Ok(())
        } else {
            Err(self.schnorr_error)
        }
    }

    fn check_lock_time(&self, lock_time: i64) -> bool {
        self.times.borrow_mut().push(lock_time);
        self.lock_time.is_some_and(|reached| lock_time <= reached)
    }

    fn check_sequence(&self, sequence: i64) -> bool {
        self.times.borrow_mut().push(sequence);
        self.sequence.is_some_and(|reached| sequence <= reached)
    }
}

#[test]
fn lock_times() {
    for (opcode, flag) in [
        (OP_CHECKLOCKTIMEVERIFY, VerifyFlags::CHECKLOCKTIMEVERIFY),
        (OP_CHECKSEQUENCEVERIFY, VerifyFlags::CHECKSEQUENCEVERIFY),
    ] {
        let script = Script::new().op(opcode);
        let others = all_flags() & !flag & !VerifyFlags::DISCOURAGE_UPGRADABLE_NOPS;
        for (number, value, expected) in [
            (&[][..], Some(0), Ok(())),
            (&[0x7f], Some(127), Ok(())),
            (&[0xe8, 3], Some(1000), Ok(())),
            (
                &[0xe9, 3],
                Some(1001),
                Err(ScriptError::UnsatisfiedLockTime),
            ),
            (
                &[0xff, 0xff, 0xff, 0x7f],
                Some(0x7fff_ffff),
                Err(ScriptError::UnsatisfiedLockTime),
            ),
            // Five bytes are read, and six are not.
            (
                &[0, 0, 0, 0, 1],
                Some(1 << 32),
                Err(ScriptError::UnsatisfiedLockTime),
            ),
            (
                &[0xff, 0xff, 0xff, 0x7f, 1],
                Some(0x1_7fff_ffff),
                Err(ScriptError::UnsatisfiedLockTime),
            ),
            (&[0, 0, 0, 0, 0, 1], None, Err(ScriptError::ScriptNum)),
            (&[0x81], None, Err(ScriptError::NegativeLockTime)),
            (
                &[0xff, 0xff, 0xff, 0xff, 0xff],
                None,
                Err(ScriptError::NegativeLockTime),
            ),
            // A negative zero is zero.
            (&[0x80], Some(0), Ok(())),
        ] {
            for version in VERSIONS {
                let here = format!("{opcode} of {number:?}");
                let known = Known {
                    lock_time: (opcode == OP_CHECKLOCKTIMEVERIFY).then_some(1000),
                    sequence: (opcode == OP_CHECKSEQUENCEVERIFY).then_some(1000),
                    ..Known::default()
                };
                let (stack, result) = known.run(&script, &[number], flag, version);
                assert_eq!(result, expected, "{here}");
                assert!(stack == [number], "{here}");
                assert!(known.times.take() == Vec::from_iter(value), "{here}");
                // Without the flag it is a `NOP`.
                let (stack, result) = known.run(&script, &[number], others, version);
                assert_eq!(result, Ok(()), "{here}");
                assert!(stack == [number] && known.times.take().is_empty());
                // The numbers of `MINIMALDATA` are short.
                let flags = flag | VerifyFlags::MINIMALDATA;
                let (_, result) = known.run(&script, &[number], flags, version);
                let expected = if number == [0x80] {
                    Err(ScriptError::ScriptNum)
                } else {
                    expected
                };
                assert_eq!(result, expected, "{here}");
            }
        }
    }
    // Bit 31 switches `CHECKSEQUENCEVERIFY` off, and not the other one.
    for number in [
        &[0, 0, 0, 0x80, 0][..],
        &[1, 0, 0, 0x80, 0],
        &[0xff, 0xff, 0xff, 0xff, 1],
        &[0, 0, 0, 0x80, 0x7f],
    ] {
        let known = Known::default();
        let script = Script::new().op(OP_CHECKSEQUENCEVERIFY);
        let flag = VerifyFlags::CHECKSEQUENCEVERIFY;
        let (stack, result) = known.run(&script, &[number], flag, SigVersion::Base);
        assert_eq!(result, Ok(()));
        assert!(stack == [number] && known.times.take().is_empty());
        let script = Script::new().op(OP_CHECKLOCKTIMEVERIFY);
        let flag = VerifyFlags::CHECKLOCKTIMEVERIFY;
        let (_, result) = known.run(&script, &[number], flag, SigVersion::Base);
        assert_eq!(result, Err(ScriptError::UnsatisfiedLockTime));
    }
}

/// A signature that is encoded as `DERSIG` and `STRICTENC` ask for: r and s are small numbers.
fn encoded(r: u8, hash_type: u8) -> Vec<u8> {
    vec![0x30, 6, 2, 1, r, 2, 1, 1, hash_type]
}

/// The same with the highest s there is, which `LOW_S` refuses.
fn high_s(hash_type: u8) -> Vec<u8> {
    let mut signature = hex("3026020101022100");
    signature.extend(hex(
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140",
    ));
    signature.push(hash_type);
    signature
}

#[test]
fn signature_encoding() {
    let (der, low_s, strict) = (
        VerifyFlags::DERSIG,
        VerifyFlags::LOW_S,
        VerifyFlags::STRICTENC,
    );
    let others = all_flags() & !der & !low_s & !strict;
    let check = check_signature_encoding;
    for flags in [der, low_s, strict, all_flags(), VerifyFlags::STANDARD] {
        assert_eq!(check(&[], flags), Ok(()));
        assert_eq!(check(&encoded(1, 1), flags), Ok(()));
        for wrong in [
            &[1][..],
            &[0; 9],
            &encoded(0x80, 1)[..],
            &encoded(1, 1)[..8],
        ] {
            assert_eq!(check(wrong, flags), Err(ScriptError::SigDer));
        }
    }
    assert_eq!(check(&[1], others), Ok(()));
    assert_eq!(check(&high_s(1), others | der | strict), Ok(()));
    assert_eq!(check(&high_s(1), low_s), Err(ScriptError::SigHighS));
    // The order: the encoding, the s, the hash type.
    assert_eq!(
        check(&high_s(0), low_s | strict),
        Err(ScriptError::SigHighS)
    );
    for hash_type in 0..=u8::MAX {
        let signature = encoded(1, hash_type);
        let defined = matches!(hash_type, 1..=3 | 0x81..=0x83);
        let expected = if defined {
            Ok(())
        } else {
            Err(ScriptError::SigHashType)
        };
        assert_eq!(check(&signature, strict), expected, "{hash_type}");
        assert_eq!(check(&signature, others | der | low_s), Ok(()));
    }
}

#[test]
fn pub_key_encoding() {
    let (strict, witness) = (VerifyFlags::STRICTENC, VerifyFlags::WITNESS_PUBKEYTYPE);
    let others = all_flags() & !strict & !witness;
    let key = |first: u8, size: usize| {
        let mut key = vec![7; size];
        if let Some(byte) = key.first_mut() {
            *byte = first;
        }
        key
    };
    for (key, compressed, uncompressed) in [
        (key(2, 33), true, false),
        (key(3, 33), true, false),
        (key(4, 65), false, true),
        (key(6, 65), false, false),
        (key(7, 65), false, false),
        (key(4, 33), false, false),
        (key(2, 65), false, false),
        (key(2, 32), false, false),
        (key(2, 34), false, false),
        (key(5, 33), false, false),
        (key(0, 1), false, false),
        (key(0, 0), false, false),
    ] {
        for version in VERSIONS {
            let check = |flags| check_pub_key_encoding(&key, flags, version);
            let known = compressed || uncompressed;
            assert_eq!(check(others), Ok(()));
            let expected = if known {
                Ok(())
            } else {
                Err(ScriptError::PubKeyType)
            };
            assert_eq!(check(strict), expected);
            let v0 = version == SigVersion::WitnessV0;
            let expected = if compressed || !v0 {
                Ok(())
            } else {
                Err(ScriptError::WitnessPubKeyType)
            };
            assert_eq!(check(witness), expected);
            // `STRICTENC` comes first.
            let expected = if known {
                expected
            } else {
                Err(ScriptError::PubKeyType)
            };
            assert_eq!(check(strict | witness), expected);
        }
    }
}

#[test]
fn checksig() {
    let key = random_key(&mut Rng::new(8), true).pub_key();
    let key = key.as_bytes();
    let (good, bad) = (encoded(1, 1), encoded(2, 1));
    let known = Known::new(&[(&good, key)]);
    let checksig = Script::new().op(OP_CHECKSIG);
    let checksigverify = Script::new().op(OP_CHECKSIGVERIFY).int(5);
    for version in [SigVersion::Base, SigVersion::WitnessV0] {
        let run = |script, signature: &[u8], flags| {
            known.run(script, &[&[9], signature, key], flags, version)
        };
        for (signature, flags, after, expected) in [
            (&good, all_flags(), vec![vec![9], vec![1]], Ok(())),
            (&bad, VerifyFlags::NONE, vec![vec![9], vec![]], Ok(())),
            (&vec![], all_flags(), vec![vec![9], vec![]], Ok(())),
            (
                &bad,
                VerifyFlags::NULLFAIL,
                vec![vec![9], bad.clone(), key.to_vec()],
                Err(ScriptError::SigNullFail),
            ),
            (
                &vec![1],
                VerifyFlags::DERSIG,
                vec![vec![9], vec![1], key.to_vec()],
                Err(ScriptError::SigDer),
            ),
        ] {
            let (stack, result) = run(&checksig, signature, flags);
            assert_eq!(result, expected);
            assert!(stack == after);
        }
        let (stack, result) = run(&checksigverify, &good, all_flags());
        assert!(result == Ok(()) && stack == [[9], [5]]);
        let (stack, result) = run(&checksigverify, &bad, VerifyFlags::NONE);
        assert_eq!(result, Err(ScriptError::CheckSigVerify));
        assert!(stack == [vec![9], vec![]]);
        assert!(
            known
                .questions
                .take()
                .iter()
                .all(|question| question.sig_version == version)
        );
        // The encoding of the signature comes before that of the key, and both before the check.
        for (signature, error) in [
            (&[1][..], ScriptError::SigDer),
            (&bad[..], ScriptError::PubKeyType),
            (&[][..], ScriptError::PubKeyType),
        ] {
            let stack = [signature, &[1]];
            let (_, result) = known.run(&checksig, &stack, VerifyFlags::STRICTENC, version);
            assert_eq!(result, Err(error));
        }
        assert!(known.questions.take().is_empty());
    }
}

/// The script code: what follows the last `CODESEPARATOR` that was executed, without the signature before segwit.
#[test]
fn script_codes() {
    let (one, two) = (encoded(1, 1), encoded(2, 1));
    let push = |bytes: &[u8]| Script::new().data(bytes).into_bytes();
    let joined = |parts: &[&[u8]]| parts.concat();
    let check = [OP_CHECKSIG, OP_DROP];
    let separator = [OP_CODESEPARATOR];
    let skipped = [OP_0, OP_IF, OP_CODESEPARATOR, OP_ENDIF];
    for (before, code) in [
        (vec![], joined(&[&check, &push(&one), &push(&two)])),
        (
            separator.to_vec(),
            joined(&[&check, &push(&one), &push(&two)]),
        ),
        (
            [OP_NOP, OP_CODESEPARATOR, OP_NOP].to_vec(),
            joined(&[&[OP_NOP], &check, &push(&one), &push(&two)]),
        ),
        (
            [OP_CODESEPARATOR, OP_NOP, OP_CODESEPARATOR].to_vec(),
            joined(&[&check, &push(&one), &push(&two)]),
        ),
        (
            skipped.to_vec(),
            joined(&[&skipped, &check, &push(&one), &push(&two)]),
        ),
    ] {
        let script = Script::from(joined(&[&before, &check, &push(&one), &push(&two)]));
        let known = Known::default();
        for version in [SigVersion::Base, SigVersion::WitnessV0] {
            for signature in [&one, &two, &vec![]] {
                let (_, result) =
                    known.run(&script, &[signature, &[7]], VerifyFlags::NONE, version);
                assert_eq!(result, Ok(()));
                let expected = if version == SigVersion::Base && !signature.is_empty() {
                    let pushed = push(signature);
                    let at = code
                        .windows(pushed.len())
                        .position(|window| window == pushed)
                        .unwrap();
                    joined(&[&code[..at], &code[at + pushed.len()..]])
                } else if version == SigVersion::Base && before == skipped {
                    // The empty signature is the first of the opcodes that are skipped.
                    code[1..].to_vec()
                } else {
                    code.clone()
                };
                assert!(known.script_code() == expected);
                // With the flag nothing may be deleted.
                let flags = VerifyFlags::CONST_SCRIPTCODE;
                let (_, result) = known.run(&script, &[signature, &[7]], flags, version);
                let has_separator = script.as_bytes().contains(&OP_CODESEPARATOR);
                let expected = if version != SigVersion::Base {
                    Ok(())
                } else if has_separator {
                    Err(ScriptError::OpCodeSeparator)
                } else if expected != code {
                    Err(ScriptError::SigFindAndDelete)
                } else {
                    Ok(())
                };
                assert_eq!(result, expected);
            }
        }
    }
}

/// The signatures of a multisig are all deleted from its script code, those that come after the first failure too.
#[test]
fn script_codes_of_multisig() {
    let (one, two) = (encoded(1, 1), encoded(2, 1));
    let rest = Script::new().data(&two).op(OP_NOP).data(&one);
    let script = Script::from([&[OP_CHECKMULTISIG], rest.as_bytes()].concat());
    let stack: [&[u8]; 7] = [&[], &one, &two, &[2], &[7], &[8], &[2]];
    let known = Known::default();
    let (_, result) = known.run(&script, &stack, VerifyFlags::NONE, SigVersion::Base);
    assert_eq!(result, Ok(()));
    assert!(known.script_code() == [OP_CHECKMULTISIG, OP_NOP]);
    let (left, result) = known.run(
        &script,
        &stack,
        VerifyFlags::CONST_SCRIPTCODE,
        SigVersion::Base,
    );
    assert_eq!(result, Err(ScriptError::SigFindAndDelete));
    assert!(left == stack);
    for flags in [VerifyFlags::NONE, VerifyFlags::CONST_SCRIPTCODE] {
        let (_, result) = known.run(&script, &stack, flags, SigVersion::WitnessV0);
        assert_eq!(result, Ok(()));
        assert!(known.script_code() == script.as_bytes());
    }
}

#[test]
fn const_script_code() {
    let flags = VerifyFlags::CONST_SCRIPTCODE;
    for script in ["CODESEPARATOR", "0 IF CODESEPARATOR ENDIF"] {
        for version in VERSIONS {
            let script = parse_script(script);
            let (_, result) = run(&script, &[], flags, version);
            let expected = if version == SigVersion::Base {
                Err(ScriptError::OpCodeSeparator)
            } else {
                Ok(())
            };
            assert_eq!(result, expected);
            assert_eq!(run(&script, &[], VerifyFlags::NONE, version).1, Ok(()));
        }
    }
}

/// The position of a code separator counts every opcode: pushes, and what is not executed.
#[test]
fn code_separator_position() {
    for (script, position) in [
        ("", u32::MAX),
        ("1 2 3", u32::MAX),
        ("CODESEPARATOR", 0),
        ("1 'abc' CODESEPARATOR 5", 2),
        ("0 IF 1 1 CODESEPARATOR ELSE CODESEPARATOR ENDIF", 6),
        ("0 IF CODESEPARATOR ENDIF", u32::MAX),
        ("CODESEPARATOR NOP CODESEPARATOR", 2),
    ] {
        for version in VERSIONS {
            // What an earlier script left is forgotten.
            for before in [None, Some(77)] {
                let mut data = ExecutionData {
                    code_separator_position: before,
                    ..ExecutionData::default()
                };
                let result = eval_script(
                    &mut Vec::new(),
                    &parse_script(script),
                    VerifyFlags::NONE,
                    &BaseSignatureChecker,
                    version,
                    &mut data,
                );
                assert_eq!(result, Ok(()));
                assert_eq!(data.code_separator_position, Some(position), "{script}");
            }
        }
    }
}

/// Which signature is checked against which key, and when it ends.
#[test]
fn multisig_order() {
    let keys: [&[u8]; 3] = [&[2; 33], &[3; 33], &[2; 33]];
    let mut third = keys[2].to_vec();
    third[32] = 9;
    let keys = [keys[0], keys[1], &third];
    let (s1, s2) = (encoded(1, 1), encoded(2, 1));
    let script = Script::new().op(OP_CHECKMULTISIG);
    let verify = Script::new().op(OP_CHECKMULTISIGVERIFY).int(5);
    let pair = |signature: &[u8], key: usize| (signature.to_vec(), keys[key].to_vec());
    for (valid, asked, expected) in [
        // The last signature and the last key come first.
        (
            vec![(&s1, 0), (&s2, 1)],
            vec![pair(&s2, 2), pair(&s2, 1), pair(&s1, 0)],
            true,
        ),
        (
            vec![(&s1, 1), (&s2, 2)],
            vec![pair(&s2, 2), pair(&s1, 1)],
            true,
        ),
        (
            vec![(&s1, 0), (&s2, 2)],
            vec![pair(&s2, 2), pair(&s1, 1), pair(&s1, 0)],
            true,
        ),
        // In the wrong order.
        (
            vec![(&s1, 2), (&s2, 1)],
            vec![pair(&s2, 2), pair(&s2, 1), pair(&s1, 0)],
            false,
        ),
        // Two keys have failed, and one is not enough for two signatures.
        (
            vec![(&s1, 0), (&s2, 0)],
            vec![pair(&s2, 2), pair(&s2, 1)],
            false,
        ),
        (vec![], vec![pair(&s2, 2), pair(&s2, 1)], false),
        (
            vec![(&s2, 2)],
            vec![pair(&s2, 2), pair(&s1, 1), pair(&s1, 0)],
            false,
        ),
    ] {
        let valid: Vec<(&[u8], &[u8])> = valid
            .iter()
            .map(|(signature, key)| (signature.as_slice(), keys[*key]))
            .collect();
        let stack: [&[u8]; 9] = [&[9], &[], &s1, &s2, &[2], keys[0], keys[1], keys[2], &[3]];
        for version in [SigVersion::Base, SigVersion::WitnessV0] {
            let known = Known::new(&valid);
            let (left, result) = known.run(&script, &stack, VerifyFlags::NONE, version);
            assert_eq!(result, Ok(()));
            let top = if expected { vec![1] } else { vec![] };
            assert!(left == [vec![9], top]);
            assert!(known.asked() == asked);
            assert!(
                known
                    .questions
                    .borrow()
                    .iter()
                    .all(|question| question.sig_version == version)
            );
            let (left, result) = known.run(&verify, &stack, VerifyFlags::NONE, version);
            if expected {
                assert!(result == Ok(()) && left == [[9], [5]]);
            } else {
                assert_eq!(result, Err(ScriptError::CheckMultiSigVerify));
                assert!(left == [vec![9], vec![]]);
            }
            // With the flag a failure needs empty signatures.
            let (_, result) = known.run(&script, &stack, VerifyFlags::NULLFAIL, version);
            let expected = if expected {
                Ok(())
            } else {
                Err(ScriptError::SigNullFail)
            };
            assert_eq!(result, expected);
        }
    }
    // Without signatures no key is looked at, whatever it is.
    let known = Known::default();
    let (left, result) = known.run(
        &script,
        &[&[], &[], &[1], &[1]],
        all_flags(),
        SigVersion::Base,
    );
    assert!(result == Ok(()) && left == [[1]] && known.asked().is_empty());
}

#[test]
fn multisig_errors() {
    let script = Script::new().op(OP_CHECKMULTISIG);
    let key: &[u8] = &[2; 33];
    let wrong: &[u8] = &[5; 33];
    let signature = encoded(1, 1);
    let other = encoded(2, 1);
    let known = Known::new(&[(&signature, key)]);
    let none = VerifyFlags::NONE;
    let strict = VerifyFlags::STRICTENC;
    let invalid = ScriptError::InvalidStackOperation;
    let null_fail = VerifyFlags::NULLFAIL;
    // The stack before, the flags, the stack that is left and the error.
    type Row<'a> = (&'a [&'a [u8]], VerifyFlags, &'a [&'a [u8]], ScriptError);
    let rows: &[Row<'_>] = &[
        (&[], none, &[], invalid),
        (&[&[0x81]], none, &[&[0x81]], ScriptError::PubKeyCount),
        (&[&[21]], none, &[&[21]], ScriptError::PubKeyCount),
        // The count of 20 is fine.
        (&[&[20]], none, &[&[20]], invalid),
        // No signature count, one that is wrong, and too few signatures.
        (&[key, &[1]], none, &[key, &[1]], invalid),
        (
            &[&[0x81], key, &[1]],
            none,
            &[&[0x81], key, &[1]],
            ScriptError::SigCount,
        ),
        (
            &[&[2], key, &[1]],
            none,
            &[&[2], key, &[1]],
            ScriptError::SigCount,
        ),
        (&[&[1], key, &[1]], none, &[&[1], key, &[1]], invalid),
        // The element too many is not there.
        (
            &[&signature, &[1], key, &[1]],
            none,
            &[&signature, &[1], key, &[1]],
            invalid,
        ),
        (&[&[], &[]], none, &[&[], &[]], invalid),
        // Encodings, the signature first.
        (
            &[&[], &[1], &[1], wrong, &[1]],
            strict,
            &[&[], &[1], &[1], wrong, &[1]],
            ScriptError::SigDer,
        ),
        (
            &[&[], &signature, &[1], wrong, &[1]],
            strict,
            &[&[], &signature, &[1], wrong, &[1]],
            ScriptError::PubKeyType,
        ),
        // The first key is not looked at, as the second has no place for two signatures.
        (
            &[&[], &signature, &other, &[2], wrong, key, &[2]],
            strict | null_fail,
            &[&[], &signature, &other],
            ScriptError::SigNullFail,
        ),
        // The signatures are removed up to the one that should be empty.
        (
            &[&[9], &[], &signature, &[], &[2], key, key, &[2]],
            null_fail,
            &[&[9], &[], &signature],
            ScriptError::SigNullFail,
        ),
        // `NULLFAIL` comes before `NULLDUMMY`.
        (
            &[&[9], &[1], &signature, &[], &[2], key, key, &[2]],
            null_fail | VerifyFlags::NULLDUMMY,
            &[&[9], &[1], &signature],
            ScriptError::SigNullFail,
        ),
        // The signature is not the key's, but empty signatures would have done; the keys are not empty either.
        (
            &[&[9], &[7], &[], &[], &[2], key, key, &[2]],
            null_fail | VerifyFlags::NULLDUMMY,
            &[&[9], &[7]],
            ScriptError::SigNullDummy,
        ),
        // Zero has other forms, and only the empty one will do.
        (
            &[&[0], &signature, &[1], key, &[1]],
            VerifyFlags::NULLDUMMY,
            &[&[0]],
            ScriptError::SigNullDummy,
        ),
    ];
    for (i, (before, flags, after, error)) in rows.iter().enumerate() {
        for version in [SigVersion::Base, SigVersion::WitnessV0] {
            let (left, result) = known.run(&script, before, *flags, version);
            assert_eq!(result, Err(*error), "{i}");
            assert!(left == *after, "{i}");
        }
    }
    // Witness v0 asks for compressed keys here too.
    let long: &[u8] = &[4; 65];
    for (version, expected) in [
        (SigVersion::Base, Ok(())),
        (SigVersion::WitnessV0, Err(ScriptError::WitnessPubKeyType)),
    ] {
        let flags = VerifyFlags::WITNESS_PUBKEYTYPE;
        let (_, result) = known.run(&script, &[&[], &other, &[1], long, &[1]], flags, version);
        assert_eq!(result, expected);
    }
}

#[test]
fn checksig_of_tapscript() {
    let script = Script::new().op(OP_CHECKSIG);
    let verify = Script::new().op(OP_CHECKSIGVERIFY).int(5);
    let add = Script::new().op(OP_CHECKSIGADD);
    let key: &[u8] = &[7; 32];
    let unknown: &[u8] = &[7; 33];
    let good: &[u8] = &[1; 64];
    let bad: &[u8] = &[2; 64];
    let known = Known {
        schnorr_error: Some(ScriptError::SchnorrSig),
        ..Known::new(&[(good, key)])
    };
    let run =
        |script, stack: &[&[u8]], flags| known.run(script, stack, flags, SigVersion::Tapscript);
    let none = VerifyFlags::NONE;
    let discourage = VerifyFlags::DISCOURAGE_UPGRADABLE_PUBKEYTYPE;
    // Only the flag for keys has a meaning here.
    let others = all_flags() & !discourage;

    for flags in [none, others, all_flags()] {
        let (left, result) = run(&script, &[&[9], good, key], flags);
        assert!(result == Ok(()) && left == [[9], [1]]);
        let (left, result) = run(&verify, &[&[9], good, key], flags);
        assert!(result == Ok(()) && left == [[9], [5]]);
        // A signature that is not valid fails the script, and an empty one does not.
        let (left, result) = run(&script, &[&[9], bad, key], flags);
        assert_eq!(result, Err(ScriptError::SchnorrSig));
        assert!(left == [&[9][..], bad, key]);
        let (left, result) = run(&script, &[&[9], &[], key], flags);
        assert!(result == Ok(()) && left == [vec![9], vec![]]);
        let (left, result) = run(&verify, &[&[9], &[], key], flags);
        assert_eq!(result, Err(ScriptError::CheckSigVerify));
        assert!(left == [vec![9], vec![]]);
        // The number is between the two.
        for (signature, sum) in [(good, vec![5]), (&[][..], vec![4])] {
            let (left, result) = run(&add, &[&[9], signature, &[4], key], flags);
            assert!(result == Ok(()) && left == [vec![9], sum]);
        }
        let (left, result) = run(&add, &[&[9], bad, &[4], key], flags);
        assert_eq!(result, Err(ScriptError::SchnorrSig));
        assert!(left == [&[9][..], bad, &[4], key]);
        // No key.
        for signature in [good, bad, &[]] {
            let (_, result) = run(&script, &[signature, &[]], flags);
            assert_eq!(result, Err(ScriptError::TapscriptEmptyPubKey));
            let (_, result) = run(&add, &[signature, &[4], &[]], flags);
            assert_eq!(result, Err(ScriptError::TapscriptEmptyPubKey));
        }
    }
    // Keys of an unknown version take any signature but an empty one.
    for key in [unknown, &[7; 31], &[0; 1], &[0; 65]] {
        known.schnorr.take();
        for (signature, top) in [(bad, vec![1]), (&[0][..], vec![1]), (&[][..], vec![])] {
            let (left, result) = run(&script, &[signature, key], others);
            assert!(result == Ok(()) && left == [top]);
            let (_, result) = run(&script, &[signature, key], discourage);
            assert_eq!(result, Err(ScriptError::DiscourageUpgradablePubKeyType));
        }
        assert!(known.schnorr.take().is_empty());
    }
    // The number of `CHECKSIGADD` is read before anything else is looked at.
    let (_, result) = run(&add, &[bad, &[0; 5], &[]], none);
    assert_eq!(result, Err(ScriptError::ScriptNum));
    // The largest number there is.
    let (left, result) = run(&add, &[good, &[0xff, 0xff, 0xff, 0x7f], key], none);
    assert!(result == Ok(()) && left == [[0, 0, 0, 0x80, 0]]);
    // It is of tapscript only.
    for version in [SigVersion::Base, SigVersion::WitnessV0] {
        for stack in [&[][..], &[good, &[4], key]] {
            let (_, result) = known.run(&add, stack, none, version);
            assert_eq!(result, Err(ScriptError::BadOpcode));
        }
    }
    // A checker that gives no reason.
    let known = Known::default();
    let (_, result) = known.run(&script, &[bad, key], none, SigVersion::Tapscript);
    assert_eq!(result, Err(ScriptError::UnknownError));
    // The multisigs are gone, and that comes before their arguments.
    for opcode in [OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY] {
        for stack in [&[][..], &[&[][..]; 3]] {
            let script = Script::new().op(opcode);
            let (_, result) = known.run(&script, stack, none, SigVersion::Tapscript);
            assert_eq!(result, Err(ScriptError::TapscriptCheckMultiSig));
        }
    }
}

/// What the checker sees of the execution.
#[test]
fn execution_data_of_tapscript() {
    let key: &[u8] = &[7; 32];
    let known = Known::new(&[(&[1; 64], key)]);
    let script = parse_script("1 DROP CODESEPARATOR CHECKSIGVERIFY CODESEPARATOR CHECKSIG");
    let mut data = ExecutionData {
        tapleaf_hash: Some([3; 32]),
        annex: Annex::Present([4; 32]),
        code_separator_position: None,
        validation_weight_left: Some(120),
    };
    let stack: [&[u8]; 4] = [&[1; 64], key, &[1; 64], key];
    let (_, result) = known.run_with(
        &script,
        &stack,
        VerifyFlags::NONE,
        SigVersion::Tapscript,
        &mut data,
    );
    assert_eq!(result, Ok(()));
    let seen = known.schnorr.take();
    assert_eq!(seen.len(), 2);
    for ((signature, pub_key, seen), (position, weight)) in seen.iter().zip([(2, 70), (4, 20)]) {
        assert!(signature == &[1; 64] && pub_key == key);
        assert_eq!(seen.tapleaf_hash, Some([3; 32]));
        assert!(seen.annex == Annex::Present([4; 32]));
        assert_eq!(seen.code_separator_position, Some(position));
        assert_eq!(seen.validation_weight_left, Some(weight));
    }
    assert_eq!(data.validation_weight_left, Some(20));
}

/// The weight that a signature costs (BIP342).
#[test]
fn validation_weight() {
    let key: &[u8] = &[7; 32];
    let unknown: &[u8] = &[7; 33];
    let good: &[u8] = &[1; 64];
    let known = Known::new(&[(good, key)]);
    let run = |script: &str, stack: &[&[u8]], weight| {
        let mut data = ExecutionData {
            validation_weight_left: weight,
            ..ExecutionData::default()
        };
        let (_, result) = known.run_with(
            &parse_script(script),
            stack,
            VerifyFlags::NONE,
            SigVersion::Tapscript,
            &mut data,
        );
        (result, data.validation_weight_left)
    };
    let error = Err(ScriptError::TapscriptValidationWeight);
    assert_eq!(run("CHECKSIG", &[good, key], Some(50)), (Ok(()), Some(0)));
    assert_eq!(run("CHECKSIG", &[good, key], Some(49)), (error, Some(-1)));
    assert_eq!(run("CHECKSIG", &[good, key], Some(0)), (error, Some(-50)));
    // `CHECKSIGADD`, whose name Core's parser of scripts does not know.
    assert_eq!(run("0xba", &[good, &[], key], Some(50)), (Ok(()), Some(0)));
    assert_eq!(
        run("CHECKSIGVERIFY", &[good, key], Some(51)),
        (Ok(()), Some(1))
    );
    // An empty signature costs nothing, and one for an unknown key as much as any.
    assert_eq!(run("CHECKSIG", &[&[], key], Some(0)), (Ok(()), Some(0)));
    assert_eq!(
        run("CHECKSIG", &[good, unknown], Some(60)),
        (Ok(()), Some(10))
    );
    assert_eq!(run("CHECKSIG", &[good, unknown], Some(40)).0, error);
    // The weight comes before the key.
    assert_eq!(run("CHECKSIG", &[good, &[]], Some(40)).0, error);
    assert_eq!(
        run("CHECKSIG", &[good, &[]], Some(50)).0,
        Err(ScriptError::TapscriptEmptyPubKey)
    );
    // Two signatures.
    let twice = "2DUP CHECKSIGVERIFY CHECKSIG";
    assert_eq!(run(twice, &[good, key], Some(100)), (Ok(()), Some(0)));
    assert_eq!(run(twice, &[good, key], Some(99)), (error, Some(-1)));
    // Nothing goes below the lowest number.
    assert_eq!(
        run("CHECKSIG", &[good, key], Some(i64::MIN)),
        (error, Some(i64::MIN))
    );
    // Where Core asserts that the weight is known.
    let unknown = Err(ScriptError::UnknownError);
    assert_eq!(run("CHECKSIG", &[good, key], None).0, unknown);
    assert_eq!(run("CHECKSIG", &[&[], key], None).0, Ok(()));
}

/// The key path has no script.
#[test]
fn taproot_has_no_script() {
    for script in ["", "1", "RETURN"] {
        let (stack, result) = run_text(
            &parse_script(script),
            "07",
            VerifyFlags::NONE,
            SigVersion::Taproot,
        );
        assert_eq!(result, Err(ScriptError::UnknownError));
        assert!(stack == [[7]]);
    }
}

#[test]
fn cast_to_bool() {
    for (element, value) in [
        (&[][..], false),
        (&[0], false),
        (&[0x80], false),
        (&[0, 0, 0], false),
        (&[0, 0, 0x80], false),
        (&[1], true),
        (&[0x81], true),
        (&[0x80, 0], true),
        (&[0x80, 0x80], true),
        (&[0, 1, 0], true),
        (&[0, 0, 0x81], true),
        (&[1, 0, 0x80], true),
    ] {
        assert_eq!(rbw_script::cast_to_bool(element), value, "{element:?}");
    }
    assert!(!rbw_script::cast_to_bool(&[0; 600]));
}
