//! Scripts that nobody wrote: they never panic, stay within the limits, and more flags never make one valid.

use std::cell::Cell;

use rbw_keys::opcode::*;
use rbw_keys::script::MAX_SCRIPT_ELEMENT_SIZE;
use rbw_keys::taproot::LEAF_TAPSCRIPT;
use rbw_keys::{Script, XOnlyPubKey};
use rbw_script::{
    Annex, ExecutionData, MAX_STACK_SIZE, ScriptError, SigVersion, SignatureChecker, VerifyFlags,
    eval_script, verify_script,
};

use crate::opcodes::VERSIONS;
use crate::rng::Rng;
use crate::support::{Stack, is_valid_combination, p2sh, p2wsh, random_flags};
use crate::taproot::{output_of_leaf, script_path};

/// A checker that says yes to half of what it is asked, always to the same half.
struct Half {
    asked: Cell<usize>,
}

impl Half {
    fn new() -> Self {
        Self {
            asked: Cell::new(0),
        }
    }

    fn answer(&self, sum: u64) -> bool {
        self.asked.set(self.asked.get() + 1);
        Rng::new(sum).one_in(2)
    }
}

fn sum(bytes: &[u8]) -> u64 {
    bytes.iter().fold(7, |sum: u64, byte| {
        sum.wrapping_mul(31).wrapping_add(u64::from(*byte))
    })
}

impl SignatureChecker for Half {
    fn check_ecdsa_signature(
        &self,
        signature: &[u8],
        pub_key: &[u8],
        script_code: &Script,
        _: SigVersion,
    ) -> bool {
        !signature.is_empty()
            && self.answer(sum(signature) ^ sum(pub_key) ^ sum(script_code.as_bytes()))
    }

    fn check_schnorr_signature(
        &self,
        signature: &[u8],
        pub_key: &XOnlyPubKey,
        _: SigVersion,
        _: &ExecutionData,
    ) -> Result<(), Option<ScriptError>> {
        if self.answer(sum(signature) ^ sum(&pub_key.0)) {
            Ok(())
        } else {
            Err(Some(ScriptError::SchnorrSig))
        }
    }

    fn check_lock_time(&self, lock_time: i64) -> bool {
        self.answer(lock_time.unsigned_abs())
    }

    fn check_sequence(&self, sequence: i64) -> bool {
        self.answer(sequence.unsigned_abs())
    }
}

/// An element: mostly a small number, sometimes a signature or a key by its size.
fn element(rng: &mut Rng) -> Vec<u8> {
    match rng.below(12) {
        0 | 1 => Vec::new(),
        2..=5 => vec![u8::try_from(rng.below(5)).unwrap()],
        6 => vec![*rng.pick(&[0x80, 0x81, 0xff])],
        7 => vec![0x30, 6, 2, 1, 1, 2, 1, 1, *rng.pick(&[0, 1, 3, 0x81])],
        8 => [vec![2], rng.bytes(32)].concat(),
        9 => rng.bytes(32),
        10 => {
            let size = *rng.pick(&[4, 5, 64, 65, 520, 521]);
            rng.bytes(size)
        }
        _ => {
            let size = rng.below(6);
            rng.bytes(size)
        }
    }
}

/// A script. Most of it is opcodes that leave a script alive, in conditionals that are mostly closed.
fn script(rng: &mut Rng) -> Vec<u8> {
    if rng.one_in(10) {
        let size = rng.below(60);
        return rng.bytes(size);
    }
    let mut out = Vec::new();
    let mut open = 0;
    for _ in 0..rng.below(25) {
        match rng.below(16) {
            0..=4 => out.extend_from_slice(Script::new().data(&element(rng)).as_bytes()),
            5 | 6 => out.push(OP_1 + u8::try_from(rng.below(5)).unwrap()),
            7..=11 => out.push(*rng.pick(&[
                OP_DUP,
                OP_2DUP,
                OP_3DUP,
                OP_SWAP,
                OP_DEPTH,
                OP_SIZE,
                OP_IFDUP,
                OP_TOALTSTACK,
                OP_FROMALTSTACK,
                OP_EQUAL,
                OP_ADD,
                OP_WITHIN,
                OP_NOT,
                OP_HASH160,
                OP_ROLL,
                OP_DROP,
            ])),
            12 => out.push(*rng.pick(&[
                OP_CHECKSIG,
                OP_CHECKSIGADD,
                OP_CHECKMULTISIG,
                OP_CHECKLOCKTIMEVERIFY,
                OP_CHECKSEQUENCEVERIFY,
                OP_CODESEPARATOR,
            ])),
            13 => {
                open += 1;
                out.push(*rng.pick(&[OP_1, OP_0]));
                out.push(*rng.pick(&[OP_IF, OP_NOTIF]));
            }
            14 if open > 0 => {
                open -= 1;
                out.push(*rng.pick(&[OP_ENDIF, OP_ELSE]));
            }
            14 => out.push(OP_NOP),
            _ => out.push(rng.bytes(1)[0]),
        }
    }
    if !rng.one_in(4) {
        out.extend(vec![OP_ENDIF; open]);
    }
    out
}

#[test]
fn scripts_stay_within_the_limits() {
    let mut rng = Rng::new(16);
    let (mut successes, mut errors) = (0, Vec::new());
    for _ in 0..60_000 {
        let script = Script::from(script(&mut rng));
        let mut before: Stack = (0..rng.below(8)).map(|_| element(&mut rng)).collect();
        if rng.one_in(50) {
            before.resize(MAX_STACK_SIZE - rng.below(3), vec![1]);
        }
        before.retain(|element| element.len() <= MAX_SCRIPT_ELEMENT_SIZE);
        let flags = random_flags(&mut rng);
        let version = *rng.pick(&VERSIONS);
        let run = || {
            let checker = Half::new();
            let mut data = ExecutionData {
                tapleaf_hash: Some([1; 32]),
                code_separator_position: None,
                annex: Annex::Absent,
                validation_weight_left: Some(170),
            };
            let mut stack = before.clone();
            let result = eval_script(&mut stack, &script, flags, &checker, version, &mut data);
            (stack, result, checker.asked.get(), data)
        };
        let (stack, result, asked, data) = run();
        // Twice the same.
        assert!(run() == (stack.clone(), result, asked, data.clone()));
        // An opcode adds three elements at most, and the first one too many ends the script.
        let most = if result == Err(ScriptError::StackSize) {
            MAX_STACK_SIZE + 3
        } else {
            MAX_STACK_SIZE
        };
        assert!(stack.len() <= most);
        assert!(
            stack
                .iter()
                .all(|element| element.len() <= MAX_SCRIPT_ELEMENT_SIZE)
        );
        // A signature costs an opcode, and a key of a multisig counts as one.
        if version == SigVersion::Tapscript {
            assert!(data.validation_weight_left.is_some_and(|left| left >= -50));
        } else {
            assert!(asked <= 201);
            assert_eq!(data.validation_weight_left, Some(170));
        }
        assert!(data.code_separator_position.is_some());
        match result {
            Ok(()) => successes += 1,
            Err(error) => errors.push(error),
        }
    }
    errors.sort_unstable();
    errors.dedup();
    assert!(successes > 1000, "{successes}");
    assert!(errors.len() > 20, "{errors:?}");
    assert!(!errors.contains(&ScriptError::Ok) && !errors.contains(&ScriptError::UnknownError));
}

/// A scriptSig, a scriptPubKey and a witness that belong together, most of the time.
fn spend(rng: &mut Rng) -> (Script, Script, Stack) {
    let inner = script(rng);
    let stack: Stack = (0..rng.below(4)).map(|_| element(rng)).collect();
    let pushes = stack
        .iter()
        .fold(Script::new(), |script, element| script.data(element));
    let inner_script = Script::from(inner.as_slice());
    let (script_sig, output, witness) = match rng.below(6) {
        0 => (pushes, inner_script, Vec::new()),
        1 => (pushes.data(&inner), p2sh(&inner_script), Vec::new()),
        2 => {
            let output = p2wsh(&inner_script);
            (Script::new(), output, [stack, vec![inner]].concat())
        }
        3 => {
            let program = p2wsh(&inner_script);
            (
                Script::new().data(program.as_bytes()),
                p2sh(&program),
                [stack, vec![inner]].concat(),
            )
        }
        4 => {
            let version = *rng.pick(&[LEAF_TAPSCRIPT, LEAF_TAPSCRIPT, LEAF_TAPSCRIPT, 0xc2]);
            let (output, control) = output_of_leaf(version, &inner);
            (Script::new(), output, script_path(&stack, &inner, &control))
        }
        _ => {
            let version = i64::try_from(rng.below(4)).unwrap();
            let size = *rng.pick(&[2, 20, 32, 33]);
            let program = Script::new().int(version).data(&rng.bytes(size));
            (Script::new(), program, stack)
        }
    };
    let mut witness = witness;
    match rng.below(20) {
        0 => witness.push(vec![0x50]),
        1 => witness.push(element(rng)),
        2 => {
            witness.pop();
        }
        3 if !witness.is_empty() => {
            let i = rng.below(witness.len());
            witness[i] = element(rng);
        }
        _ => {}
    }
    let script_sig = if rng.one_in(20) {
        Script::from(script(rng))
    } else {
        script_sig
    };
    (script_sig, output, witness)
}

/// Every flag is a soft fork or policy (`core:src/test/fuzz/script_flags.cpp`): what is valid with some flags is valid with
/// fewer.
#[test]
fn more_flags_never_make_a_spend_valid() {
    let mut rng = Rng::new(17);
    let (mut valid, mut stricter) = (0, 0);
    for _ in 0..40_000 {
        let (script_sig, output, witness) = spend(&mut rng);
        let verify = |flags| verify_script(&script_sig, &output, &witness, flags, &Half::new());
        for _ in 0..4 {
            let some = random_flags(&mut rng) & random_flags(&mut rng);
            let more = some | (random_flags(&mut rng) & random_flags(&mut rng));
            // Others may not panic either, and Core does not take them.
            let (with_some, with_more) = (verify(some), verify(more));
            if !is_valid_combination(some) || !is_valid_combination(more) {
                continue;
            }
            if with_more.is_ok() {
                valid += 1;
                assert_eq!(with_some, Ok(()), "{some:?} and {more:?}");
            } else if with_some.is_ok() {
                stricter += 1;
            }
        }
    }
    assert!(valid > 1000 && stricter > 100, "{valid} {stricter}");
}

/// Nothing at all that belongs together.
#[test]
fn noise() {
    let mut rng = Rng::new(18);
    for _ in 0..20_000 {
        let scripts = [(); 2].map(|()| {
            let size = rng.below(80);
            Script::from(rng.bytes(size))
        });
        let witness: Stack = (0..rng.below(6))
            .map(|_| {
                let size = rng.below(100);
                rng.bytes(size)
            })
            .collect();
        let flags = VerifyFlags::from_bits(rng.next());
        let result = verify_script(&scripts[0], &scripts[1], &witness, flags, &Half::new());
        let again = verify_script(&scripts[0], &scripts[1], &witness, flags, &Half::new());
        assert_eq!(result, again);
        // Bits without a meaning have none.
        let known = VerifyFlags::from_bits(flags.bits() & ((1 << VerifyFlags::BITS) - 1));
        let without = verify_script(&scripts[0], &scripts[1], &witness, known, &Half::new());
        assert_eq!(result, without);
    }
}
