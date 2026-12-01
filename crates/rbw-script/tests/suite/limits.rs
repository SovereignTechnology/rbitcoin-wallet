//! The limits of scripts and stacks: the last value that is allowed, and the first that is not.

use rbw_keys::opcode::*;
use rbw_keys::script::{MAX_SCRIPT_ELEMENT_SIZE, MAX_SCRIPT_SIZE};
use rbw_keys::{Script, XOnlyPubKey};
use rbw_script::{
    BaseSignatureChecker, MAX_OPS_PER_SCRIPT, MAX_STACK_SIZE, ScriptError, SigVersion, VerifyFlags,
    verify_script,
};

use crate::opcodes::VERSIONS;
use crate::support::{Stack, p2sh, p2wsh, run};
use crate::taproot::{output_of_leaf, script_path};

const NONE: VerifyFlags = VerifyFlags::NONE;

/// Whether these limits are of everything but tapscript.
fn is_limited(version: SigVersion) -> bool {
    version != SigVersion::Tapscript
}

fn repeated(opcode: u8, n: usize) -> Vec<u8> {
    vec![opcode; n]
}

#[test]
fn constants() {
    assert_eq!(MAX_SCRIPT_SIZE, 10_000);
    assert_eq!(MAX_SCRIPT_ELEMENT_SIZE, 520);
    assert_eq!(MAX_OPS_PER_SCRIPT, 201);
    assert_eq!(MAX_STACK_SIZE, 1000);
}

#[test]
fn script_size() {
    // Pushes that are dropped, so that nothing else is reached.
    let script = |size: usize| {
        let mut bytes = Vec::new();
        while size - bytes.len() > 523 {
            bytes.extend_from_slice(Script::new().data(&[7; 500]).op(OP_DROP).as_bytes());
        }
        let rest = size - bytes.len();
        bytes.push(OP_PUSHDATA2);
        bytes.extend_from_slice(&u16::try_from(rest - 3).unwrap().to_le_bytes());
        bytes.resize(size, 7);
        Script::from(bytes)
    };
    for version in VERSIONS {
        for (size, over) in [(9_999, false), (10_000, false), (10_001, true)] {
            let script = script(size);
            assert_eq!(script.len(), size);
            let (stack, result) = run(&script, &[&[3]], NONE, version);
            if over && is_limited(version) {
                assert_eq!(result, Err(ScriptError::ScriptSize));
                // Nothing of it was run.
                assert!(stack == [[3]]);
            } else {
                assert_eq!(result, Ok(()));
                assert_eq!(stack.len(), 2);
            }
        }
    }
}

#[test]
fn push_size() {
    for version in VERSIONS {
        for (size, over) in [(519, false), (520, false), (521, true)] {
            let push = Script::new().data(&vec![7; size]);
            let expected = if over {
                Err(ScriptError::PushSize)
            } else {
                Ok(())
            };
            let (stack, result) = run(&push, &[], NONE, version);
            assert_eq!(result, expected);
            assert_eq!(stack.len(), usize::from(!over));
            // Where it is not executed too.
            let skipped = [&[OP_IF][..], push.as_bytes(), &[OP_ENDIF]].concat();
            let (_, result) = run(&Script::from(skipped), &[&[]], NONE, version);
            assert_eq!(result, expected);
        }
    }
}

#[test]
fn op_count() {
    for version in VERSIONS {
        let expected = |over: bool| {
            if over && is_limited(version) {
                Err(ScriptError::OpCount)
            } else {
                Ok(())
            }
        };
        for (ops, over) in [(200, false), (201, false), (202, true)] {
            let nops = repeated(OP_NOP, ops);
            let (_, result) = run(&Script::from(nops.clone()), &[], NONE, version);
            assert_eq!(result, expected(over));
            // What is not executed counts. `IF` and `ENDIF` are two of them.
            let skipped = [&[OP_IF][..], &nops[2..], &[OP_ENDIF]].concat();
            let (_, result) = run(&Script::from(skipped), &[&[]], NONE, version);
            assert_eq!(result, expected(over));
            // Pushes do not count, nor does `RESERVED` where it is not executed.
            let uncounted = [
                &[OP_IF, OP_0, OP_16, OP_1NEGATE, OP_RESERVED, 1, 1][..],
                &nops[2..],
                &[OP_ENDIF],
            ]
            .concat();
            let (_, result) = run(&Script::from(uncounted), &[&[]], NONE, version);
            assert_eq!(result, expected(over));
        }
    }
    // A conditional counts like any other.
    let (_, result) = run(
        &Script::from([repeated(OP_NOP, 201), vec![OP_IF]].concat()),
        &[&[1]],
        NONE,
        SigVersion::Base,
    );
    assert_eq!(result, Err(ScriptError::OpCount));
    // An opcode too many is found before what is wrong with it.
    for opcode in [
        OP_CAT,
        OP_VERIF,
        OP_INVALIDOPCODE,
        OP_RETURN,
        OP_CODESEPARATOR,
    ] {
        let script = Script::from([repeated(OP_NOP, 201), vec![opcode]].concat());
        let flags = VerifyFlags::CONST_SCRIPTCODE;
        let (_, result) = run(&script, &[], flags, SigVersion::Base);
        assert_eq!(result, Err(ScriptError::OpCount));
    }
}

/// The keys of a multisig are added to the number of opcodes, where it is executed.
#[test]
fn op_count_of_multisig() {
    for version in [SigVersion::Base, SigVersion::WitnessV0] {
        for (nops, keys, over) in [
            (180, 20, false),
            (181, 20, true),
            (199, 1, false),
            (200, 1, true),
            (200, 0, false),
            (201, 0, true),
        ] {
            let mut stack: Vec<&[u8]> = vec![&[], &[]];
            stack.resize(2 + keys, &[1]);
            let count = [u8::try_from(keys).unwrap()];
            stack.push(if keys == 0 { &[] } else { &count });
            let script = [repeated(OP_NOP, nops), vec![OP_CHECKMULTISIG]].concat();
            let (_, result) = run(&Script::from(script.clone()), &stack, NONE, version);
            let expected = if over {
                Err(ScriptError::OpCount)
            } else {
                Ok(())
            };
            assert_eq!(result, expected, "{nops} {keys}");
            // Not executed, it is one opcode.
            let skipped = [&[OP_IF][..], &script[2..], &[OP_ENDIF]].concat();
            let (_, result) = run(&Script::from(skipped), &[&[]], NONE, version);
            let expected = if nops == 201 {
                Err(ScriptError::OpCount)
            } else {
                Ok(())
            };
            assert_eq!(result, expected, "{nops} {keys}");
        }
    }
    // They are added before the rest of the stack is looked at.
    let script = Script::from([repeated(OP_NOP, 181), vec![OP_CHECKMULTISIG]].concat());
    let (_, result) = run(&script, &[&[20]], NONE, SigVersion::Base);
    assert_eq!(result, Err(ScriptError::OpCount));
    // The number of keys is checked before it is added.
    let script = Script::from([repeated(OP_NOP, 200), vec![OP_CHECKMULTISIG]].concat());
    let (_, result) = run(&script, &[&[21]], NONE, SigVersion::Base);
    assert_eq!(result, Err(ScriptError::PubKeyCount));
}

#[test]
fn stack_size() {
    let full: Vec<&[u8]> = vec![&[1]; MAX_STACK_SIZE];
    for version in VERSIONS {
        let with =
            |script: &[u8], have: usize| run(&Script::from(script), &full[..have], NONE, version).1;
        let error = Err(ScriptError::StackSize);
        // Every way to add an element.
        for script in [
            &[OP_1][..],
            &[OP_0],
            &[1, 1],
            &[OP_DUP],
            &[OP_DEPTH],
            &[OP_IFDUP],
            &[OP_OVER],
            &[OP_TUCK],
            &[OP_SIZE],
        ] {
            assert_eq!(with(script, 999), Ok(()), "{script:?}");
            assert_eq!(with(script, 1000), error, "{script:?}");
        }
        for (opcode, added) in [(OP_2DUP, 2), (OP_3DUP, 3), (OP_2OVER, 2)] {
            assert_eq!(with(&[opcode], 1000 - added), Ok(()));
            assert_eq!(with(&[opcode], 1001 - added), error);
        }
        // It is checked after each opcode, also after one that is not executed.
        assert_eq!(with(&[OP_1, OP_DROP], 1000), error);
        assert_eq!(with(&[OP_DROP, OP_1], 1000), Ok(()));
        // The alternative stack counts.
        assert_eq!(with(&[OP_TOALTSTACK, OP_1], 999), Ok(()));
        assert_eq!(with(&[OP_TOALTSTACK, OP_1], 1000), error);
        assert_eq!(with(&[OP_TOALTSTACK, OP_FROMALTSTACK], 1000), Ok(()));
        // A stack that starts too large fails at the first opcode, and not without one.
        let over: Vec<&[u8]> = vec![&[1]; 1001];
        let (_, result) = run(&Script::new(), &over, NONE, version);
        assert_eq!(result, Ok(()));
        let (_, result) = run(&Script::new().op(OP_NOP), &over, NONE, version);
        assert_eq!(result, error);
        // An opcode that fails does so before the stack is looked at.
        let (_, result) = run(&Script::new().op(OP_RETURN), &over, NONE, version);
        assert_eq!(result, Err(ScriptError::OpReturn));
    }
}

/// The elements of a witness are not longer than those of a script.
#[test]
fn witness_elements() {
    let flags = VerifyFlags::P2SH | VerifyFlags::WITNESS | VerifyFlags::TAPROOT;
    let script = Script::new().op(OP_DROP).op(OP_1);
    let verify = |output: &Script, witness: &[Vec<u8>]| {
        verify_script(
            &Script::new(),
            output,
            witness,
            flags,
            &BaseSignatureChecker,
        )
    };
    let (taproot, control) = output_of_leaf(0xc0, script.as_bytes());
    for (size, over) in [(520, false), (521, true)] {
        let expected = if over {
            Err(ScriptError::PushSize)
        } else {
            Ok(())
        };
        let stack = vec![vec![7; size]];
        let witness = [stack.clone(), vec![script.as_bytes().to_vec()]].concat();
        assert_eq!(verify(&p2wsh(&script), &witness), expected);
        let nested = verify_script(
            &Script::new().data(p2wsh(&script).as_bytes()),
            &p2sh(&p2wsh(&script)),
            &witness,
            flags,
            &BaseSignatureChecker,
        );
        assert_eq!(nested, expected);
        let witness = script_path(&stack, script.as_bytes(), &control);
        assert_eq!(verify(&taproot, &witness), expected);
        // Not only the first.
        let script = Script::new().op(OP_2DROP).op(OP_1);
        for stack in [vec![vec![7; size], vec![]], vec![vec![], vec![7; size]]] {
            let witness = [stack, vec![script.as_bytes().to_vec()]].concat();
            assert_eq!(verify(&p2wsh(&script), &witness), expected);
        }
    }
    // The witness script is not one of them.
    let long = Script::from(
        [
            vec![OP_NOP; 100],
            Script::new().data(&[7; 500]).into_bytes(),
        ]
        .concat(),
    );
    assert_eq!(verify(&p2wsh(&long), &[long.as_bytes().to_vec()]), Ok(()));
}

/// In tapscript the stack has a limit before the script is run. In P2WSH it has none of its own.
#[test]
fn witness_stacks() {
    let flags = VerifyFlags::P2SH | VerifyFlags::WITNESS | VerifyFlags::TAPROOT;
    let verify = |output: &Script, witness: &[Vec<u8>]| {
        verify_script(
            &Script::new(),
            output,
            witness,
            flags,
            &BaseSignatureChecker,
        )
    };
    // Removes all of 1000 or 1001 elements. Tapscript does not count opcodes.
    let drop_all = |n: usize| {
        [
            repeated(OP_2DROP, n / 2),
            repeated(OP_DROP, n % 2),
            vec![OP_1],
        ]
        .concat()
    };
    for (n, over) in [(999, false), (1000, false), (1001, true)] {
        let script = drop_all(n);
        let (output, control) = output_of_leaf(0xc0, &script);
        let stack: Stack = vec![vec![]; n];
        let result = verify(&output, &script_path(&stack, &script, &control));
        let expected = if over {
            Err(ScriptError::StackSize)
        } else {
            Ok(())
        };
        assert_eq!(result, expected, "{n}");
        // Before the sizes of the elements and before the script.
        let script = [OP_RETURN];
        let (output, control) = output_of_leaf(0xc0, &script);
        let mut stack: Stack = vec![vec![]; n];
        stack[0] = vec![0; 521];
        let result = verify(&output, &script_path(&stack, &script, &control));
        let expected = if over {
            ScriptError::StackSize
        } else {
            ScriptError::PushSize
        };
        assert_eq!(result, Err(expected), "{n}");
        // P2WSH with an empty script: nothing is run, so nothing is counted.
        let script = Script::new();
        let mut witness: Stack = vec![vec![1]; n];
        witness.push(Vec::new());
        let result = verify(&p2wsh(&script), &witness);
        assert_eq!(result, Err(ScriptError::CleanStack), "{n}");
    }
}

/// The path of a control block has 128 levels, and no more.
#[test]
fn control_blocks() {
    let script = [OP_1];
    let flags = VerifyFlags::P2SH | VerifyFlags::WITNESS | VerifyFlags::TAPROOT;
    let verify = |output: &Script, control: Vec<u8>| {
        let witness = script_path(&[], &script, &control);
        verify_script(
            &Script::new(),
            output,
            &witness,
            flags,
            &BaseSignatureChecker,
        )
    };
    let size = Err(ScriptError::TaprootWrongControlSize);
    let mismatch = Err(ScriptError::WitnessProgramMismatch);
    for levels in [0, 1, 2, 127, 128, 129] {
        let (output, control) =
            crate::taproot::output_of_path(0xc0, &script, &vec![[7; 32]; levels]);
        assert_eq!(control.len(), 33 + 32 * levels);
        let expected = if levels > 128 { size } else { Ok(()) };
        assert_eq!(verify(&output, control.clone()), expected, "{levels}");
        // Not a whole number of levels.
        for wrong in [1, 31, 33, 63] {
            let longer = [control.clone(), vec![7; wrong]].concat();
            assert_eq!(verify(&output, longer), size, "{levels} {wrong}");
        }
        let mut shorter = control.clone();
        shorter.pop();
        assert_eq!(verify(&output, shorter), size, "{levels}");
        // One level more or less is of another tree.
        let longer = [control.clone(), vec![7; 32]].concat();
        let expected = if levels >= 128 { size } else { mismatch };
        assert_eq!(verify(&output, longer), expected, "{levels}");
        if (1..=128).contains(&levels) {
            let shorter = control[..control.len() - 32].to_vec();
            assert_eq!(verify(&output, shorter), mismatch, "{levels}");
        }
    }
    let output = Script::new().op(OP_1).data(&XOnlyPubKey::NUMS_H.0);
    for length in 0..33 {
        assert_eq!(verify(&output, vec![0xc0; length]), size, "{length}");
    }
}
