//! `verify_script`: what it asks of a scriptSig, a witness and the stack that is left, one rule at a time. Taproot has its
//! own file.

use std::slice::from_ref;

use rbw_keys::Script;
use rbw_keys::opcode::*;
use rbw_script::{BaseSignatureChecker, ScriptError, VerifyFlags, verify_script};

use crate::support::{p2sh, p2wpkh, p2wsh, parse_script, random_key};

const P2SH: VerifyFlags = VerifyFlags::P2SH;
const SEGWIT: VerifyFlags = P2SH.union(VerifyFlags::WITNESS);
const CLEAN: VerifyFlags = SEGWIT.union(VerifyFlags::CLEANSTACK);

/// Verifies without a transaction.
fn verify(
    script_sig: &Script,
    script_pub_key: &Script,
    witness: &[Vec<u8>],
    flags: VerifyFlags,
) -> Result<(), ScriptError> {
    verify_script(
        script_sig,
        script_pub_key,
        witness,
        flags,
        &BaseSignatureChecker,
    )
}

/// Of the text of scripts, without a witness.
fn bare(script_sig: &str, script_pub_key: &str, flags: VerifyFlags) -> Result<(), ScriptError> {
    verify(
        &parse_script(script_sig),
        &parse_script(script_pub_key),
        &[],
        flags,
    )
}

/// A script of a size that leaves one true element.
fn of_size(size: usize) -> Script {
    let mut script = Script::new();
    while size - script.len() > 400 {
        script = script.data(&[7; 300]).op(OP_DROP);
    }
    // The last push takes three bytes more than its data.
    let last = size - script.len() - 3;
    let length = u16::try_from(last).unwrap().to_le_bytes();
    let script = [script.as_bytes(), &[OP_PUSHDATA2], &length, &vec![7; last]].concat();
    assert_eq!(script.len(), size);
    Script::from(script)
}

#[test]
fn two_scripts() {
    for (script_sig, script_pub_key, expected) in [
        ("1", "", Ok(())),
        ("", "1", Ok(())),
        ("", "", Err(ScriptError::EvalFalse)),
        ("0", "", Err(ScriptError::EvalFalse)),
        ("1", "0", Err(ScriptError::EvalFalse)),
        ("0", "1", Ok(())),
        ("1 1", "", Ok(())),
        ("1", "DROP", Err(ScriptError::EvalFalse)),
        // The stack passes from one to the other, and nothing else does.
        ("1 2", "ADD 3 EQUAL", Ok(())),
        ("1 IF", "1 ENDIF", Err(ScriptError::UnbalancedConditional)),
        ("1 0x05", "1 1 1 1 1", Err(ScriptError::BadOpcode)),
        (
            "1 TOALTSTACK",
            "FROMALTSTACK",
            Err(ScriptError::InvalidAltstackOperation),
        ),
        // Each of them can fail.
        ("RETURN", "1", Err(ScriptError::OpReturn)),
        ("1", "RETURN", Err(ScriptError::OpReturn)),
        ("1 VER", "RETURN", Err(ScriptError::BadOpcode)),
    ] {
        for flags in [VerifyFlags::NONE, P2SH, SEGWIT] {
            let result = bare(script_sig, script_pub_key, flags);
            assert_eq!(result, expected, "{script_sig} / {script_pub_key}");
        }
    }
    // The opcodes of each are counted by themselves.
    let nops = Script::from(vec![OP_NOP; 201]);
    let pushed = Script::from([vec![OP_1], vec![OP_NOP; 201]].concat());
    assert_eq!(verify(&pushed, &nops, &[], VerifyFlags::NONE), Ok(()));
}

#[test]
fn sig_push_only() {
    let flag = VerifyFlags::SIGPUSHONLY;
    let error = Err(ScriptError::SigPushOnly);
    assert_eq!(bare("1 NOP", "", VerifyFlags::NONE), Ok(()));
    assert_eq!(bare("1 NOP", "", flag), error);
    assert_eq!(
        bare("1 16 -1 'abc' RESERVED", "1", flag),
        Err(ScriptError::BadOpcode)
    );
    assert_eq!(bare("1 2 -1 'abc'", "", flag), Ok(()));
    // Before anything is run.
    assert_eq!(bare("RETURN", "RETURN", flag), error);
    assert_eq!(bare("0x05 0x01", "RETURN", flag), error);
}

#[test]
fn clean_stack() {
    let error = Err(ScriptError::CleanStack);
    assert_eq!(bare("1 1", "", SEGWIT), Ok(()));
    assert_eq!(bare("1 1", "", CLEAN), error);
    assert_eq!(bare("1", "", CLEAN), Ok(()));
    assert_eq!(bare("1 1", "DROP", CLEAN), Ok(()));
    // Core asserts that these come together, after the scripts have been run.
    let unknown = Err(ScriptError::UnknownError);
    for flags in [
        VerifyFlags::CLEANSTACK,
        VerifyFlags::CLEANSTACK | P2SH,
        VerifyFlags::CLEANSTACK | VerifyFlags::WITNESS,
        VerifyFlags::WITNESS,
    ] {
        assert_eq!(bare("1", "", flags), unknown);
        assert_eq!(bare("0", "", flags), Err(ScriptError::EvalFalse));
    }
    assert_eq!(bare("1 1", "", VerifyFlags::CLEANSTACK | P2SH), unknown);
}

#[test]
fn pay_to_script_hash() {
    let redeem = parse_script("SWAP 3 EQUALVERIFY");
    let output = p2sh(&redeem);
    let push = |script: &str| parse_script(script).data(redeem.as_bytes());
    let check = |script_sig: &Script, flags| verify(script_sig, &output, &[], flags);
    assert_eq!(check(&push("3 1"), P2SH), Ok(()));
    assert_eq!(check(&push("3 1"), CLEAN), Ok(()));
    assert_eq!(check(&push("3 0"), P2SH), Err(ScriptError::EvalFalse));
    assert_eq!(check(&push("4 1"), P2SH), Err(ScriptError::EqualVerify));
    assert_eq!(
        check(&push("1"), P2SH),
        Err(ScriptError::InvalidStackOperation)
    );
    // Before P2SH only the hash counts.
    assert_eq!(check(&push("4"), VerifyFlags::NONE), Ok(()));
    assert_eq!(
        check(&parse_script("3 1 'another'"), P2SH),
        Err(ScriptError::EvalFalse)
    );
    assert_eq!(
        check(&Script::new(), P2SH),
        Err(ScriptError::InvalidStackOperation)
    );
    // A clean stack is that of the redeem script.
    assert_eq!(check(&push("7 3 1"), P2SH), Ok(()));
    assert_eq!(check(&push("7 3 1"), CLEAN), Err(ScriptError::CleanStack));
    // Its scriptSig only pushes, without a flag.
    assert_eq!(check(&push("3 1 NOP"), P2SH), Err(ScriptError::SigPushOnly));
    assert_eq!(check(&push("4 1 NOP"), P2SH), Err(ScriptError::SigPushOnly));
    assert_eq!(check(&push("4 1 NOP"), VerifyFlags::NONE), Ok(()));
    // A redeem script that leaves nothing, and an empty one.
    for (redeem, before, expected) in [
        ("DROP", "1", Err(ScriptError::EvalFalse)),
        ("", "1", Ok(())),
        ("", "0", Err(ScriptError::EvalFalse)),
        ("", "", Err(ScriptError::EvalFalse)),
        ("1 1", "", Ok(())),
    ] {
        let redeem = parse_script(redeem);
        let script_sig = parse_script(before).data(redeem.as_bytes());
        let result = verify(&script_sig, &p2sh(&redeem), &[], P2SH);
        assert_eq!(result, expected);
    }
    // A redeem script of more than 520 bytes cannot be pushed.
    for (size, expected) in [(520, Ok(())), (521, Err(ScriptError::PushSize))] {
        let redeem = of_size(size);
        let script_sig = Script::new().data(redeem.as_bytes());
        assert_eq!(verify(&script_sig, &p2sh(&redeem), &[], P2SH), expected);
    }
}

#[test]
fn witness_script_hash() {
    let script = parse_script("SWAP 3 EQUALVERIFY");
    let output = p2wsh(&script);
    let bytes = script.as_bytes().to_vec();
    let empty = Script::new();
    let check = |witness: &[Vec<u8>]| verify(&empty, &output, witness, SEGWIT);
    let good = [vec![3], vec![1], bytes.clone()];
    assert_eq!(check(&good), Ok(()));
    assert_eq!(verify(&empty, &output, &good, CLEAN), Ok(()));
    assert_eq!(check(&[]), Err(ScriptError::WitnessProgramWitnessEmpty));
    assert_eq!(
        check(&[vec![3], vec![1]]),
        Err(ScriptError::WitnessProgramMismatch)
    );
    assert_eq!(
        check(&[vec![3], vec![0], bytes.clone()]),
        Err(ScriptError::EvalFalse)
    );
    assert_eq!(
        check(&[vec![4], vec![1], bytes.clone()]),
        Err(ScriptError::EqualVerify)
    );
    assert_eq!(
        check(from_ref(&bytes)),
        Err(ScriptError::InvalidStackOperation)
    );
    // Its stack is always to be clean.
    assert_eq!(
        check(&[vec![1], vec![3], vec![1], bytes.clone()]),
        Err(ScriptError::CleanStack)
    );
    let nothing = parse_script("DROP");
    let witness = [vec![1], nothing.as_bytes().to_vec()];
    assert_eq!(
        verify(&empty, &p2wsh(&nothing), &witness, SEGWIT),
        Err(ScriptError::CleanStack)
    );
    // Before segwit it is two pushes.
    assert_eq!(verify(&empty, &output, &[], P2SH), Ok(()));
    // Nothing may be in the scriptSig, and it is said before the witness is looked at.
    for script_sig in ["0", "1", "NOP"] {
        let script_sig = parse_script(script_sig);
        for witness in [&good[..], &[]] {
            assert_eq!(
                verify(&script_sig, &output, witness, SEGWIT),
                Err(ScriptError::WitnessMalleated)
            );
        }
        assert_eq!(verify(&script_sig, &output, &good, P2SH), Ok(()));
    }
    // The script has the limit of scripts, and not that of elements.
    for (size, expected) in [
        (521, Ok(())),
        (10_000, Ok(())),
        (10_001, Err(ScriptError::ScriptSize)),
    ] {
        let long = of_size(size);
        let witness = [long.as_bytes().to_vec()];
        let result = verify(&empty, &p2wsh(&long), &witness, SEGWIT);
        assert_eq!(result, expected);
    }
}

#[test]
fn witness_key_hash() {
    let key = random_key(&mut crate::rng::Rng::new(15), true).pub_key();
    let output = p2wpkh(&key);
    let public = key.as_bytes().to_vec();
    let empty = Script::new();
    let check = |witness: &[Vec<u8>], flags| verify(&empty, &output, witness, flags);
    // Not two elements.
    let mismatch = Err(ScriptError::WitnessProgramMismatch);
    for witness in [
        &[][..],
        from_ref(&public),
        &[vec![], vec![], public.clone()],
    ] {
        assert_eq!(check(witness, SEGWIT), mismatch);
        assert_eq!(check(witness, P2SH), Ok(()));
    }
    // The key is another, and the signature is none.
    assert_eq!(
        check(&[vec![], vec![7; 33]], SEGWIT),
        Err(ScriptError::EqualVerify)
    );
    assert_eq!(
        check(&[vec![], public.clone()], SEGWIT),
        Err(ScriptError::EvalFalse)
    );
    let flags = SEGWIT | VerifyFlags::NULLFAIL;
    assert_eq!(
        check(&[vec![1], public.clone()], flags),
        Err(ScriptError::SigNullFail)
    );
    assert_eq!(
        check(&[vec![1], public], SEGWIT | VerifyFlags::DERSIG),
        Err(ScriptError::SigDer)
    );
    assert_eq!(
        check(&[vec![7; 521], vec![7; 33]], SEGWIT),
        Err(ScriptError::PushSize)
    );
}

#[test]
fn witness_in_p2sh() {
    let script = parse_script("3 EQUAL");
    let program = p2wsh(&script);
    let output = p2sh(&program);
    let good = [vec![3], script.as_bytes().to_vec()];
    let push = Script::new().data(program.as_bytes());
    assert_eq!(verify(&push, &output, &good, SEGWIT), Ok(()));
    assert_eq!(verify(&push, &output, &good, CLEAN), Ok(()));
    assert_eq!(
        verify(&push, &output, &[vec![4], good[1].clone()], SEGWIT),
        Err(ScriptError::EvalFalse)
    );
    assert_eq!(
        verify(&push, &output, &[], SEGWIT),
        Err(ScriptError::WitnessProgramWitnessEmpty)
    );
    assert_eq!(verify(&push, &output, &[], P2SH), Ok(()));
    // The scriptSig is one push of the program, in the shortest form.
    let malleated = Err(ScriptError::WitnessMalleatedP2sh);
    for script_sig in [
        Script::new().int(1).data(program.as_bytes()),
        Script::from([&[OP_PUSHDATA1, 34], program.as_bytes()].concat()),
        Script::from([&[OP_PUSHDATA2, 34, 0], program.as_bytes()].concat()),
    ] {
        assert_eq!(verify(&script_sig, &output, &good, SEGWIT), malleated);
        assert_eq!(verify(&script_sig, &output, &[], SEGWIT), malleated);
        assert_eq!(verify(&script_sig, &output, &good, P2SH), Ok(()));
    }
    // Not only pushes, which is said first.
    let script_sig = Script::new().data(program.as_bytes()).op(OP_NOP);
    assert_eq!(
        verify(&script_sig, &output, &good, SEGWIT),
        Err(ScriptError::SigPushOnly)
    );
    // A program that is a number of zeros is false before its witness is looked at.
    let zeros = Script::new().op(OP_0).data(&[0; 32]);
    let push = Script::new().data(zeros.as_bytes());
    assert_eq!(
        verify(&push, &p2sh(&zeros), &good, SEGWIT),
        Err(ScriptError::EvalFalse)
    );
    assert_eq!(
        verify(&Script::new(), &zeros, &good, SEGWIT),
        Err(ScriptError::EvalFalse)
    );
}

#[test]
fn unexpected_witness() {
    let error = Err(ScriptError::WitnessUnexpected);
    let one = Script::new().int(1);
    let empty = Script::new();
    for witness in [&[vec![]][..], &[vec![1], vec![2]]] {
        assert_eq!(verify(&one, &empty, witness, SEGWIT), error);
        assert_eq!(verify(&one, &empty, witness, P2SH), Ok(()));
        // P2SH without a program in it.
        let push = Script::new().data(one.as_bytes());
        assert_eq!(verify(&push, &p2sh(&one), witness, SEGWIT), error);
        // After the stack.
        let two = Script::new().int(1).int(1);
        assert_eq!(
            verify(&two, &empty, witness, CLEAN),
            Err(ScriptError::CleanStack)
        );
    }
    assert_eq!(verify(&one, &empty, &[], SEGWIT), Ok(()));
    // Programs of an unknown version may have one.
    let unknown = Script::new().int(16).data(&[7; 5]);
    assert_eq!(verify(&empty, &unknown, &[vec![1]], SEGWIT), Ok(()));
    assert_eq!(verify(&empty, &unknown, &[vec![1]], CLEAN), Ok(()));
}
