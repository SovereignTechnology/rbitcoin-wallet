//! `VerifyScript` (`core:src/script/interpreter.cpp:1842-2131`).

use rbw_keys::opcode::{OP_CHECKSIG, OP_DUP, OP_EQUALVERIFY, OP_HASH160};
use rbw_keys::script::{ANNEX_TAG, MAX_SCRIPT_ELEMENT_SIZE, Ops, is_op_success};
use rbw_keys::serialize::{SizeCounter, write_bytes, write_compact_size};
use rbw_keys::sighash::annex_hash;
use rbw_keys::taproot::{
    CONTROL_BASE_SIZE, CONTROL_MAX_NODE_COUNT, CONTROL_NODE_SIZE, LEAF_MASK, LEAF_TAPSCRIPT,
    tapleaf_hash, verify_commitment,
};
use rbw_keys::{Script, XOnlyPubKey};

use crate::ScriptError;
use crate::checker::{Annex, ExecutionData, SigVersion, SignatureChecker};
use crate::eval::{MAX_STACK_SIZE, cast_to_bool, eval_script};
use crate::flags::VerifyFlags;

/// `VALIDATION_WEIGHT_OFFSET` (`core:src/script/script.h:65`).
pub const VALIDATION_WEIGHT_OFFSET: i64 = 50;

/// `VerifyScript` (`core:src/script/interpreter.cpp:2012-2131`): whether a scriptSig and a witness satisfy a
/// scriptPubKey. No witness is an empty one.
///
/// Core asserts that `CLEANSTACK` comes with `P2SH` and `WITNESS`, and `WITNESS` with `P2SH`. Where it does, after the
/// scripts have been run, this returns [`ScriptError::UnknownError`].
pub fn verify_script(
    script_sig: &Script,
    script_pub_key: &Script,
    witness: &[Vec<u8>],
    flags: VerifyFlags,
    checker: &dyn SignatureChecker,
) -> Result<(), ScriptError> {
    let p2sh = flags.any(VerifyFlags::P2SH);
    let segwit = flags.any(VerifyFlags::WITNESS);
    let mut had_witness = false;

    if flags.any(VerifyFlags::SIGPUSHONLY) && !script_sig.is_push_only() {
        return Err(ScriptError::SigPushOnly);
    }

    // The two scripts are run one after the other on the same stack, and are not joined (CVE-2010-5141).
    let mut stack = Vec::new();
    run_base(&mut stack, script_sig, flags, checker)?;
    let of_script_sig = if p2sh { stack.clone() } else { Vec::new() };
    run_base(&mut stack, script_pub_key, flags, checker)?;
    require_true(&stack)?;

    if segwit && let Some((version, program)) = script_pub_key.witness_program() {
        had_witness = true;
        // Anything in the scriptSig would be malleable.
        if !script_sig.is_empty() {
            return Err(ScriptError::WitnessMalleated);
        }
        verify_witness_program(witness, version, program, flags, checker, false)?;
        // The stack of a witness program is not clean. Its two pushes are left out of the check below.
        stack.truncate(1);
    }

    if p2sh && script_pub_key.is_pay_to_script_hash() {
        if !script_sig.is_push_only() {
            return Err(ScriptError::SigPushOnly);
        }
        stack = of_script_sig;
        // Core asserts that the stack is not empty: the scriptPubKey would have failed.
        let redeem_script = Script::from(stack.pop().ok_or(ScriptError::UnknownError)?);
        run_base(&mut stack, &redeem_script, flags, checker)?;
        require_true(&stack)?;

        if segwit && let Some((version, program)) = redeem_script.witness_program() {
            had_witness = true;
            // Anything but one push of the redeem script would be malleable.
            if *script_sig != Script::new().data(redeem_script.as_bytes()) {
                return Err(ScriptError::WitnessMalleatedP2sh);
            }
            verify_witness_program(witness, version, program, flags, checker, true)?;
            stack.truncate(1);
        }
    }

    // After P2SH, as the stack of a P2SH script that is run as it is written is never clean.
    if flags.any(VerifyFlags::CLEANSTACK) {
        if !p2sh || !segwit {
            return Err(ScriptError::UnknownError);
        }
        if stack.len() != 1 {
            return Err(ScriptError::CleanStack);
        }
    }

    if segwit {
        if !p2sh {
            return Err(ScriptError::UnknownError);
        }
        if !had_witness && !witness.is_empty() {
            return Err(ScriptError::WitnessUnexpected);
        }
    }
    Ok(())
}

/// Runs a script that is not in a witness.
fn run_base(
    stack: &mut Vec<Vec<u8>>,
    script: &Script,
    flags: VerifyFlags,
    checker: &dyn SignatureChecker,
) -> Result<(), ScriptError> {
    eval_script(
        stack,
        script,
        flags,
        checker,
        SigVersion::Base,
        &mut ExecutionData::default(),
    )
}

fn require_true(stack: &[Vec<u8>]) -> Result<(), ScriptError> {
    match stack.last() {
        Some(top) if cast_to_bool(top) => Ok(()),
        _ => Err(ScriptError::EvalFalse),
    }
}

/// `VerifyWitnessProgram` (`core:src/script/interpreter.cpp:1927-2010`).
fn verify_witness_program(
    witness: &[Vec<u8>],
    version: u8,
    program: &[u8],
    flags: VerifyFlags,
    checker: &dyn SignatureChecker,
    is_p2sh: bool,
) -> Result<(), ScriptError> {
    match (version, program.len()) {
        // P2WSH (BIP141): the program is the hash of the script.
        (0, 32) => {
            let (script, stack) = witness
                .split_last()
                .ok_or(ScriptError::WitnessProgramWitnessEmpty)?;
            let script = Script::from(script.as_slice());
            if script.witness_id() != program {
                return Err(ScriptError::WitnessProgramMismatch);
            }
            execute_witness_script(
                stack,
                &script,
                flags,
                SigVersion::WitnessV0,
                checker,
                &mut ExecutionData::default(),
            )
        }
        // P2WPKH (BIP141): the program is the hash of the key, and the script that of P2PKH.
        (0, 20) => {
            if witness.len() != 2 {
                return Err(ScriptError::WitnessProgramMismatch);
            }
            let script = Script::new()
                .op(OP_DUP)
                .op(OP_HASH160)
                .data(program)
                .op(OP_EQUALVERIFY)
                .op(OP_CHECKSIG);
            execute_witness_script(
                witness,
                &script,
                flags,
                SigVersion::WitnessV0,
                checker,
                &mut ExecutionData::default(),
            )
        }
        (0, _) => Err(ScriptError::WitnessProgramWrongLength),
        (1, 32) if !is_p2sh => {
            let program: [u8; 32] = program.try_into().map_err(|_| ScriptError::UnknownError)?;
            verify_taproot(witness, &XOnlyPubKey(program), flags, checker)
        }
        // P2A: `IsPayToAnchor` (`core:src/script/script.cpp:216-222`).
        (1, 2) if !is_p2sh && program == [0x4e, 0x73] => Ok(()),
        // Any other version or size is left for a later soft fork.
        _ => {
            if flags.any(VerifyFlags::DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM) {
                return Err(ScriptError::DiscourageUpgradableWitnessProgram);
            }
            Ok(())
        }
    }
}

/// The taproot half of `VerifyWitnessProgram` (BIP341, `core:src/script/interpreter.cpp:1956-1999`).
fn verify_taproot(
    witness: &[Vec<u8>],
    output_key: &XOnlyPubKey,
    flags: VerifyFlags,
    checker: &dyn SignatureChecker,
) -> Result<(), ScriptError> {
    if !flags.any(VerifyFlags::TAPROOT) {
        return Ok(());
    }
    let (annex, stack) = match witness {
        [] => return Err(ScriptError::WitnessProgramWitnessEmpty),
        [stack @ .., annex] if !stack.is_empty() && annex.first() == Some(&ANNEX_TAG) => {
            (Annex::Present(annex_hash(annex)), stack)
        }
        stack => (Annex::Absent, stack),
    };
    let mut execution_data = ExecutionData {
        annex,
        ..ExecutionData::default()
    };

    let (stack, script, control) = match stack {
        // The key path. `VerifyScript` has `SCRIPT_ERR_OK` from the scriptPubKey at this point, so that is what a checker
        // that sets no error leaves.
        [signature] => {
            return checker
                .check_schnorr_signature(
                    signature,
                    output_key,
                    SigVersion::Taproot,
                    &execution_data,
                )
                .map_err(|error| error.unwrap_or(ScriptError::Ok));
        }
        [stack @ .., script, control] => (stack, script, control),
        [] => return Err(ScriptError::WitnessProgramWitnessEmpty),
    };

    // The script path.
    let leaf_version = match control.split_first_chunk::<CONTROL_BASE_SIZE>() {
        Some(([first, ..], path))
            if path.len().is_multiple_of(CONTROL_NODE_SIZE)
                && path.len() <= CONTROL_NODE_SIZE * CONTROL_MAX_NODE_COUNT =>
        {
            first & LEAF_MASK
        }
        _ => return Err(ScriptError::TaprootWrongControlSize),
    };
    let leaf = tapleaf_hash(leaf_version, script);
    if !verify_commitment(control, output_key, &leaf) {
        return Err(ScriptError::WitnessProgramMismatch);
    }
    execution_data.tapleaf_hash = Some(leaf);
    if leaf_version == LEAF_TAPSCRIPT {
        execution_data.validation_weight_left =
            Some(serialized_size(witness).saturating_add(VALIDATION_WEIGHT_OFFSET));
        return execute_witness_script(
            stack,
            &Script::from(script.as_slice()),
            flags,
            SigVersion::Tapscript,
            checker,
            &mut execution_data,
        );
    }
    // A leaf of another version is left for a later soft fork.
    if flags.any(VerifyFlags::DISCOURAGE_UPGRADABLE_TAPROOT_VERSION) {
        return Err(ScriptError::DiscourageUpgradableTaprootVersion);
    }
    Ok(())
}

/// `GetSerializeSize` of the witness stack (`core:src/serialize.h:1156-1160`), annex and control block included.
fn serialized_size(witness: &[Vec<u8>]) -> i64 {
    let mut size = SizeCounter(0);
    write_compact_size(&mut size, u64::try_from(witness.len()).unwrap_or(u64::MAX));
    for element in witness {
        write_bytes(&mut size, element);
    }
    i64::try_from(size.0).unwrap_or(i64::MAX)
}

/// `ExecuteWitnessScript` (`core:src/script/interpreter.cpp:1842-1880`).
fn execute_witness_script(
    stack: &[Vec<u8>],
    script: &Script,
    flags: VerifyFlags,
    sig_version: SigVersion,
    checker: &dyn SignatureChecker,
    execution_data: &mut ExecutionData,
) -> Result<(), ScriptError> {
    if sig_version == SigVersion::Tapscript {
        // An `OP_SUCCESS` comes before everything else, the limits on the sizes of the stack's elements included. What
        // follows it need not be readable.
        let mut ops = Ops::new(script.as_bytes());
        while !ops.is_at_end() {
            let (opcode, _) = ops.get_op().ok_or(ScriptError::BadOpcode)?;
            if is_op_success(opcode) {
                if flags.any(VerifyFlags::DISCOURAGE_OP_SUCCESS) {
                    return Err(ScriptError::DiscourageOpSuccess);
                }
                return Ok(());
            }
        }
        if stack.len() > MAX_STACK_SIZE {
            return Err(ScriptError::StackSize);
        }
    }
    if stack
        .iter()
        .any(|element| element.len() > MAX_SCRIPT_ELEMENT_SIZE)
    {
        return Err(ScriptError::PushSize);
    }

    let mut stack = stack.to_vec();
    eval_script(
        &mut stack,
        script,
        flags,
        checker,
        sig_version,
        execution_data,
    )?;
    // Scripts in a witness always have to leave a clean stack.
    match stack.as_slice() {
        [top] if cast_to_bool(top) => Ok(()),
        [_] => Err(ScriptError::EvalFalse),
        _ => Err(ScriptError::CleanStack),
    }
}
