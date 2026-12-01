//! `EvalScript` (`core:src/script/interpreter.cpp:417-1255`) and the rules for signatures and keys that it applies.

use bitcoin_hashes::{ripemd160, sha1};
use rbw_keys::ecdsa_der::{
    is_defined_hashtype_signature, is_low_der_signature, is_valid_signature_encoding,
};
use rbw_keys::hash::{hash160, hash256, sha256};
use rbw_keys::opcode::*;
use rbw_keys::script::{
    MAX_PUBKEYS_PER_MULTISIG, MAX_SCRIPT_ELEMENT_SIZE, MAX_SCRIPT_SIZE, Ops, check_minimal_push,
    script_num_to_bytes,
};
use rbw_keys::sighash::find_and_delete;
use rbw_keys::{Script, XOnlyPubKey};

use crate::checker::{ExecutionData, SEQUENCE_LOCKTIME_DISABLE_FLAG, SigVersion, SignatureChecker};
use crate::conditions::ConditionStack;
use crate::flags::VerifyFlags;
use crate::number;
use crate::{ScriptError, pub_keys};

/// `MAX_OPS_PER_SCRIPT` (`core:src/script/script.h:32`).
pub const MAX_OPS_PER_SCRIPT: usize = 201;

/// `MAX_STACK_SIZE` (`core:src/script/script.h:44`): elements on the stack and the alternative stack together.
pub const MAX_STACK_SIZE: usize = 1000;

/// `VALIDATION_WEIGHT_PER_SIGOP_PASSED` (`core:src/script/script.h:62`).
pub const VALIDATION_WEIGHT_PER_SIGOP_PASSED: i64 = 50;

/// `CastToBool` (`core:src/script/interpreter.cpp:46-59`): false is any number of zero bytes, the last of which may be
/// the 0x80 of a negative zero.
pub fn cast_to_bool(element: &[u8]) -> bool {
    match element.split_last() {
        None => false,
        Some((last, rest)) => !matches!(last, 0 | 0x80) || rest.iter().any(|byte| *byte != 0),
    }
}

/// `CheckSignatureEncoding` (`core:src/script/interpreter.cpp:211-226`). An empty signature is always encoded well: it is
/// the short way to give one that is not valid.
pub fn check_signature_encoding(signature: &[u8], flags: VerifyFlags) -> Result<(), ScriptError> {
    let strict = VerifyFlags::DERSIG | VerifyFlags::LOW_S | VerifyFlags::STRICTENC;
    if signature.is_empty() {
        Ok(())
    } else if flags.any(strict) && !is_valid_signature_encoding(signature) {
        Err(ScriptError::SigDer)
    } else if flags.any(VerifyFlags::LOW_S) && !is_low_der_signature(signature) {
        Err(ScriptError::SigHighS)
    } else if flags.any(VerifyFlags::STRICTENC) && !is_defined_hashtype_signature(signature) {
        Err(ScriptError::SigHashType)
    } else {
        Ok(())
    }
}

/// `CheckPubKeyEncoding` (`core:src/script/interpreter.cpp:228-237`).
pub fn check_pub_key_encoding(
    pub_key: &[u8],
    flags: VerifyFlags,
    sig_version: SigVersion,
) -> Result<(), ScriptError> {
    if flags.any(VerifyFlags::STRICTENC) && !pub_keys::is_compressed_or_uncompressed(pub_key) {
        return Err(ScriptError::PubKeyType);
    }
    if flags.any(VerifyFlags::WITNESS_PUBKEYTYPE)
        && sig_version == SigVersion::WitnessV0
        && !pub_keys::is_compressed(pub_key)
    {
        return Err(ScriptError::WitnessPubKeyType);
    }
    Ok(())
}

/// `EvalScript`: runs a script on a stack.
///
/// The stack is changed in place and keeps its state when the script fails, as in Core, whose `DataFromTransaction`
/// reads it without asking for the result (`core:src/script/sign.cpp:847`). [`SigVersion::Taproot`] has no script; where
/// Core asserts, this returns [`ScriptError::UnknownError`].
pub fn eval_script(
    stack: &mut Vec<Vec<u8>>,
    script: &Script,
    flags: VerifyFlags,
    checker: &dyn SignatureChecker,
    sig_version: SigVersion,
    execution_data: &mut ExecutionData,
) -> Result<(), ScriptError> {
    let limited = match sig_version {
        SigVersion::Base | SigVersion::WitnessV0 => true,
        SigVersion::Tapscript => false,
        SigVersion::Taproot => return Err(ScriptError::UnknownError),
    };
    if limited && script.len() > MAX_SCRIPT_SIZE {
        return Err(ScriptError::ScriptSize);
    }
    execution_data.code_separator_position = Some(u32::MAX);
    let mut machine = Machine {
        stack,
        alt_stack: Vec::new(),
        conditions: ConditionStack::default(),
        script_code: script.as_bytes(),
        limited,
        op_count: 0,
        flags,
        checker,
        sig_version,
        execution_data,
    };
    machine.run(script.as_bytes())
}

/// The opcodes that fail a script even where they are not executed (CVE-2010-5137).
fn is_disabled(opcode: u8) -> bool {
    matches!(
        opcode,
        OP_CAT
            | OP_SUBSTR
            | OP_LEFT
            | OP_RIGHT
            | OP_INVERT
            | OP_AND
            | OP_OR
            | OP_XOR
            | OP_2MUL
            | OP_2DIV
            | OP_MUL
            | OP_DIV
            | OP_MOD
            | OP_LSHIFT
            | OP_RSHIFT
    )
}

/// The state of `EvalScript`.
///
/// Positions on the stack are counted from its top, which is 1: position `n` is Core's `stacktop(-n)`.
struct Machine<'a> {
    stack: &'a mut Vec<Vec<u8>>,
    alt_stack: Vec<Vec<u8>>,
    conditions: ConditionStack,
    /// What a signature signs of the script: what follows the last `OP_CODESEPARATOR` that was executed.
    script_code: &'a [u8],
    /// Whether the limits on the size of the script and on the number of opcodes hold: in everything but a tapscript.
    limited: bool,
    op_count: usize,
    flags: VerifyFlags,
    checker: &'a dyn SignatureChecker,
    sig_version: SigVersion,
    execution_data: &'a mut ExecutionData,
}

impl<'a> Machine<'a> {
    fn run(&mut self, script: &'a [u8]) -> Result<(), ScriptError> {
        let mut ops = Ops::new(script);
        let mut position: u32 = 0;
        while !ops.is_at_end() {
            let executing = self.conditions.all_true();
            let (opcode, data) = ops.get_op().ok_or(ScriptError::BadOpcode)?;
            if data.len() > MAX_SCRIPT_ELEMENT_SIZE {
                return Err(ScriptError::PushSize);
            }
            // `OP_RESERVED` does not count.
            if opcode > OP_16 {
                self.count_ops(1)?;
            }
            if is_disabled(opcode) {
                return Err(ScriptError::DisabledOpcode);
            }
            if opcode == OP_CODESEPARATOR
                && self.sig_version == SigVersion::Base
                && self.flags.any(VerifyFlags::CONST_SCRIPTCODE)
            {
                return Err(ScriptError::OpCodeSeparator);
            }
            if executing && opcode <= OP_PUSHDATA4 {
                if self.require_minimal() && !check_minimal_push(data, opcode) {
                    return Err(ScriptError::MinimalData);
                }
                self.push(data.to_vec());
            } else if executing || (OP_IF..=OP_ENDIF).contains(&opcode) {
                self.step(opcode, executing)?;
                if opcode == OP_CODESEPARATOR {
                    self.script_code = ops.rest();
                    self.execution_data.code_separator_position = Some(position);
                }
            }
            if self.stack.len().saturating_add(self.alt_stack.len()) > MAX_STACK_SIZE {
                return Err(ScriptError::StackSize);
            }
            position = position.wrapping_add(1);
        }
        if self.conditions.is_empty() {
            Ok(())
        } else {
            Err(ScriptError::UnbalancedConditional)
        }
    }

    fn count_ops(&mut self, count: usize) -> Result<(), ScriptError> {
        self.op_count = self.op_count.saturating_add(count);
        if self.limited && self.op_count > MAX_OPS_PER_SCRIPT {
            return Err(ScriptError::OpCount);
        }
        Ok(())
    }

    fn require_minimal(&self) -> bool {
        self.flags.any(VerifyFlags::MINIMALDATA)
    }

    /// The index of a position.
    fn index(&self, n: usize) -> Result<usize, ScriptError> {
        self.stack
            .len()
            .checked_sub(n)
            .filter(|index| *index < self.stack.len())
            .ok_or(ScriptError::InvalidStackOperation)
    }

    /// The element at a position.
    fn top(&self, n: usize) -> Result<&[u8], ScriptError> {
        let index = self.index(n)?;
        self.stack
            .get(index)
            .map(Vec::as_slice)
            .ok_or(ScriptError::InvalidStackOperation)
    }

    /// Removes the element at a position.
    fn take(&mut self, n: usize) -> Result<Vec<u8>, ScriptError> {
        let index = self.index(n)?;
        Ok(self.stack.remove(index))
    }

    /// The number at a position.
    fn number(&self, n: usize) -> Result<i64, ScriptError> {
        self.number_up_to(n, number::DEFAULT_MAX_SIZE)
    }

    fn number_up_to(&self, n: usize, max_size: usize) -> Result<i64, ScriptError> {
        number::read(self.top(n)?, self.require_minimal(), max_size)
            .map_err(|_| ScriptError::ScriptNum)
    }

    fn push(&mut self, element: Vec<u8>) {
        self.stack.push(element);
    }

    fn push_number(&mut self, n: i64) {
        self.push(script_num_to_bytes(n));
    }

    fn push_size(&mut self, size: usize) {
        self.push_number(i64::try_from(size).unwrap_or(i64::MAX));
    }

    fn push_bool(&mut self, value: bool) {
        self.push(if value { vec![1] } else { Vec::new() });
    }

    /// Copies the element at a position to the top.
    fn copy(&mut self, n: usize) -> Result<(), ScriptError> {
        let element = self.top(n)?.to_vec();
        self.push(element);
        Ok(())
    }

    /// Moves the element at a position to the top.
    fn roll(&mut self, n: usize) -> Result<(), ScriptError> {
        let element = self.take(n)?;
        self.push(element);
        Ok(())
    }

    /// Removes the `n` elements at the top.
    fn drop(&mut self, n: usize) {
        self.stack.truncate(self.stack.len().saturating_sub(n));
    }

    fn need(&self, n: usize) -> Result<(), ScriptError> {
        if self.stack.len() < n {
            return Err(ScriptError::InvalidStackOperation);
        }
        Ok(())
    }

    /// The second half of the opcodes that end in `VERIFY`: removes the true they have left, and fails at a false.
    fn verify(&mut self, value: bool, error: ScriptError) -> Result<(), ScriptError> {
        if !value {
            return Err(error);
        }
        self.drop(1);
        Ok(())
    }

    /// One opcode that is not a push of data. Outside an executed branch only those from `OP_IF` to `OP_ENDIF`.
    fn step(&mut self, opcode: u8, executing: bool) -> Result<(), ScriptError> {
        match opcode {
            OP_1NEGATE | OP_1..=OP_16 => {
                self.push_number(i64::from(opcode) - i64::from(OP_RESERVED));
            }

            // Control.
            OP_NOP => {}
            OP_CHECKLOCKTIMEVERIFY => self.check_lock_time()?,
            OP_CHECKSEQUENCEVERIFY => self.check_sequence()?,
            OP_NOP1 | OP_NOP4..=OP_NOP10 => {
                if self.flags.any(VerifyFlags::DISCOURAGE_UPGRADABLE_NOPS) {
                    return Err(ScriptError::DiscourageUpgradableNops);
                }
            }
            OP_IF | OP_NOTIF => self.begin_if(opcode == OP_NOTIF, executing)?,
            OP_ELSE => {
                if !self.conditions.toggle() {
                    return Err(ScriptError::UnbalancedConditional);
                }
            }
            OP_ENDIF => {
                if !self.conditions.pop() {
                    return Err(ScriptError::UnbalancedConditional);
                }
            }
            OP_VERIFY => {
                let value = cast_to_bool(self.top(1)?);
                self.verify(value, ScriptError::Verify)?;
            }
            OP_RETURN => return Err(ScriptError::OpReturn),

            OP_TOALTSTACK..=OP_TUCK | OP_SIZE => self.stack_op(opcode)?,

            // (x1 x2 -- bool)
            OP_EQUAL | OP_EQUALVERIFY => {
                let equal = self.top(2)? == self.top(1)?;
                self.drop(2);
                self.push_bool(equal);
                if opcode == OP_EQUALVERIFY {
                    self.verify(equal, ScriptError::EqualVerify)?;
                }
            }

            OP_1ADD..=OP_0NOTEQUAL => self.unary(opcode)?,
            OP_ADD..=OP_WITHIN => self.binary(opcode)?,

            // (in -- hash)
            OP_RIPEMD160..=OP_HASH256 => {
                let element = self.top(1)?;
                let hash = match opcode {
                    OP_RIPEMD160 => ripemd160::Hash::hash(element).to_byte_array().to_vec(),
                    OP_SHA1 => sha1::Hash::hash(element).to_byte_array().to_vec(),
                    OP_SHA256 => sha256(element).to_vec(),
                    OP_HASH160 => hash160(element).to_vec(),
                    _ => hash256(element).to_vec(),
                };
                self.drop(1);
                self.push(hash);
            }

            // `run` has the position.
            OP_CODESEPARATOR => {}
            // (signature key -- bool)
            OP_CHECKSIG | OP_CHECKSIGVERIFY => {
                let valid = self.check_sig(2, 1)?;
                self.drop(2);
                self.push_bool(valid);
                if opcode == OP_CHECKSIGVERIFY {
                    self.verify(valid, ScriptError::CheckSigVerify)?;
                }
            }
            // (signature n key -- n)
            OP_CHECKSIGADD => {
                if self.sig_version != SigVersion::Tapscript {
                    return Err(ScriptError::BadOpcode);
                }
                self.need(3)?;
                let n = self.number(2)?;
                let valid = self.check_sig(3, 1)?;
                self.drop(3);
                self.push_number(n + i64::from(valid));
            }
            OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY => {
                let valid = self.check_multi_sig()?;
                self.push_bool(valid);
                if opcode == OP_CHECKMULTISIGVERIFY {
                    self.verify(valid, ScriptError::CheckMultiSigVerify)?;
                }
            }
            _ => return Err(ScriptError::BadOpcode),
        }
        Ok(())
    }

    /// `OP_CHECKLOCKTIMEVERIFY` (`core:src/script/interpreter.cpp:532-569`).
    fn check_lock_time(&mut self) -> Result<(), ScriptError> {
        if !self.flags.any(VerifyFlags::CHECKLOCKTIMEVERIFY) {
            return Ok(());
        }
        let lock_time = self.number_up_to(1, number::LOCK_TIME_MAX_SIZE)?;
        if lock_time < 0 {
            return Err(ScriptError::NegativeLockTime);
        }
        if !self.checker.check_lock_time(lock_time) {
            return Err(ScriptError::UnsatisfiedLockTime);
        }
        Ok(())
    }

    /// `OP_CHECKSEQUENCEVERIFY` (`core:src/script/interpreter.cpp:571-603`).
    fn check_sequence(&mut self) -> Result<(), ScriptError> {
        if !self.flags.any(VerifyFlags::CHECKSEQUENCEVERIFY) {
            return Ok(());
        }
        let sequence = self.number_up_to(1, number::LOCK_TIME_MAX_SIZE)?;
        if sequence < 0 {
            return Err(ScriptError::NegativeLockTime);
        }
        // Left for a later soft fork.
        if sequence & i64::from(SEQUENCE_LOCKTIME_DISABLE_FLAG) != 0 {
            return Ok(());
        }
        if !self.checker.check_sequence(sequence) {
            return Err(ScriptError::UnsatisfiedLockTime);
        }
        Ok(())
    }

    /// `OP_IF`, `OP_NOTIF` (`core:src/script/interpreter.cpp:613-646`).
    fn begin_if(&mut self, negated: bool, executing: bool) -> Result<(), ScriptError> {
        let mut value = false;
        if executing {
            let top = self.top(1)?;
            let minimal = matches!(top, [] | [1]);
            match self.sig_version {
                // A rule of consensus.
                SigVersion::Tapscript if !minimal => return Err(ScriptError::TapscriptMinimalIf),
                // Policy only.
                SigVersion::WitnessV0 if !minimal && self.flags.any(VerifyFlags::MINIMALIF) => {
                    return Err(ScriptError::MinimalIf);
                }
                _ => {}
            }
            value = cast_to_bool(top) != negated;
            self.drop(1);
        }
        self.conditions.push(value);
        Ok(())
    }

    /// The opcodes that only move elements, and `OP_DEPTH` and `OP_SIZE` (`core:src/script/interpreter.cpp:687-891`).
    fn stack_op(&mut self, opcode: u8) -> Result<(), ScriptError> {
        match opcode {
            OP_TOALTSTACK => {
                let element = self.take(1)?;
                self.alt_stack.push(element);
            }
            OP_FROMALTSTACK => {
                let element = self
                    .alt_stack
                    .pop()
                    .ok_or(ScriptError::InvalidAltstackOperation)?;
                self.push(element);
            }
            // (x1 x2 -- )
            OP_2DROP => {
                self.need(2)?;
                self.drop(2);
            }
            // (x1 x2 -- x1 x2 x1 x2)
            OP_2DUP => {
                self.copy(2)?;
                self.copy(2)?;
            }
            // (x1 x2 x3 -- x1 x2 x3 x1 x2 x3)
            OP_3DUP => {
                self.copy(3)?;
                self.copy(3)?;
                self.copy(3)?;
            }
            // (x1 x2 x3 x4 -- x1 x2 x3 x4 x1 x2)
            OP_2OVER => {
                self.copy(4)?;
                self.copy(4)?;
            }
            // (x1 x2 x3 x4 x5 x6 -- x3 x4 x5 x6 x1 x2)
            OP_2ROT => {
                self.roll(6)?;
                self.roll(6)?;
            }
            // (x1 x2 x3 x4 -- x3 x4 x1 x2)
            OP_2SWAP => {
                self.roll(4)?;
                self.roll(4)?;
            }
            // (x -- 0 | x x)
            OP_IFDUP => {
                if cast_to_bool(self.top(1)?) {
                    self.copy(1)?;
                }
            }
            OP_DEPTH => self.push_size(self.stack.len()),
            // (x -- )
            OP_DROP => {
                self.take(1)?;
            }
            // (x -- x x)
            OP_DUP => self.copy(1)?,
            // (x1 x2 -- x2)
            OP_NIP => {
                self.take(2)?;
            }
            // (x1 x2 -- x1 x2 x1)
            OP_OVER => self.copy(2)?,
            // (xn ... x2 x1 x0 n -- xn ... x2 x1 x0 xn), and without the first xn
            OP_PICK | OP_ROLL => {
                self.need(2)?;
                let n = self.number(1)?;
                self.drop(1);
                let n = usize::try_from(n)
                    .ok()
                    .and_then(|n| n.checked_add(1))
                    .ok_or(ScriptError::InvalidStackOperation)?;
                if opcode == OP_ROLL {
                    self.roll(n)?;
                } else {
                    self.copy(n)?;
                }
            }
            // (x1 x2 x3 -- x2 x3 x1)
            OP_ROT => self.roll(3)?,
            // (x1 x2 -- x2 x1)
            OP_SWAP => self.roll(2)?,
            // (x1 x2 -- x2 x1 x2)
            OP_TUCK => {
                self.roll(2)?;
                self.copy(2)?;
            }
            // (in -- in size)
            OP_SIZE => self.push_size(self.top(1)?.len()),
            _ => return Err(ScriptError::BadOpcode),
        }
        Ok(())
    }

    /// The opcodes of one number (`core:src/script/interpreter.cpp:929-953`). Four bytes at most are read, so nothing
    /// overflows here or in [`Machine::binary`].
    fn unary(&mut self, opcode: u8) -> Result<(), ScriptError> {
        let n = self.number(1)?;
        let out = match opcode {
            OP_1ADD => n + 1,
            OP_1SUB => n - 1,
            OP_NEGATE => -n,
            OP_ABS => n.abs(),
            OP_NOT => i64::from(n == 0),
            OP_0NOTEQUAL => i64::from(n != 0),
            _ => return Err(ScriptError::BadOpcode),
        };
        self.drop(1);
        self.push_number(out);
        Ok(())
    }

    /// The opcodes of two numbers and `OP_WITHIN` (`core:src/script/interpreter.cpp:955-1026`).
    fn binary(&mut self, opcode: u8) -> Result<(), ScriptError> {
        if opcode == OP_WITHIN {
            // (x min max -- bool)
            let (x, min, max) = (self.number(3)?, self.number(2)?, self.number(1)?);
            self.drop(3);
            self.push_bool(min <= x && x < max);
            return Ok(());
        }
        // (a b -- out)
        let (a, b) = (self.number(2)?, self.number(1)?);
        let out = match opcode {
            OP_ADD => a + b,
            OP_SUB => a - b,
            OP_BOOLAND => i64::from(a != 0 && b != 0),
            OP_BOOLOR => i64::from(a != 0 || b != 0),
            OP_NUMEQUAL | OP_NUMEQUALVERIFY => i64::from(a == b),
            OP_NUMNOTEQUAL => i64::from(a != b),
            OP_LESSTHAN => i64::from(a < b),
            OP_GREATERTHAN => i64::from(a > b),
            OP_LESSTHANOREQUAL => i64::from(a <= b),
            OP_GREATERTHANOREQUAL => i64::from(a >= b),
            OP_MIN => a.min(b),
            OP_MAX => a.max(b),
            _ => return Err(ScriptError::BadOpcode),
        };
        self.drop(2);
        self.push_number(out);
        if opcode == OP_NUMEQUALVERIFY {
            self.verify(a == b, ScriptError::NumEqualVerify)?;
        }
        Ok(())
    }

    /// `EvalChecksig` (`core:src/script/interpreter.cpp:402-415`) of the signature and the key at two positions. An error
    /// fails the script; false is a signature that is not valid and that the rules let pass.
    fn check_sig(&mut self, signature: usize, pub_key: usize) -> Result<bool, ScriptError> {
        // The signature is the deeper one, so the error for a short stack comes before anything else.
        let signature = self.top(signature)?.to_vec();
        let pub_key = self.top(pub_key)?.to_vec();
        match self.sig_version {
            SigVersion::Base | SigVersion::WitnessV0 => {
                self.check_sig_pre_tapscript(&signature, &pub_key)
            }
            SigVersion::Tapscript => self.check_sig_tapscript(&signature, &pub_key),
            SigVersion::Taproot => Err(ScriptError::UnknownError),
        }
    }

    /// The script code without a signature: `FindAndDelete` before segwit (`core:src/script/interpreter.cpp:335-343`).
    fn without_signature(
        &self,
        script_code: Script,
        signature: &[u8],
    ) -> Result<Script, ScriptError> {
        if self.sig_version != SigVersion::Base {
            return Ok(script_code);
        }
        let (script_code, found) = find_and_delete(&script_code, &Script::new().data(signature));
        if found > 0 && self.flags.any(VerifyFlags::CONST_SCRIPTCODE) {
            return Err(ScriptError::SigFindAndDelete);
        }
        Ok(script_code)
    }

    /// `EvalChecksigPreTapscript` (`core:src/script/interpreter.cpp:331-355`).
    fn check_sig_pre_tapscript(
        &self,
        signature: &[u8],
        pub_key: &[u8],
    ) -> Result<bool, ScriptError> {
        let script_code = self.without_signature(Script::from(self.script_code), signature)?;
        check_signature_encoding(signature, self.flags)?;
        check_pub_key_encoding(pub_key, self.flags, self.sig_version)?;
        let valid =
            self.checker
                .check_ecdsa_signature(signature, pub_key, &script_code, self.sig_version);
        if !valid && self.flags.any(VerifyFlags::NULLFAIL) && !signature.is_empty() {
            return Err(ScriptError::SigNullFail);
        }
        Ok(valid)
    }

    /// `EvalChecksigTapscript` (`core:src/script/interpreter.cpp:357-396`). The order of the checks is consensus.
    fn check_sig_tapscript(
        &mut self,
        signature: &[u8],
        pub_key: &[u8],
    ) -> Result<bool, ScriptError> {
        let signed = !signature.is_empty();
        if signed {
            // A signature for a key of an unknown version counts too.
            let left = self
                .execution_data
                .validation_weight_left
                .as_mut()
                .ok_or(ScriptError::UnknownError)?;
            *left = left.saturating_sub(VALIDATION_WEIGHT_PER_SIGOP_PASSED);
            if *left < 0 {
                return Err(ScriptError::TapscriptValidationWeight);
            }
        }
        if pub_key.is_empty() {
            return Err(ScriptError::TapscriptEmptyPubKey);
        }
        match <[u8; 32]>::try_from(pub_key) {
            Ok(pub_key) => {
                if signed {
                    self.checker
                        .check_schnorr_signature(
                            signature,
                            &XOnlyPubKey(pub_key),
                            self.sig_version,
                            self.execution_data,
                        )
                        .map_err(|error| error.unwrap_or(ScriptError::UnknownError))?;
                }
            }
            // A key of an unknown version, left for a later soft fork.
            Err(_) => {
                if self
                    .flags
                    .any(VerifyFlags::DISCOURAGE_UPGRADABLE_PUBKEYTYPE)
                {
                    return Err(ScriptError::DiscourageUpgradablePubKeyType);
                }
            }
        }
        Ok(signed)
    }

    /// `OP_CHECKMULTISIG` (`core:src/script/interpreter.cpp:1115-1225`): removes its arguments and returns the result.
    ///
    /// From the top the stack holds the number of keys, the keys, the number of signatures, the signatures, and one
    /// element more than it should.
    fn check_multi_sig(&mut self) -> Result<bool, ScriptError> {
        if self.sig_version == SigVersion::Tapscript {
            return Err(ScriptError::TapscriptCheckMultiSig);
        }
        let key_count = usize::try_from(self.number(1)?)
            .ok()
            .filter(|count| i32::try_from(*count).is_ok_and(|n| n <= MAX_PUBKEYS_PER_MULTISIG))
            .ok_or(ScriptError::PubKeyCount)?;
        self.count_ops(key_count)?;
        // The two numbers and the keys.
        let before_signatures = key_count.saturating_add(2);
        let signature_count = usize::try_from(self.number(before_signatures)?)
            .ok()
            .filter(|count| *count <= key_count)
            .ok_or(ScriptError::SigCount)?;
        let arguments = before_signatures.saturating_add(signature_count);
        self.need(arguments.saturating_add(1))?;

        let mut script_code = Script::from(self.script_code);
        for n in 1..=signature_count {
            let signature = self.top(before_signatures.saturating_add(n))?;
            script_code = self.without_signature(script_code, signature)?;
        }

        let valid = self.multi_sig_matches(key_count, signature_count, &script_code)?;

        // The signatures of a failed check have to be empty. Core looks at them while it removes them.
        for removed in 0..arguments {
            if !valid
                && self.flags.any(VerifyFlags::NULLFAIL)
                && removed >= before_signatures
                && !self.top(1)?.is_empty()
            {
                return Err(ScriptError::SigNullFail);
            }
            self.drop(1);
        }
        if self.flags.any(VerifyFlags::NULLDUMMY) && !self.top(1)?.is_empty() {
            return Err(ScriptError::SigNullDummy);
        }
        self.drop(1);
        Ok(valid)
    }

    /// The loop of `OP_CHECKMULTISIG` (`core:src/script/interpreter.cpp:1163-1192`): the signatures have to be in the order of
    /// their keys. Which signature is checked against which key can be seen from outside, through the errors.
    fn multi_sig_matches(
        &self,
        key_count: usize,
        signature_count: usize,
        script_code: &Script,
    ) -> Result<bool, ScriptError> {
        let mut keys_left = key_count;
        let mut signatures_left = signature_count;
        let mut key_position: usize = 2;
        let mut signature_position = key_count.saturating_add(3);
        while signatures_left > 0 {
            let signature = self.top(signature_position)?;
            let pub_key = self.top(key_position)?;
            check_signature_encoding(signature, self.flags)?;
            check_pub_key_encoding(pub_key, self.flags, self.sig_version)?;
            if self
                .checker
                .check_ecdsa_signature(signature, pub_key, script_code, self.sig_version)
            {
                signature_position = signature_position.saturating_add(1);
                signatures_left = signatures_left.saturating_sub(1);
            }
            key_position = key_position.saturating_add(1);
            keys_left = keys_left.saturating_sub(1);
            // More signatures than keys are left.
            if signatures_left > keys_left {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
