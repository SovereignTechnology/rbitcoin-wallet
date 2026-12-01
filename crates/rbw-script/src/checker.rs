//! What a script asks about the transaction that spends it: `BaseSignatureChecker` and the classes derived from it
//! (`core:src/script/interpreter.h:275-366`, `core:src/script/interpreter.cpp:1701-1836`).

use std::fmt;

use rbw_keys::sighash::{
    PrecomputedTransactionData, SIGHASH_DEFAULT, Tapscript, legacy_signature_hash,
    schnorr_signature_hash, witness_v0_signature_hash,
};
use rbw_keys::transaction::SEQUENCE_FINAL;
use rbw_keys::{PubKey, Script, Transaction, TxIn, XOnlyPubKey};

use crate::ScriptError;

/// `LOCKTIME_THRESHOLD` (`core:src/script/script.h:48`): a lock time below it is a block height, others are seconds.
pub const LOCKTIME_THRESHOLD: i64 = 500_000_000;

/// `CTxIn::SEQUENCE_LOCKTIME_DISABLE_FLAG` (`core:src/primitives/transaction.h:94`).
pub const SEQUENCE_LOCKTIME_DISABLE_FLAG: u32 = 1 << 31;

/// `CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG` (`core:src/primitives/transaction.h:100`): the lock time is in units of 512
/// seconds, and not in blocks.
pub const SEQUENCE_LOCKTIME_TYPE_FLAG: u32 = 1 << 22;

/// `CTxIn::SEQUENCE_LOCKTIME_MASK` (`core:src/primitives/transaction.h:105`).
pub const SEQUENCE_LOCKTIME_MASK: u32 = 0xffff;

/// `SigVersion` (`core:src/script/interpreter.h:201-207`): the rules a signature is made under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigVersion {
    /// `BASE`: scriptPubKeys, scriptSigs and the redeem scripts of P2SH.
    Base,
    /// `WITNESS_V0`: P2WPKH and P2WSH (BIP141).
    WitnessV0,
    /// `TAPROOT`: the key path of taproot (BIP341). It has no script.
    Taproot,
    /// `TAPSCRIPT`: the script path of taproot with leaf version 0xc0 (BIP342).
    Tapscript,
}

/// What is known of the annex: `m_annex_init`, `m_annex_present` and `m_annex_hash`.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum Annex {
    /// Nothing: the script is not a taproot one.
    #[default]
    Unknown,
    /// The witness has none.
    Absent,
    /// Its hash ([`rbw_keys::sighash::annex_hash`]).
    Present([u8; 32]),
}

impl fmt::Debug for Annex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unknown => "Unknown",
            Self::Absent => "Absent",
            Self::Present(_) => "Present(<redacted>)",
        })
    }
}

/// `ScriptExecutionData` (`core:src/script/interpreter.h:209-235`): what the signature hash of taproot needs of the
/// execution. A value that Core has not initialized is `None` here. `m_output_hash`, a cache, has no equivalent.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ExecutionData {
    /// `m_tapleaf_hash`.
    pub tapleaf_hash: Option<[u8; 32]>,
    /// `m_codeseparator_pos`: the position, counted in opcodes, of the last `OP_CODESEPARATOR` that was executed, and
    /// 0xffffffff for none.
    pub code_separator_position: Option<u32>,
    /// `m_annex_present` and `m_annex_hash`.
    pub annex: Annex,
    /// `m_validation_weight_left`.
    pub validation_weight_left: Option<i64>,
}

impl fmt::Debug for ExecutionData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExecutionData(<redacted>)")
    }
}

/// `BaseSignatureChecker` (`core:src/script/interpreter.h:275-299`). The methods that an implementation leaves out refuse
/// everything, as Core's do.
///
/// The methods take `&self`, as Core's are `const`: a checker that collects signatures keeps them in a cell.
pub trait SignatureChecker {
    /// `CheckECDSASignature`: whether the signature, with its hash type byte, is the key's for the script code.
    fn check_ecdsa_signature(
        &self,
        _signature: &[u8],
        _pub_key: &[u8],
        _script_code: &Script,
        _sig_version: SigVersion,
    ) -> bool {
        false
    }

    /// `CheckSchnorrSignature`. The error is `None` where Core returns false and leaves `serror` as it was: the caller's
    /// error is then [`ScriptError::UnknownError`] inside a tapscript and [`ScriptError::Ok`] in a key path.
    fn check_schnorr_signature(
        &self,
        _signature: &[u8],
        _pub_key: &XOnlyPubKey,
        _sig_version: SigVersion,
        _execution_data: &ExecutionData,
    ) -> Result<(), Option<ScriptError>> {
        Err(None)
    }

    /// `CheckLockTime`: whether the transaction satisfies an `OP_CHECKLOCKTIMEVERIFY` with this operand.
    fn check_lock_time(&self, _lock_time: i64) -> bool {
        false
    }

    /// `CheckSequence`: whether the input satisfies an `OP_CHECKSEQUENCEVERIFY` with this operand.
    fn check_sequence(&self, _sequence: i64) -> bool {
        false
    }
}

/// `BaseSignatureChecker` itself: refuses everything. Core evaluates a scriptSig alone with it.
#[derive(Debug, Clone, Copy, Default)]
pub struct BaseSignatureChecker;

impl SignatureChecker for BaseSignatureChecker {}

/// `GenericTransactionSignatureChecker` (`core:src/script/interpreter.h:313-335`), both `TransactionSignatureChecker` and
/// `MutableTransactionSignatureChecker`, with `MissingDataBehavior::FAIL`: a signature whose hash cannot be computed
/// is refused. The other behaviour, to abort, is for consensus code.
#[derive(Clone, Copy)]
pub struct TransactionSignatureChecker<'a> {
    transaction: &'a Transaction,
    input_index: usize,
    amount: i64,
    data: Option<&'a PrecomputedTransactionData>,
}

impl fmt::Debug for TransactionSignatureChecker<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TransactionSignatureChecker(<redacted>)")
    }
}

impl<'a> TransactionSignatureChecker<'a> {
    /// The checker of one input. `amount` is the value of the output it spends, negative when that is not known. `data`
    /// saves hashing for witness v0, and taproot signatures cannot be checked without it.
    pub fn new(
        transaction: &'a Transaction,
        input_index: usize,
        amount: i64,
        data: Option<&'a PrecomputedTransactionData>,
    ) -> Self {
        Self {
            transaction,
            input_index,
            amount,
            data,
        }
    }

    /// The input. Core reads it without a check.
    fn input(&self) -> Option<&'a TxIn> {
        self.transaction.inputs.get(self.input_index)
    }

    /// The hash that a signature of a script that is not a tapscript signs: `SignatureHash`.
    fn ecdsa_hash(
        &self,
        script_code: &Script,
        hash_type: u8,
        sig_version: SigVersion,
    ) -> Option<[u8; 32]> {
        let hash_type = i32::from(hash_type);
        match sig_version {
            SigVersion::Base => {
                legacy_signature_hash(script_code, self.transaction, self.input_index, hash_type)
            }
            // Witness signature hashes need the amount.
            SigVersion::WitnessV0 if self.amount >= 0 => witness_v0_signature_hash(
                script_code,
                self.transaction,
                self.input_index,
                hash_type,
                self.amount,
                self.data,
            ),
            SigVersion::WitnessV0 | SigVersion::Taproot | SigVersion::Tapscript => None,
        }
    }
}

/// The three values of a taproot signature hash that come from the execution: the hash of the annex and the tapscript.
/// `None` where Core asserts that they are initialized (`core:src/script/interpreter.cpp:1543`, `:1571`, `:1574`) and for another
/// version.
fn taproot_extension(
    sig_version: SigVersion,
    execution_data: &ExecutionData,
) -> Option<(Option<&[u8; 32]>, Option<Tapscript>)> {
    let annex = match &execution_data.annex {
        Annex::Unknown => return None,
        Annex::Absent => None,
        Annex::Present(hash) => Some(hash),
    };
    match sig_version {
        SigVersion::Base | SigVersion::WitnessV0 => None,
        SigVersion::Taproot => Some((annex, None)),
        SigVersion::Tapscript => {
            let mut tapscript = Tapscript::new(execution_data.tapleaf_hash?);
            tapscript.code_separator_position = execution_data.code_separator_position?;
            Some((annex, Some(tapscript)))
        }
    }
}

impl SignatureChecker for TransactionSignatureChecker<'_> {
    /// `core:src/script/interpreter.cpp:1701-1724`.
    fn check_ecdsa_signature(
        &self,
        signature: &[u8],
        pub_key: &[u8],
        script_code: &Script,
        sig_version: SigVersion,
    ) -> bool {
        let pub_key = PubKey::from_slice(pub_key);
        if !pub_key.is_valid() {
            return false;
        }
        // The hash type is the last byte.
        let Some((&hash_type, der)) = signature.split_last() else {
            return false;
        };
        self.ecdsa_hash(script_code, hash_type, sig_version)
            .is_some_and(|hash| pub_key.verify(&hash, der))
    }

    /// `core:src/script/interpreter.cpp:1726-1753`.
    fn check_schnorr_signature(
        &self,
        signature: &[u8],
        pub_key: &XOnlyPubKey,
        sig_version: SigVersion,
        execution_data: &ExecutionData,
    ) -> Result<(), Option<ScriptError>> {
        // An empty signature is one of another size. A tapscript does not ask for the check of one.
        let (signature, hash_type) = match signature.split_first_chunk::<64>() {
            Some((signature, [])) => (signature, SIGHASH_DEFAULT),
            Some((_, [SIGHASH_DEFAULT])) => return Err(Some(ScriptError::SchnorrSigHashType)),
            Some((signature, [hash_type])) => (signature, *hash_type),
            _ => return Err(Some(ScriptError::SchnorrSigSize)),
        };
        let data = self.data.ok_or(None)?;
        // Core asserts that the input exists and that the values are there.
        let (annex_hash, tapscript) = self
            .input()
            .and_then(|_| taproot_extension(sig_version, execution_data))
            .ok_or(Some(ScriptError::UnknownError))?;
        let hash = schnorr_signature_hash(
            self.transaction,
            self.input_index,
            hash_type,
            data,
            annex_hash,
            tapscript.as_ref(),
        )
        .ok_or(Some(ScriptError::SchnorrSigHashType))?;
        if pub_key.verify_schnorr(&hash, signature) {
            Ok(())
        } else {
            Err(Some(ScriptError::SchnorrSig))
        }
    }

    /// `core:src/script/interpreter.cpp:1755-1789`.
    fn check_lock_time(&self, lock_time: i64) -> bool {
        let of_transaction = i64::from(self.transaction.lock_time);
        // A height cannot be compared with a time.
        if (of_transaction < LOCKTIME_THRESHOLD) != (lock_time < LOCKTIME_THRESHOLD) {
            return false;
        }
        if lock_time > of_transaction {
            return false;
        }
        // The lock time of a transaction whose inputs are all final means nothing. It is enough to look at this input.
        self.input()
            .is_some_and(|input| input.sequence != SEQUENCE_FINAL)
    }

    /// `core:src/script/interpreter.cpp:1791-1836`.
    fn check_sequence(&self, sequence: i64) -> bool {
        let Some(input) = self.input() else {
            return false;
        };
        // BIP68 is for version 2 and above.
        if self.transaction.version < 2 {
            return false;
        }
        if input.sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG != 0 {
            return false;
        }
        // Only the bits with a meaning are compared.
        const MASK: i64 = (SEQUENCE_LOCKTIME_TYPE_FLAG | SEQUENCE_LOCKTIME_MASK) as i64;
        const TYPE: i64 = SEQUENCE_LOCKTIME_TYPE_FLAG as i64;
        let of_input = i64::from(input.sequence) & MASK;
        let sequence = sequence & MASK;
        // A number of blocks cannot be compared with a time.
        (of_input < TYPE) == (sequence < TYPE) && sequence <= of_input
    }
}

/// `DeferringSignatureChecker` (`core:src/script/interpreter.h:340-366`): asks another checker. Core derives from it the
/// checkers that look at the signatures they let through: `SignatureExtractorChecker` (`core:src/script/sign.cpp:820-837`)
/// and `SignatureWeightChecker` (`core:src/wallet/feebumper.h:106-122`). Here such a checker holds one of these, writes the
/// method it changes and passes the other three on.
#[derive(Clone, Copy)]
pub struct DeferringSignatureChecker<'a> {
    checker: &'a dyn SignatureChecker,
}

impl fmt::Debug for DeferringSignatureChecker<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeferringSignatureChecker(<redacted>)")
    }
}

impl<'a> DeferringSignatureChecker<'a> {
    /// A checker that asks `checker`.
    pub fn new(checker: &'a dyn SignatureChecker) -> Self {
        Self { checker }
    }
}

impl SignatureChecker for DeferringSignatureChecker<'_> {
    fn check_ecdsa_signature(
        &self,
        signature: &[u8],
        pub_key: &[u8],
        script_code: &Script,
        sig_version: SigVersion,
    ) -> bool {
        self.checker
            .check_ecdsa_signature(signature, pub_key, script_code, sig_version)
    }

    fn check_schnorr_signature(
        &self,
        signature: &[u8],
        pub_key: &XOnlyPubKey,
        sig_version: SigVersion,
        execution_data: &ExecutionData,
    ) -> Result<(), Option<ScriptError>> {
        self.checker
            .check_schnorr_signature(signature, pub_key, sig_version, execution_data)
    }

    fn check_lock_time(&self, lock_time: i64) -> bool {
        self.checker.check_lock_time(lock_time)
    }

    fn check_sequence(&self, sequence: i64) -> bool {
        self.checker.check_sequence(sequence)
    }
}
