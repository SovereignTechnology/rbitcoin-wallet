//! What a script can fail with: `ScriptError` (`core:src/script/script_error.h:11-89`) and the texts of
//! `ScriptErrorString` (`core:src/script/script_error.cpp:10-127`).

use std::error::Error;
use std::fmt;

macro_rules! script_errors {
    ($($(#[$doc:meta])* $name:ident => $text:literal,)*) => {
        /// `ScriptError`. `Display` is the text of `ScriptErrorString`, which reaches the user in the answer of
        /// `signrawtransactionwithkey` (`core:src/script/sign.cpp:1074-1084`). No text holds a part of a script.
        ///
        /// The variants are in Core's order.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum ScriptError {
            $($(#[$doc])* $name,)*
        }

        impl ScriptError {
            /// Every one of them, in Core's order.
            pub const ALL: &'static [Self] = &[$(Self::$name,)*];

            /// `ScriptErrorString` (`core:src/script/script_error.cpp:10-127`).
            pub fn text(self) -> &'static str {
                match self {
                    $(Self::$name => $text,)*
                }
            }
        }
    };
}

script_errors! {
    /// `SCRIPT_ERR_OK`. A failure holds it in one case, which is Core's: a taproot key path whose checker refuses the
    /// signature and sets no error. `VerifyScript` then returns false with the `SCRIPT_ERR_OK` that the evaluation of the
    /// scriptPubKey has set before ([`SignatureChecker::check_schnorr_signature`]).
    ///
    /// [`SignatureChecker::check_schnorr_signature`]: crate::SignatureChecker::check_schnorr_signature
    Ok => "No error",
    /// `SCRIPT_ERR_UNKNOWN_ERROR`: what Core starts with. Also the answer here where Core asserts.
    UnknownError => "unknown error",
    /// `SCRIPT_ERR_EVAL_FALSE`.
    EvalFalse => "Script evaluated without error but finished with a false/empty top stack element",
    /// `SCRIPT_ERR_OP_RETURN`.
    OpReturn => "OP_RETURN was encountered",
    /// `SCRIPT_ERR_SCRIPTNUM`.
    ScriptNum => "Script number overflowed or is non-minimally encoded",
    /// `SCRIPT_ERR_SCRIPT_SIZE`.
    ScriptSize => "Script is too big",
    /// `SCRIPT_ERR_PUSH_SIZE`.
    PushSize => "Push value size limit exceeded",
    /// `SCRIPT_ERR_OP_COUNT`.
    OpCount => "Operation limit exceeded",
    /// `SCRIPT_ERR_STACK_SIZE`.
    StackSize => "Stack size limit exceeded",
    /// `SCRIPT_ERR_SIG_COUNT`.
    SigCount => "Signature count negative or greater than pubkey count",
    /// `SCRIPT_ERR_PUBKEY_COUNT`.
    PubKeyCount => "Pubkey count negative or limit exceeded",
    /// `SCRIPT_ERR_VERIFY`.
    Verify => "Script failed an OP_VERIFY operation",
    /// `SCRIPT_ERR_EQUALVERIFY`.
    EqualVerify => "Script failed an OP_EQUALVERIFY operation",
    /// `SCRIPT_ERR_CHECKMULTISIGVERIFY`.
    CheckMultiSigVerify => "Script failed an OP_CHECKMULTISIGVERIFY operation",
    /// `SCRIPT_ERR_CHECKSIGVERIFY`.
    CheckSigVerify => "Script failed an OP_CHECKSIGVERIFY operation",
    /// `SCRIPT_ERR_NUMEQUALVERIFY`.
    NumEqualVerify => "Script failed an OP_NUMEQUALVERIFY operation",
    /// `SCRIPT_ERR_BAD_OPCODE`.
    BadOpcode => "Opcode missing or not understood",
    /// `SCRIPT_ERR_DISABLED_OPCODE`.
    DisabledOpcode => "Attempted to use a disabled opcode",
    /// `SCRIPT_ERR_INVALID_STACK_OPERATION`.
    InvalidStackOperation => "Operation not valid with the current stack size",
    /// `SCRIPT_ERR_INVALID_ALTSTACK_OPERATION`.
    InvalidAltstackOperation => "Operation not valid with the current altstack size",
    /// `SCRIPT_ERR_UNBALANCED_CONDITIONAL`.
    UnbalancedConditional => "Invalid OP_IF construction",
    /// `SCRIPT_ERR_NEGATIVE_LOCKTIME`.
    NegativeLockTime => "Negative locktime",
    /// `SCRIPT_ERR_UNSATISFIED_LOCKTIME`.
    UnsatisfiedLockTime => "Locktime requirement not satisfied",
    /// `SCRIPT_ERR_SIG_HASHTYPE`.
    SigHashType => "Signature hash type missing or not understood",
    /// `SCRIPT_ERR_SIG_DER`.
    SigDer => "Non-canonical DER signature",
    /// `SCRIPT_ERR_MINIMALDATA`.
    MinimalData => "Data push larger than necessary",
    /// `SCRIPT_ERR_SIG_PUSHONLY`.
    SigPushOnly => "Only push operators allowed in signatures",
    /// `SCRIPT_ERR_SIG_HIGH_S`.
    SigHighS => "Non-canonical signature: S value is unnecessarily high",
    /// `SCRIPT_ERR_SIG_NULLDUMMY`.
    SigNullDummy => "Dummy CHECKMULTISIG argument must be zero",
    /// `SCRIPT_ERR_PUBKEYTYPE`.
    PubKeyType => "Public key is neither compressed or uncompressed",
    /// `SCRIPT_ERR_CLEANSTACK`.
    CleanStack => "Stack size must be exactly one after execution",
    /// `SCRIPT_ERR_MINIMALIF`.
    MinimalIf => "OP_IF/NOTIF argument must be minimal",
    /// `SCRIPT_ERR_SIG_NULLFAIL`.
    SigNullFail => "Signature must be zero for failed CHECK(MULTI)SIG operation",
    /// `SCRIPT_ERR_DISCOURAGE_UPGRADABLE_NOPS`.
    DiscourageUpgradableNops => "NOPx reserved for soft-fork upgrades",
    /// `SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM`.
    DiscourageUpgradableWitnessProgram => "Witness version reserved for soft-fork upgrades",
    /// `SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION`.
    DiscourageUpgradableTaprootVersion => "Taproot version reserved for soft-fork upgrades",
    /// `SCRIPT_ERR_DISCOURAGE_OP_SUCCESS`.
    DiscourageOpSuccess => "OP_SUCCESSx reserved for soft-fork upgrades",
    /// `SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE`.
    DiscourageUpgradablePubKeyType => "Public key version reserved for soft-fork upgrades",
    /// `SCRIPT_ERR_WITNESS_PROGRAM_WRONG_LENGTH`.
    WitnessProgramWrongLength => "Witness program has incorrect length",
    /// `SCRIPT_ERR_WITNESS_PROGRAM_WITNESS_EMPTY`.
    WitnessProgramWitnessEmpty => "Witness program was passed an empty witness",
    /// `SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH`.
    WitnessProgramMismatch => "Witness program hash mismatch",
    /// `SCRIPT_ERR_WITNESS_MALLEATED`.
    WitnessMalleated => "Witness requires empty scriptSig",
    /// `SCRIPT_ERR_WITNESS_MALLEATED_P2SH`.
    WitnessMalleatedP2sh => "Witness requires only-redeemscript scriptSig",
    /// `SCRIPT_ERR_WITNESS_UNEXPECTED`.
    WitnessUnexpected => "Witness provided for non-witness script",
    /// `SCRIPT_ERR_WITNESS_PUBKEYTYPE`.
    WitnessPubKeyType => "Using non-compressed keys in segwit",
    /// `SCRIPT_ERR_SCHNORR_SIG_SIZE`.
    SchnorrSigSize => "Invalid Schnorr signature size",
    /// `SCRIPT_ERR_SCHNORR_SIG_HASHTYPE`.
    SchnorrSigHashType => "Invalid Schnorr signature hash type",
    /// `SCRIPT_ERR_SCHNORR_SIG`.
    SchnorrSig => "Invalid Schnorr signature",
    /// `SCRIPT_ERR_TAPROOT_WRONG_CONTROL_SIZE`.
    TaprootWrongControlSize => "Invalid Taproot control block size",
    /// `SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT`.
    TapscriptValidationWeight => "Too much signature validation relative to witness weight",
    /// `SCRIPT_ERR_TAPSCRIPT_CHECKMULTISIG`.
    TapscriptCheckMultiSig => "OP_CHECKMULTISIG(VERIFY) is not available in tapscript",
    /// `SCRIPT_ERR_TAPSCRIPT_MINIMALIF`.
    TapscriptMinimalIf => "OP_IF/NOTIF argument must be minimal in tapscript",
    /// `SCRIPT_ERR_TAPSCRIPT_EMPTY_PUBKEY`.
    TapscriptEmptyPubKey => "Empty public key in tapscript",
    /// `SCRIPT_ERR_OP_CODESEPARATOR`.
    OpCodeSeparator => "Using OP_CODESEPARATOR in non-witness script",
    /// `SCRIPT_ERR_SIG_FINDANDDELETE`.
    SigFindAndDelete => "Signature is found in scriptCode",
}

impl fmt::Display for ScriptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text())
    }
}

impl Error for ScriptError {}
