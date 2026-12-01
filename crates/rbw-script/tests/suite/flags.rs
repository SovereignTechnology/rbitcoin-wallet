//! The flags, their names and sets, and the texts of the errors.

use rbw_script::{ScriptError, VerifyFlags};

/// `script_verify_flag_name` in Core's order (`core:src/script/interpreter.h:50-152`): the position is the bit.
const ORDER: [&str; 21] = [
    "P2SH",
    "STRICTENC",
    "DERSIG",
    "LOW_S",
    "NULLDUMMY",
    "SIGPUSHONLY",
    "MINIMALDATA",
    "DISCOURAGE_UPGRADABLE_NOPS",
    "CLEANSTACK",
    "CHECKLOCKTIMEVERIFY",
    "CHECKSEQUENCEVERIFY",
    "WITNESS",
    "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM",
    "MINIMALIF",
    "NULLFAIL",
    "WITNESS_PUBKEYTYPE",
    "CONST_SCRIPTCODE",
    "TAPROOT",
    "DISCOURAGE_UPGRADABLE_TAPROOT_VERSION",
    "DISCOURAGE_OP_SUCCESS",
    "DISCOURAGE_UPGRADABLE_PUBKEYTYPE",
];

#[test]
fn bits_and_names() {
    assert_eq!(usize::try_from(VerifyFlags::BITS).unwrap(), ORDER.len());
    assert_eq!(VerifyFlags::all().len(), ORDER.len());
    for (bit, name) in ORDER.iter().enumerate() {
        let flag = VerifyFlags::from_bits(1 << bit);
        assert_eq!(VerifyFlags::all()[bit], (*name, flag));
        assert_eq!(VerifyFlags::from_name(name), Some(flag));
        assert_eq!(flag.names(), [*name]);
        assert_eq!(flag.bits(), 1 << bit);
    }
    for unknown in ["", "NONE", "P2sh", "SCRIPT_VERIFY_P2SH", "END_MARKER"] {
        assert_eq!(VerifyFlags::from_name(unknown), None);
    }
}

#[test]
fn sets() {
    let (a, b) = (VerifyFlags::P2SH, VerifyFlags::TAPROOT);
    assert_eq!((a | b).bits(), 1 | 1 << 17);
    assert_eq!((a | b) & b, b);
    assert!((a | b).any(a) && a.any(a | b) && !a.any(b) && !VerifyFlags::NONE.any(a | b));
    assert_eq!((!VerifyFlags::NONE).bits(), u64::MAX);
    assert_eq!((!a).bits(), u64::MAX - 1);
    assert_eq!(VerifyFlags::default(), VerifyFlags::NONE);
    assert_eq!(format!("{:?}", b | a), "VerifyFlags(P2SH,TAPROOT)");
}

/// `core:src/policy/policy.h:104-134`.
#[test]
fn policy() {
    let mandatory = [
        "P2SH",
        "DERSIG",
        "NULLDUMMY",
        "CHECKLOCKTIMEVERIFY",
        "CHECKSEQUENCEVERIFY",
        "WITNESS",
        "TAPROOT",
    ];
    // Of all flags, one is not a standard one.
    for (name, flag) in VerifyFlags::all() {
        let is_mandatory = mandatory.contains(name);
        let is_standard = *name != "SIGPUSHONLY";
        assert_eq!(VerifyFlags::MANDATORY.any(*flag), is_mandatory, "{name}");
        assert_eq!(VerifyFlags::STANDARD.any(*flag), is_standard, "{name}");
        assert_eq!(
            VerifyFlags::STANDARD_NOT_MANDATORY.any(*flag),
            is_standard && !is_mandatory,
            "{name}"
        );
    }
    assert!(VerifyFlags::STANDARD.bits() < 1 << VerifyFlags::BITS);
}

/// `core:src/test/script_tests.cpp:1724-1733`.
#[test]
fn formatscriptflags() {
    let (p2sh, taproot) = (VerifyFlags::P2SH, VerifyFlags::TAPROOT);
    for (flags, text) in [
        (p2sh, "P2SH"),
        (p2sh | taproot, "P2SH,TAPROOT"),
        (p2sh | VerifyFlags::from_bits(1 << 31), "P2SH,0x80000000"),
        (
            taproot | VerifyFlags::from_bits(1 << 27),
            "TAPROOT,0x08000000",
        ),
        (
            taproot | VerifyFlags::from_bits(1 << 28 | 1 << 58),
            "TAPROOT,0x400000010000000",
        ),
        (VerifyFlags::from_bits(1 << 26), "0x04000000"),
        (VerifyFlags::NONE, ""),
        // Sorted by name, and not by bit.
        (
            VerifyFlags::WITNESS | VerifyFlags::LOW_S | VerifyFlags::CLEANSTACK,
            "CLEANSTACK,LOW_S,WITNESS",
        ),
    ] {
        assert_eq!(flags.names().join(","), text);
    }
}

/// `ScriptErrorString` (`core:src/script/script_error.cpp:10-127`), in the order of the enum.
const TEXTS: &[(ScriptError, &str)] = &[
    (ScriptError::Ok, "No error"),
    (ScriptError::UnknownError, "unknown error"),
    (
        ScriptError::EvalFalse,
        "Script evaluated without error but finished with a false/empty top stack element",
    ),
    (ScriptError::OpReturn, "OP_RETURN was encountered"),
    (
        ScriptError::ScriptNum,
        "Script number overflowed or is non-minimally encoded",
    ),
    (ScriptError::ScriptSize, "Script is too big"),
    (ScriptError::PushSize, "Push value size limit exceeded"),
    (ScriptError::OpCount, "Operation limit exceeded"),
    (ScriptError::StackSize, "Stack size limit exceeded"),
    (
        ScriptError::SigCount,
        "Signature count negative or greater than pubkey count",
    ),
    (
        ScriptError::PubKeyCount,
        "Pubkey count negative or limit exceeded",
    ),
    (ScriptError::Verify, "Script failed an OP_VERIFY operation"),
    (
        ScriptError::EqualVerify,
        "Script failed an OP_EQUALVERIFY operation",
    ),
    (
        ScriptError::CheckMultiSigVerify,
        "Script failed an OP_CHECKMULTISIGVERIFY operation",
    ),
    (
        ScriptError::CheckSigVerify,
        "Script failed an OP_CHECKSIGVERIFY operation",
    ),
    (
        ScriptError::NumEqualVerify,
        "Script failed an OP_NUMEQUALVERIFY operation",
    ),
    (ScriptError::BadOpcode, "Opcode missing or not understood"),
    (
        ScriptError::DisabledOpcode,
        "Attempted to use a disabled opcode",
    ),
    (
        ScriptError::InvalidStackOperation,
        "Operation not valid with the current stack size",
    ),
    (
        ScriptError::InvalidAltstackOperation,
        "Operation not valid with the current altstack size",
    ),
    (
        ScriptError::UnbalancedConditional,
        "Invalid OP_IF construction",
    ),
    (ScriptError::NegativeLockTime, "Negative locktime"),
    (
        ScriptError::UnsatisfiedLockTime,
        "Locktime requirement not satisfied",
    ),
    (
        ScriptError::SigHashType,
        "Signature hash type missing or not understood",
    ),
    (ScriptError::SigDer, "Non-canonical DER signature"),
    (ScriptError::MinimalData, "Data push larger than necessary"),
    (
        ScriptError::SigPushOnly,
        "Only push operators allowed in signatures",
    ),
    (
        ScriptError::SigHighS,
        "Non-canonical signature: S value is unnecessarily high",
    ),
    (
        ScriptError::SigNullDummy,
        "Dummy CHECKMULTISIG argument must be zero",
    ),
    (
        ScriptError::PubKeyType,
        "Public key is neither compressed or uncompressed",
    ),
    (
        ScriptError::CleanStack,
        "Stack size must be exactly one after execution",
    ),
    (
        ScriptError::MinimalIf,
        "OP_IF/NOTIF argument must be minimal",
    ),
    (
        ScriptError::SigNullFail,
        "Signature must be zero for failed CHECK(MULTI)SIG operation",
    ),
    (
        ScriptError::DiscourageUpgradableNops,
        "NOPx reserved for soft-fork upgrades",
    ),
    (
        ScriptError::DiscourageUpgradableWitnessProgram,
        "Witness version reserved for soft-fork upgrades",
    ),
    (
        ScriptError::DiscourageUpgradableTaprootVersion,
        "Taproot version reserved for soft-fork upgrades",
    ),
    (
        ScriptError::DiscourageOpSuccess,
        "OP_SUCCESSx reserved for soft-fork upgrades",
    ),
    (
        ScriptError::DiscourageUpgradablePubKeyType,
        "Public key version reserved for soft-fork upgrades",
    ),
    (
        ScriptError::WitnessProgramWrongLength,
        "Witness program has incorrect length",
    ),
    (
        ScriptError::WitnessProgramWitnessEmpty,
        "Witness program was passed an empty witness",
    ),
    (
        ScriptError::WitnessProgramMismatch,
        "Witness program hash mismatch",
    ),
    (
        ScriptError::WitnessMalleated,
        "Witness requires empty scriptSig",
    ),
    (
        ScriptError::WitnessMalleatedP2sh,
        "Witness requires only-redeemscript scriptSig",
    ),
    (
        ScriptError::WitnessUnexpected,
        "Witness provided for non-witness script",
    ),
    (
        ScriptError::WitnessPubKeyType,
        "Using non-compressed keys in segwit",
    ),
    (
        ScriptError::SchnorrSigSize,
        "Invalid Schnorr signature size",
    ),
    (
        ScriptError::SchnorrSigHashType,
        "Invalid Schnorr signature hash type",
    ),
    (ScriptError::SchnorrSig, "Invalid Schnorr signature"),
    (
        ScriptError::TaprootWrongControlSize,
        "Invalid Taproot control block size",
    ),
    (
        ScriptError::TapscriptValidationWeight,
        "Too much signature validation relative to witness weight",
    ),
    (
        ScriptError::TapscriptCheckMultiSig,
        "OP_CHECKMULTISIG(VERIFY) is not available in tapscript",
    ),
    (
        ScriptError::TapscriptMinimalIf,
        "OP_IF/NOTIF argument must be minimal in tapscript",
    ),
    (
        ScriptError::TapscriptEmptyPubKey,
        "Empty public key in tapscript",
    ),
    (
        ScriptError::OpCodeSeparator,
        "Using OP_CODESEPARATOR in non-witness script",
    ),
    (
        ScriptError::SigFindAndDelete,
        "Signature is found in scriptCode",
    ),
];

#[test]
fn error_texts() {
    let errors: Vec<ScriptError> = TEXTS.iter().map(|(error, _)| *error).collect();
    assert_eq!(errors, ScriptError::ALL);
    assert_eq!(errors.len(), 55);
    assert!(errors.is_sorted());
    for (error, text) in TEXTS {
        assert_eq!(error.text(), *text);
        assert_eq!(error.to_string(), *text);
    }
}
