//! The script interpreter: a port of Bitcoin Core v32.1's `EvalScript` and `VerifyScript`.
//!
//! The wallet runs it where Core's does, on what it has signed and on what others have: `ProduceSignature`,
//! `DataFromTransaction` and `SignTransaction` (`core:src/script/sign.cpp:815`, `:864`, `:1075`), `PSBTInputSignedAndVerified`
//! (`core:src/psbt.cpp:580`) and the fee bumper's estimate (`core:src/wallet/feebumper.cpp:228`). It decides nothing about
//! blocks: that is the node's business, which has its own.
//!
//! | Item | Core |
//! |---|---|
//! | [`verify_script`], [`eval_script`] | `VerifyScript`, `EvalScript` (`core:src/script/interpreter.cpp`) |
//! | [`VerifyFlags`] | `script_verify_flags`, the sets of `core:src/policy/policy.h` |
//! | [`ScriptError`] | `ScriptError`, `ScriptErrorString` (`core:src/script/script_error.cpp`) |
//! | [`SignatureChecker`] and its implementations | `BaseSignatureChecker` and the classes derived from it |
//! | [`check_signature_encoding`], [`check_pub_key_encoding`], [`cast_to_bool`] | the functions of those names |
//! | [`transaction_sig_op_cost`], [`sig_op_count`], [`spent_sig_op_count`], [`count_witness_sig_ops`] | `GetTransactionSigOpCost`, `GetSigOpCount`, `CountWitnessSigOps` |
//!
//! What a script is made of is in `rbw-keys`: scripts and opcodes, `FindAndDelete` and the signature hashes, the checks
//! of signatures, and the hashes of taproot's script tree.
//!
//! Not here: the signature cache (`core:src/script/sigcache.cpp`) and `SigHashCache`, which save time and change no
//! result; `CheckTransaction`.
//!
//! Source locations are written `core:src/script/interpreter.cpp:417`: a path and line in the v32.1 tree.
//!
//! # No panic, and no more work than Core's limits allow
//!
//! No function panics, whatever its input. Where Core asserts, the function refuses: an error, [`ScriptError::UnknownError`]
//! where there is no better one, or false. The limits are Core's: 10,000 bytes and 201 opcodes for a script that is not
//! a tapscript, 1,000 elements on both stacks, 520 bytes for an element that a script pushes, and in a tapscript the
//! weight of the witness for signatures. The size of a tapscript, and of what a caller puts on the stack of
//! [`eval_script`], is the caller's to limit.
//!
//! # Secrets
//!
//! As in `rbw-keys`, `Debug` of a type that holds a script, a hash or a transaction is redacted, no type has a `Display`
//! but [`ScriptError`], and an error holds no part of its input. A stack is a plain vector of vectors, whose `Debug` is
//! not ours: it is not to be printed. Nothing here is a private key, and nothing is wiped.

mod checker;
mod conditions;
mod error;
mod eval;
mod flags;
mod number;
mod pub_keys;
mod sigops;
mod verify;

pub use checker::{
    Annex, BaseSignatureChecker, DeferringSignatureChecker, ExecutionData, LOCKTIME_THRESHOLD,
    SEQUENCE_LOCKTIME_DISABLE_FLAG, SEQUENCE_LOCKTIME_MASK, SEQUENCE_LOCKTIME_TYPE_FLAG,
    SigVersion, SignatureChecker, TransactionSignatureChecker,
};
pub use error::ScriptError;
pub use eval::{
    MAX_OPS_PER_SCRIPT, MAX_STACK_SIZE, VALIDATION_WEIGHT_PER_SIGOP_PASSED, cast_to_bool,
    check_pub_key_encoding, check_signature_encoding, eval_script,
};
pub use flags::VerifyFlags;
pub use sigops::{
    WITNESS_SCALE_FACTOR, count_witness_sig_ops, sig_op_count, spent_sig_op_count,
    transaction_sig_op_cost,
};
pub use verify::{VALIDATION_WEIGHT_OFFSET, verify_script};
