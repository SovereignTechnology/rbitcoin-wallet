//! Signing the inputs of a transaction: `SignTransaction` (`core:src/script/sign.cpp:1025-1091`) and its helpers.

use std::collections::BTreeMap;
use std::fmt;

use rbw_descriptor::{ScriptId, SigningProvider};
use rbw_keys::amount::MAX_MONEY;
use rbw_keys::sighash::{PrecomputedTransactionData, SIGHASH_ANYONECANPAY, SIGHASH_SINGLE};
use rbw_keys::signature_data::SignatureData;
use rbw_keys::solver::{TxoutType, solve};
use rbw_keys::{OutPoint, Script, Transaction, TxIn, TxOut};
use rbw_script::{ScriptError, TransactionSignatureChecker, VerifyFlags, verify_script};

use crate::creator::{SignOptions, TransactionSignatureCreator};
use crate::extract::data_from_transaction;
use crate::produce::produce_signature;

/// Outputs by where they are, as Core's map of `Coin`s. One that is spent or not known is not there, or is the null output.
pub type Coins = BTreeMap<OutPoint, TxOut>;

/// Why an input is not signed. `Display` is the text of `SignTransaction` (`core:src/script/sign.cpp:1054`, `:1070`,
/// `:1076-1084`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputError {
    /// The output that it spends is not known, or is spent.
    NotFound,
    /// The amount of that output is not known, and a witness needs it.
    MissingAmount,
    /// The script fails, with this error.
    Script(ScriptError),
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotFound => "Input not found or already spent",
            Self::MissingAmount => "Missing amount",
            Self::Script(ScriptError::InvalidStackOperation) => {
                "Unable to sign input, invalid stack size (possibly missing key)"
            }
            Self::Script(ScriptError::SigNullFail) => {
                "CHECK(MULTI)SIG failing with non-zero signature (possibly need more signatures)"
            }
            Self::Script(error) => error.text(),
        })
    }
}

impl std::error::Error for InputError {}

/// `UpdateInput` (`core:src/script/sign.cpp:918-922`): puts the script and the witness into an input.
pub fn update_input(input: &mut TxIn, data: &SignatureData) {
    input.script_sig = data.script_sig.clone();
    input.witness = data.script_witness.clone();
}

/// `IsSegWitOutput` (`core:src/script/sign.cpp:1006-1023`): whether a script is a witness program, or P2SH of one that the
/// provider knows.
pub fn is_segwit_output(provider: &dyn SigningProvider, script: &Script) -> bool {
    if script.witness_program().is_some() {
        return true;
    }
    let (kind, solutions) = solve(script);
    let hash = solutions
        .first()
        .and_then(|hash| hash.as_slice().try_into().ok());
    match hash {
        Some(hash) if kind == TxoutType::ScriptHash => provider
            .get_cscript(&ScriptId(hash))
            .is_some_and(|script| script.witness_program().is_some()),
        _ => false,
    }
}

/// `SignSignature` (`core:src/test/util/transaction_utils.cpp:94-112`), which in v32.1 is a helper of Core's tests: signs an
/// input, and puts what came of it into the transaction, complete or not. Not for taproot. False, where Core asserts,
/// when there is no such input.
pub fn sign_signature(
    provider: &dyn SigningProvider,
    script_pub_key: &Script,
    transaction: &mut Transaction,
    input_index: usize,
    amount: i64,
    options: SignOptions<'_>,
    data: &mut SignatureData,
) -> bool {
    let creator = TransactionSignatureCreator::new(transaction, input_index, amount, None, options);
    let signed = produce_signature(provider, &creator, script_pub_key, data);
    let Some(input) = transaction.inputs.get_mut(input_index) else {
        return false;
    };
    update_input(input, data);
    signed
}

/// The outputs that all inputs spend, if all are known.
fn spent_outputs(transaction: &Transaction, coins: &Coins) -> Option<Vec<TxOut>> {
    transaction
        .inputs
        .iter()
        .map(|input| coin(coins, input).cloned())
        .collect()
}

/// The output that an input spends. A null output is a spent one (`core:src/coins.h`, `Coin::IsSpent`).
fn coin<'a>(coins: &'a Coins, input: &TxIn) -> Option<&'a TxOut> {
    coins.get(&input.prevout).filter(|coin| !coin.is_null())
}

/// `SignTransaction` (`core:src/script/sign.cpp:1025-1091`): signs each input that the provider can sign, starting from
/// what is in it, and puts the result into the transaction. Whether no input has an error.
///
/// `errors` is by the index of the input. An input that is fine is taken out of it, so that several providers can be
/// asked one after the other.
pub fn sign_transaction(
    transaction: &mut Transaction,
    provider: &dyn SigningProvider,
    coins: &Coins,
    options: SignOptions<'_>,
    errors: &mut BTreeMap<usize, InputError>,
) -> bool {
    let single =
        options.sighash_type & !i32::from(SIGHASH_ANYONECANPAY) == i32::from(SIGHASH_SINGLE);
    let spent = spent_outputs(transaction, coins).unwrap_or_default();
    // Scripts and witnesses are in none of these hashes. As many outputs as inputs, or none, are given.
    let data = PrecomputedTransactionData::new(transaction, spent, true);

    for index in 0..transaction.inputs.len() {
        let Some(input) = transaction.inputs.get(index) else {
            break;
        };
        let Some(coin) = coin(coins, input) else {
            errors.insert(index, InputError::NotFound);
            continue;
        };
        let Some(mut signatures) = data_from_transaction(transaction, index, coin) else {
            break;
        };
        // Not `SIGHASH_SINGLE` without an output of the same index.
        if !single || index < transaction.outputs.len() {
            let creator = TransactionSignatureCreator::new(
                transaction,
                index,
                coin.value,
                data.as_ref(),
                options,
            );
            let _ = produce_signature(provider, &creator, &coin.script_pub_key, &mut signatures);
        }
        if let Some(input) = transaction.inputs.get_mut(index) {
            update_input(input, &signatures);
        }

        // The witness hash has the amount in it.
        if coin.value == MAX_MONEY && !signatures.script_witness.is_empty() {
            errors.insert(index, InputError::MissingAmount);
            continue;
        }
        let verified = if signatures.complete {
            Ok(())
        } else {
            // Core checks with a copy of the transaction that is not signed. The checker does not look at the scripts
            // and witnesses of the inputs.
            verify_script(
                &signatures.script_sig,
                &coin.script_pub_key,
                &signatures.script_witness,
                VerifyFlags::STANDARD,
                &TransactionSignatureChecker::new(transaction, index, coin.value, data.as_ref()),
            )
        };
        match verified {
            Ok(()) => errors.remove(&index),
            Err(error) => errors.insert(index, InputError::Script(error)),
        };
    }
    errors.is_empty()
}
