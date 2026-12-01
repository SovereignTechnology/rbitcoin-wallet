//! The RPCs of `core:src/wallet/rpc/spend.cpp` that sign and create nothing.

use rbw_json::Value;
use rbw_keys::transaction::{decode_hex_tx, encode_hex_tx};
use rbw_keys::{OutPoint, Transaction};
use rbw_psbt::{SerializeError, decode_base64_psbt};
use rbw_rpc_model::RpcErrorCode;
use rbw_rpc_util::{parse_prevouts, parse_sighash_string, put, sign_transaction_result_to_json};
use rbw_sign::{Coins, finalize_and_extract_psbt};
use rbw_spkm::PsbtFillOptions;

use super::util::{ensure_unlocked, flag, psbt_error, text};
use super::{Fail, Outcome, Request, error};
use crate::error::WalletError;
use crate::wallet::Storage;

/// `findCoins` for the inputs of a transaction. What is not known or is spent is not in the map, as Core's null coins are spent ones.
pub(super) fn find_coins(st: &Storage, transaction: &Transaction) -> Result<Coins, Fail> {
    let wanted: Vec<OutPoint> = transaction
        .inputs
        .iter()
        .map(|input| input.prevout)
        .collect();
    let found = st.chain.find_coins(&wanted)?;
    Ok(wanted
        .into_iter()
        .zip(found)
        .filter_map(|(prevout, coin)| Some((prevout, coin?.out)))
        .collect())
}

/// `signrawtransactionwithwallet` (`core:src/wallet/rpc/spend.cpp:843-939`).
pub(super) fn sign_raw_transaction_with_wallet(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let mut transaction = decode_hex_tx(text(request.param(0))?, false, true).ok_or_else(|| {
        error(
            RpcErrorCode::DeserializationError,
            "TX decode failed. Make sure the tx has at least one input.",
        )
    })?;

    let guard = wallet.lock();
    let (st, state) = (&guard.storage, &guard.state);
    ensure_unlocked(st)?;
    let mut coins = find_coins(st, &transaction)?;
    parse_prevouts(request.param(1), None, &mut coins)?;
    // `SIGHASH_DEFAULT` is 0.
    let sighash_type = parse_sighash_string(request.param(2))?.unwrap_or_default();
    let mut errors = std::collections::BTreeMap::new();
    let complete = state.sign_transaction(st, &mut transaction, &coins, sighash_type, &mut errors);
    Ok(sign_transaction_result_to_json(
        &transaction,
        complete,
        &coins,
        &errors,
    )?)
}

/// `walletprocesspsbt` (`core:src/wallet/rpc/spend.cpp:1590-1672`).
pub(super) fn wallet_process_psbt(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    wallet.block_until_synced_to_current_chain()?;
    let mut psbt = decode_base64_psbt(text(request.param(0))?).map_err(|failure| {
        error(
            RpcErrorCode::DeserializationError,
            format!("TX decode failed {failure}"),
        )
    })?;
    let sighash_type = parse_sighash_string(request.param(2))?;
    let options = PsbtFillOptions {
        sign: flag(request.param(1), true)?,
        sighash_type,
        bip32_derivs: flag(request.param(3), true)?,
        finalize: flag(request.param(4), true)?,
    };

    let guard = wallet.lock();
    let (st, state) = (&guard.storage, &guard.state);
    if options.sign {
        ensure_unlocked(st)?;
    }
    let filled = state
        .fill_psbt(st, &mut psbt, &options)
        .map_err(psbt_error)?;

    let base64 = psbt.to_base64().map_err(|failure| match failure {
        // What `std::ios_base::failure` says.
        SerializeError::InvalidPubKey => {
            WalletError::Exception(format!("{failure}: iostream error"))
        }
        SerializeError::NoUnsignedTx => WalletError::Exception(failure.to_string()),
    })?;
    let mut result = Value::object();
    put(&mut result, "psbt", Value::str(base64));
    put(&mut result, "complete", Value::bool(filled.complete));
    if filled.complete {
        let transaction = finalize_and_extract_psbt(&mut psbt).ok_or(WalletError::Internal(
            "A PSBT that is complete has no transaction",
        ))?;
        put(&mut result, "hex", Value::str(encode_hex_tx(&transaction)));
    }
    Ok(result)
}
