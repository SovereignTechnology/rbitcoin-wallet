//! `core:src/wallet/rpc/coins.cpp`.

use std::collections::BTreeSet;

use rbw_json::{VType, Value};
use rbw_keys::{OutPoint, Txid, script_for_destination};
use rbw_rpc_model::{RpcErrorCode, value_from_amount};
use rbw_rpc_util::{parse_hash_member, put};
use rbw_walletdb::flags::WalletFlags;

use super::util::{
    append_last_processed_block, avoid_reuse_flag, destination, flag, label_from_value, number,
    push, text, type_check_object,
};
use super::{Fail, Outcome, Request, error};
use crate::error::WalletError;
use crate::wallet::{State, Storage};

/// `GetReceived` (`core:src/wallet/rpc/coins.cpp:21-77`).
fn received(
    request: &Request<'_>,
    st: &Storage,
    state: &State,
    by_label: bool,
) -> Result<i64, Fail> {
    let refused = |text: &str| error(RpcErrorCode::WalletError, text);
    let addresses = if by_label {
        let addresses = state.list_addr_book_addresses(label_from_value(request.param(0))?);
        if addresses.is_empty() {
            return Err(refused("Label not found in wallet"));
        }
        addresses
    } else {
        vec![destination(
            st,
            request.param(0),
            "Invalid Bitcoin address",
        )?]
    };
    let scripts: BTreeSet<_> = addresses
        .iter()
        .map(script_for_destination)
        .filter(|script| st.is_mine(script))
        .collect();
    if scripts.is_empty() {
        return Err(refused("Address not found in wallet"));
    }
    let min_depth = number::<i32>(request.param(1), 1)?;
    let include_immature_coinbase = flag(request.param(2), false)?;
    let mut amount = 0i64;
    for tx in state.txs.values() {
        let depth = state.depth(tx);
        if depth < min_depth
            || (tx.is_coin_base() && depth < 1)
            || (state.is_immature_coin_base(tx) && !include_immature_coinbase)
        {
            continue;
        }
        for out in &tx.tx().outputs {
            if scripts.contains(&out.script_pub_key) {
                amount = amount
                    .checked_add(out.value)
                    .ok_or(WalletError::Internal("A sum of amounts is too large"))?;
            }
        }
    }
    Ok(amount)
}

/// `getreceivedbyaddress` (`core:src/wallet/rpc/coins.cpp:80-117`).
pub(super) fn get_received_by_address(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    wallet.block_until_synced_to_current_chain()?;
    let guard = wallet.lock();
    received(request, &guard.storage, &guard.state, false).map(value_from_amount)
}

/// `getreceivedbylabel` (`core:src/wallet/rpc/coins.cpp:122-159`).
pub(super) fn get_received_by_label(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    wallet.block_until_synced_to_current_chain()?;
    let guard = wallet.lock();
    received(request, &guard.storage, &guard.state, true).map(value_from_amount)
}

/// `getbalance` (`core:src/wallet/rpc/coins.cpp:164-211`).
pub(super) fn get_balance(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    wallet.block_until_synced_to_current_chain()?;
    let guard = wallet.lock();
    let (st, state) = (&guard.storage, &guard.state);
    let dummy = request.param(0);
    if !dummy.is_null() && text(dummy)? != "*" {
        return Err(error(
            RpcErrorCode::MethodDeprecated,
            "dummy first argument must be excluded or set to \"*\".",
        ));
    }
    let min_depth = number::<i32>(request.param(1), 0)?;
    let avoid_reuse = avoid_reuse_flag(st, request.param(3))?;
    let balance = state.balance(st, min_depth, avoid_reuse, false);
    Ok(value_from_amount(balance.trusted))
}

/// `lockunspent` (`core:src/wallet/rpc/coins.cpp:215-344`).
pub(super) fn lock_unspent(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    wallet.block_until_synced_to_current_chain()?;
    let mut guard = wallet.lock();
    let (st, state) = guard.split();
    let refused = |text: &str| error(RpcErrorCode::WalletError, text);
    let invalid = |text: &str| error(RpcErrorCode::InvalidParameter, text);
    let unlock = request.param(0).get_bool()?;
    let persistent = flag(request.param(2), false)?;
    if request.param(1).is_null() {
        if unlock && !state.unlock_all_coins(st)? {
            return Err(refused("Unlocking coins failed"));
        }
        return Ok(Value::bool(true));
    }
    let mut outputs = Vec::new();
    for given in request.param(1).get_array()?.get_values()? {
        let given = given.get_obj()?;
        type_check_object(
            given,
            &[("txid", Some(VType::Str)), ("vout", Some(VType::Num))],
            false,
            false,
        )?;
        let txid = Txid(parse_hash_member(given, "txid")?);
        let index = u32::try_from(given.find_value("vout").get_int::<i32>()?)
            .map_err(|_| invalid("Invalid parameter, vout cannot be negative"))?;
        let output = OutPoint { txid, index };
        let tx = state
            .wallet_tx(&txid)
            .ok_or_else(|| invalid("Invalid parameter, unknown transaction"))?;
        if usize::try_from(index).map_or(true, |index| index >= tx.tx().outputs.len()) {
            return Err(invalid("Invalid parameter, vout index out of bounds"));
        }
        if state.is_spent(&output) {
            return Err(invalid("Invalid parameter, expected unspent output"));
        }
        let locked = state.is_locked_coin(&output);
        if unlock && !locked {
            return Err(invalid("Invalid parameter, expected locked output"));
        }
        if !unlock && locked && !persistent {
            return Err(invalid("Invalid parameter, output already locked"));
        }
        outputs.push(output);
    }
    for output in outputs {
        if unlock {
            if !state.unlock_coin(st, &output)? {
                return Err(refused("Unlocking coin failed"));
            }
        } else if !state.lock_coin(st, output, persistent)? {
            return Err(refused("Locking coin failed"));
        }
    }
    Ok(Value::bool(true))
}

/// `listlockunspent` (`core:src/wallet/rpc/coins.cpp:348-398`).
pub(super) fn list_lock_unspent(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let guard = wallet.lock();
    let mut result = Value::array();
    for output in guard.state.list_locked_coins() {
        let mut entry = Value::object();
        put(&mut entry, "txid", Value::str(output.txid.to_string()));
        put(&mut entry, "vout", Value::uint(output.index.into()));
        push(&mut result, entry);
    }
    Ok(result)
}

/// `getbalances` (`core:src/wallet/rpc/coins.cpp:402-453`).
pub(super) fn get_balances(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    wallet.block_until_synced_to_current_chain()?;
    let guard = wallet.lock();
    let (st, state) = (&guard.storage, &guard.state);
    let balance = state.balance(st, 0, true, true);
    let mut mine = Value::object();
    let mut add = |name, amount| put(&mut mine, name, value_from_amount(amount));
    add("trusted", balance.trusted);
    add("untrusted_pending", balance.untrusted_pending);
    add("immature", balance.immature);
    add("nonmempool", balance.nonmempool);
    if st.is_flag_set(WalletFlags::AVOID_REUSE) {
        add("used", balance.used);
    }
    let mut result = Value::object();
    put(&mut result, "mine", mine);
    append_last_processed_block(&mut result, state);
    Ok(result)
}
