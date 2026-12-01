//! `core:src/wallet/rpc/coins.cpp`.

use std::collections::BTreeSet;

use rbw_coreutil::hex_str;
use rbw_descriptor::{FlatSigningProvider, ScriptId, SigningProvider, infer_descriptor};
use rbw_json::{VType, Value};
use rbw_keys::hash::ripemd160;
use rbw_keys::{
    Destination, OutPoint, Script, Txid, extract_destination, key_io, script_for_destination,
};
use rbw_rpc_model::{RpcErrorCode, amount_from_value, value_from_amount};
use rbw_rpc_util::{parse_hash_member, put};
use rbw_walletdb::flags::WalletFlags;

use super::util::{
    append_last_processed_block, avoid_reuse_flag, destination, flag, label_from_value, number,
    push, push_parent_descriptors, text, type_check_object,
};
use super::{Fail, Outcome, Request, error};
use crate::coincontrol::CoinControl;
use crate::error::WalletError;
use crate::spend::{CoinFilterParams, available_coins};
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

/// The scripts behind a script hash (`core:src/wallet/rpc/coins.cpp:631-660`).
fn put_scripts(provider: &FlatSigningProvider, address: &Destination, entry: &mut Value) {
    let script_of = |id: [u8; 20]| provider.get_cscript(&ScriptId(id));
    let put_script = |entry: &mut Value, name: &str, script: &Script| {
        put(entry, name, Value::str(hex_str(script.as_bytes())));
    };
    match address {
        Destination::ScriptHash(hash) => {
            let Some(redeem) = script_of(*hash) else {
                return;
            };
            put_script(entry, "redeemScript", &redeem);
            if let (true, Destination::WitnessV0ScriptHash(hash)) = extract_destination(&redeem)
                && let Some(witness) = script_of(ripemd160(&hash))
            {
                put_script(entry, "witnessScript", &witness);
            }
        }
        Destination::WitnessV0ScriptHash(hash) => {
            if let Some(witness) = script_of(ripemd160(hash)) {
                put_script(entry, "witnessScript", &witness);
            }
        }
        _ => {}
    }
}

/// `listunspent` (`core:src/wallet/rpc/coins.cpp:457-694`).
pub(super) fn list_unspent(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let min_depth = number::<i32>(request.param(0), 1)?;
    let max_depth = number::<i32>(request.param(1), 9_999_999)?;
    let mut destinations = BTreeSet::new();
    if !request.param(2).is_null() {
        for input in request.param(2).get_array()?.values() {
            let name = input.get_str_bytes()?;
            let Ok(destination) = key_io::decode_destination(name, wallet.params) else {
                let text = [b"Invalid Bitcoin address: ", name].concat();
                return Err(error(RpcErrorCode::InvalidAddressOrKey, text));
            };
            if !destinations.insert(destination) {
                let text = [b"Invalid parameter, duplicated address: ", name].concat();
                return Err(error(RpcErrorCode::InvalidParameter, text));
            }
        }
    }
    let include_unsafe = flag(request.param(3), true)?;
    let mut filter = CoinFilterParams {
        min_amount: 0,
        check_version_trucness: false,
        ..CoinFilterParams::default()
    };
    if !request.param(4).is_null() {
        let options = request.param(4).get_obj()?;
        type_check_object(
            options,
            &[
                ("minimumAmount", None),
                ("maximumAmount", None),
                ("minimumSumAmount", None),
                ("maximumCount", Some(VType::Num)),
                ("include_immature_coinbase", Some(VType::Bool)),
            ],
            true,
            true,
        )?;
        let amount = |name: &str, amount: &mut i64| -> Result<(), Fail> {
            if options.exists(name) {
                *amount = amount_from_value(options.find_value(name))?;
            }
            Ok(())
        };
        amount("minimumAmount", &mut filter.min_amount)?;
        amount("maximumAmount", &mut filter.max_amount)?;
        amount("minimumSumAmount", &mut filter.min_sum_amount)?;
        if options.exists("maximumCount") {
            let most = options.find_value("maximumCount").get_int::<i64>()?;
            // Core's conversion to an unsigned number.
            filter.max_count = most.cast_unsigned();
        }
        if options.exists("include_immature_coinbase") {
            let value = options.find_value("include_immature_coinbase");
            filter.include_immature_coinbase = value.get_bool()?;
        }
    }
    wallet.block_until_synced_to_current_chain()?;

    let guard = wallet.lock();
    let (st, state) = (&guard.storage, &guard.state);
    let mut coin_control = CoinControl::new(&st.args);
    coin_control.avoid_address_reuse = false;
    coin_control.min_depth = min_depth;
    coin_control.max_depth = max_depth;
    coin_control.include_unsafe_inputs = include_unsafe;
    let coins = available_coins(st, state, Some(&coin_control), None, &filter)?.all();

    let avoid_reuse = st.is_flag_set(WalletFlags::AVOID_REUSE);
    let mut results = Value::array();
    for coin in &coins {
        let coin = coin.utxo();
        let script = &coin.txout.script_pub_key;
        let (valid, address) = extract_destination(script);
        let reused = avoid_reuse && state.is_spent_key(script);
        if !destinations.is_empty() && (!valid || !destinations.contains(&address)) {
            continue;
        }
        let mut entry = Value::object();
        let txid = coin.outpoint.txid;
        put(&mut entry, "txid", Value::str(txid.to_string()));
        put(&mut entry, "vout", Value::uint(coin.outpoint.index.into()));
        let provider = state.solving_provider(st, script);
        if valid {
            put(&mut entry, "address", Value::str(st.encode(&address)));
            if let Some(known) = state.find_address_book_entry(&address, false) {
                put(&mut entry, "label", Value::str(known.label()));
            }
            if let Some(provider) = &provider {
                put_scripts(provider, &address, &mut entry);
            }
        }
        let hex = Value::str(hex_str(script.as_bytes()));
        put(&mut entry, "scriptPubKey", hex);
        put(&mut entry, "amount", value_from_amount(coin.txout.value));
        put(&mut entry, "confirmations", Value::int(coin.depth.into()));
        if coin.depth == 0 {
            let ancestry = st.chain.transaction_ancestry(&txid)?;
            if ancestry.ancestors != 0 {
                put(&mut entry, "ancestorcount", Value::uint(ancestry.ancestors));
                put(
                    &mut entry,
                    "ancestorsize",
                    Value::uint(ancestry.ancestor_size),
                );
                put(
                    &mut entry,
                    "ancestorfees",
                    Value::int(ancestry.ancestor_fees),
                );
            }
        }
        put(&mut entry, "spendable", Value::bool(true));
        put(&mut entry, "solvable", Value::bool(coin.solvable));
        if coin.solvable
            && let Some(provider) = &provider
        {
            let inferred = infer_descriptor(script, provider, st.params);
            let text = inferred.to_string();
            put(&mut entry, "desc", Value::str(text.expose()));
        }
        push_parent_descriptors(st, state, script, &mut entry)?;
        if avoid_reuse {
            put(&mut entry, "reused", Value::bool(reused));
        }
        put(&mut entry, "safe", Value::bool(coin.safe));
        push(&mut results, entry);
    }
    Ok(results)
}
