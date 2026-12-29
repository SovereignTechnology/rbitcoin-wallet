//! `core:src/wallet/rpc/spend.cpp`.
//!
//! Core takes the wallet's lock for each part of `send`, `sendall` and `walletcreatefundedpsbt`. Here one call has it from the coins to the
//! result, so nothing comes between the selection and the commitment.

use std::collections::BTreeSet;

use rbw_coinselect::{FeeRate, order};
use rbw_coreutil::is_hex;
use rbw_descriptor::{FlatSigningProvider, OutputType, ScriptId, parse};
use rbw_json::{VType, Value};
use rbw_keys::transaction::{MAX_SEQUENCE_NONFINAL, decode_hex_tx, encode_hex_tx};
use rbw_keys::{
    AddressParams, Destination, OutPoint, Script, Transaction, TxIn, TxOut, Txid,
    extract_destination, key_io, script_for_destination,
};
use rbw_psbt::{PartiallySignedTransaction, PsbtVersion};
use rbw_rpc_model::{
    RpcErrorCode, amount_from_value, amount_from_value_decimals, value_from_amount,
};
use rbw_rpc_util::{
    MAX_BIP125_RBF_SEQUENCE, add_outputs, construct_transaction, encode_psbt, hex_to_pub_key,
    normalize_outputs, parse_hash, parse_hash_member, parse_outputs, put,
};
use rbw_sign::finalize_and_extract_psbt;
use rbw_spkm::PsbtFillOptions;
use rbw_walletdb::flags::WalletFlags;

use super::util::{
    avoid_reuse_flag, confirm_target, ensure_unlocked, flag, number, optional_flag, push, strings,
    type_check_object,
};
use super::{Fail, Outcome, Request, error};
use crate::chain::Chain;
use crate::coincontrol::{CoinControl, DEFAULT_WALLET_TX_VERSION, FeeEstimateMode};
use crate::error::WalletError;
use crate::feebumper::{self, BumpError, Refusal};
use crate::fees::{FeeReason, minimum_fee_rate};
use crate::policy::{MAX_STANDARD_TX_WEIGHT, TRUC_CHILD_MAX_WEIGHT, TRUC_MAX_WEIGHT, int, is_dust};
use crate::spend::{
    CoinFilterParams, CreatedTransaction, MAX_FEE_EXCEEDED, Recipient, SpendError, available_coins,
    combined_bump_fee, create_transaction, discourage_fee_sniping, fund_transaction,
    maximum_signed_tx_size, output_value, random_context,
};
use crate::wallet::{CommitDetails, State, Storage, TRUC_VERSION, Wallet};

/// A refusal of the wallet, with this code.
fn spend_error(code: RpcErrorCode, failed: SpendError) -> Fail {
    match failed {
        SpendError::Refused(text) => error(code, text),
        SpendError::Wallet(failed) => failed.into(),
    }
}

fn invalid(text: impl Into<Vec<u8>>) -> Fail {
    error(RpcErrorCode::InvalidParameter, text)
}

/// `CreateRecipients` (`core:src/wallet/rpc/spend.cpp:35-44`).
fn recipients(outputs: Vec<(Destination, i64)>, subtract_fee: &BTreeSet<usize>) -> Vec<Recipient> {
    outputs
        .into_iter()
        .enumerate()
        .map(|(index, (destination, amount))| Recipient {
            destination,
            amount,
            subtract_fee: subtract_fee.contains(&index),
        })
        .collect()
}

/// The options of a call, an empty object when there are none.
fn options_of(value: &Value) -> Value {
    if value.is_null() {
        Value::object()
    } else {
        value.clone()
    }
}

/// `InterpretFeeEstimationInstructions` (`core:src/wallet/rpc/spend.cpp:46-66`).
fn interpret_fee_estimation(
    target: &Value,
    mode: &Value,
    fee_rate: &Value,
    options: &mut Value,
) -> Result<(), Fail> {
    if options.exists("conf_target") || options.exists("estimate_mode") {
        if !target.is_null() || !mode.is_null() {
            return Err(invalid(
                "Pass conf_target and estimate_mode either as arguments or in the options object, but not both",
            ));
        }
    } else {
        options.push_kv("conf_target", target.clone())?;
        options.push_kv("estimate_mode", mode.clone())?;
    }
    if options.exists("fee_rate") {
        if !fee_rate.is_null() {
            return Err(invalid(
                "Pass the fee_rate either as an argument, or in the options object, but not both",
            ));
        }
    } else {
        options.push_kv("fee_rate", fee_rate.clone())?;
    }
    let mode = options.find_value("estimate_mode");
    if !options.find_value("conf_target").is_null()
        && (mode.is_null() || mode.get_str_bytes()? == b"unset")
    {
        return Err(invalid("Specify estimate_mode"));
    }
    Ok(())
}

/// `InterpretSubtractFeeFromOutputInstructions` (`core:src/wallet/rpc/spend.cpp:68-94`).
fn interpret_subtract_fee(
    instructions: &Value,
    destinations: &[Vec<u8>],
) -> Result<BTreeSet<usize>, Fail> {
    let mut positions = BTreeSet::new();
    if instructions.is_null() {
        return Ok(positions);
    }
    let refused = |text: String| {
        invalid(format!(
            "Invalid parameter 'subtract fee from output', {text}"
        ))
    };
    let mut seen = BTreeSet::new();
    for instruction in instructions.get_values()? {
        let position = if instruction.is_str() {
            let name = instruction.get_str_bytes()?;
            let found = destinations.iter().position(|known| known == name);
            let found = found.ok_or_else(|| {
                let mut text =
                    b"Invalid parameter 'subtract fee from output', destination ".to_vec();
                text.extend_from_slice(name);
                text.extend_from_slice(b" not found in tx outputs");
                invalid(text)
            })?;
            i32::try_from(found).unwrap_or(i32::MAX)
        } else if instruction.is_num() {
            instruction.get_int::<i32>()?
        } else {
            return Err(refused(format!(
                "invalid value type: {}",
                instruction.vtype().name()
            )));
        };
        if !seen.insert(position) {
            return Err(refused(format!("duplicated position: {position}")));
        }
        let index = usize::try_from(position)
            .map_err(|_| refused(format!("negative position: {position}")))?;
        if index >= destinations.len() {
            return Err(refused(format!("position too large: {position}")));
        }
        positions.insert(index);
    }
    Ok(positions)
}

/// `PreventOutdatedOptions` (`core:src/wallet/rpc/spend.cpp:152-169`).
fn prevent_outdated_options(options: &Value) -> Result<(), Fail> {
    for (old, text) in [
        ("feeRate", "Use fee_rate (sat/vB) instead of feeRate"),
        (
            "changeAddress",
            "Use change_address instead of changeAddress",
        ),
        (
            "changePosition",
            "Use change_position instead of changePosition",
        ),
        ("lockUnspents", "Use lock_unspents instead of lockUnspents"),
        (
            "subtractFeeFromOutputs",
            "Use subtract_fee_from_outputs instead of subtractFeeFromOutputs",
        ),
    ] {
        if options.exists(old) {
            return Err(invalid(text));
        }
    }
    Ok(())
}

/// `SetFeeEstimateMode` (`core:src/wallet/rpc/spend.cpp:218-240`).
fn set_fee_estimate_mode(
    chain: &dyn Chain,
    coin_control: &mut CoinControl,
    target: &Value,
    mode: &Value,
    fee_rate: &Value,
    override_min_fee: bool,
) -> Result<(), Fail> {
    if !fee_rate.is_null() {
        if !target.is_null() {
            return Err(invalid(
                "Cannot specify both conf_target and fee_rate. Please provide either a confirmation target in blocks for automatic fee estimation, or an explicit fee rate.",
            ));
        }
        if !mode.is_null() && mode.get_str_bytes()? != b"unset" {
            return Err(invalid("Cannot specify both estimate_mode and fee_rate"));
        }
        // "Fee rates in sat/vB cannot represent more than 3 significant digits."
        let rate = amount_from_value_decimals(fee_rate, 3)?;
        coin_control.fee_rate = Some(FeeRate::from_sat_per_kvb(rate));
        coin_control.override_fee_rate |= override_min_fee;
        coin_control.signal_bip125_rbf.get_or_insert(true);
        return Ok(());
    }
    if !mode.is_null() {
        coin_control.fee_mode =
            FeeEstimateMode::from_name(mode.get_str_bytes()?).ok_or_else(|| {
                invalid(
                    "Invalid estimate_mode parameter, must be one of: \"unset\", \"economical\", \"conservative\"",
                )
            })?;
    }
    if !target.is_null() {
        let most = chain.maximum_fee_estimation_target_blocks()?;
        coin_control.confirm_target = Some(confirm_target(target, most)?);
    }
    Ok(())
}

/// A comment: a string that is not empty.
fn comment(value: &Value) -> Result<Option<Vec<u8>>, Fail> {
    if value.is_null() {
        return Ok(None);
    }
    let text = value.get_str_bytes()?;
    Ok((!text.is_empty()).then(|| text.to_vec()))
}

/// `SendMoney` (`core:src/wallet/rpc/spend.cpp:171-202`).
fn send_money(
    st: &Storage,
    state: &mut State,
    coin_control: &CoinControl,
    mut recipients: Vec<Recipient>,
    details: &CommitDetails,
    verbose: bool,
) -> Outcome {
    let refused = |text: &str| error(RpcErrorCode::WalletError, text);
    ensure_unlocked(st)?;
    if st.is_flag_set(WalletFlags::EXTERNAL_SIGNER) {
        return Err(refused(
            "Error: sendtoaddress and sendmany are not supported for wallets with external signers; use send instead",
        ));
    }
    if st.is_flag_set(WalletFlags::DISABLE_PRIVATE_KEYS) {
        return Err(refused("Error: Private keys are disabled for this wallet"));
    }
    order::shuffle(&mut recipients, &mut random_context(st.host.as_ref()));
    let created = create_transaction(st, state, &recipients, None, coin_control, true)
        .map_err(|failed| spend_error(RpcErrorCode::WalletInsufficientFunds, failed))?;
    state.commit_transaction(st, &created.tx, details)?;
    let txid = Value::str(created.tx.txid().to_string());
    if !verbose {
        return Ok(txid);
    }
    let mut entry = Value::object();
    put(&mut entry, "txid", txid);
    let reason = Value::str(created.fee_reason.text());
    put(&mut entry, "fee_reason", reason);
    Ok(entry)
}

/// `sendtoaddress` (`core:src/wallet/rpc/spend.cpp:242-339`).
pub(super) fn send_to_address(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    wallet.block_until_synced_to_current_chain()?;
    let mut guard = wallet.lock();
    let (st, state) = guard.split();
    let details = CommitDetails {
        comment: comment(request.param(2))?,
        comment_to: comment(request.param(3))?,
        ..CommitDetails::default()
    };
    let mut coin_control = CoinControl::new(&st.args);
    if let Some(replaceable) = optional_flag(request.param(5))? {
        coin_control.signal_bip125_rbf = Some(replaceable);
    }
    coin_control.avoid_address_reuse = avoid_reuse_flag(st, request.param(8))?;
    // "We also enable partial spend avoidance if reuse avoidance is set."
    coin_control.avoid_partial_spends |= coin_control.avoid_address_reuse;
    set_fee_estimate_mode(
        st.chain.as_ref(),
        &mut coin_control,
        request.param(6),
        request.param(7),
        request.param(9),
        false,
    )?;
    ensure_unlocked(st)?;

    let mut amounts = Value::object();
    amounts.push_kv(
        request.param(0).get_str_bytes()?.to_vec(),
        request.param(1).clone(),
    )?;
    let mut subtract_fee = BTreeSet::new();
    if flag(request.param(4), false)? {
        subtract_fee.insert(0);
    }
    let recipients = recipients(parse_outputs(&amounts, st.params)?, &subtract_fee);
    let verbose = flag(request.param(10), false)?;
    send_money(st, state, &coin_control, recipients, &details, verbose)
}

/// `sendmany` (`core:src/wallet/rpc/spend.cpp:341-435`).
pub(super) fn send_many(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    wallet.block_until_synced_to_current_chain()?;
    let mut guard = wallet.lock();
    let (st, state) = guard.split();
    let dummy = request.param(0);
    if !dummy.is_null() && !dummy.get_str_bytes()?.is_empty() {
        return Err(invalid("Dummy value must be set to \"\""));
    }
    let amounts = request.param(1).get_obj()?;
    let details = CommitDetails {
        comment: comment(request.param(3))?,
        ..CommitDetails::default()
    };
    let mut coin_control = CoinControl::new(&st.args);
    if let Some(replaceable) = optional_flag(request.param(5))? {
        coin_control.signal_bip125_rbf = Some(replaceable);
    }
    set_fee_estimate_mode(
        st.chain.as_ref(),
        &mut coin_control,
        request.param(6),
        request.param(7),
        request.param(8),
        false,
    )?;
    let recipients = parse_recipients(st.params, amounts, request.param(4))?;
    let verbose = flag(request.param(9), false)?;
    send_money(st, state, &coin_control, recipients, &details, verbose)
}

/// `CreateRecipients(ParseOutputs(…), InterpretSubtractFeeFromOutputInstructions(…))`. C++ leaves open which of the two
/// comes first. GCC, with which Core's releases are built, begins with the last one.
fn parse_recipients(
    params: &AddressParams,
    outputs: &Value,
    subtract_fee: &Value,
) -> Result<Vec<Recipient>, Fail> {
    let subtract_fee = interpret_subtract_fee(subtract_fee, outputs.get_keys()?)?;
    Ok(recipients(parse_outputs(outputs, params)?, &subtract_fee))
}

/// `CreatedTransactionResult`'s place of the change, -1 without any.
fn change_position(created: &CreatedTransaction) -> Value {
    Value::int(created.change_position.map_or(-1, i64::from))
}

/// The first of two names of an option that is there.
fn either<'a>(options: &'a Value, name: &str, old: &str) -> Option<&'a Value> {
    [name, old]
        .into_iter()
        .find(|name| options.exists(name))
        .map(|name| options.find_value(name))
}

/// What can be said about how a foreign input is spent (`core:src/wallet/rpc/spend.cpp:599-639`).
fn add_solving_data(
    st: &Storage,
    solving_data: &Value,
    provider: &mut FlatSigningProvider,
) -> Result<(), Fail> {
    let listed = |name: &str| -> Result<&[Value], Fail> {
        if !solving_data.exists(name) {
            return Ok(&[]);
        }
        Ok(solving_data.find_value(name).get_array()?.values())
    };
    for key in listed("pubkeys")? {
        let key = hex_to_pub_key(key.get_str()?)?;
        let id = key.id();
        provider.pub_keys.entry(id).or_insert(key);
        let script = script_for_destination(&Destination::WitnessV0KeyHash(id.0));
        let id = ScriptId::of(&script);
        provider.scripts.entry(id).or_insert(script);
    }
    for script in listed("scripts")? {
        let hex = script.get_str_bytes()?;
        let bytes = std::str::from_utf8(hex)
            .ok()
            .filter(|hex| is_hex(hex))
            .and_then(rbw_coreutil::try_parse_hex)
            .ok_or_else(|| {
                let text = [b"'", hex, b"' is not hex"].concat();
                error(RpcErrorCode::InvalidAddressOrKey, text)
            })?;
        let script = Script::from(bytes);
        let id = ScriptId::of(&script);
        provider.scripts.entry(id).or_insert(script);
    }
    for descriptor in listed("descriptors")? {
        let text = descriptor.get_str()?;
        let mut known = FlatSigningProvider::new();
        let descriptors = parse(text, st.params, &mut known, true).map_err(|failed| {
            invalid(format!(
                "Unable to parse descriptor '{text}': {}",
                failed.message()
            ))
        })?;
        for descriptor in &descriptors {
            let keys = known.clone();
            let _ = descriptor.expand(0, &keys, &mut known, None);
        }
        provider.merge(known);
    }
    Ok(())
}

/// `options.input_weights` (`core:src/wallet/rpc/spend.cpp:641-670`).
fn set_input_weights(weights: &Value, coin_control: &mut CoinControl) -> Result<(), Fail> {
    for input in weights.get_array()?.values() {
        let txid = Txid(parse_hash_member(input, "txid")?);
        let index = input.find_value("vout");
        if !index.is_num() {
            return Err(invalid("Invalid parameter, missing vout key"));
        }
        let index = u32::try_from(index.get_int::<i32>()?)
            .map_err(|_| invalid("Invalid parameter, vout cannot be negative"))?;
        let weight = input.find_value("weight");
        if !weight.is_num() {
            return Err(invalid("Invalid parameter, missing weight key"));
        }
        let weight = weight.get_int::<i64>()?;
        if weight < 165 {
            return Err(invalid(
                "Invalid parameter, weight cannot be less than 165 (41 bytes (size of outpoint + sequence + empty scriptSig) * 4 (witness scaling factor)) + 1 (empty witness)",
            ));
        }
        if weight > i64::from(MAX_STANDARD_TX_WEIGHT) {
            return Err(invalid(format!(
                "Invalid parameter, weight cannot be greater than the maximum standard tx weight of {MAX_STANDARD_TX_WEIGHT}"
            )));
        }
        coin_control.set_input_weight(OutPoint { txid, index }, weight);
    }
    Ok(())
}

/// The options of `FundTransaction`, with their types (`core:src/wallet/rpc/spend.cpp:489-519`).
const FUND_OPTIONS: &[(&str, Option<VType>)] = &[
    ("add_inputs", Some(VType::Bool)),
    ("include_unsafe", Some(VType::Bool)),
    ("add_to_wallet", Some(VType::Bool)),
    ("changeAddress", Some(VType::Str)),
    ("change_address", Some(VType::Str)),
    ("changePosition", Some(VType::Num)),
    ("change_position", Some(VType::Num)),
    ("change_type", Some(VType::Str)),
    ("includeWatching", Some(VType::Bool)),
    ("include_watching", Some(VType::Bool)),
    ("inputs", Some(VType::Arr)),
    ("lockUnspents", Some(VType::Bool)),
    ("lock_unspents", Some(VType::Bool)),
    ("locktime", Some(VType::Num)),
    ("fee_rate", None),
    ("feeRate", None),
    ("psbt", Some(VType::Bool)),
    ("solving_data", Some(VType::Obj)),
    ("subtractFeeFromOutputs", Some(VType::Arr)),
    ("subtract_fee_from_outputs", Some(VType::Arr)),
    ("replaceable", Some(VType::Bool)),
    ("conf_target", Some(VType::Num)),
    ("estimate_mode", Some(VType::Str)),
    ("minconf", Some(VType::Num)),
    ("maxconf", Some(VType::Num)),
    ("input_weights", Some(VType::Arr)),
    ("max_tx_weight", Some(VType::Num)),
];

/// `options` of `FundTransaction` (`core:src/wallet/rpc/spend.cpp:521-597`): where the change is to be, and whether the coins are locked.
fn read_fund_options(
    st: &Storage,
    options: &Value,
    recipients: &[Recipient],
    coin_control: &mut CoinControl,
    override_min_fee: bool,
) -> Result<(Option<u32>, bool), Fail> {
    let value = |name: &str| options.find_value(name);
    let given = |name: &str| options.exists(name);
    type_check_object(options, FUND_OPTIONS, true, true)?;
    if given("add_inputs") {
        coin_control.allow_other_inputs = value("add_inputs").get_bool()?;
    }
    if let Some(address) = either(options, "change_address", "changeAddress") {
        coin_control.change_destination =
            key_io::decode_destination(address.get_str_bytes()?, st.params).map_err(|_| {
                error(
                    RpcErrorCode::InvalidAddressOrKey,
                    "Change address must be a valid bitcoin address",
                )
            })?;
    }
    let mut change_position = None;
    if let Some(position) = either(options, "change_position", "changePosition") {
        let position = u32::try_from(position.get_int::<i32>()?)
            .ok()
            .filter(|position| usize::try_from(*position).is_ok_and(|at| at <= recipients.len()))
            .ok_or_else(|| invalid("changePosition out of bounds"))?;
        change_position = Some(position);
    }
    if given("change_type") {
        if given("changeAddress") || given("change_address") {
            return Err(invalid(
                "Cannot specify both change address and address type options",
            ));
        }
        let name = value("change_type").get_str_bytes()?;
        let kind = std::str::from_utf8(name)
            .ok()
            .and_then(OutputType::from_name);
        coin_control.change_type = Some(kind.ok_or_else(|| {
            let text = [b"Unknown change type '", name, b"'"].concat();
            error(RpcErrorCode::InvalidAddressOrKey, text)
        })?);
    }
    let lock_unspents = match either(options, "lock_unspents", "lockUnspents") {
        Some(lock) => lock.get_bool()?,
        None => false,
    };
    if given("include_unsafe") {
        coin_control.include_unsafe_inputs = value("include_unsafe").get_bool()?;
    }
    if given("feeRate") {
        if given("fee_rate") {
            return Err(invalid(
                "Cannot specify both fee_rate (sat/vB) and feeRate (BTC/kvB)",
            ));
        }
        if given("conf_target") {
            return Err(invalid(
                "Cannot specify both conf_target and feeRate. Please provide either a confirmation target in blocks for automatic fee estimation, or an explicit fee rate.",
            ));
        }
        if given("estimate_mode") {
            return Err(invalid("Cannot specify both estimate_mode and feeRate"));
        }
        let rate = amount_from_value(value("feeRate"))?;
        coin_control.fee_rate = Some(FeeRate::from_sat_per_kvb(rate));
        coin_control.override_fee_rate = true;
    }
    if given("replaceable") {
        coin_control.signal_bip125_rbf = Some(value("replaceable").get_bool()?);
    }
    if given("minconf") {
        coin_control.min_depth = value("minconf").get_int::<i32>()?;
        if coin_control.min_depth < 0 {
            return Err(invalid("Negative minconf"));
        }
    }
    if given("maxconf") {
        set_max_depth(value("maxconf"), coin_control)?;
    }
    set_fee_estimate_mode(
        st.chain.as_ref(),
        coin_control,
        value("conf_target"),
        value("estimate_mode"),
        value("fee_rate"),
        override_min_fee,
    )?;
    Ok((change_position, lock_unspents))
}

/// `maxconf` (`core:src/wallet/rpc/spend.cpp:589-595`, `:1422-1428`).
fn set_max_depth(value: &Value, coin_control: &mut CoinControl) -> Result<(), Fail> {
    coin_control.max_depth = value.get_int::<i32>()?;
    if coin_control.max_depth < coin_control.min_depth {
        return Err(invalid(format!(
            "maxconf can't be lower than minconf: {} < {}",
            coin_control.max_depth, coin_control.min_depth
        )));
    }
    Ok(())
}

/// `FundTransaction` (`core:src/wallet/rpc/spend.cpp:477-690`). The caller has waited for the chain.
fn fund(
    st: &Storage,
    state: &mut State,
    tx: &Transaction,
    recipients: &[Recipient],
    options: &Value,
    mut coin_control: CoinControl,
    override_min_fee: bool,
) -> Result<CreatedTransaction, Fail> {
    if !tx.outputs.is_empty() {
        return Err(WalletError::internal("The outputs are not recipients").into());
    }
    let (change_position, lock_unspents) = if options.is_null() {
        (None, false)
    } else {
        read_fund_options(st, options, recipients, &mut coin_control, override_min_fee)?
    };
    if options.exists("solving_data") {
        let solving_data = options.find_value("solving_data").get_obj()?;
        add_solving_data(st, solving_data, &mut coin_control.external_provider)?;
    }
    if options.exists("input_weights") {
        set_input_weights(options.find_value("input_weights"), &mut coin_control)?;
    }
    if options.exists("max_tx_weight") {
        let weight = options.find_value("max_tx_weight").get_int::<i32>()?;
        coin_control.max_tx_weight = Some(weight);
    }
    if tx.version == TRUC_VERSION {
        let weight = coin_control.max_tx_weight.unwrap_or(TRUC_MAX_WEIGHT);
        coin_control.max_tx_weight = Some(weight.min(TRUC_MAX_WEIGHT));
    }
    if recipients.is_empty() {
        return Err(invalid("TX must have at least one output"));
    }
    fund_transaction(
        st,
        state,
        tx,
        recipients,
        change_position,
        lock_unspents,
        coin_control,
    )
    .map_err(|failed| spend_error(RpcErrorCode::WalletError, failed))
}

/// `SetOptionsInputWeights` (`core:src/wallet/rpc/spend.cpp:692-707`).
fn set_options_input_weights(inputs: &Value, options: &mut Value) -> Result<(), Fail> {
    if options.exists("input_weights") {
        return Err(invalid(
            "Input weights should be specified in inputs rather than in options.",
        ));
    }
    if inputs.is_empty() {
        return Ok(());
    }
    let mut weights = Value::array();
    for input in inputs.get_values()? {
        if input.exists("weight") {
            push(&mut weights, input.clone());
        }
    }
    options.push_kv("input_weights", weights)?;
    Ok(())
}

/// `fundrawtransaction` (`core:src/wallet/rpc/spend.cpp:709-841`).
pub(super) fn fund_raw_transaction(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let is_witness = optional_flag(request.param(2))?;
    let hex = request.param(0).get_str_bytes()?;
    let mut tx = std::str::from_utf8(hex)
        .ok()
        .and_then(|hex| {
            decode_hex_tx(
                hex,
                !is_witness.unwrap_or(false),
                is_witness.unwrap_or(true),
            )
        })
        .ok_or_else(|| error(RpcErrorCode::DeserializationError, "TX decode failed"))?;
    let options = request.param(1);
    let destinations: Vec<(Destination, i64)> = std::mem::take(&mut tx.outputs)
        .iter()
        .map(|output| (extract_destination(&output.script_pub_key).1, output.value))
        .collect();
    let names = vec![b"dummy".to_vec(); destinations.len()];
    let subtract_fee =
        interpret_subtract_fee(options.find_value("subtractFeeFromOutputs"), &names)?;
    let recipients = recipients(destinations, &subtract_fee);

    wallet.block_until_synced_to_current_chain()?;
    let mut guard = wallet.lock();
    let (st, state) = guard.split();
    let mut coin_control = CoinControl::new(&st.args);
    coin_control.allow_other_inputs = true;
    let created = fund(st, state, &tx, &recipients, options, coin_control, true)?;
    let mut result = Value::object();
    put(&mut result, "hex", Value::str(encode_hex_tx(&created.tx)));
    put(&mut result, "fee", value_from_amount(created.fee));
    put(&mut result, "changepos", change_position(&created));
    Ok(result)
}

/// `FinishTransaction` (`core:src/wallet/rpc/spend.cpp:96-150`).
fn finish_transaction(
    st: &Storage,
    state: &mut State,
    options: &Value,
    mut tx: Transaction,
) -> Outcome {
    let can_anti_fee_snipe = !options.exists("locktime")
        && tx.inputs.iter().all(|input| {
            matches!(
                input.sequence,
                MAX_SEQUENCE_NONFINAL | MAX_BIP125_RBF_SEQUENCE
            )
        });
    if can_anti_fee_snipe {
        discourage_fee_sniping(
            &mut tx,
            &mut random_context(st.host.as_ref()),
            st.chain.as_ref(),
            st.host.as_ref(),
            &state.last_block_hash(),
            state.last_block_height(),
        )?;
    }

    let mut psbt = PartiallySignedTransaction::new(&tx, PsbtVersion::V2);
    let fill = |sign| PsbtFillOptions {
        sign,
        sighash_type: None,
        finalize: true,
        bip32_derivs: !sign,
    };
    // Core does not look at the first answer either.
    let _ = state.fill_psbt(st, &mut psbt, &fill(false));
    state.fill_psbt(st, &mut psbt, &fill(true))?;
    let signed = finalize_and_extract_psbt(&mut psbt);

    let mut result = Value::object();
    let psbt_opt_in = options.exists("psbt") && options.find_value("psbt").get_bool()?;
    let add_to_wallet =
        !options.exists("add_to_wallet") || options.find_value("add_to_wallet").get_bool()?;
    if psbt_opt_in || signed.is_none() || !add_to_wallet {
        put(&mut result, "psbt", encode_psbt(&psbt)?);
    }
    if let Some(tx) = &signed {
        put(&mut result, "txid", Value::str(tx.txid().to_string()));
        if add_to_wallet && !psbt_opt_in {
            state.commit_transaction(st, tx, &CommitDetails::default())?;
        } else {
            put(&mut result, "hex", Value::str(encode_hex_tx(tx)));
        }
    }
    put(&mut result, "complete", Value::bool(signed.is_some()));
    Ok(result)
}

/// `send` (`core:src/wallet/rpc/spend.cpp:1177-1301`).
pub(super) fn send(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let mut options = options_of(request.param(4));
    interpret_fee_estimation(
        request.param(1),
        request.param(2),
        request.param(3),
        &mut options,
    )?;
    prevent_outdated_options(&options)?;
    let replaceable = if options.exists("replaceable") {
        options.find_value("replaceable").get_bool()?
    } else {
        wallet.args.signal_rbf
    };
    let outputs = normalize_outputs(request.param(0))?;
    let recipients = parse_recipients(
        wallet.params,
        &outputs,
        options.find_value("subtract_fee_from_outputs"),
    )?;
    let mut coin_control = CoinControl::new(&wallet.args);
    coin_control.version = number::<u32>(request.param(5), DEFAULT_WALLET_TX_VERSION)?;
    let mut tx = construct_transaction(
        options.find_value("inputs"),
        request.param(0),
        options.find_value("locktime"),
        Some(replaceable),
        coin_control.version,
        wallet.params,
    )?;
    coin_control.allow_other_inputs = tx.inputs.is_empty();
    if options.exists("max_tx_weight") {
        let weight = options.find_value("max_tx_weight").get_int::<i32>()?;
        coin_control.max_tx_weight = Some(weight);
    }
    let inputs = options.find_value("inputs").clone();
    set_options_input_weights(&inputs, &mut options)?;
    tx.outputs.clear();

    wallet.block_until_synced_to_current_chain()?;
    let mut guard = wallet.lock();
    let (st, state) = guard.split();
    let created = fund(st, state, &tx, &recipients, &options, coin_control, false)?;
    finish_transaction(st, state, &options, created.tx)
}

/// What `sendall` is told about the fee (`core:src/wallet/rpc/spend.cpp:1442-1460`).
fn sendall_fee_rate(st: &Storage, coin_control: &CoinControl) -> Result<FeeRate, Fail> {
    let minimum = minimum_fee_rate(st, coin_control)?;
    if let Some(wanted) = coin_control.fee_rate
        && minimum.fee_rate > wanted
    {
        return Err(invalid(crate::spend::fee_rate_too_low(
            st, wanted, &minimum,
        )?));
    }
    if minimum.reason == FeeReason::Fallback && !st.args.allow_fallback_fee() {
        return Err(error(
            RpcErrorCode::WalletError,
            crate::spend::NO_FEE_ESTIMATE,
        ));
    }
    Ok(minimum.fee_rate)
}

/// The inputs that `sendall` was told, and what they are worth (`core:src/wallet/rpc/spend.cpp:1471-1488`).
fn check_sendall_inputs(
    st: &Storage,
    state: &State,
    tx: &Transaction,
    version: u32,
) -> Result<i64, Fail> {
    let mut total = 0i64;
    for input in &tx.inputs {
        let OutPoint { txid, index } = input.prevout;
        if state.is_spent(&input.prevout) {
            return Err(invalid(format!(
                "Input not available. UTXO ({txid}:{index}) was already spent."
            )));
        }
        let known = state.wallet_tx(&txid).and_then(|known| {
            let output = known.tx().outputs.get(usize::try_from(index).ok()?)?;
            st.is_mine(&output.script_pub_key)
                .then_some((known, output))
        });
        let Some((known, output)) = known else {
            return Err(invalid(format!(
                "Input not found. UTXO ({txid}:{index}) is not part of wallet."
            )));
        };
        if state.depth(known) == 0 {
            let spent = known.tx().version;
            if spent == TRUC_VERSION && version != TRUC_VERSION {
                return Err(invalid(format!(
                    "Can't spend unconfirmed version 3 pre-selected input with a version {version} tx"
                )));
            }
            if version == TRUC_VERSION && spent != TRUC_VERSION {
                return Err(invalid(format!(
                    "Can't spend unconfirmed version {spent} pre-selected input with a version 3 tx"
                )));
            }
        }
        total = total.saturating_add(output.value);
    }
    Ok(total)
}

/// The recipients of `sendall` (`core:src/wallet/rpc/spend.cpp:1390-1407`): all with an amount, and the addresses that came without one.
fn sendall_recipients(given: &Value) -> Result<(Value, BTreeSet<Vec<u8>>), Fail> {
    let mut without_amount = BTreeSet::new();
    let mut pairs = Value::array();
    for recipient in given.values() {
        if recipient.is_str() {
            let address = recipient.get_str_bytes()?.to_vec();
            let mut pair = Value::object();
            pair.push_kv(address.clone(), Value::int(0))?;
            push(&mut pairs, pair);
            without_amount.insert(address);
        } else {
            push(&mut pairs, recipient.clone());
        }
    }
    if without_amount.is_empty() {
        return Err(invalid(
            "Must provide at least one address without a specified amount",
        ));
    }
    Ok((pairs, without_amount))
}

/// Shares what is left among the recipients without an amount (`core:src/wallet/rpc/spend.cpp:1539-1576`).
fn share_remainder(
    st: &Storage,
    tx: &mut Transaction,
    without_amount: &BTreeSet<Vec<u8>>,
    total: i64,
    effective: i64,
) -> Result<(), Fail> {
    let insufficient = |text: &str| error(RpcErrorCode::WalletInsufficientFunds, text);
    let claimed = output_value(tx);
    if claimed > total {
        return Err(insufficient(
            "Assigned more value to outputs than available funds.",
        ));
    }
    let remainder = effective.saturating_sub(claimed);
    if remainder < 0 {
        return Err(insufficient(
            "Insufficient funds for fees after creating specified outputs.",
        ));
    }
    let shares = i64::try_from(without_amount.len()).unwrap_or(i64::MAX);
    let share = remainder.checked_div(shares).unwrap_or_default();
    let mut rest = remainder.checked_rem(shares).unwrap_or_default();
    let dust_relay_fee = FeeRate::from_sat_per_kvb(st.chain.relay_dust_fee()?);
    for output in &mut tx.outputs {
        let address = st.encode(&extract_destination(&output.script_pub_key).1);
        if without_amount.contains(address.as_bytes()) {
            output.value = share.saturating_add(std::mem::take(&mut rest));
            if is_dust(output, dust_relay_fee) {
                return Err(insufficient(
                    "Dynamically assigned remainder results in dust output.",
                ));
            }
        } else if is_dust(output, dust_relay_fee) {
            return Err(invalid(format!(
                "Specified output amount to {address} is below dust threshold."
            )));
        }
    }
    Ok(())
}

/// `sendall` (`core:src/wallet/rpc/spend.cpp:1303-1588`).
pub(super) fn send_all(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    wallet.block_until_synced_to_current_chain()?;
    let mut options = options_of(request.param(4));
    interpret_fee_estimation(
        request.param(1),
        request.param(2),
        request.param(3),
        &mut options,
    )?;
    prevent_outdated_options(&options)?;
    let value = |name: &str| options.find_value(name);
    let given = |name: &str| options.exists(name);
    let (pairs, without_amount) = sendall_recipients(request.param(0))?;

    let mut guard = wallet.lock();
    let (st, state) = guard.split();
    let mut coin_control = CoinControl::new(&st.args);
    set_fee_estimate_mode(
        st.chain.as_ref(),
        &mut coin_control,
        value("conf_target"),
        value("estimate_mode"),
        value("fee_rate"),
        false,
    )?;
    if given("minconf") {
        let depth = value("minconf").get_int::<i32>()?;
        if depth < 0 {
            return Err(invalid(format!(
                "Invalid minconf (minconf cannot be negative): {depth}"
            )));
        }
        coin_control.min_depth = depth;
    }
    if given("maxconf") {
        set_max_depth(value("maxconf"), &mut coin_control)?;
    }
    if given("version") {
        coin_control.version = value("version").get_int::<u32>()?;
    }
    let mut max_weight = if coin_control.version == TRUC_VERSION {
        TRUC_MAX_WEIGHT
    } else {
        MAX_STANDARD_TX_WEIGHT
    };
    coin_control.max_tx_weight = Some(max_weight);
    let replaceable = if given("replaceable") {
        value("replaceable").get_bool()?
    } else {
        st.args.signal_rbf
    };
    let fee_rate = sendall_fee_rate(st, &coin_control)?;
    let mut tx = construct_transaction(
        value("inputs"),
        &pairs,
        value("locktime"),
        Some(replaceable),
        coin_control.version,
        st.params,
    )?;

    let send_max = given("send_max") && value("send_max").get_bool()?;
    let mut total = 0i64;
    if given("inputs") {
        if given("send_max") {
            return Err(invalid("Cannot combine send_max with specific inputs."));
        }
        if given("minconf") || given("maxconf") {
            return Err(invalid(
                "Cannot combine minconf or maxconf with specific inputs.",
            ));
        }
        total = check_sendall_inputs(st, state, &tx, coin_control.version)?;
    } else {
        let filter = CoinFilterParams {
            min_amount: 0,
            ..CoinFilterParams::default()
        };
        let coins = available_coins(st, state, Some(&coin_control), Some(fee_rate), &filter)?;
        for coin in coins.all() {
            let coin = coin.utxo();
            if send_max && fee_rate.fee(coin.input_bytes) > coin.txout.value {
                continue;
            }
            if coin.depth == 0 && coin_control.version == TRUC_VERSION {
                max_weight = TRUC_CHILD_MAX_WEIGHT;
            }
            tx.inputs.push(TxIn {
                prevout: coin.outpoint,
                script_sig: Script::new(),
                sequence: if replaceable {
                    MAX_BIP125_RBF_SEQUENCE
                } else {
                    MAX_SEQUENCE_NONFINAL
                },
                witness: Vec::new(),
            });
            total = total.saturating_add(coin.txout.value);
        }
    }

    let spent: Vec<OutPoint> = tx.inputs.iter().map(|input| input.prevout).collect();
    let refused = |text: &str| error(RpcErrorCode::WalletError, text);
    let size = maximum_signed_tx_size(st, state, &tx, None)?.ok_or_else(|| {
        refused("Unable to determine the size of the transaction, the wallet contains unsolvable descriptors")
    })?;
    let fee = fee_rate.fee(int(size.virtual_size));
    // What cannot be calculated is not paid, as in Core: the size fee is then all of the fee.
    let bump_fees = combined_bump_fee(st, state, &spent, fee_rate)?.unwrap_or_default();
    let effective = total.saturating_sub(fee).saturating_sub(bump_fees);
    if fee > st.args.max_tx_fee {
        return Err(refused(MAX_FEE_EXCEEDED));
    }
    if effective <= 0 {
        return Err(error(
            RpcErrorCode::WalletInsufficientFunds,
            if send_max {
                "Total value of UTXO pool too low to pay for transaction, try using lower feerate."
            } else {
                "Total value of UTXO pool too low to pay for transaction. Try using lower feerate or excluding uneconomic UTXOs with 'send_max' option."
            },
        ));
    }
    if size.weight > i64::from(max_weight) {
        return Err(refused("Transaction too large."));
    }
    share_remainder(st, &mut tx, &without_amount, total, effective)?;
    // Core compares the fee for the transaction's own size alone. After all of its refusals, so that only a call for
    // which it makes a transaction is answered otherwise.
    if fee.saturating_add(bump_fees) > st.args.max_tx_fee {
        return Err(refused(MAX_FEE_EXCEEDED));
    }

    if given("lock_unspents") && value("lock_unspents").get_bool()? {
        for input in &tx.inputs {
            state.lock_coin(st, input.prevout, false)?;
        }
    }
    finish_transaction(st, state, &options, tx)
}

/// `walletcreatefundedpsbt` (`core:src/wallet/rpc/spend.cpp:1671-1817`).
pub(super) fn wallet_create_funded_psbt(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    wallet.block_until_synced_to_current_chain()?;
    let mut options = options_of(request.param(3));
    let mut coin_control = CoinControl::new(&wallet.args);
    coin_control.version = number::<u32>(request.param(5), DEFAULT_WALLET_TX_VERSION)?;
    let replaceable = flag(options.find_value("replaceable"), wallet.args.signal_rbf)?;
    let mut tx = construct_transaction(
        request.param(0),
        request.param(1),
        request.param(2),
        Some(replaceable),
        coin_control.version,
        wallet.params,
    )?;
    let outputs = normalize_outputs(request.param(1))?;
    let recipients = parse_recipients(
        wallet.params,
        &outputs,
        options.find_value("subtractFeeFromOutputs"),
    )?;
    coin_control.allow_other_inputs = tx.inputs.is_empty();
    set_options_input_weights(request.param(0), &mut options)?;
    tx.outputs.clear();

    let mut guard = wallet.lock();
    let (st, state) = guard.split();
    let created = fund(st, state, &tx, &recipients, &options, coin_control, true)?;
    let version = psbt_version(request.param(6))?;
    let mut psbt = PartiallySignedTransaction::new(&created.tx, version);
    let fill = PsbtFillOptions {
        sign: false,
        sighash_type: None,
        finalize: true,
        bip32_derivs: flag(request.param(4), true)?,
    };
    state.fill_psbt(st, &mut psbt, &fill)?;
    let mut result = Value::object();
    put(&mut result, "psbt", encode_psbt(&psbt)?);
    put(&mut result, "fee", value_from_amount(created.fee));
    put(&mut result, "changepos", change_position(&created));
    Ok(result)
}

/// The version of a PSBT (`core:src/wallet/rpc/spend.cpp:1788-1794`).
fn psbt_version(value: &Value) -> Result<PsbtVersion, Fail> {
    match number::<i32>(value, 2)? {
        2 => Ok(PsbtVersion::V2),
        0 => Ok(PsbtVersion::V0),
        _ => Err(invalid("The PSBT version can only be 2 or 0")),
    }
}

/// Why a transaction is not bumped (`core:src/wallet/rpc/spend.cpp:1117-1133`).
fn bump_error(failed: BumpError) -> Fail {
    match failed {
        BumpError::Refused(refusal, text) => error(
            match refusal {
                Refusal::InvalidAddressOrKey => RpcErrorCode::InvalidAddressOrKey,
                Refusal::InvalidParameter => RpcErrorCode::InvalidParameter,
                Refusal::WalletError => RpcErrorCode::WalletError,
                Refusal::MiscError => RpcErrorCode::MiscError,
            },
            text,
        ),
        BumpError::Wallet(failed) => failed.into(),
    }
}

/// What `bumpfee` is told.
struct BumpOptions {
    coin_control: CoinControl,
    outputs: Vec<TxOut>,
    original_change_index: Option<u32>,
    version: PsbtVersion,
}

/// The options of `bumpfee` (`core:src/wallet/rpc/spend.cpp:1046-1101`).
fn bump_options(wallet: &Wallet, options: &Value) -> Result<BumpOptions, Fail> {
    let mut own = BumpOptions {
        coin_control: CoinControl::new(&wallet.args),
        outputs: Vec::new(),
        original_change_index: None,
        version: PsbtVersion::V2,
    };
    own.coin_control.signal_bip125_rbf = Some(true);
    if options.is_null() {
        return Ok(own);
    }
    let value = |name: &str| options.find_value(name);
    let given = |name: &str| options.exists(name);
    type_check_object(
        options,
        &[
            ("confTarget", Some(VType::Num)),
            ("conf_target", Some(VType::Num)),
            ("fee_rate", None),
            ("replaceable", Some(VType::Bool)),
            ("estimate_mode", Some(VType::Str)),
            ("outputs", None),
            ("original_change_index", Some(VType::Num)),
            ("psbt_version", Some(VType::Num)),
        ],
        true,
        true,
    )?;
    if given("confTarget") && given("conf_target") {
        return Err(invalid(
            "confTarget and conf_target options should not both be set. Use conf_target (confTarget is deprecated).",
        ));
    }
    let target = either(options, "confTarget", "conf_target").unwrap_or(value("conf_target"));
    if given("replaceable") {
        own.coin_control.signal_bip125_rbf = Some(value("replaceable").get_bool()?);
    }
    set_fee_estimate_mode(
        wallet.chain.as_ref(),
        &mut own.coin_control,
        target,
        value("estimate_mode"),
        value("fee_rate"),
        false,
    )?;
    let outputs = value("outputs");
    if !outputs.is_null() {
        if outputs.is_array() && outputs.is_empty() {
            return Err(invalid(
                "Invalid parameter, output argument cannot be an empty array",
            ));
        }
        let mut tx = Transaction::default();
        add_outputs(&mut tx, outputs, wallet.params)?;
        own.outputs = tx.outputs;
    }
    if given("original_change_index") {
        own.original_change_index = Some(value("original_change_index").get_int::<u32>()?);
    }
    if given("psbt_version") {
        own.version = match value("psbt_version").get_int::<u32>()? {
            2 => PsbtVersion::V2,
            0 => PsbtVersion::V0,
            _ => return Err(invalid("The PSBT version can only be 2 or 0")),
        };
    }
    Ok(own)
}

/// `bumpfee_helper` (`core:src/wallet/rpc/spend.cpp:962-1175`).
fn bump_fee_or_psbt(request: &Request<'_>, want_psbt: bool) -> Outcome {
    let wallet = request.wallet()?;
    let refused = |text: &str| error(RpcErrorCode::WalletError, text);
    let external_signer = wallet.is_flag_set(WalletFlags::EXTERNAL_SIGNER);
    if wallet.is_flag_set(WalletFlags::DISABLE_PRIVATE_KEYS) && !external_signer && !want_psbt {
        return Err(refused(
            "bumpfee is not available with wallets that have private keys disabled. Use psbtbumpfee instead.",
        ));
    }
    let txid = Txid(parse_hash(request.param(0), "txid")?);
    let options = bump_options(&wallet, request.param(1))?;
    wallet.block_until_synced_to_current_chain()?;

    let mut guard = wallet.lock();
    let (st, state) = guard.split();
    ensure_unlocked(st)?;
    let mut bump = feebumper::create_rate_bump_transaction(
        st,
        state,
        &txid,
        &options.coin_control,
        !want_psbt,
        &options.outputs,
        options.original_change_index,
    )
    .map_err(bump_error)?;

    let mut result = Value::object();
    let mut errors = Vec::new();
    if want_psbt {
        let mut psbt = PartiallySignedTransaction::new(&bump.tx, options.version);
        let fill = PsbtFillOptions {
            sign: false,
            sighash_type: None,
            finalize: true,
            bip32_derivs: true,
        };
        match state.fill_psbt(st, &mut psbt, &fill) {
            Ok(filled) if !filled.complete => {}
            _ => return Err(WalletError::internal("A PSBT that is not signed is complete").into()),
        }
        put(&mut result, "psbt", encode_psbt(&psbt)?);
    } else {
        if !feebumper::sign_transaction(st, state, &mut bump.tx)? {
            return Err(refused(if external_signer {
                "Transaction incomplete. Try psbtbumpfee instead."
            } else {
                "Can't sign transaction."
            }));
        }
        errors =
            feebumper::commit_transaction(st, state, &txid, &bump.tx).map_err(
                |failed| match failed {
                    BumpError::Refused(_, text) => refused(&text),
                    BumpError::Wallet(failed) => failed.into(),
                },
            )?;
        let txid = Value::str(bump.tx.txid().to_string());
        put(&mut result, "txid", txid);
    }
    put(&mut result, "origfee", value_from_amount(bump.old_fee));
    put(&mut result, "fee", value_from_amount(bump.new_fee));
    put(&mut result, "errors", strings(errors));
    Ok(result)
}

/// `bumpfee` (`core:src/wallet/rpc/spend.cpp:1177`).
pub(super) fn bump_fee(request: &Request<'_>) -> Outcome {
    bump_fee_or_psbt(request, false)
}

/// `psbtbumpfee` (`core:src/wallet/rpc/spend.cpp:1178`).
pub(super) fn psbt_bump_fee(request: &Request<'_>) -> Outcome {
    bump_fee_or_psbt(request, true)
}
