//! A transaction from what it pays (`core:src/wallet/spend.cpp:980-1548`).

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use rbw_coinselect::{
    CoinSelectionParams, FastRandomContext, FeeRate, FeeRateFormat, Output, SelectionResult,
    generate_change_target,
};
use rbw_keys::transaction::{MAX_SEQUENCE_NONFINAL, SEQUENCE_FINAL};
use rbw_keys::{
    Destination, OutPoint, Script, Transaction, TxIn, TxOut, extract_destination,
    is_valid_destination, script_for_destination,
};
use rbw_rpc_util::MAX_BIP125_RBF_SEQUENCE;
use rbw_sign::transaction_weight;

use super::coins::{CoinFilterParams, CoinsResult, available_coins, fetch_selected_inputs};
use super::select::select_coins;
use super::size::{TxSize, maximum_signed_input_size, maximum_signed_tx_size};
use super::{SpendError, internal_bug, random_context};
use crate::chain::{Chain, Host, outputs_of};
use crate::coincontrol::CoinControl;
use crate::error::WalletError;
use crate::fees::{FeeReason, MinimumFeeRate, discard_rate, minimum_fee_rate};
use crate::policy::{
    MAX_STANDARD_TX_WEIGHT, MIN_STANDARD_TX_NONWITNESS_SIZE, SCALE, count, dust_threshold, int,
    is_dust, output_size, prototype, size_of_compact_size,
};
use crate::transaction::BlockHash;
use crate::wallet::{ReserveDestination, State, Storage, format_money};

/// `DUMMY_NESTED_P2WPKH_INPUT_SIZE` (`core:src/wallet/wallet.h:143`).
const DUMMY_NESTED_P2WPKH_INPUT_SIZE: i32 = 91;

/// `LOCKTIME_THRESHOLD` (`core:src/script/script.h:48`).
const LOCKTIME_THRESHOLD: u32 = 500_000_000;

/// Core's answer to a fee above `-maxtxfee` (`core:src/common/messages.cpp:132`).
pub(crate) const MAX_FEE_EXCEEDED: &str =
    "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)";

/// `CRecipient` (`core:src/wallet/wallet.h:298-303`).
#[derive(Clone)]
pub struct Recipient {
    /// `dest`.
    pub destination: Destination,
    /// `nAmount`.
    pub amount: i64,
    /// `fSubtractFeeFromAmount`.
    pub subtract_fee: bool,
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Recipient(<redacted>)")
    }
}

impl Recipient {
    /// The output that pays it.
    pub fn output(&self) -> TxOut {
        TxOut {
            value: self.amount,
            script_pub_key: script_for_destination(&self.destination),
        }
    }
}

/// `GetSerializeSizeForRecipient` (`core:src/wallet/spend.cpp:1050-1053`).
pub fn recipient_size(recipient: &Recipient) -> i64 {
    output_size(&recipient.output())
}

/// `IsDust` of a recipient (`core:src/wallet/spend.cpp:1055-1058`).
pub fn output_is_dust(recipient: &Recipient, dust_relay_fee: FeeRate) -> bool {
    is_dust(&recipient.output(), dust_relay_fee)
}

/// `CreatedTransactionResult` (`core:src/wallet/types.h:50-59`).
#[derive(Clone)]
pub struct CreatedTransaction {
    /// `tx`.
    pub tx: Transaction,
    /// `fee`.
    pub fee: i64,
    /// `fee_reason`.
    pub fee_reason: FeeReason,
    /// `change_pos`.
    pub change_position: Option<u32>,
}

impl fmt::Debug for CreatedTransaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CreatedTransaction(<redacted>)")
    }
}

/// `IsCurrentForAntiFeeSniping` (`core:src/wallet/spend.cpp:980-992`).
fn is_current(chain: &dyn Chain, host: &dyn Host, block: &BlockHash) -> Result<bool, WalletError> {
    const MAX_ANTI_FEE_SNIPING_TIP_AGE: i64 = 8 * 60 * 60;
    if chain.is_initial_block_download()? {
        return Ok(false);
    }
    let found = chain
        .find_block(block)?
        .ok_or_else(|| WalletError::internal("The chain does not know the last block"))?;
    Ok(found.time >= host.time().saturating_sub(MAX_ANTI_FEE_SNIPING_TIP_AGE))
}

/// `DiscourageFeeSniping` (`core:src/wallet/spend.cpp:994-1048`): the transaction cannot be in a block before the next one.
pub fn discourage_fee_sniping(
    tx: &mut Transaction,
    rng: &mut FastRandomContext,
    chain: &dyn Chain,
    host: &dyn Host,
    block: &BlockHash,
    height: i32,
) -> Result<(), WalletError> {
    if tx.inputs.is_empty() {
        return Err(WalletError::internal("The inputs are not there yet"));
    }
    tx.lock_time = 0;
    if is_current(chain, host, block)? {
        tx.lock_time = u32::try_from(height)
            .map_err(|_| WalletError::internal("The wallet has no last block"))?;
        // Now and then further back, for transactions that take long to get to the network.
        if rng.randrange(10) == 0 {
            let back = u32::try_from(rng.randrange(100)).unwrap_or_default();
            tx.lock_time = tx.lock_time.saturating_sub(back);
        }
    }
    if tx.lock_time >= LOCKTIME_THRESHOLD {
        return Err(WalletError::internal("The lock time is no block height"));
    }
    for input in &tx.inputs {
        if !matches!(
            input.sequence,
            MAX_SEQUENCE_NONFINAL | MAX_BIP125_RBF_SEQUENCE
        ) {
            return Err(WalletError::internal(if input.sequence == SEQUENCE_FINAL {
                "An input is final"
            } else {
                "An input has a sequence the wallet does not use"
            }));
        }
    }
    Ok(())
}

/// `CalculateOutputValue` (`core:src/primitives/transaction.h`).
pub(crate) fn output_value(tx: &Transaction) -> i64 {
    tx.outputs
        .iter()
        .fold(0i64, |sum, output| sum.saturating_add(output.value))
}

/// Where the change goes: the script, and the text for the case that there is none and change is needed.
struct ChangeScript {
    script: Script,
    error: String,
}

/// The change script of `CreateTransactionInternal` (`core:src/wallet/spend.cpp:1107-1136`).
fn change_script(
    state: &State,
    coin_control: &CoinControl,
    reserved: &mut ReserveDestination<'_>,
) -> Result<ChangeScript, SpendError> {
    if !matches!(coin_control.change_destination, Destination::None(_)) {
        return Ok(ChangeScript {
            script: script_for_destination(&coin_control.change_destination),
            error: String::new(),
        });
    }
    match reserved.reserve(state, true) {
        Ok(destination) => {
            let script = script_for_destination(&destination);
            if is_valid_destination(&destination) == script.as_bytes().is_empty() {
                return Err(internal_bug("A change address without a script"));
            }
            Ok(ChangeScript {
                script,
                error: String::new(),
            })
        }
        Err(SpendError::Refused(text)) => Ok(ChangeScript {
            script: Script::new(),
            error: format!("Transaction needs a change address, but we can't generate it. {text}"),
        }),
        Err(error) => Err(error),
    }
}

/// Core's answer when there is no fee rate (`core:src/wallet/spend.cpp:1174`, `core:src/wallet/rpc/spend.cpp:1459`).
pub(crate) const NO_FEE_ESTIMATE: &str =
    "Fee estimation failed. Fallbackfee is disabled. Wait a few blocks or enable -fallbackfee.";

/// Core's answer to a fee rate below what there has to be (`core:src/wallet/spend.cpp:1159-1170`,
/// `core:src/wallet/rpc/spend.cpp:1445-1455`).
pub(crate) fn fee_rate_too_low(
    st: &Storage,
    wanted: FeeRate,
    minimum: &MinimumFeeRate,
) -> Result<String, WalletError> {
    let text = |rate: FeeRate| rate.to_text(FeeRateFormat::SatVb);
    let mut message = format!(
        "Fee rate ({}) is lower than the minimum fee rate setting ({}).",
        text(wanted),
        text(minimum.fee_rate)
    );
    if minimum.reason == FeeReason::Required {
        message.push_str(&format!(
            "\nConsider modifying -mintxfee ({}) or -minrelaytxfee ({}).",
            text(FeeRate::from_sat_per_kvb(st.args.min_fee)),
            text(FeeRate::from_sat_per_kvb(st.chain.relay_min_fee()?))
        ));
    }
    Ok(message)
}

/// The fee rate is the caller's, or there is none (`core:src/wallet/spend.cpp:1156-1175`).
fn check_fee_rate(
    st: &Storage,
    coin_control: &CoinControl,
    minimum: &MinimumFeeRate,
) -> Result<(), SpendError> {
    if let Some(wanted) = coin_control.fee_rate
        && minimum.fee_rate > wanted
    {
        return Err(fee_rate_too_low(st, wanted, minimum)?.into());
    }
    if minimum.reason == FeeReason::Fallback && !st.args.allow_fallback_fee() {
        return Err(NO_FEE_ESTIMATE.into());
    }
    Ok(())
}

/// Why `SelectCoins` gave nothing (`core:src/wallet/spend.cpp:1221-1243`).
fn selection_failed(
    error: SpendError,
    preset: &CoinsResult,
    available: &CoinsResult,
    recipients_sum: i64,
    selection_target: i64,
) -> SpendError {
    match &error {
        SpendError::Refused(text) if text.is_empty() => {}
        _ => return error,
    }
    let balance = preset
        .total_amount()
        .saturating_add(available.total_amount());
    if balance >= recipients_sum {
        for coins in [preset, available] {
            if coins.size() > 0 && coins.effective_total_amount().is_none() {
                return internal_bug("Coins without effective values");
            }
        }
        let effective = preset
            .effective_total_amount()
            .unwrap_or_default()
            .saturating_add(available.effective_total_amount().unwrap_or_default());
        if effective < selection_target {
            return format!(
                "The total exceeds your balance when the {} transaction fee is included.",
                format_money(selection_target.saturating_sub(recipients_sum))
            )
            .into();
        }
    }
    "Insufficient funds".into()
}

/// The order of the inputs: those that the caller selected first, in the order of the selection
/// (`core:src/wallet/spend.cpp:1275-1292`).
fn selected_first(coin_control: &CoinControl, one: &Output, other: &Output) -> Ordering {
    let position = |coin: &Output| coin_control.selection_position(&coin.outpoint());
    match (position(one), position(other)) {
        (Some(one), Some(other)) => one.cmp(&other),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

/// The inputs (`core:src/wallet/spend.cpp:1302-1325`), and whether the lock time may be set.
fn add_inputs(
    st: &Storage,
    coin_control: &CoinControl,
    tx: &mut Transaction,
    coins: &[Arc<Output>],
) -> bool {
    let mut anti_fee_sniping = true;
    let replaceable = coin_control.signal_bip125_rbf.unwrap_or(st.args.signal_rbf);
    let default_sequence = if replaceable {
        MAX_BIP125_RBF_SEQUENCE
    } else {
        MAX_SEQUENCE_NONFINAL
    };
    for coin in coins {
        let outpoint = coin.outpoint();
        let sequence = coin_control.sequence(&outpoint);
        if sequence.is_some() {
            anti_fee_sniping = false;
        }
        let (script_sig, witness) = coin_control.scripts(&outpoint);
        tx.inputs.push(TxIn {
            prevout: outpoint,
            script_sig: script_sig.cloned().unwrap_or_default(),
            sequence: sequence.unwrap_or(default_sequence),
            witness: witness.cloned().unwrap_or_default(),
        });
    }
    if let Some(lock_time) = coin_control.lock_time {
        tx.lock_time = lock_time;
        anti_fee_sniping = false;
    }
    anti_fee_sniping
}

/// What the fee takes from the recipients that pay it (`core:src/wallet/spend.cpp:1356-1388`).
fn subtract_fee(
    tx: &mut Transaction,
    recipients: &[Recipient],
    change_position: Option<usize>,
    to_reduce: i64,
    dust_relay_fee: FeeRate,
) -> Result<(), SpendError> {
    let payers = recipients.iter().filter(|one| one.subtract_fee).count();
    let payers = i64::try_from(payers).unwrap_or(i64::MAX);
    let share = to_reduce.checked_div(payers).unwrap_or_default();
    let mut remainder = to_reduce.checked_rem(payers).unwrap_or_default();
    let outputs = tx
        .outputs
        .iter_mut()
        .enumerate()
        .filter(|(index, _)| Some(*index) != change_position)
        .map(|(_, output)| output);
    for (output, recipient) in outputs.zip(recipients) {
        if !recipient.subtract_fee {
            continue;
        }
        output.value = output.value.saturating_sub(share);
        // "first receiver pays the remainder not divisible by output count"
        output.value = output.value.saturating_sub(std::mem::take(&mut remainder));
        if is_dust(output, dust_relay_fee) {
            return Err(if output.value < 0 {
                "The transaction amount is too small to pay the fee"
            } else {
                "The transaction amount is too small to send after the fee has been deducted"
            }
            .into());
        }
    }
    Ok(())
}

/// What `CreateTransactionInternal` knows before it selects coins.
struct Plan {
    params: CoinSelectionParams,
    minimum: MinimumFeeRate,
    change: ChangeScript,
    dust_relay_fee: FeeRate,
    recipients_sum: i64,
    selection_target: i64,
}

/// The first part of `CreateTransactionInternal` (`core:src/wallet/spend.cpp:1072-1202`).
fn plan(
    st: &Storage,
    state: &State,
    recipients: &[Recipient],
    coin_control: &CoinControl,
    reserved: &mut ReserveDestination<'_>,
    rng: &mut FastRandomContext,
) -> Result<Plan, SpendError> {
    let mut params = CoinSelectionParams {
        avoid_partial_spends: coin_control.avoid_partial_spends,
        include_unsafe_inputs: coin_control.include_unsafe_inputs,
        version: coin_control.version,
        ..CoinSelectionParams::default()
    };
    let max_weight = coin_control.max_tx_weight.unwrap_or(MAX_STANDARD_TX_WEIGHT);
    params.max_tx_weight = Some(max_weight);
    const MINIMUM: i32 = MIN_STANDARD_TX_NONWITNESS_SIZE * SCALE;
    if !(MINIMUM..=MAX_STANDARD_TX_WEIGHT).contains(&max_weight) {
        return Err(format!(
            "Maximum transaction weight must be between {MINIMUM} and {MAX_STANDARD_TX_WEIGHT}"
        )
        .into());
    }
    params.long_term_feerate = FeeRate::from_sat_per_kvb(st.args.consolidate_feerate);

    // Version, lock time, how many inputs, marker and flag and how many witness elements; and how many outputs.
    let mut no_inputs = size_of_compact_size(count(recipients.len())).saturating_add(10);
    let mut recipients_sum = 0i64;
    let dust_relay_fee = FeeRate::from_sat_per_kvb(st.chain.relay_dust_fee()?);
    for recipient in recipients {
        if output_is_dust(recipient, dust_relay_fee) {
            return Err("Transaction amount too small".into());
        }
        no_inputs = no_inputs.saturating_add(recipient_size(recipient));
        recipients_sum = recipients_sum.saturating_add(recipient.amount);
        params.subtract_fee_outputs |= recipient.subtract_fee;
    }
    params.tx_noinputs_size = int(no_inputs);

    let change = change_script(state, coin_control, reserved)?;
    let change_prototype = prototype(change.script.clone());
    params.change_output_size = int(output_size(&change_prototype));
    params.change_spend_size = match maximum_signed_input_size(st, state, &change_prototype, None) {
        // "If the wallet doesn't know how to sign change output, assume p2sh-p2wpkh"
        -1 => DUMMY_NESTED_P2WPKH_INPUT_SIZE,
        size => size,
    };

    params.discard_feerate = discard_rate(st)?;
    let minimum = minimum_fee_rate(st, coin_control)?;
    params.effective_feerate = minimum.fee_rate;
    check_fee_rate(st, coin_control, &minimum)?;

    let change_spend_fee = params.discard_feerate.fee(params.change_spend_size);
    params.change_fee = params.effective_feerate.fee(params.change_output_size);
    params.cost_of_change = change_spend_fee.saturating_add(params.change_fee);
    let payments = i64::try_from(recipients.len()).unwrap_or(i64::MAX);
    let average = recipients_sum
        .checked_div(payments)
        .ok_or_else(|| internal_bug("There is no recipient"))?;
    params.min_change_target = generate_change_target(average, params.change_fee, rng);
    let dust = dust_threshold(&change_prototype, params.discard_feerate);
    params.min_viable_change = dust.max(change_spend_fee.saturating_add(1));

    let not_input_fees = params
        .effective_feerate
        .fee(if params.subtract_fee_outputs {
            0
        } else {
            params.tx_noinputs_size
        });
    let selection_target = recipients_sum.saturating_add(not_input_fees);
    if selection_target == 0 && !coin_control.has_selected() {
        return Err("Transaction requires one destination of non-zero value, a non-zero feerate, or a pre-selected input".into());
    }
    Ok(Plan {
        params,
        minimum,
        change,
        dust_relay_fee,
        recipients_sum,
        selection_target,
    })
}

/// The part of `CreateTransactionInternal` that selects (`core:src/wallet/spend.cpp:1204-1243`).
fn select(
    st: &Storage,
    state: &State,
    coin_control: &CoinControl,
    plan: &Plan,
    rng: &mut FastRandomContext,
) -> Result<SelectionResult, SpendError> {
    let mut preset = CoinsResult::default();
    if coin_control.has_selected() {
        preset = fetch_selected_inputs(st, state, coin_control, &plan.params)?;
    }
    let mut available = CoinsResult::default();
    if coin_control.allow_other_inputs {
        available = available_coins(
            st,
            state,
            Some(coin_control),
            Some(plan.params.effective_feerate),
            &CoinFilterParams::default(),
        )?;
    }
    select_coins(
        st,
        &mut available,
        &preset,
        plan.selection_target,
        coin_control,
        &plan.params,
        rng,
    )
    .map_err(|error| {
        selection_failed(
            error,
            &preset,
            &available,
            plan.recipients_sum,
            plan.selection_target,
        )
    })
}

/// The outputs, with the change if there is any, and where that is (`core:src/wallet/spend.cpp:1252-1270`).
fn add_outputs(
    tx: &mut Transaction,
    recipients: &[Recipient],
    plan: &Plan,
    change_amount: i64,
    change_position: Option<u32>,
    rng: &mut FastRandomContext,
) -> Result<Option<usize>, SpendError> {
    tx.outputs = recipients.iter().map(Recipient::output).collect();
    if change_amount <= 0 {
        return Ok(None);
    }
    let len = tx.outputs.len();
    let position = match change_position {
        None => usize::try_from(rng.randrange(count(len).saturating_add(1))).unwrap_or(len),
        Some(position) => usize::try_from(position).unwrap_or(usize::MAX),
    };
    if position > len {
        return Err("Transaction change output index out of range".into());
    }
    tx.outputs.insert(
        position,
        TxOut {
            value: change_amount,
            script_pub_key: plan.change.script.clone(),
        },
    );
    Ok(Some(position))
}

/// `CreateTransactionInternal` (`core:src/wallet/spend.cpp:1060-1440`).
fn create_transaction_internal(
    st: &Storage,
    state: &State,
    recipients: &[Recipient],
    change_position: Option<u32>,
    coin_control: &CoinControl,
    sign: bool,
) -> Result<CreatedTransaction, SpendError> {
    let mut rng = random_context(st.host.as_ref());
    let change_type = state.transaction_change_type(
        st,
        coin_control.change_type.or(st.args.change_type),
        recipients,
    );
    let mut reserved = ReserveDestination::new(st, change_type);
    let plan = plan(st, state, recipients, coin_control, &mut reserved, &mut rng)?;
    let params = &plan.params;
    let selection = select(st, state, coin_control, &plan, &mut rng)?;

    let mut tx = Transaction {
        version: coin_control.version,
        inputs: Vec::new(),
        outputs: Vec::new(),
        lock_time: 0,
    };
    let change_amount = selection.change(params.min_viable_change, params.change_fee)?;
    let change_position = add_outputs(
        &mut tx,
        recipients,
        &plan,
        change_amount,
        change_position,
        &mut rng,
    )?;

    let mut coins = selection.shuffled_input_vector(&mut random_context(st.host.as_ref()));
    if coin_control.has_selected() && coin_control.has_selected_order() {
        coins.sort_by(|one, other| selected_first(coin_control, one, other));
    }
    if add_inputs(st, coin_control, &mut tx, &coins) {
        discourage_fee_sniping(
            &mut tx,
            &mut rng,
            st.chain.as_ref(),
            st.host.as_ref(),
            &state.last_block_hash(),
            state.last_block_height(),
        )?;
    }

    let sizes = maximum_signed_tx_size(st, state, &tx, Some(coin_control))?
        .ok_or("Missing solving data for estimating transaction size")?;
    let fee_needed = params
        .effective_feerate
        .fee(int(sizes.virtual_size))
        .saturating_add(selection.total_bump_fees());
    let selected = selection.selected_value();
    let mut fee = selected.saturating_sub(output_value(&tx));
    if fee < 0 {
        return Err(internal_bug("Fee paid < 0"));
    }

    // What is paid too much goes to the change.
    if let Some(change) = change_position.and_then(|index| tx.outputs.get_mut(index))
        && fee_needed < fee
    {
        change.value = change.value.saturating_add(fee.saturating_sub(fee_needed));
        fee = selected.saturating_sub(output_value(&tx));
        if fee_needed != fee {
            return Err(internal_bug("Change adjustment: Fee needed != fee paid"));
        }
    }

    if params.subtract_fee_outputs {
        subtract_fee(
            &mut tx,
            recipients,
            change_position,
            fee_needed.saturating_sub(fee),
            plan.dust_relay_fee,
        )?;
        fee = selected.saturating_sub(output_value(&tx));
        if fee_needed != fee {
            return Err(internal_bug("SFFO: Fee needed != fee paid"));
        }
    }
    if fee_needed > fee {
        return Err(internal_bug("Fee needed > fee paid"));
    }

    if plan.change.script.as_bytes().is_empty() && change_position.is_some() {
        return Err(plan.change.error.into());
    }
    // The fee limit is checked before signing, not after as Core does: a transaction the wallet
    // refuses to commit is never signed. One that is also unsignable or too heavy therefore gets
    // this error, not Core's (spec/03b WT-609, kept on purpose).
    if fee > st.args.max_tx_fee {
        return Err(MAX_FEE_EXCEEDED.into());
    }
    if sign && !state.sign_own_transaction(st, &mut tx) {
        return Err("Signing transaction failed".into());
    }
    check_result(st, &tx, sign, &sizes, fee)?;

    // The address of the change counts as used, with change or without.
    reserved.keep();

    let waste = selection
        .waste()
        .ok_or_else(|| internal_bug("A selection without a waste"))?;
    st.wallet_log(format!(
        "Coin Selection: Algorithm:{}, Waste Metric Score:{waste}",
        selection.algo().name()
    ));
    st.wallet_log(format!(
        "Fee Calculation: Fee:{fee} Bytes:{}, Source: {}",
        sizes.virtual_size,
        plan.minimum.reason.text()
    ));
    Ok(CreatedTransaction {
        tx,
        fee,
        fee_reason: plan.minimum.reason,
        change_position: change_position.and_then(|index| u32::try_from(index).ok()),
    })
}

/// The limits at the end of `CreateTransactionInternal` (`core:src/wallet/spend.cpp:1413-1430`).
fn check_result(
    st: &Storage,
    tx: &Transaction,
    sign: bool,
    sizes: &TxSize,
    fee: i64,
) -> Result<(), SpendError> {
    let weight = if sign {
        transaction_weight(tx)
    } else {
        sizes.weight
    };
    if weight > i64::from(MAX_STANDARD_TX_WEIGHT) {
        return Err("Transaction too large".into());
    }
    if fee > st.args.max_tx_fee {
        return Err(MAX_FEE_EXCEEDED.into());
    }
    if st.args.reject_long_chains {
        st.chain.check_chain_limits(tx)??;
    }
    Ok(())
}

/// `CreateTransaction` (`core:src/wallet/spend.cpp:1442-1494`).
pub fn create_transaction(
    st: &Storage,
    state: &State,
    recipients: &[Recipient],
    change_position: Option<u32>,
    coin_control: &CoinControl,
    sign: bool,
) -> Result<CreatedTransaction, SpendError> {
    if recipients.is_empty() {
        return Err("Transaction must have at least one recipient".into());
    }
    if recipients.iter().any(|recipient| recipient.amount < 0) {
        return Err("Transaction amounts must not be negative".into());
    }
    let ungrouped =
        create_transaction_internal(st, state, recipients, change_position, coin_control, sign)?;
    let max_aps_fee = st.args.max_aps_fee;
    if ungrouped.fee <= 0 || max_aps_fee <= -1 || coin_control.avoid_partial_spends {
        return Ok(ungrouped);
    }

    // Once more with the coins of each address together.
    let mut grouped_control = coin_control.clone();
    grouped_control.avoid_partial_spends = true;
    let change = ungrouped
        .change_position
        .and_then(|index| ungrouped.tx.outputs.get(usize::try_from(index).ok()?));
    if let Some(change) = change {
        // "Reuse the change destination from the first creation attempt to avoid skipping BIP44 indexes"
        grouped_control.change_destination = extract_destination(&change.script_pub_key).1;
    }
    match create_transaction_internal(
        st,
        state,
        recipients,
        change_position,
        &grouped_control,
        sign,
    ) {
        Ok(grouped) => {
            let use_grouped = grouped.fee <= ungrouped.fee.saturating_add(max_aps_fee);
            st.wallet_log(format!(
                "Fee non-grouped = {}, grouped = {}, using {}",
                ungrouped.fee,
                grouped.fee,
                if use_grouped {
                    "grouped"
                } else {
                    "non-grouped"
                }
            ));
            Ok(if use_grouped { grouped } else { ungrouped })
        }
        Err(SpendError::Refused(_)) => Ok(ungrouped),
        Err(error) => Err(error),
    }
}

/// `FundTransaction` (`core:src/wallet/spend.cpp:1496-1548`): inputs and change for a transaction without outputs, which are the
/// recipients.
pub fn fund_transaction(
    st: &Storage,
    state: &mut State,
    tx: &Transaction,
    recipients: &[Recipient],
    change_position: Option<u32>,
    lock_unspents: bool,
    mut coin_control: CoinControl,
) -> Result<CreatedTransaction, SpendError> {
    if !tx.outputs.is_empty() {
        return Err(internal_bug("The outputs are not recipients"));
    }
    coin_control.lock_time = Some(tx.lock_time);
    coin_control.version = tx.version;

    let prevouts: BTreeSet<OutPoint> = tx.inputs.iter().map(|input| input.prevout).collect();
    let foreign: Vec<OutPoint> = prevouts
        .into_iter()
        .filter(|prevout| !state.is_mine_output(st, prevout))
        .collect();
    // Core asks for those of the wallet as well, and does not look at them. The node says whether an external input
    // is unspent; its value and script are never the node's word (`spec/03b` WT-411): an understated value would be
    // paid as fee beyond the one reported. They come from the wallet's record where it has the transaction, and else
    // from the transaction that made the output, checked by its txid.
    let mut coins: std::collections::BTreeMap<OutPoint, TxOut> = std::collections::BTreeMap::new();
    if !foreign.is_empty() {
        let found = st.chain.find_coins(&foreign)?;
        let unspent: Vec<OutPoint> = foreign
            .into_iter()
            .zip(found)
            .filter_map(|(prevout, coin)| coin.map(|_| prevout))
            .collect();
        let unrecorded: Vec<OutPoint> = unspent
            .iter()
            .filter(|prevout| state.output(prevout).is_none())
            .copied()
            .collect();
        let made = outputs_of(st.chain.as_ref(), &unrecorded)?;
        coins.extend(
            unrecorded
                .into_iter()
                .zip(made)
                .filter_map(|(prevout, out)| Some((prevout, out?))),
        );
        for prevout in unspent {
            if let Some(out) = state.output(&prevout) {
                coins.insert(prevout, out.clone());
            }
        }
    }
    for input in &tx.inputs {
        let preset = coin_control.select(input.prevout);
        if !state.is_mine_output(st, &input.prevout) {
            let Some(out) = coins.get(&input.prevout) else {
                return Err("Unable to find UTXO for external input".into());
            };
            preset.output = Some(out.clone());
        }
        preset.sequence = Some(input.sequence);
        preset.script_sig = Some(input.script_sig.clone());
        preset.script_witness = Some(input.witness.clone());
    }

    let created = create_transaction(st, state, recipients, change_position, &coin_control, false)?;
    if lock_unspents {
        for input in &created.tx.inputs {
            state.lock_coin(st, input.prevout, false)?;
        }
    }
    Ok(created)
}
