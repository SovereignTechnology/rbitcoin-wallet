//! Which coins there are (`core:src/wallet/spend.cpp:194-566`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use rbw_coinselect::{
    CoinSelectionParams, FastRandomContext, FeeRate, Output, OutputType, Utxo, order,
};
use rbw_descriptor::{ScriptId, SigningProvider};
use rbw_keys::amount::MAX_MONEY;
use rbw_keys::solver::{TxoutType, solve};
use rbw_keys::{Destination, OutPoint, TxOut, Txid, extract_destination};
use rbw_walletdb::flags::WalletFlags;

use super::size::{maximum_signed_input_size, maximum_signed_input_size_with};
use super::{SpendError, internal_bug};
use crate::chain::ChainError;
use crate::coincontrol::{CoinControl, DEFAULT_MAX_DEPTH, DEFAULT_MIN_DEPTH};
use crate::error::WalletError;
use crate::policy::{int, virtual_size};
use crate::wallet::{State, Storage, TRUC_VERSION};

/// `CoinsResult` (`core:src/wallet/spend.h:45-72`): coins by type. `Debug` shows nothing of it.
#[derive(Clone, Default)]
pub struct CoinsResult {
    /// `coins`.
    pub coins: BTreeMap<OutputType, Vec<Output>>,
    /// `total_amount`.
    total_amount: i64,
    /// `total_effective_amount`.
    total_effective_amount: Option<i64>,
}

impl fmt::Debug for CoinsResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CoinsResult({} coins)", self.size())
    }
}

impl CoinsResult {
    /// `Size`.
    pub fn size(&self) -> usize {
        self.coins.values().map(Vec::len).sum()
    }

    /// `All`.
    pub fn all(&self) -> Vec<Output> {
        self.coins.values().flatten().cloned().collect()
    }

    /// `TypesCount`.
    pub fn types_count(&self) -> usize {
        self.coins.len()
    }

    /// `Erase` (`core:src/wallet/spend.cpp:213-227`).
    pub fn erase(&mut self, gone: &BTreeSet<OutPoint>) {
        let (amount, effective) = (&mut self.total_amount, &mut self.total_effective_amount);
        for coins in self.coins.values_mut() {
            coins.retain(|coin| {
                if !gone.contains(&coin.outpoint()) {
                    return true;
                }
                *amount = amount.saturating_sub(coin.value());
                if let Ok(value) = coin.effective_value() {
                    *effective = effective.map(|sum| sum.saturating_sub(value));
                }
                false
            });
        }
    }

    /// `Shuffle` (`core:src/wallet/spend.cpp:229-234`).
    pub fn shuffle(&mut self, rng: &mut FastRandomContext) {
        for coins in self.coins.values_mut() {
            order::shuffle(coins, rng);
        }
    }

    /// `Add` (`core:src/wallet/spend.cpp:236-244`).
    pub fn add(&mut self, kind: OutputType, coin: Output) {
        self.total_amount = self.total_amount.saturating_add(coin.value());
        if let Ok(value) = coin.effective_value() {
            let sum = self.total_effective_amount.unwrap_or_default();
            self.total_effective_amount = Some(sum.saturating_add(value));
        }
        self.coins.entry(kind).or_default().push(coin);
    }

    /// `GetTotalAmount`.
    pub fn total_amount(&self) -> i64 {
        self.total_amount
    }

    /// `GetEffectiveTotalAmount`.
    pub fn effective_total_amount(&self) -> Option<i64> {
        self.total_effective_amount
    }

    /// `GetAppropriateTotal`.
    pub fn appropriate_total(&self, subtract_fee_outputs: bool) -> Option<i64> {
        if subtract_fee_outputs {
            Some(self.total_amount)
        } else {
            self.total_effective_amount
        }
    }
}

/// `CoinFilterParams` (`core:src/wallet/spend.h:74-90`).
#[derive(Debug, Clone, Copy)]
pub struct CoinFilterParams {
    /// `min_amount`.
    pub min_amount: i64,
    /// `max_amount`.
    pub max_amount: i64,
    /// `min_sum_amount`: no more coins when they have so much.
    pub min_sum_amount: i64,
    /// `max_count`: no more coins than that, if it is not zero.
    pub max_count: u64,
    /// `include_immature_coinbase`.
    pub include_immature_coinbase: bool,
    /// `skip_locked`.
    pub skip_locked: bool,
    /// `check_version_trucness`: unconfirmed coins have to go with the version of the transaction.
    pub check_version_trucness: bool,
}

impl Default for CoinFilterParams {
    fn default() -> Self {
        Self {
            min_amount: 1,
            max_amount: MAX_MONEY,
            min_sum_amount: MAX_MONEY,
            max_count: 0,
            include_immature_coinbase: false,
            skip_locked: true,
            check_version_trucness: true,
        }
    }
}

/// `GetOutputType` (`core:src/wallet/spend.cpp:246-261`).
fn output_type(kind: TxoutType, from_p2sh: bool) -> OutputType {
    match kind {
        TxoutType::WitnessV1Taproot => OutputType::Bech32m,
        TxoutType::WitnessV0KeyHash | TxoutType::WitnessV0ScriptHash if from_p2sh => {
            OutputType::P2shSegwit
        }
        TxoutType::WitnessV0KeyHash | TxoutType::WitnessV0ScriptHash => OutputType::Bech32,
        TxoutType::ScriptHash | TxoutType::PubKeyHash => OutputType::Legacy,
        _ => OutputType::Unknown,
    }
}

/// `COutPoint::ToString` (`core:src/primitives/transaction.cpp:21-24`).
pub(crate) fn outpoint_text(outpoint: &OutPoint) -> String {
    let txid: String = outpoint.txid.to_string().chars().take(10).collect();
    format!("COutPoint({txid}, {})", outpoint.index)
}

/// Core's `at()` of a bump fee that is not there.
fn bump_fee(fees: &BTreeMap<OutPoint, i64>, outpoint: &OutPoint) -> Result<i64, WalletError> {
    fees.get(outpoint)
        .copied()
        .ok_or_else(|| WalletError::Exception("map::at".to_owned()))
}

/// Whether the wallet has the transaction of an output in a block. Then there are no ancestors to pay for, and the node
/// is not asked, because what it answers is paid (WT-423).
fn is_in_a_block(state: &State, outpoint: &OutPoint) -> bool {
    state
        .wallet_tx(&outpoint.txid)
        .is_some_and(|tx| state.depth(tx) > 0)
}

/// The outputs that the node is asked about.
fn not_in_a_block(state: &State, outpoints: &[OutPoint]) -> Vec<OutPoint> {
    outpoints
        .iter()
        .filter(|outpoint| !is_in_a_block(state, outpoint))
        .copied()
        .collect()
}

/// `calculateIndividualBumpFees`. An output of a block costs nothing.
fn individual_bump_fees(
    st: &Storage,
    state: &State,
    outpoints: &[OutPoint],
    target: FeeRate,
) -> Result<BTreeMap<OutPoint, i64>, ChainError> {
    let asked = not_in_a_block(state, outpoints);
    let mut fees = if asked.is_empty() {
        BTreeMap::new()
    } else {
        st.chain.individual_bump_fees(&asked, target)?
    };
    for outpoint in outpoints {
        if is_in_a_block(state, outpoint) {
            fees.insert(*outpoint, 0);
        }
    }
    Ok(fees)
}

/// `calculateCombinedBumpFee`. An output of a block costs nothing.
pub(crate) fn combined_bump_fee(
    st: &Storage,
    state: &State,
    outpoints: &[OutPoint],
    target: FeeRate,
) -> Result<Option<i64>, ChainError> {
    let asked = not_in_a_block(state, outpoints);
    if asked.is_empty() {
        return Ok(Some(0));
    }
    st.chain.combined_bump_fee(&asked, target)
}

/// `FetchSelectedInputs` (`core:src/wallet/spend.cpp:265-314`): the coins that the caller selected.
pub fn fetch_selected_inputs(
    st: &Storage,
    state: &State,
    coin_control: &CoinControl,
    params: &CoinSelectionParams,
) -> Result<CoinsResult, SpendError> {
    let mut result = CoinsResult::default();
    let selected = coin_control.list_selected();
    let bump_fees = individual_bump_fees(st, state, &selected, params.effective_feerate)?;
    for outpoint in selected {
        let mut input_bytes =
            coin_control
                .input_weight(&outpoint)
                .map_or(-1, |weight| match weight {
                    -1 => -1,
                    weight => int(virtual_size(weight)),
                });
        let output = if let Some(output) = state.txo(&outpoint) {
            if input_bytes == -1 {
                input_bytes = maximum_signed_input_size(st, state, output, Some(coin_control));
            }
            let Some(parent) = state.wallet_tx(&outpoint.txid) else {
                return Err(internal_bug("A coin without its transaction"));
            };
            let version = parent.tx().version;
            if state.depth(parent) == 0 {
                if version == TRUC_VERSION && coin_control.version != TRUC_VERSION {
                    return Err(format!(
                        "Can't spend unconfirmed version 3 pre-selected input with a version {} tx",
                        coin_control.version
                    )
                    .into());
                }
                if coin_control.version == TRUC_VERSION && version != TRUC_VERSION {
                    return Err(format!(
                        "Can't spend unconfirmed version {version} pre-selected input with a version 3 tx"
                    )
                    .into());
                }
            }
            output
        } else {
            coin_control.external_output(&outpoint).ok_or_else(|| {
                format!("Not found pre-selected input {}", outpoint_text(&outpoint))
            })?
        };
        if input_bytes == -1 {
            input_bytes = maximum_signed_input_size_with(
                st,
                output,
                &outpoint,
                Some(&coin_control.external_provider),
                Some(coin_control),
            );
        }
        if input_bytes == -1 {
            return Err(format!(
                "Not solvable pre-selected input {}",
                outpoint_text(&outpoint)
            )
            .into());
        }
        // Nothing is selected among them, so most of it does not matter.
        let utxo = Utxo {
            outpoint,
            txout: output.clone(),
            depth: 0,
            input_bytes,
            solvable: true,
            safe: true,
            time: 0,
            from_me: false,
        };
        let mut coin = Output::with_feerate(utxo, params.effective_feerate);
        coin.apply_bump_fee(bump_fee(&bump_fees, &outpoint)?)?;
        result.add(OutputType::Unknown, coin);
    }
    Ok(result)
}

/// What one transaction is to all its coins.
#[derive(Clone, Copy)]
struct TxCheck {
    ok: bool,
    safe: bool,
}

/// The part of `AvailableCoins` about the transaction of a coin (`core:src/wallet/spend.cpp:349-421`).
fn check_tx(
    st: &Storage,
    state: &State,
    txid: &Txid,
    coin_control: Option<&CoinControl>,
    params: &CoinFilterParams,
    trusted_parents: &mut BTreeSet<Txid>,
) -> Result<TxCheck, WalletError> {
    const NO: TxCheck = TxCheck {
        ok: false,
        safe: false,
    };
    let Some(tx) = state.wallet_tx(txid) else {
        return Ok(NO);
    };
    let depth = state.depth(tx);
    if state.is_immature_coin_base(tx) && !params.include_immature_coinbase {
        return Ok(NO);
    }
    if depth < 0 || (depth == 0 && !tx.in_mempool()) {
        return Ok(NO);
    }
    let mut safe = state.cached_tx_is_trusted_with(st, tx, trusted_parents);
    // It replaces another, or was replaced: after a reorganization both could be in the chain.
    if depth == 0 && (tx.replaces.is_some() || tx.replaced_by.is_some()) {
        safe = false;
    }
    if depth == 0 && params.check_version_trucness {
        let Some(control) = coin_control else {
            return Err(WalletError::internal(
                "The version of a transaction is asked for without one",
            ));
        };
        let truc = tx.tx().version == TRUC_VERSION;
        if control.version == TRUC_VERSION {
            if !truc || tx.truc_child_in_mempool.is_some() {
                return Ok(NO);
            }
            // With a parent of its own a child would be the third generation.
            if st.chain.transaction_ancestry(txid)?.ancestors > 1 {
                return Ok(NO);
            }
        } else if truc {
            return Ok(NO);
        }
    }
    let only_safe = coin_control.is_none_or(|control| !control.include_unsafe_inputs);
    if only_safe && !safe {
        return Ok(NO);
    }
    let min_depth = coin_control.map_or(DEFAULT_MIN_DEPTH, |control| control.min_depth);
    let max_depth = coin_control.map_or(DEFAULT_MAX_DEPTH, |control| control.max_depth);
    if depth < min_depth || depth > max_depth {
        return Ok(NO);
    }
    Ok(TxCheck { ok: true, safe })
}

/// The type of a coin, and how many bytes the input that spends it has. `None` when the script of a solvable P2SH coin is not
/// known (`core:src/wallet/spend.cpp:446-469`).
fn solve_coin(
    st: &Storage,
    state: &State,
    output: &TxOut,
    coin_control: Option<&CoinControl>,
) -> Option<(OutputType, i32)> {
    let provider = state.solving_provider(st, &output.script_pub_key);
    let input_bytes = maximum_signed_input_size_with(
        st,
        output,
        &OutPoint::default(),
        provider.as_ref(),
        coin_control,
    );
    let (mut kind, solutions) = solve(&output.script_pub_key);
    let mut from_p2sh = false;
    if kind == TxoutType::ScriptHash && input_bytes > -1 {
        let hash = <[u8; 20]>::try_from(solutions.first()?.as_slice()).ok()?;
        let script = provider?.get_cscript(&ScriptId(hash))?;
        kind = solve(&script).0;
        from_p2sh = true;
    }
    Some((output_type(kind, from_p2sh), input_bytes))
}

/// `AvailableCoins` (`core:src/wallet/spend.cpp:316-522`).
///
/// Core goes through its coins in no order. Ours is that of the outpoints, so that the same random numbers give the same
/// transaction.
pub fn available_coins(
    st: &Storage,
    state: &State,
    coin_control: Option<&CoinControl>,
    feerate: Option<FeeRate>,
    params: &CoinFilterParams,
) -> Result<CoinsResult, WalletError> {
    let mut result = CoinsResult::default();
    let mut truc_coins: Vec<(OutputType, Output)> = Vec::new();
    let mut truc_values: BTreeMap<Txid, i64> = BTreeMap::new();
    let allow_used_addresses = !st.is_flag_set(WalletFlags::AVOID_REUSE)
        || coin_control.is_some_and(|control| !control.avoid_address_reuse);
    let mut outpoints = Vec::new();
    let mut trusted_parents = BTreeSet::new();
    let mut checked: BTreeMap<Txid, TxCheck> = BTreeMap::new();
    for (outpoint, output) in state.txos() {
        let check = match checked.get(&outpoint.txid) {
            Some(check) => *check,
            None => {
                let check = check_tx(
                    st,
                    state,
                    &outpoint.txid,
                    coin_control,
                    params,
                    &mut trusted_parents,
                )?;
                checked.insert(outpoint.txid, check);
                check
            }
        };
        if !check.ok {
            continue;
        }
        let Some(tx) = state.wallet_tx(&outpoint.txid) else {
            continue;
        };
        if output.value < params.min_amount
            || output.value > params.max_amount
            // The caller has them already.
            || coin_control.is_some_and(|control| control.is_selected(outpoint))
            || (state.is_locked_coin(outpoint) && params.skip_locked)
            || state.is_spent(outpoint)
            || (!allow_used_addresses && state.is_spent_key(&output.script_pub_key))
        {
            continue;
        }
        let from_me = state.cached_tx_is_from_me(tx);
        let Some((kind, input_bytes)) = solve_coin(st, state, output, coin_control) else {
            continue;
        };
        let depth = state.depth(tx);
        let utxo = Utxo {
            outpoint: *outpoint,
            txout: output.clone(),
            depth,
            input_bytes,
            solvable: input_bytes > -1,
            safe: check.safe,
            time: tx.tx_time(),
            from_me,
        };
        let coin = match feerate {
            Some(feerate) => Output::with_feerate(utxo, feerate),
            None => Output::new(utxo),
        };
        if tx.tx().version == TRUC_VERSION && depth == 0 && params.check_version_trucness {
            let value = truc_values.entry(outpoint.txid).or_default();
            *value = value.saturating_add(output.value);
            truc_coins.push((kind, coin));
        } else {
            result.add(kind, coin);
        }
        outpoints.push(*outpoint);

        // Core gives these back without bump fees.
        if params.min_sum_amount != MAX_MONEY && result.total_amount() >= params.min_sum_amount {
            return Ok(result);
        }
        let size = u64::try_from(result.size()).unwrap_or(u64::MAX);
        if params.max_count > 0 && size >= params.max_count {
            return Ok(result);
        }
    }

    // The coins of one unconfirmed version 3 transaction: the one that has the most.
    if params.check_version_trucness {
        let mut most: Option<(&Txid, i64)> = None;
        for (txid, value) in &truc_values {
            if most.is_none_or(|(_, best)| best < *value) {
                most = Some((txid, *value));
            }
        }
        for (kind, coin) in truc_coins {
            if most.is_some_and(|(txid, _)| *txid == coin.outpoint().txid) {
                result.add(kind, coin);
            }
        }
    }

    if let Some(feerate) = feerate {
        let bump_fees = individual_bump_fees(st, state, &outpoints, feerate)?;
        for coin in result.coins.values_mut().flatten() {
            let fee = bump_fee(&bump_fees, &coin.outpoint())?;
            coin.apply_bump_fee(fee)
                .map_err(|violation| WalletError::internal(violation.text()))?;
        }
    }
    Ok(result)
}

/// `FindNonChangeParentOutput` (`core:src/wallet/spend.cpp:524-542`). Core asserts that the wallet has the transaction, and does
/// not look whether it has the output.
pub fn find_non_change_parent_output<'a>(
    st: &Storage,
    state: &'a State,
    outpoint: &OutPoint,
) -> Result<&'a TxOut, WalletError> {
    let mut output = state
        .output(outpoint)
        .ok_or_else(|| WalletError::internal("A coin without its transaction"))?;
    let mut txid = outpoint.txid;
    while state.output_is_change(st, output) {
        let Some(input) = state.wallet_tx(&txid).and_then(|tx| tx.tx().inputs.first()) else {
            break;
        };
        match state.output(&input.prevout) {
            Some(parent) if st.is_mine(&parent.script_pub_key) => {
                output = parent;
                txid = input.prevout.txid;
            }
            _ => break,
        }
    }
    Ok(output)
}

/// `ListCoins` (`core:src/wallet/spend.cpp:544-566`): the coins, and the locked ones, by the address that is not change.
pub fn list_coins(
    st: &Storage,
    state: &State,
) -> Result<BTreeMap<Destination, Vec<Output>>, WalletError> {
    let mut result: BTreeMap<Destination, Vec<Output>> = BTreeMap::new();
    let coin_control = CoinControl::new(&st.args);
    let params = CoinFilterParams {
        skip_locked: false,
        ..CoinFilterParams::default()
    };
    for coin in available_coins(st, state, Some(&coin_control), None, &params)?.all() {
        let output = find_non_change_parent_output(st, state, &coin.outpoint())?;
        let address = match extract_destination(&output.script_pub_key) {
            (true, address) => address,
            // "For backwards compatibility, we convert P2PK output scripts into PKHash destinations"
            (false, Destination::PubKey(key)) => Destination::pub_key_hash(&key),
            _ => continue,
        };
        result.entry(address).or_default().push(coin);
    }
    Ok(result)
}
