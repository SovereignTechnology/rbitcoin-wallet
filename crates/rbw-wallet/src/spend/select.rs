//! Which coins a transaction spends (`core:src/wallet/spend.cpp:568-978`). The algorithms are those of `rbw-coinselect`.

use std::collections::BTreeMap;
use std::sync::Arc;

use rbw_coinselect::{
    CoinEligibilityFilter, CoinSelectionParams, FastRandomContext, FilteredOutputGroups, Groups,
    Output, OutputGroup, OutputGroupTypeMap, OutputSet, OutputType, SelectionAlgorithm,
    SelectionError, SelectionResult, coin_grinder, knapsack_solver, least_waste, select_coins_bnb,
    select_coins_srd,
};
use rbw_keys::{OutPoint, Script, Txid};

use super::coins::CoinsResult;
use super::{SpendError, internal_bug};
use crate::chain::{Ancestry, Chain};
use crate::coincontrol::CoinControl;
use crate::policy::{MAX_STANDARD_TX_WEIGHT, SCALE, TRUC_CHILD_MAX_WEIGHT};
use crate::wallet::{Storage, TRUC_VERSION};

/// `OUTPUT_GROUP_MAX_ENTRIES` (`core:src/wallet/spend.cpp:46`).
const OUTPUT_GROUP_MAX_ENTRIES: usize = 100;

/// `SelectionFilter` (`core:src/wallet/spend.h:110-113`).
#[derive(Debug, Clone, Copy)]
pub struct SelectionFilter {
    /// `filter`.
    pub filter: CoinEligibilityFilter,
    /// `allow_mixed_output_types`.
    pub allow_mixed_output_types: bool,
}

impl SelectionFilter {
    /// A filter that lets types mix.
    pub const fn new(filter: CoinEligibilityFilter) -> Self {
        Self {
            filter,
            allow_mixed_output_types: true,
        }
    }
}

/// What the mempool says of the transactions of coins. A confirmed one is not in it, so nobody is asked.
#[derive(Default)]
struct Ancestries(BTreeMap<Txid, Ancestry>);

impl Ancestries {
    fn of(&mut self, chain: &dyn Chain, coin: &Output) -> Result<Ancestry, SpendError> {
        if coin.utxo().depth > 0 {
            return Ok(Ancestry::default());
        }
        let txid = coin.outpoint().txid;
        if let Some(known) = self.0.get(&txid) {
            return Ok(*known);
        }
        let ancestry = chain.transaction_ancestry(&txid)?;
        self.0.insert(txid, ancestry);
        Ok(ancestry)
    }
}

type GroupsByScript = BTreeMap<(Script, OutputType), Vec<OutputGroup>>;

/// Adds a coin to the last group of its script, or to a new one when that is full.
fn insert_output(
    groups: &mut GroupsByScript,
    params: &CoinSelectionParams,
    coin: &Arc<Output>,
    kind: OutputType,
    ancestry: Ancestry,
) -> Result<(), SpendError> {
    let script = coin.utxo().txout.script_pub_key.clone();
    let groups = groups.entry((script, kind)).or_default();
    if groups
        .last()
        .is_none_or(|group| group.outputs.len() >= OUTPUT_GROUP_MAX_ENTRIES)
    {
        groups.push(OutputGroup::new(params));
    }
    if let Some(group) = groups.last_mut() {
        group.insert(Arc::clone(coin), ancestry.ancestors, ancestry.cluster_count)?;
    }
    Ok(())
}

/// `GroupOutputs` (`core:src/wallet/spend.cpp:568-684`): what each filter lets through, and the groups that none does.
pub fn group_outputs(
    chain: &dyn Chain,
    coins: &CoinsResult,
    params: &CoinSelectionParams,
    filters: &[SelectionFilter],
) -> Result<(FilteredOutputGroups, Vec<OutputGroup>), SpendError> {
    let mut filtered = FilteredOutputGroups::new();
    let mut discarded = Vec::new();
    let mut ancestries = Ancestries::default();

    if !params.avoid_partial_spends {
        for (kind, outputs) in &coins.coins {
            for output in outputs {
                let ancestry = ancestries.of(chain, output)?;
                let mut group = OutputGroup::new(params);
                group.insert(
                    Arc::new(output.clone()),
                    ancestry.ancestors,
                    ancestry.cluster_count,
                )?;
                let mut accepted = false;
                for SelectionFilter { filter, .. } in filters {
                    if !group.eligible_for_spending(filter) {
                        continue;
                    }
                    filtered
                        .entry(*filter)
                        .or_default()
                        .push(&group, *kind, true, true);
                    accepted = true;
                }
                if !accepted {
                    discarded.push(group);
                }
            }
        }
        return Ok((filtered, discarded));
    }

    let mut all = GroupsByScript::new();
    let mut positive = GroupsByScript::new();
    for (kind, outputs) in &coins.coins {
        for output in outputs {
            let ancestry = ancestries.of(chain, output)?;
            let shared = Arc::new(output.clone());
            if output.effective_value()? > 0 {
                insert_output(&mut positive, params, &shared, *kind, ancestry)?;
            }
            insert_output(&mut all, params, &shared, *kind, ancestry)?;
        }
    }
    for (map, positive_only) in [(&all, false), (&positive, true)] {
        for ((_, kind), groups) in map {
            // Backwards: the first is the one that is not full.
            for (index, group) in groups.iter().rev().enumerate() {
                let mut accepted = false;
                for SelectionFilter { filter, .. } in filters {
                    if !group.eligible_for_spending(filter) {
                        continue;
                    }
                    if index == 0 && groups.len() > 1 && !filter.include_partial_groups {
                        continue;
                    }
                    filtered.entry(*filter).or_default().push(
                        group,
                        *kind,
                        positive_only,
                        !positive_only,
                    );
                    accepted = true;
                }
                if !accepted {
                    discarded.push(group.clone());
                }
            }
        }
    }
    Ok((filtered, discarded))
}

/// `HasErrorMsg` (`core:src/wallet/spend.cpp:696`), of an error that is Core's: whether it says something.
fn says_something(error: &SpendError) -> bool {
    match error {
        SpendError::Refused(text) => !text.is_empty(),
        SpendError::Wallet(_) => true,
    }
}

/// The best of some results, of which there is one.
fn best(results: &[SelectionResult]) -> Result<SelectionResult, SpendError> {
    least_waste(results)
        .cloned()
        .ok_or_else(|| internal_bug("A selection without a waste"))
}

/// `AttemptSelection` (`core:src/wallet/spend.cpp:698-723`).
pub fn attempt_selection(
    chain: &dyn Chain,
    target: i64,
    groups: &mut OutputGroupTypeMap,
    params: &CoinSelectionParams,
    rng: &mut FastRandomContext,
    allow_mixed_output_types: bool,
) -> Result<SelectionResult, SpendError> {
    let mut results = Vec::new();
    for group in groups.groups_by_type.values_mut() {
        match choose_selection_result(chain, target, group, params, rng) {
            Ok(result) => results.push(result),
            Err(error) if says_something(&error) => return Err(error),
            Err(_) => {}
        }
    }
    if !results.is_empty() {
        return best(&results);
    }
    if allow_mixed_output_types && groups.types_count() > 1 {
        return choose_selection_result(chain, target, &mut groups.all_groups, params, rng);
    }
    Err(SpendError::nothing())
}

/// What the algorithms found, and why they did not.
#[derive(Default)]
struct Found {
    results: Vec<SelectionResult>,
    errors: Vec<SpendError>,
}

impl Found {
    fn add(&mut self, result: Result<SelectionResult, SelectionError>) -> Result<(), SpendError> {
        match result.map_err(SpendError::from) {
            Ok(result) => self.results.push(result),
            Err(error @ SpendError::Wallet(_)) => return Err(error),
            Err(error) if says_something(&error) => self.errors.push(error),
            Err(_) => {}
        }
        Ok(())
    }
}

/// `ChooseSelectionResult` (`core:src/wallet/spend.cpp:725-809`).
pub fn choose_selection_result(
    chain: &dyn Chain,
    target: i64,
    groups: &mut Groups,
    params: &CoinSelectionParams,
    rng: &mut FastRandomContext,
) -> Result<SelectionResult, SpendError> {
    let mut found = Found::default();

    let max_weight = params.max_tx_weight.unwrap_or(MAX_STANDARD_TX_WEIGHT);
    let mut max_selection_weight =
        max_weight.saturating_sub(params.tx_noinputs_size.saturating_mul(SCALE));
    if max_selection_weight <= 0 {
        return Err(
            "Maximum transaction weight is less than transaction weight without inputs".into(),
        );
    }

    // "SFFO frequently causes issues in the context of changeless input sets"
    if !params.subtract_fee_outputs {
        found.add(select_coins_bnb(
            &mut groups.positive,
            target,
            params.cost_of_change,
            max_selection_weight,
        ))?;
    }

    // The others can make a change output.
    max_selection_weight =
        max_selection_weight.saturating_sub(params.change_output_size.saturating_mul(SCALE));
    if max_selection_weight < 0 && found.results.is_empty() {
        return Err(
            "Maximum transaction weight is too low, can not accommodate change output".into(),
        );
    }

    found.add(knapsack_solver(
        &mut groups.mixed,
        target,
        params.min_change_target,
        rng,
        max_selection_weight,
    ))?;

    if params.effective_feerate > 3 * params.long_term_feerate {
        let mut result = coin_grinder(
            &mut groups.positive,
            target,
            params.min_change_target,
            max_selection_weight,
        );
        if let Ok(result) = &mut result {
            recalculate_waste(result, params)?;
        }
        found.add(result)?;
    }

    found.add(select_coins_srd(
        &groups.positive,
        target,
        params.change_fee,
        rng,
        max_selection_weight,
    ))?;

    if found.results.is_empty() {
        return Err(found
            .errors
            .into_iter()
            .next()
            .unwrap_or_else(SpendError::nothing));
    }

    // Unconfirmed inputs can share ancestors.
    for result in &mut found.results {
        let mut outpoints: Vec<OutPoint> = Vec::new();
        let mut summed_bump_fees = 0i64;
        for coin in result.input_set().iter() {
            if coin.utxo().depth > 0 {
                continue;
            }
            outpoints.push(coin.outpoint());
            summed_bump_fees = summed_bump_fees.saturating_add(coin.ancestor_bump_fees());
        }
        let combined = if outpoints.is_empty() {
            Some(0)
        } else {
            chain.combined_bump_fee(&outpoints, params.effective_feerate)?
        };
        let Some(combined) = combined else {
            return Err("Failed to calculate bump fees, because unconfirmed UTXOs depend on an enormous cluster of unconfirmed transactions.".into());
        };
        let overestimate = summed_bump_fees.saturating_sub(combined);
        // The mempool can have changed between the two.
        if overestimate > 0 {
            result.set_bump_fee_discount(overestimate)?;
        }
        recalculate_waste(result, params)?;
    }
    best(&found.results)
}

fn recalculate_waste(
    result: &mut SelectionResult,
    params: &CoinSelectionParams,
) -> Result<(), SpendError> {
    Ok(result.recalculate_waste(
        params.min_viable_change,
        params.cost_of_change,
        params.change_fee,
    )?)
}

/// `SelectCoins` (`core:src/wallet/spend.cpp:811-867`).
pub fn select_coins(
    st: &Storage,
    available: &mut CoinsResult,
    preset: &CoinsResult,
    target: i64,
    coin_control: &CoinControl,
    params: &CoinSelectionParams,
    rng: &mut FastRandomContext,
) -> Result<SelectionResult, SpendError> {
    let preset_total = preset.appropriate_total(params.subtract_fee_outputs);
    let selection_target = target.saturating_sub(preset_total.unwrap_or_default());

    if !coin_control.allow_other_inputs && selection_target > 0 {
        return Err("The preselected coins total amount does not cover the transaction target. Please allow other inputs to be automatically selected or include more coins manually".into());
    }

    let preset_coins: OutputSet = preset.all().into_iter().map(Arc::new).collect();

    if selection_target <= 0 {
        let mut result = SelectionResult::new(target, SelectionAlgorithm::Manual);
        result.add_inputs(&preset_coins, params.subtract_fee_outputs)?;
        recalculate_waste(&mut result, params)?;
        return Ok(result);
    }

    let available_total = available.appropriate_total(params.subtract_fee_outputs);
    if selection_target > available_total.unwrap_or_default() {
        return Err(SpendError::nothing());
    }

    let mut result = automatic_coin_selection(st, available, selection_target, params, rng)?;

    if !preset.coins.is_empty() {
        let preset_total =
            preset_total.ok_or_else(|| internal_bug("Selected coins without an amount"))?;
        let mut preselected = SelectionResult::new(preset_total, SelectionAlgorithm::Manual);
        preselected.add_inputs(&preset_coins, params.subtract_fee_outputs)?;
        result.merge(&preselected)?;
        recalculate_waste(&mut result, params)?;

        let max_inputs_weight = params
            .max_tx_weight
            .unwrap_or(MAX_STANDARD_TX_WEIGHT)
            .saturating_sub(params.tx_noinputs_size.saturating_mul(SCALE));
        if result.weight() > i64::from(max_inputs_weight) {
            return Err("The combination of the pre-selected inputs and the wallet automatic inputs selection exceeds the transaction maximum weight. Please try sending a smaller amount or manually consolidating your wallet's UTXOs".into());
        }
    }
    Ok(result)
}

/// The filters in the order they are tried (`core:src/wallet/spend.cpp:895-925`).
fn ordered_filters(
    st: &Storage,
    max_ancestors: u64,
    max_cluster: u64,
    include_unsafe: bool,
) -> Vec<SelectionFilter> {
    let filter = |conf_theirs, max_ancestors, max_cluster_count, include_partial_groups| {
        SelectionFilter::new(CoinEligibilityFilter {
            conf_mine: 0,
            conf_theirs,
            max_ancestors,
            max_cluster_count,
            include_partial_groups,
        })
    };
    let mut filters = vec![
        // Confirmed coins, and those of others with six confirmations.
        SelectionFilter {
            filter: CoinEligibilityFilter::new(1, 6, 0),
            allow_mixed_output_types: false,
        },
        SelectionFilter::new(CoinEligibilityFilter::new(1, 1, 0)),
    ];
    if st.args.spend_zero_conf_change {
        let third = |limit: u64| 4.min(limit / 3);
        let less = |limit: u64| limit.saturating_sub(1);
        // Change without confirmations, with as few ancestors as there can be.
        filters.push(SelectionFilter::new(CoinEligibilityFilter::new(0, 1, 2)));
        filters.push(filter(1, third(max_ancestors), third(max_cluster), false));
        filters.push(filter(1, max_ancestors / 2, max_cluster / 2, false));
        filters.push(filter(1, less(max_ancestors), less(max_cluster), true));
        if include_unsafe {
            filters.push(filter(0, less(max_ancestors), less(max_cluster), true));
        }
        if !st.args.reject_long_chains {
            filters.push(filter(1, u64::MAX, u64::MAX, true));
        }
    }
    filters
}

/// `AutomaticCoinSelection` (`core:src/wallet/spend.cpp:869-978`).
pub fn automatic_coin_selection(
    st: &Storage,
    available: &mut CoinsResult,
    target: i64,
    params: &CoinSelectionParams,
    rng: &mut FastRandomContext,
) -> Result<SelectionResult, SpendError> {
    let chain = st.chain.as_ref();
    let limits = chain.package_limits()?;
    let max_ancestors = u64::from(limits.ancestors).max(1);
    let max_cluster = u64::from(limits.descendants).max(1);

    // Coins of one script could stay in an order that tells something.
    if params.avoid_partial_spends && available.size() > OUTPUT_GROUP_MAX_ENTRIES {
        available.shuffle(rng);
    }

    let filters = ordered_filters(st, max_ancestors, max_cluster, params.include_unsafe_inputs);
    let (mut filtered, discarded) = group_outputs(chain, available, params, &filters)?;

    let mut total_discarded = 0i64;
    let mut total_long_chain = 0i64;
    for group in &discarded {
        let amount = group.selection_amount();
        total_discarded = total_discarded.saturating_add(amount);
        if group.ancestors >= max_ancestors || group.max_cluster_count >= max_cluster {
            total_long_chain = total_long_chain.saturating_add(amount);
        }
    }
    let total = available.total_amount().saturating_sub(total_discarded);
    if total < target {
        if total.saturating_add(total_long_chain) > target {
            return Err("Unconfirmed UTXOs are available, but spending them creates a chain of transactions that will be rejected by the mempool".into());
        }
        return Err(SpendError::nothing());
    }

    // The first detailed error, if no filter gives a result.
    let mut first_error = None;
    let mut params = params.clone();
    for select in &filters {
        let Some(groups) = filtered.get_mut(&select.filter) else {
            continue;
        };
        if params.version == TRUC_VERSION
            && (select.filter.conf_mine == 0 || select.filter.conf_theirs == 0)
            && params
                .max_tx_weight
                .is_some_and(|weight| weight > TRUC_CHILD_MAX_WEIGHT)
        {
            params.max_tx_weight = Some(TRUC_CHILD_MAX_WEIGHT);
        }
        match attempt_selection(
            chain,
            target,
            groups,
            &params,
            rng,
            select.allow_mixed_output_types,
        ) {
            Ok(result) => return Ok(result),
            Err(error @ SpendError::Wallet(_)) => return Err(error),
            Err(error) if says_something(&error) && first_error.is_none() => {
                first_error = Some(error);
            }
            Err(_) => {}
        }
    }
    Err(first_error.unwrap_or_else(SpendError::nothing))
}
