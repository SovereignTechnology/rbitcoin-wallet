//! `core:src/wallet/test/fuzz/coinselection.cpp`, with a generator of fixed numbers in the place of the fuzzer. `oracle`
//! has the brute force of `coin_grinder_is_optimal` and `bnb_finds_min_waste`.

use std::sync::Arc;

use rbw_coinselect::{
    CHANGE_LOWER, CoinEligibilityFilter, CoinSelectionParams, FastRandomContext, FeeRate, Output,
    OutputGroup, OutputSet, SelectionAlgorithm, SelectionError, SelectionResult, coin_grinder,
    knapsack_solver, select_coins_bnb, select_coins_srd,
};
use rbw_keys::amount::{COIN, MAX_MONEY};

use crate::common::{MAX_STANDARD_TX_WEIGHT, amounts, context, utxo};
use crate::rng::Rng;

/// A number up to a limit, small ones as likely as large ones.
fn up_to(rng: &mut Rng, limit: i64) -> i64 {
    let bits = 64 - limit.unsigned_abs().leading_zeros();
    let bits = u32::try_from(rng.below(bits as usize + 1)).unwrap();
    let mask = u64::MAX.checked_shr(64 - bits).unwrap_or(0);
    i64::try_from(rng.next() & mask).unwrap().min(limit)
}

/// The same from one on.
fn one_up_to(rng: &mut Rng, limit: i64) -> i64 {
    up_to(rng, limit).max(1)
}

fn rate(rng: &mut Rng, limit: i64) -> FeeRate {
    FeeRate::from_sat_per_kvb(up_to(rng, limit))
}

/// `FuzzCoinSelectionAlgorithm`: the parameters.
fn params(rng: &mut Rng) -> CoinSelectionParams {
    // Fee rates at which coins of these amounts can be worth something are the interesting ones.
    let limit = *rng.pick(&[1000, 100_000, COIN]);
    let effective_feerate = rate(rng, limit);
    let discard_feerate = FeeRate::from_sat_per_kvb(3000 + up_to(rng, COIN - 3000));
    let change_output_size = i32::try_from(one_up_to(rng, 10_000)).unwrap();
    let change_spend_size = 41 + i32::try_from(up_to(rng, 959)).unwrap();
    let change_fee = effective_feerate.fee(change_output_size);
    let change_spend_fee = discard_feerate.fee(change_spend_size);
    CoinSelectionParams {
        change_output_size,
        change_spend_size,
        change_fee,
        effective_feerate,
        discard_feerate,
        long_term_feerate: rate(rng, limit),
        cost_of_change: change_fee + change_spend_fee,
        // Core takes the dust limit if that is more.
        min_viable_change: change_spend_fee + 1,
        subtract_fee_outputs: rng.one_in(3),
        ..CoinSelectionParams::default()
    }
}

/// `CreateCoins`: unconfirmed coins of our own, all of them less than what can exist.
fn create_coins(rng: &mut Rng, params: &CoinSelectionParams, limit: i64) -> Vec<Output> {
    let mut coins = Vec::new();
    let mut total = 0;
    for _ in 0..rng.below(60) {
        let input_bytes = 41 + i32::try_from(up_to(rng, 9959)).unwrap();
        let amount = one_up_to(rng, limit);
        if total + amount >= MAX_MONEY {
            break;
        }
        total += amount;
        let mut coin = utxo(amount, input_bytes);
        coin.depth = 0;
        coin.from_me = true;
        coins.push(Output::with_feerate(coin, params.effective_feerate));
    }
    coins
}

/// `GroupCoins`: groups of coins at random.
fn group_coins(
    rng: &mut Rng,
    coins: &[Output],
    params: &CoinSelectionParams,
    positive_only: bool,
) -> Vec<OutputGroup> {
    let mut groups = Vec::new();
    let mut group = OutputGroup::new(params);
    let mut valid = false;
    for coin in coins {
        if !positive_only || coin.effective_value().unwrap() > 0 {
            group.insert(Arc::new(coin.clone()), 0, 0).unwrap();
        }
        valid = !positive_only || group.selection_amount() > 0;
        if valid && rng.one_in(2) {
            groups.push(group);
            group = OutputGroup::new(params);
            valid = false;
        }
    }
    if valid {
        groups.push(group);
    }
    groups
}

/// A target some of the groups can reach, mostly.
fn target(rng: &mut Rng, groups: &[OutputGroup]) -> i64 {
    let total: i64 = groups.iter().map(OutputGroup::selection_amount).sum();
    match rng.below(10) {
        0 => one_up_to(rng, MAX_MONEY),
        1 => total.max(0) + 1,
        _ if total < 1 => 1,
        _ => 1 + i64::try_from(rng.next() % total.unsigned_abs()).unwrap(),
    }
}

fn max_weight(rng: &mut Rng) -> i32 {
    i32::try_from(up_to(rng, i64::from(i32::MAX))).unwrap()
}

/// What holds for every selection of groups.
fn check_result(
    result: &SelectionResult,
    groups: &[OutputGroup],
    params: &CoinSelectionParams,
    target: i64,
) {
    assert!(!result.input_set().is_empty());
    assert_eq!(result.target(), target);
    // Whole groups.
    let selected: Vec<&OutputGroup> = groups
        .iter()
        .filter(|group| {
            group
                .outputs
                .iter()
                .all(|output| result.input_set().contains(&output.outpoint()))
        })
        .collect();
    let of_groups: usize = selected.iter().map(|group| group.outputs.len()).sum();
    assert_eq!(of_groups, result.input_set().len());
    // The sums are those of the groups.
    let sum = |of: fn(&OutputGroup) -> i64| selected.iter().copied().map(of).sum::<i64>();
    assert_eq!(result.weight(), sum(|group| group.weight));
    assert_eq!(result.selected_value(), sum(|group| group.value));
    assert_eq!(
        result.selected_effective_value().unwrap(),
        sum(|group| group.effective_value)
    );
    assert!(sum(OutputGroup::selection_amount) >= target);
    let mut shuffled: Vec<i64> = result
        .shuffled_input_vector(&mut FastRandomContext::deterministic())
        .iter()
        .map(|coin| coin.value())
        .collect();
    shuffled.sort_unstable();
    assert_eq!(shuffled, amounts(result));
    check_waste(result, params, sum(|group| group.fee - group.long_term_fee));
}

/// The waste is what Core's comment says (`core:src/wallet/coinselection.h:382-387`).
fn check_waste(result: &SelectionResult, params: &CoinSelectionParams, input_waste: i64) {
    let mut result = result.clone();
    assert_eq!(result.waste(), None);
    let target = result.target();
    let available = if params.subtract_fee_outputs {
        result.selected_value() - target
    } else {
        result.selected_effective_value().unwrap() - target - params.change_fee
    };
    let change = result
        .change(params.min_viable_change, params.change_fee)
        .unwrap();
    let expected = if available >= params.min_viable_change {
        assert_eq!(change, available);
        input_waste + params.cost_of_change
    } else {
        assert_eq!(change, 0);
        let without_change = if params.subtract_fee_outputs {
            result.selected_value()
        } else {
            result.selected_effective_value().unwrap()
        };
        input_waste + without_change - target
    };
    result
        .recalculate_waste(
            params.min_viable_change,
            params.cost_of_change,
            params.change_fee,
        )
        .unwrap();
    assert_eq!(result.waste(), Some(expected));
}

/// How often something was found, so that a generator that gives nothing is not taken for a success.
struct Found {
    solutions: usize,
    too_heavy: usize,
    none: usize,
}

impl Found {
    const fn new() -> Self {
        Self {
            solutions: 0,
            too_heavy: 0,
            none: 0,
        }
    }

    fn count(
        &mut self,
        result: Result<SelectionResult, SelectionError>,
    ) -> Option<SelectionResult> {
        match result {
            Ok(result) => {
                self.solutions += 1;
                Some(result)
            }
            Err(SelectionError::MaxWeightExceeded) => {
                self.too_heavy += 1;
                None
            }
            Err(SelectionError::NoSolution) => {
                self.none += 1;
                None
            }
            Err(SelectionError::Violation(violation)) => panic!("{violation}"),
        }
    }

    fn check(&self) {
        assert!(self.solutions > 20, "{} solutions", self.solutions);
        assert!(self.too_heavy > 20, "{} too heavy", self.too_heavy);
        assert!(self.none > 20, "{} without", self.none);
    }
}

/// `coinselection_bnb`.
#[test]
fn bnb() {
    let mut rng = Rng::new(1);
    let mut found = Found::new();
    for _ in 0..3000 {
        let mut params = params(&mut rng);
        params.subtract_fee_outputs = false;
        let coins = create_coins(&mut rng, &params, MAX_MONEY / 40);
        let mut groups = group_coins(&mut rng, &coins, &params, true);
        let target = target(&mut rng, &groups);
        if rng.one_in(2) {
            // A window that is often hit.
            params.change_fee = up_to(&mut rng, target);
            params.cost_of_change = params.change_fee + params.min_viable_change - 1;
        }
        let limit = max_weight(&mut rng);
        let result = select_coins_bnb(&mut groups, target, params.cost_of_change, limit);
        let Some(result) = found.count(result) else {
            continue;
        };
        check_result(&result, &groups, &params, target);
        assert_eq!(
            result.change(params.min_viable_change, params.change_fee),
            Ok(0)
        );
        assert!(result.weight() <= i64::from(limit));
        assert!(result.selected_effective_value().unwrap() <= target + params.cost_of_change);
        assert_eq!(result.algo(), SelectionAlgorithm::Bnb);
    }
    found.check();
}

/// `coinselection_srd`.
#[test]
fn srd() {
    let mut rng = Rng::new(2);
    let mut found = Found::new();
    for number in 0..3000 {
        let params = params(&mut rng);
        let coins = create_coins(&mut rng, &params, MAX_MONEY / 40);
        let groups = group_coins(&mut rng, &coins, &params, true);
        let target = target(&mut rng, &groups);
        let limit = max_weight(&mut rng);
        let total: i64 = groups.iter().map(OutputGroup::selection_amount).sum();
        let select = |limit: i32| {
            select_coins_srd(
                &groups,
                target,
                params.change_fee,
                &mut context(number),
                limit,
            )
        };
        // Without a limit it finds what there is.
        assert_eq!(
            select(i32::MAX).is_ok(),
            total >= target + CHANGE_LOWER + params.change_fee
        );
        let Some(result) = found.count(select(limit)) else {
            continue;
        };
        check_result(&result, &groups, &params, target);
        assert!(result.weight() <= i64::from(limit));
        assert!(result.change(CHANGE_LOWER, params.change_fee).unwrap() > 0);
        assert_eq!(result.algo(), SelectionAlgorithm::Srd);

        // Core's discount of the bump fees: it is in the effective value and not in the sum of the fees.
        let mut discounted = result.clone();
        let discount = up_to(&mut rng, MAX_MONEY);
        discounted.set_bump_fee_discount(discount).unwrap();
        assert_eq!(
            discounted.selected_effective_value().unwrap(),
            result.selected_effective_value().unwrap() + discount
        );
        assert_eq!(discounted.total_bump_fees(), -discount);
        discounted
            .recalculate_waste(
                params.min_viable_change,
                params.cost_of_change,
                params.change_fee,
            )
            .unwrap();
    }
    found.check();
}

/// `coinselection_knapsack`, and its filter of groups.
#[test]
fn knapsack() {
    let mut rng = Rng::new(3);
    let mut found = Found::new();
    for number in 0..500 {
        let params = params(&mut rng);
        let coins = create_coins(&mut rng, &params, MAX_MONEY / 40);
        let mut groups = group_coins(&mut rng, &coins, &params, false);
        for group in &groups {
            let filter = CoinEligibilityFilter::new(rng.next() as i32, rng.next() as i32, 0);
            // The coins are unconfirmed and our own.
            assert_eq!(group.eligible_for_spending(&filter), filter.conf_mine <= 0);
        }
        let target = target(&mut rng, &groups);
        let change_target = one_up_to(&mut rng, 1_000_000) + params.change_fee;
        let limit = max_weight(&mut rng);
        let total: i64 = groups.iter().map(OutputGroup::selection_amount).sum();
        let result = knapsack_solver(
            &mut groups,
            target,
            change_target,
            &mut context(number),
            limit,
        );
        // Every coin counts for more than nothing when the recipients pay, so all of them are a solution.
        if params.subtract_fee_outputs && total >= target {
            assert!(!matches!(&result, Err(SelectionError::NoSolution)));
        }
        let Some(result) = found.count(result) else {
            continue;
        };
        check_result(&result, &groups, &params, target);
        assert!(result.weight() <= i64::from(limit));
        assert_eq!(result.algo(), SelectionAlgorithm::Knapsack);
    }
    found.check();
}

/// `coin_grinder`: the others find nothing lighter that leaves as much change.
#[test]
fn coin_grinder_is_lightest() {
    let mut rng = Rng::new(4);
    let mut found = Found::new();
    let mut compared = [0, 0];
    for number in 0..600 {
        let mut params = params(&mut rng);
        params.min_change_target = CHANGE_LOWER + params.change_fee;
        let coins = create_coins(&mut rng, &params, MAX_MONEY / 40);
        let mut groups = group_coins(&mut rng, &coins, &params, true);
        let target = target(&mut rng, &groups);
        let limit = *rng.pick(&[2000, 20_000, MAX_STANDARD_TX_WEIGHT]);
        let result = coin_grinder(&mut groups, target, params.min_change_target, limit);
        let Some(lightest) = found.count(result) else {
            continue;
        };
        check_result(&lightest, &groups, &params, target);
        assert!(lightest.weight() <= i64::from(limit));
        assert_eq!(lightest.algo(), SelectionAlgorithm::Cg);
        // Not with the fee on the recipients: their change is without the fee for it, so that this one aims for more.
        if !lightest.algo_completed() || params.subtract_fee_outputs {
            continue;
        }
        let others = [
            select_coins_srd(
                &groups,
                target,
                params.change_fee,
                &mut context(number),
                limit,
            ),
            knapsack_solver(
                &mut groups,
                target,
                params.min_change_target,
                &mut context(number),
                limit,
            ),
        ];
        for (other, compared) in others.into_iter().zip(&mut compared) {
            let Ok(other) = other else { continue };
            if other.change(CHANGE_LOWER, params.change_fee).unwrap() > 0 {
                assert!(other.weight() >= lightest.weight());
                *compared += 1;
            }
        }
    }
    found.check();
    assert!(compared.iter().all(|&count| count > 20), "{compared:?}");
}

/// The end of `FuzzCoinSelectionAlgorithm`: coins of the user's choice are added to a selection.
#[test]
fn merge() {
    let mut rng = Rng::new(5);
    for number in 0..500 {
        let params = params(&mut rng);
        let coins = create_coins(&mut rng, &params, MAX_MONEY / 80);
        let groups = group_coins(&mut rng, &coins, &params, true);
        let target = target(&mut rng, &groups);
        let others = create_coins(&mut rng, &params, MAX_MONEY / 80);
        if others.is_empty() {
            continue;
        }
        let manual_target: i64 = others.iter().map(Output::value).sum();
        let set: OutputSet = others.iter().cloned().map(Arc::new).collect();
        let mut manual = SelectionResult::new(manual_target, SelectionAlgorithm::Manual);
        manual
            .add_inputs(&set, params.subtract_fee_outputs)
            .unwrap();
        // Not in Core's: the weight is that of the inputs.
        let weight: i64 = others
            .iter()
            .map(|coin| i64::from(coin.utxo().input_bytes) * 4)
            .sum();
        assert_eq!(manual.weight(), weight);
        assert_eq!(manual.selected_value(), manual_target);

        let Ok(result) = select_coins_srd(
            &groups,
            target,
            params.change_fee,
            &mut context(number),
            i32::MAX,
        ) else {
            continue;
        };
        let mut merged = result.clone();
        merged.merge(&manual).unwrap();
        assert_eq!(merged.target(), target + manual_target);
        assert_eq!(
            merged.selected_value(),
            result.selected_value() + manual_target
        );
        assert_eq!(
            merged.input_set().len(),
            result.input_set().len() + others.len()
        );
        assert_eq!(merged.weight(), result.weight() + weight);
        let mut added = result.clone();
        added.add_inputs(&set, params.subtract_fee_outputs).unwrap();
        assert_eq!(added.weight(), merged.weight());
        assert_eq!(added.target(), target);
        assert_eq!(merged.algo(), SelectionAlgorithm::Srd);
        for coin in result.input_set().iter().chain(set.iter()) {
            assert!(merged.input_set().contains(&coin.outpoint()));
        }
        // The other way round the algorithm comes from the one that has one.
        manual.merge(&result).unwrap();
        assert_eq!(manual.algo(), SelectionAlgorithm::Srd);
        assert_eq!(amounts(&manual), amounts(&merged));
    }
}
