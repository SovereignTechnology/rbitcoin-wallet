//! `core:src/wallet/test/coinselector_tests.cpp`.
//!
//! Core's tests make wallets. What they need of them is here: a group for each coin, and [`select_coins`], which is the part
//! of `SelectCoins` (`core:src/wallet/spend.cpp:725-867`) for one output type and confirmed coins. Left to the wallet:
//! `SelectCoins_effective_value_test`'s selected inputs from coin control and `wallet_coinsresult_test`, which is about
//! `CoinsResult`.

use std::sync::Arc;

use rbw_coinselect::{
    CoinEligibilityFilter, CoinSelectionParams, FastRandomContext, FeeRate, Groups, Output,
    OutputGroup, OutputGroupTypeMap, OutputSet, OutputType, SelectionAlgorithm, SelectionError,
    SelectionResult, Utxo, coin_grinder, knapsack_solver, least_waste, select_coins_bnb,
    select_coins_srd,
};
use rbw_keys::amount::COIN;

use crate::common::{
    CENT, MAX_STANDARD_TX_WEIGHT, amounts, context, group, outpoints, sat_per_vb, utxo,
};

const FILTER_STANDARD: CoinEligibilityFilter = CoinEligibilityFilter::new(1, 6, 0);
const FILTER_CONFIRMED: CoinEligibilityFilter = CoinEligibilityFilter::new(1, 1, 0);
const FILTER_STANDARD_EXTRA: CoinEligibilityFilter = CoinEligibilityFilter::new(6, 6, 0);

/// Core runs everything 100 times with other random numbers.
const RUN_TESTS: usize = 100;

/// Core repeats what fails once in a hundred times.
const RANDOM_REPEATS: usize = 5;

/// The virtual size of the input for an address of Core's test wallet.
const SPENDABLE: i32 = 68;

/// The size of an input Core cannot know, as the script is empty.
const UNKNOWN: i32 = -1;

/// `add_coin` to a wallet: a day old, from others.
fn coin_at(value: i64, feerate: FeeRate, input_bytes: i32) -> Output {
    coin_of_age(value, feerate, input_bytes, 6 * 24, false)
}

fn coin_of_age(
    value: i64,
    feerate: FeeRate,
    input_bytes: i32,
    depth: i32,
    from_me: bool,
) -> Output {
    let utxo = Utxo {
        depth,
        from_me,
        ..utxo(value, input_bytes)
    };
    Output::with_feerate(utxo, feerate)
}

/// A coin of unknown size at no fee rate.
fn coin(value: i64) -> Output {
    coin_at(value, FeeRate::from_sat_per_kvb(0), UNKNOWN)
}

/// `GroupCoins`.
fn group_coins(coins: &[Output], subtract_fee_outputs: bool) -> Vec<OutputGroup> {
    coins
        .iter()
        .map(|coin| {
            let mut group = OutputGroup::default();
            group.insert(Arc::new(coin.clone()), 0, 0).unwrap();
            group.subtract_fee_outputs = subtract_fee_outputs;
            group
        })
        .collect()
}

/// `GroupOutputs` without partial spends to avoid: a group for each coin the filter lets through.
fn groups(
    coins: &[Output],
    params: &CoinSelectionParams,
    filter: &CoinEligibilityFilter,
) -> Groups {
    let mut map = OutputGroupTypeMap::default();
    for coin in coins {
        let group = group(params, coin.clone());
        if group.eligible_for_spending(filter) {
            map.push(&group, OutputType::Bech32, true, true);
        }
    }
    map.all_groups
}

/// `KnapsackGroupOutputs`.
fn knapsack_groups(coins: &[Output], filter: &CoinEligibilityFilter) -> Vec<OutputGroup> {
    groups(coins, &CoinSelectionParams::default(), filter).mixed
}

/// `ChooseSelectionResult` (`core:src/wallet/spend.cpp:725-809`), without bump fees.
fn choose(
    target: i64,
    mut groups: Groups,
    params: &CoinSelectionParams,
    rng: &mut FastRandomContext,
) -> Result<SelectionResult, SelectionError> {
    let mut max_weight =
        params.max_tx_weight.unwrap_or(MAX_STANDARD_TX_WEIGHT) - 4 * params.tx_noinputs_size;
    let mut attempts = Vec::new();
    if !params.subtract_fee_outputs {
        attempts.push(select_coins_bnb(
            &mut groups.positive,
            target,
            params.cost_of_change,
            max_weight,
        ));
    }
    max_weight -= 4 * params.change_output_size;
    attempts.push(knapsack_solver(
        &mut groups.mixed,
        target,
        params.min_change_target,
        rng,
        max_weight,
    ));
    if params.effective_feerate > 3 * params.long_term_feerate {
        attempts.push(coin_grinder(
            &mut groups.positive,
            target,
            params.min_change_target,
            max_weight,
        ));
    }
    attempts.push(select_coins_srd(
        &groups.positive,
        target,
        params.change_fee,
        rng,
        max_weight,
    ));
    let mut results = Vec::new();
    let mut error = SelectionError::NoSolution;
    for attempt in attempts {
        match attempt {
            Ok(mut result) => {
                recalculate(&mut result, params);
                results.push(result);
            }
            Err(SelectionError::NoSolution) => {}
            Err(other) if error == SelectionError::NoSolution => error = other,
            Err(_) => {}
        }
    }
    least_waste(&results).cloned().ok_or(error)
}

fn recalculate(result: &mut SelectionResult, params: &CoinSelectionParams) {
    result
        .recalculate_waste(
            params.min_viable_change,
            params.cost_of_change,
            params.change_fee,
        )
        .unwrap();
}

/// `SelectCoins` (`core:src/wallet/spend.cpp:811-867`) with selected inputs that do not reach the target.
fn select_coins(
    coins: &[Output],
    selected: &[Output],
    target: i64,
    params: &CoinSelectionParams,
    rng: &mut FastRandomContext,
) -> Result<SelectionResult, SelectionError> {
    let amount = |coin: &Output| {
        if params.subtract_fee_outputs {
            coin.value()
        } else {
            coin.effective_value().unwrap()
        }
    };
    let selected_total: i64 = selected.iter().map(amount).sum();
    let left = target - selected_total;
    assert!(left > 0);
    if left > coins.iter().map(amount).sum() {
        return Err(SelectionError::NoSolution);
    }
    let mut result = choose(left, groups(coins, params, &FILTER_STANDARD), params, rng)?;
    if !selected.is_empty() {
        let set: OutputSet = selected.iter().cloned().map(Arc::new).collect();
        let mut preselected = SelectionResult::new(selected_total, SelectionAlgorithm::Manual);
        preselected
            .add_inputs(&set, params.subtract_fee_outputs)
            .unwrap();
        result.merge(&preselected).unwrap();
        recalculate(&mut result, params);
    }
    Ok(result)
}

fn sorted(mut amounts: Vec<i64>) -> Vec<i64> {
    amounts.sort_unstable();
    amounts
}

#[test]
fn bnb_search_test() {
    let mut params = CoinSelectionParams {
        change_output_size: 31,
        change_spend_size: 68,
        effective_feerate: sat_per_vb(3),
        long_term_feerate: sat_per_vb(1),
        discard_feerate: sat_per_vb(1),
        ..CoinSelectionParams::default()
    };
    params.change_fee = params.effective_feerate.fee(params.change_output_size);
    params.cost_of_change =
        params.effective_feerate.fee(params.change_spend_size) + params.change_fee;
    params.min_viable_change = params.effective_feerate.fee(params.change_spend_size);

    // Too small. Core gives it a size after its fee was taken from an unknown one, so that the fee is zero.
    let mut pool = group_coins(&[Output::with_fees(utxo(1, 40), 0).unwrap()], false);
    assert_eq!(
        select_coins_bnb(
            &mut pool,
            CENT,
            params.cost_of_change,
            MAX_STANDARD_TX_WEIGHT
        )
        .unwrap_err(),
        SelectionError::NoSolution
    );
    let mut pool = group_coins(&[Output::with_fees(utxo(CENT, 40), 0).unwrap()], false);
    let result = select_coins_bnb(
        &mut pool,
        CENT,
        params.cost_of_change,
        MAX_STANDARD_TX_WEIGHT,
    )
    .unwrap();
    assert_eq!(result.selected_value(), CENT);
    assert_eq!(result.selections_evaluated(), 1);

    // With a selected coin.
    params.effective_feerate = FeeRate::from_sat_per_kvb(0);
    let coin = |cents: i64| coin_at(cents * CENT, FeeRate::from_sat_per_kvb(0), SPENDABLE);
    let result = select_coins(
        &[coin(3), coin(2)],
        &[coin(5)],
        10 * CENT,
        &params,
        &mut context(1),
    )
    .unwrap();
    assert_eq!(result.selections_evaluated(), 3);
    // Not in Core's test.
    assert_eq!(amounts(&result), [2 * CENT, 3 * CENT, 5 * CENT]);
    assert_eq!(result.algo(), SelectionAlgorithm::Bnb);

    // With one it would not select.
    params.effective_feerate = sat_per_vb(5);
    params.long_term_feerate = sat_per_vb(3);
    let input_fee = params.effective_feerate.fee(68);
    let coin = |cents: i64| {
        coin_at(
            cents * CENT + input_fee,
            params.effective_feerate,
            SPENDABLE,
        )
    };
    let result = select_coins(
        &[coin(10), coin(1)],
        &[coin(9)],
        10 * CENT,
        &params,
        &mut context(2),
    )
    .unwrap();
    assert_eq!(amounts(&result), [CENT + input_fee, 9 * CENT + input_fee]);
    assert_eq!(result.selections_evaluated(), 2);

    // [10, 9, 8, 5, 3, 1] for 16, where 5 is too heavy; then with a light 5.
    let coin = |cents: i64, size: i32| coin_at(cents * CENT, params.effective_feerate, size);
    let mut coins: Vec<Output> = [10, 9, 8].map(|cents| coin(cents, SPENDABLE)).to_vec();
    coins.push(coin(5, MAX_STANDARD_TX_WEIGHT));
    coins.extend([3, 1].map(|cents| coin(cents, SPENDABLE)));
    assert_eq!(
        select_coins_bnb(
            &mut group_coins(&coins, true),
            16 * CENT,
            0,
            MAX_STANDARD_TX_WEIGHT
        )
        .unwrap_err(),
        SelectionError::MaxWeightExceeded
    );
    coins.push(coin(5, SPENDABLE));
    let result = select_coins_bnb(
        &mut group_coins(&coins, true),
        16 * CENT,
        0,
        MAX_STANDARD_TX_WEIGHT,
    )
    .unwrap();
    assert_eq!(amounts(&result), [3 * CENT, 5 * CENT, 8 * CENT]);
    assert_eq!(result.selections_evaluated(), 22);
}

#[test]
fn bnb_sffo_restriction() {
    let mut params = CoinSelectionParams {
        change_output_size: 31,
        change_spend_size: 68,
        effective_feerate: sat_per_vb(3),
        long_term_feerate: sat_per_vb(1),
        discard_feerate: sat_per_vb(1),
        subtract_fee_outputs: true,
        ..CoinSelectionParams::default()
    };
    params.change_fee = params.effective_feerate.fee(params.change_output_size);
    params.cost_of_change =
        params.discard_feerate.fee(params.change_spend_size) + params.change_fee;
    params.min_change_target = params.cost_of_change + 1;
    let coins = [
        COIN + params.cost_of_change,
        COIN / 2 + params.cost_of_change,
        COIN / 2,
    ]
    .map(|value| coin_of_age(value, params.effective_feerate, SPENDABLE, 6, true));
    for number in 0..50 {
        let result = select_coins(&coins, &[], COIN, &params, &mut context(number)).unwrap();
        assert!(matches!(
            result.algo(),
            SelectionAlgorithm::Srd | SelectionAlgorithm::Knapsack
        ));
        assert_eq!(result.input_set().len(), 2);
    }
}

/// The amount and the number of the coins Knapsack selects, for a change of one cent.
fn knapsack(
    coins: &[Output],
    filter: &CoinEligibilityFilter,
    target: i64,
    rng: &mut FastRandomContext,
) -> Option<(i64, usize)> {
    knapsack_solver(
        &mut knapsack_groups(coins, filter),
        target,
        CENT,
        rng,
        MAX_STANDARD_TX_WEIGHT,
    )
    .ok()
    .map(|result| (result.selected_value(), result.input_set().len()))
}

#[test]
fn knapsack_solver_test() {
    let rng = &mut context(1);
    let new = |value: i64, depth: i32, from_me: bool| {
        coin_of_age(value, FeeRate::from_sat_per_kvb(0), UNKNOWN, depth, from_me)
    };
    let (standard, confirmed) = (&FILTER_STANDARD, &FILTER_CONFIRMED);
    for _ in 0..RUN_TESTS {
        // Nothing, and then a new cent that is not enough for the standard.
        assert_eq!(knapsack(&[], standard, CENT, rng), None);
        let mut coins = vec![new(CENT, 4, false)];
        assert_eq!(knapsack(&coins, standard, CENT, rng), None);
        assert_eq!(knapsack(&coins, confirmed, CENT, rng), Some((CENT, 1)));

        coins.push(coin(2 * CENT));
        assert_eq!(knapsack(&coins, standard, 3 * CENT, rng), None);
        assert_eq!(
            knapsack(&coins, confirmed, 3 * CENT, rng),
            Some((3 * CENT, 2))
        );

        // New: 1 and 10, of which 10 is our own. Old: 2, 5 and 20.
        coins.push(coin(5 * CENT));
        coins.push(new(10 * CENT, 3, true));
        coins.push(coin(20 * CENT));
        assert_eq!(knapsack(&coins, standard, 38 * CENT, rng), None);
        assert_eq!(
            knapsack(&coins, &FILTER_STANDARD_EXTRA, 38 * CENT, rng),
            None
        );
        // Not in Core's test, which means this one.
        assert_eq!(
            knapsack(&coins, &FILTER_STANDARD_EXTRA, 37 * CENT, rng),
            None
        );
        for (filter, target, value, inputs) in [
            (standard, 37, 37, 4),
            (confirmed, 38, 38, 5),
            // 20 + 10 + 5.
            (confirmed, 34, 35, 3),
            // 2 + 5.
            (confirmed, 7, 7, 2),
            // 1 + 2 + 5.
            (confirmed, 8, 8, 3),
            // 1 + 2 + 5 is not enough.
            (confirmed, 9, 10, 1),
        ] {
            assert_eq!(
                knapsack(&coins, filter, target * CENT, rng),
                Some((value * CENT, inputs)),
                "{target}"
            );
        }

        // Smaller coins or the next bigger one.
        let mut coins: Vec<Output> = [6, 7, 8, 20, 30].map(|cents| coin(cents * CENT)).to_vec();
        assert_eq!(
            knapsack(&coins, confirmed, 71 * CENT, rng),
            Some((71 * CENT, 5))
        );
        assert_eq!(knapsack(&coins, confirmed, 72 * CENT, rng), None);
        // 6 + 7 + 8 = 21 is worse than 20.
        assert_eq!(
            knapsack(&coins, confirmed, 16 * CENT, rng),
            Some((20 * CENT, 1))
        );
        // 5 + 6 + 7 = 18 is better.
        coins.push(coin(5 * CENT));
        assert_eq!(
            knapsack(&coins, confirmed, 16 * CENT, rng),
            Some((18 * CENT, 3))
        );
        // The bigger coin wins if it is the same.
        coins.push(coin(18 * CENT));
        assert_eq!(
            knapsack(&coins, confirmed, 16 * CENT, rng),
            Some((18 * CENT, 1))
        );
        // 5 + 6.
        assert_eq!(
            knapsack(&coins, confirmed, 11 * CENT, rng),
            Some((11 * CENT, 2))
        );
        // The smallest bigger coin.
        coins.extend([1, 2, 3, 4].map(|coins| coin(coins * COIN)));
        assert_eq!(knapsack(&coins, confirmed, 95 * CENT, rng), Some((COIN, 1)));
        assert_eq!(
            knapsack(&coins, confirmed, 195 * CENT, rng),
            Some((2 * COIN, 1))
        );

        // Small change is avoided.
        let tenths = |tenths: i64| coin(CENT * tenths / 10);
        let mut coins: Vec<Output> = [1, 2, 3, 4, 5].map(tenths).to_vec();
        assert_eq!(knapsack(&coins, confirmed, CENT, rng).unwrap().0, CENT);
        coins.push(coin(1111 * CENT));
        assert_eq!(knapsack(&coins, confirmed, CENT, rng).unwrap().0, CENT);
        coins.extend([6, 7].map(tenths));
        assert_eq!(knapsack(&coins, confirmed, CENT, rng).unwrap().0, CENT);

        // Ten coins of 50'000 for 500'000, exactly.
        let coins: Vec<Output> = (0..20).map(|_| coin(50_000 * COIN)).collect();
        assert_eq!(
            knapsack(&coins, confirmed, 500_000 * COIN, rng),
            Some((500_000 * COIN, 10))
        );

        // No exact subset, and one.
        let mut coins: Vec<Output> = [5, 6, 7].map(tenths).to_vec();
        coins.push(coin(1111 * CENT));
        assert_eq!(
            knapsack(&coins, confirmed, CENT, rng),
            Some((1111 * CENT, 1))
        );
        let mut coins: Vec<Output> = [4, 6, 8].map(tenths).to_vec();
        coins.push(coin(1111 * CENT));
        assert_eq!(knapsack(&coins, confirmed, CENT, rng), Some((CENT, 2)));

        // 100.01 from 0.05, 1 and 100 takes all; 99.9 takes the bigger small one.
        let coins = [CENT * 5 / 100, CENT, CENT * 100].map(coin);
        assert_eq!(
            knapsack(&coins, confirmed, CENT * 10_001 / 100, rng),
            Some((CENT * 10_105 / 100, 3))
        );
        assert_eq!(
            knapsack(&coins, confirmed, CENT * 9990 / 100, rng),
            Some((101 * CENT, 2))
        );
    }
}

/// `knapsack_solver_test`, with many inputs. Core runs each 100 times.
#[test]
fn knapsack_with_many_inputs() {
    let rng = &mut context(2);
    let mut amount = 1500;
    while amount < COIN {
        let coins: Vec<Output> = (0..676).map(|_| coin(amount)).collect();
        let needed = if amount - 2000 < CENT {
            (2000 + CENT + amount - 1) / amount
        } else {
            1
        };
        for _ in 0..10 {
            assert_eq!(
                knapsack(&coins, &FILTER_CONFIRMED, 2000, rng),
                Some((amount * needed, usize::try_from(needed).unwrap()))
            );
        }
        amount *= 10;
    }
}

/// `knapsack_solver_test`, the randomness.
#[test]
fn knapsack_is_random() {
    let rng = &mut context(3);
    let mut coins: Vec<Output> = (0..100).map(|_| coin(COIN)).collect();
    let select = |coins: &[Output], target: i64, rng: &mut FastRandomContext| {
        let mut groups = group_coins(coins, false);
        let result =
            knapsack_solver(&mut groups, target, CENT, rng, MAX_STANDARD_TX_WEIGHT).unwrap();
        outpoints(&result)
    };
    let all_same = |coins: &[Output], target: i64, rng: &mut FastRandomContext| {
        (0..RANDOM_REPEATS).all(|_| select(coins, target, rng) == select(coins, target, rng))
    };
    for _ in 0..RUN_TESTS {
        // 50 of 100, by the approximation; 1 of 100, by the shuffle.
        assert_ne!(
            select(&coins, 50 * COIN, rng),
            select(&coins, 50 * COIN, rng)
        );
        assert!(!all_same(&coins, COIN, rng));
    }
    // 75 cents are not enough, and there are 100 next bigger coins.
    coins.extend([5, 10, 15, 20, 25].map(|cents| coin(cents * CENT)));
    for _ in 0..RUN_TESTS {
        assert!(!all_same(&coins, 90 * CENT, rng));
    }
}

#[test]
fn approximate_best_subset() {
    let mut coins: Vec<Output> = (0..1000).map(|_| coin(1000 * COIN)).collect();
    coins.push(coin(3 * COIN));
    assert_eq!(
        knapsack(&coins, &FILTER_STANDARD, 1003 * COIN, &mut context(4)),
        Some((1003 * COIN, 2))
    );
}

/// Core does this 100 times.
#[test]
fn select_coins_test() {
    let rng = &mut context(5);
    for _ in 0..15 {
        // Exponentially distributed, 100'000 on average.
        let mut coins = Vec::new();
        let mut balance = 0;
        for _ in 0..1000 {
            let uniform = (rng.randbits(53) + 1) as f64 / (1_u64 << 53) as f64;
            let value = (-uniform.ln() * 100_000.0) as i64;
            coins.push(coin(value));
            balance += value;
        }
        let target = 1000 + i64::try_from(rng.randrange((balance - 1000).unsigned_abs())).unwrap();
        let params = CoinSelectionParams {
            change_output_size: 34,
            change_spend_size: 148,
            min_change_target: CENT,
            min_viable_change: 1,
            cost_of_change: 1,
            ..CoinSelectionParams::default()
        };
        let result = select_coins(&coins, &[], target, &params, rng).unwrap();
        assert!(result.selected_value() >= target);
    }
}

/// `add_coin` to a result.
fn add_coin(result: &mut SelectionResult, value: i64, fee: i64, long_term_fee: i64) {
    add_bumped_coin(result, value, fee, long_term_fee, 0);
}

/// The same with a bump fee, which Core applies to the coin in the result.
fn add_bumped_coin(
    result: &mut SelectionResult,
    value: i64,
    fee: i64,
    long_term_fee: i64,
    bump_fee: i64,
) {
    let mut output = Output::with_fees(utxo(value, 148), fee).unwrap();
    output.apply_bump_fee(bump_fee).unwrap();
    let mut group = OutputGroup::default();
    group.insert(Arc::new(output), 0, 0).unwrap();
    Arc::make_mut(&mut group.outputs[0]).set_long_term_fee(long_term_fee);
    result.add_input(&group).unwrap();
}

#[test]
fn waste_test() {
    const FEE: i64 = 100;
    const MIN_VIABLE_CHANGE: i64 = 300;
    const CHANGE_COST: i64 = 125;
    const CHANGE_FEE: i64 = 30;
    const DIFF: i64 = 40;
    const TARGET: i64 = 2 * COIN;
    const EXCESS: i64 = 80;
    // No change, nothing left.
    const EXACT: i64 = 3 * COIN - FEE * 2;
    let waste = |target: i64, fee: i64, long_term_fee: i64, change_cost: i64| {
        let mut result = SelectionResult::new(target, SelectionAlgorithm::Manual);
        add_coin(&mut result, COIN, fee, long_term_fee);
        add_coin(&mut result, 2 * COIN, fee, long_term_fee);
        result
            .recalculate_waste(MIN_VIABLE_CHANGE, change_cost, CHANGE_FEE)
            .unwrap();
        result.waste().unwrap()
    };

    // With change: its cost, and the differences of the fees.
    let change = waste(TARGET, FEE, FEE - DIFF, CHANGE_COST);
    assert_eq!(change, DIFF * 2 + CHANGE_COST);
    assert!(waste(TARGET, FEE * 2, FEE - DIFF, CHANGE_COST) > change);
    let low = waste(TARGET, FEE, FEE + DIFF, CHANGE_COST);
    assert_eq!(low, DIFF * -2 + CHANGE_COST);
    assert!(low < change);

    // Without: what is left, and the differences.
    let no_change = waste(EXACT - EXCESS, FEE, FEE - DIFF, CHANGE_COST);
    assert_eq!(no_change, DIFF * 2 + EXCESS);
    let low = waste(EXACT - EXCESS, FEE, FEE + DIFF, CHANGE_COST);
    assert_eq!(low, DIFF * -2 + EXCESS);
    assert!(low < no_change);

    // No difference.
    assert_eq!(waste(TARGET, FEE, FEE, CHANGE_COST), CHANGE_COST);
    assert_eq!(waste(EXACT - EXCESS, FEE, FEE, CHANGE_COST), EXCESS);
    assert_eq!(waste(EXACT, FEE, FEE, CHANGE_COST), 0);

    // They make up for each other.
    assert_eq!(waste(TARGET, FEE, FEE + DIFF, DIFF * 2), 0);
    assert_eq!(waste(EXACT - DIFF * 2, FEE, FEE + DIFF, CHANGE_COST), 0);

    // Below zero.
    assert_eq!(waste(EXACT, FEE, FEE + DIFF, CHANGE_COST), -2 * DIFF);
    assert_eq!(waste(TARGET, FEE, FEE + 90, CHANGE_COST), -55);
}

#[test]
fn bump_fee_test() {
    const FEE: i64 = 100;
    const MIN_VIABLE_CHANGE: i64 = 200;
    const CHANGE_COST: i64 = 125;
    const CHANGE_FEE: i64 = 35;
    const DIFF: i64 = 40;
    let selection = |target: i64| {
        let mut result = SelectionResult::new(target, SelectionAlgorithm::Manual);
        add_bumped_coin(&mut result, COIN, FEE, FEE + DIFF, 20);
        add_bumped_coin(&mut result, 2 * COIN, FEE, FEE + DIFF, 40);
        result
    };
    let waste = |result: &mut SelectionResult| {
        result
            .recalculate_waste(MIN_VIABLE_CHANGE, CHANGE_COST, CHANGE_FEE)
            .unwrap();
        result.waste().unwrap()
    };

    let mut result = selection(2 * COIN);
    assert_eq!(waste(&mut result), DIFF * -2 + CHANGE_COST + 60);
    result.set_bump_fee_discount(30).unwrap();
    assert_eq!(waste(&mut result), DIFF * -2 + CHANGE_COST + 60 - 30);
    // Not in Core's test.
    assert_eq!(result.total_bump_fees(), 30);
    assert_eq!(
        result.selected_effective_value().unwrap(),
        3 * COIN - 2 * FEE - 60 + 30
    );

    // Without change a discount only moves waste to what is left over.
    let mut result = selection(3 * COIN - 2 * FEE - 100);
    assert_eq!(waste(&mut result), DIFF * -2 + 60 + 40);
    result.set_bump_fee_discount(30).unwrap();
    assert_eq!(waste(&mut result), DIFF * -2 + 60 - 30 + 70);
}

#[test]
fn effective_value_test() {
    let effective_value = |output: Output| {
        assert!(output.has_effective_value());
        output.effective_value().unwrap()
    };
    let at = |size: i32, sat_per_kvb: i64| {
        Output::with_feerate(utxo(10_000, size), FeeRate::from_sat_per_kvb(sat_per_kvb))
    };
    assert_eq!(effective_value(at(148, 1000)), 9852);
    assert_eq!(effective_value(at(UNKNOWN, 1000)), 10_000);
    assert_eq!(effective_value(at(148, 100_000)), -4800);
    let with_fees = |size: i32, fees: i64| Output::with_fees(utxo(10_000, size), fees).unwrap();
    assert_eq!(effective_value(with_fees(148, 148)), 9852);
    assert_eq!(effective_value(with_fees(UNKNOWN, 0)), 10_000);
}

#[test]
fn coin_grinder_tests() {
    let mut params = CoinSelectionParams {
        change_output_size: 34,
        change_spend_size: 68,
        min_change_target: CENT,
        effective_feerate: sat_per_vb(5),
        long_term_feerate: sat_per_vb(2),
        discard_feerate: sat_per_vb(1),
        tx_noinputs_size: 10 + 34,
        ..CoinSelectionParams::default()
    };
    let any = CoinEligibilityFilter::new(0, 0, 0);
    let grind = |coins: &[Output], target: i64, max_weight: i32, params: &CoinSelectionParams| {
        coin_grinder(
            &mut groups(coins, params, &any).positive,
            target,
            params.min_change_target,
            max_weight,
        )
    };
    let coin_of = |value: i64, size: i32| coin_at(value, sat_per_vb(5), size);
    let check = |result: &SelectionResult, expected: Vec<i64>, tries: usize| {
        assert_eq!(amounts(result), sorted(expected));
        assert_eq!(result.selections_evaluated(), tries);
        assert!(result.algo_completed());
        assert_eq!(result.algo(), SelectionAlgorithm::Cg);
    };

    // 1) Not enough.
    let coins: Vec<Output> = (0..10).flat_map(|_| [coin(COIN), coin(2 * COIN)]).collect();
    assert_eq!(
        grind(&coins, 495 * COIN / 10, 10_000, &params).unwrap_err(),
        SelectionError::NoSolution
    );

    // 2) Every selection is too heavy.
    let coins: Vec<Output> = (0..10)
        .flat_map(|_| [coin_of(COIN, SPENDABLE), coin_of(2 * COIN, SPENDABLE)])
        .collect();
    assert_eq!(
        grind(&coins, 295 * COIN / 10, 3000, &params).unwrap_err(),
        SelectionError::MaxWeightExceeded
    );

    // 3) Some are.
    let third = 33 * COIN / 100;
    let mut coins: Vec<Output> = (0..60).map(|_| coin_of(third, SPENDABLE)).collect();
    coins.extend((0..10).map(|_| coin_of(2 * COIN, SPENDABLE)));
    let result = grind(&coins, 2533 * COIN / 100, 10_000, &params).unwrap();
    let expected = [vec![2 * COIN; 10], vec![third; 17]].concat();
    check(&result, expected, 37);

    // 4) Two light ones are better than a heavy one.
    let coins = [(2, 148), (1, 68), (1, 68)].map(|(coins, size)| coin_of(coins * COIN, size));
    let result = grind(&coins, 19 * COIN / 10, 400_000, &params).unwrap();
    check(&result, vec![COIN, COIN], 3);

    // 5) Mixed weights.
    let coins: Vec<Output> = (0..5)
        .flat_map(|j| {
            [
                coin_of((3 + 3 * j) * COIN, 350),
                coin_of((2 + 3 * j) * COIN, 250),
                coin_of((1 + 3 * j) * COIN, 150),
            ]
        })
        .collect();
    let result = grind(&coins, 30 * COIN, 400_000, &params).unwrap();
    check(&result, vec![14 * COIN, 13 * COIN, 4 * COIN], 92);

    // 6) The lightest among many clones.
    let mut coins: Vec<Output> = [4, 3, 2, 1]
        .map(|coins| coin_of(coins * COIN, 100))
        .to_vec();
    for (amount, size) in [(8, 1000), (7, 800), (6, 600), (5, 400)] {
        coins.extend((0..100).map(|_| coin_of(amount * COIN, size)));
    }
    let result = grind(&coins, 99 * COIN / 10, 400_000, &params).unwrap();
    check(&result, vec![4 * COIN, 3 * COIN, 2 * COIN, COIN], 38);

    // 7) Many tiny ones are skipped.
    let mut coins = vec![
        coin_of(18 * COIN / 10, 2500),
        coin_of(COIN, 1000),
        coin_of(COIN, 1000),
    ];
    coins.extend((0..100).map(|j| coin_of(COIN / 100 + j, 110)));
    let result = grind(&coins, 19 * COIN / 10, 40_000, &params).unwrap();
    check(&result, vec![COIN, COIN], 7);

    // 8) One coin more, and the limit of tries comes first.
    params.min_change_target = 0;
    let doppelgangers = |count: i32| -> Vec<Output> {
        (0..count)
            .map(|i| coin_at(COIN + i64::from(i), FeeRate::from_sat_per_kvb(0), 96 + i))
            .collect()
    };
    let result = grind(&doppelgangers(18), 8 * COIN, 3200, &params).unwrap();
    check(&result, (0..8).map(|i| COIN + i).collect(), 87_525);
    assert!(grind(&doppelgangers(19), 8 * COIN, 3200, &params).is_err());
}

#[test]
fn check_max_selection_weight() {
    let params = CoinSelectionParams {
        change_output_size: 34,
        change_spend_size: 68,
        min_change_target: CENT,
        effective_feerate: FeeRate::from_sat_per_kvb(0),
        long_term_feerate: FeeRate::from_sat_per_kvb(0),
        discard_feerate: FeeRate::from_sat_per_kvb(0),
        tx_noinputs_size: 10 + 34,
        ..CoinSelectionParams::default()
    };
    let target = 495 * COIN / 10;
    let max_weight = i64::from(
        MAX_STANDARD_TX_WEIGHT - 4 * (params.tx_noinputs_size + params.change_output_size),
    );
    let many = |count: usize, value: i64| -> Vec<Output> {
        (0..count)
            .map(|_| coin_at(value, FeeRate::from_sat_per_kvb(0), SPENDABLE))
            .collect()
    };
    let select = |coins: &[Output]| {
        let result = select_coins(coins, &[], target, &params, &mut context(6));
        if let Ok(result) = &result {
            let inputs = i32::try_from(result.input_set().len()).unwrap();
            assert!((10 + 34 + 68 * inputs) * 4 <= MAX_STANDARD_TX_WEIGHT);
            assert!(result.selected_value() >= target);
            assert!(result.weight() <= max_weight);
        }
        result
    };
    let has_coin = |result: &SelectionResult, amount: i64| {
        result
            .input_set()
            .iter()
            .any(|coin| coin.effective_value() == Ok(amount))
    };

    // 1515 of 0.033 are too heavy, so the one of 50 is taken.
    let thousandths = 33 * COIN / 1000;
    let mut coins = many(1515, thousandths);
    coins.extend(many(1, 50 * COIN));
    let result = select(&coins).unwrap();
    assert!(has_coin(&result, 50 * COIN));

    // 400 of 0.0625 and 2000 of 0.025: both are needed.
    let mut coins = many(400, 625 * COIN / 10_000);
    coins.extend(many(2000, 25 * COIN / 1000));
    let result = select(&coins).unwrap();
    assert!(has_coin(&result, 625 * COIN / 10_000));
    assert!(has_coin(&result, 25 * COIN / 1000));

    // The 1515 alone.
    let error = select(&many(1515, thousandths)).unwrap_err();
    assert_eq!(error, SelectionError::MaxWeightExceeded);
}
