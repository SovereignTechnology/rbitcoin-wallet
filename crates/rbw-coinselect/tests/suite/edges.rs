//! What Core does not allow or overflows on: nothing here panics, and what is refused changes nothing.

use std::sync::Arc;

use rbw_coinselect::{
    CoinSelectionParams, FeeRate, Output, OutputGroup, OutputSet, SelectionAlgorithm,
    SelectionError, SelectionResult, TOTAL_TRIES, Violation, coin_grinder, generate_change_target,
    knapsack_solver, select_coins_bnb, select_coins_srd,
};

use crate::common::{amounts, context, group, utxo};
use crate::rng::Rng;

fn coin(value: i64) -> OutputGroup {
    group(
        &CoinSelectionParams::default(),
        Output::with_fees(utxo(value, 10), 0).unwrap(),
    )
}

type Outcome = Result<SelectionResult, SelectionError>;

/// All four algorithms.
fn all(pool: &[OutputGroup], target: i64, extra: i64, max_weight: i32) -> [Outcome; 4] {
    let pool = || pool.to_vec();
    [
        select_coins_bnb(&mut pool(), target, extra, max_weight),
        coin_grinder(&mut pool(), target, extra, max_weight),
        select_coins_srd(&pool(), target, extra, &mut context(1), max_weight),
        knapsack_solver(&mut pool(), target, extra, &mut context(1), max_weight),
    ]
}

#[test]
fn no_groups() {
    for result in all(&[], 1, 0, 1000) {
        assert_eq!(result.unwrap_err(), SelectionError::NoSolution);
    }
    // Nothing is needed, and nothing is there. Core reads past the end in the first two.
    let [bnb, grinder, srd, knapsack] = all(&[], 0, 0, 1000);
    assert_eq!(bnb.unwrap_err(), Violation::EmptyPool.into());
    assert_eq!(grinder.unwrap_err(), Violation::EmptyPool.into());
    assert_eq!(srd.unwrap_err(), SelectionError::NoSolution);
    assert!(knapsack.unwrap().input_set().is_empty());
    let [bnb, grinder, srd, knapsack] = all(&[], -100_000, 0, 1000);
    assert_eq!(bnb.unwrap_err(), Violation::EmptyPool.into());
    assert_eq!(grinder.unwrap_err(), Violation::EmptyPool.into());
    assert_eq!(srd.unwrap_err(), SelectionError::NoSolution);
    // All of nothing is more than less than nothing.
    assert!(knapsack.unwrap().input_set().is_empty());
}

#[test]
fn groups_that_count_for_nothing() {
    for value in [0, -5] {
        let pool = [coin(100), coin(value)];
        let [bnb, grinder, srd, knapsack] = all(&pool, 10, 0, 1000);
        assert_eq!(bnb.unwrap_err(), Violation::NonPositiveGroup.into());
        assert_eq!(grinder.unwrap_err(), Violation::NonPositiveGroup.into());
        assert_eq!(srd.unwrap_err(), Violation::NonPositiveGroup.into());
        assert_eq!(amounts(&knapsack.unwrap()), [100]);
    }
    // What a group counts for depends on who pays the fee.
    let dust = Output::with_fees(utxo(100, 10), 100).unwrap();
    let mut dust = group(&CoinSelectionParams::default(), dust);
    let refused = Violation::NonPositiveGroup.into();
    assert_eq!(
        select_coins_bnb(&mut [dust.clone()], 100, 0, 1000).unwrap_err(),
        refused
    );
    dust.subtract_fee_outputs = true;
    assert!(select_coins_bnb(&mut [dust], 100, 0, 1000).is_ok());
}

/// The same coin in two groups: Core throws.
#[test]
fn a_coin_in_two_groups() {
    let (twice, once) = (coin(100_000), coin(100_000));
    let pool = [twice.clone(), twice, once];
    // All three are needed: the change Single Random Draw aims for is in its target already.
    let [bnb, grinder, _, knapsack] = all(&pool, 250_000, 50_000, 1000);
    let [_, _, srd, _] = all(&pool, 250_000, 0, 1000);
    for result in [bnb, grinder, srd, knapsack] {
        assert_eq!(result.unwrap_err(), Violation::SharedInputs.into());
    }
}

/// One group of exactly the target is taken alone, before the others are added up.
#[test]
fn knapsack_exact_match() {
    let pool = [coin(10), coin(20), coin(30)];
    let select = |target: i64, change: i64, max_weight: i32| {
        knapsack_solver(
            &mut pool.to_vec(),
            target,
            change,
            &mut context(1),
            max_weight,
        )
        .map(|result| amounts(&result))
    };
    assert_eq!(select(30, 5, 1000), Ok(vec![30]));
    // All smaller ones are the target.
    assert_eq!(select(60, 5, 120), Ok(vec![10, 20, 30]));
    // But too heavy, and nothing larger.
    assert_eq!(select(60, 5, 119), Err(SelectionError::MaxWeightExceeded));
    // Each is too heavy.
    assert_eq!(select(30, 5, 39), Err(SelectionError::MaxWeightExceeded));
    // Not enough, and nothing left out.
    assert_eq!(select(61, 5, 1000), Err(SelectionError::NoSolution));

    // With a larger one, that is taken when the sum of the smaller ones is too heavy.
    let mut more = pool.to_vec();
    more.push(coin(500));
    let select = |target: i64, max_weight: i32| {
        knapsack_solver(&mut more.clone(), target, 5, &mut context(1), max_weight)
            .map(|result| amounts(&result))
    };
    assert_eq!(select(60, 120), Ok(vec![10, 20, 30]));
    assert_eq!(select(60, 119), Ok(vec![500]));
    // A subset above the target and its change is better than the larger one.
    assert_eq!(select(41, 1000), Ok(vec![20, 30]));
    // One that leaves too little change is not.
    assert_eq!(select(47, 1000), Ok(vec![10, 20, 30]));
    assert_eq!(select(58, 1000), Ok(vec![500]));
}

/// The smallest of the larger ones, and not one at the lower limit of change.
#[test]
fn knapsack_lowest_larger() {
    let pool = [coin(40), coin(35), coin(36), coin(34)];
    for number in 0..20 {
        let select = |target: i64, change: i64| {
            let result = knapsack_solver(
                &mut pool.to_vec(),
                target,
                change,
                &mut context(number),
                1000,
            );
            amounts(&result.unwrap())
        };
        // All are larger.
        assert_eq!(select(30, 4), [34]);
        // 34 leaves less change than asked for, so it is one of the smaller ones.
        assert_eq!(select(30, 5), [35]);
        assert_eq!(select(30, 6), [36]);
    }
}

#[test]
fn bnb_and_the_limit_of_money() {
    // A window as wide as there is.
    let mut pool = [coin(1), coin(i64::MAX)];
    let result = select_coins_bnb(&mut pool, 1, i64::MAX, 1000).unwrap();
    assert_eq!(amounts(&result), [1]);
    // A selection whose waste is above `MAX_MONEY` is none.
    let mut pool = [coin(2_100_000_000_000_002)];
    assert!(select_coins_bnb(&mut pool, 2, i64::MAX, 1000).is_ok());
    assert_eq!(
        select_coins_bnb(&mut pool, 1, i64::MAX, 1000).unwrap_err(),
        SelectionError::NoSolution
    );
    // CoinGrinder looks for less than `MAX_MONEY` at the weight limit, and for anything below the limit.
    let mut pool = [coin(2_100_000_000_000_000)];
    assert!(coin_grinder(&mut pool, 1, 0, 41).is_ok());
    assert_eq!(
        coin_grinder(&mut pool, 1, 0, 40).unwrap_err(),
        SelectionError::NoSolution
    );
}

/// At a weight limit that is above what a coin of no weight adds, any number of those is fine.
#[test]
fn coins_of_no_weight() {
    let pool: Vec<OutputGroup> = (0..30)
        .map(|value| {
            let output = Output::with_fees(utxo(100_000 + value, -1), 0).unwrap();
            group(&CoinSelectionParams::default(), output)
        })
        .collect();
    let [bnb, grinder, srd, knapsack] = all(&pool, 900_000, 1_000, 0);
    assert_eq!(bnb.unwrap().weight(), 0);
    assert_eq!(grinder.unwrap().weight(), 0);
    assert_eq!(srd.unwrap().weight(), 0);
    assert_eq!(knapsack.unwrap().weight(), 0);
}

#[test]
fn the_limit_of_tries() {
    // 25 different coins, and no sum of them is the target.
    let pool: Vec<OutputGroup> = (0..25).map(|i| coin(2 * (1000 + i))).collect();
    assert_eq!(
        select_coins_bnb(&mut pool.clone(), 24_001, 0, 100_000).unwrap_err(),
        SelectionError::NoSolution
    );
    let mut pool: Vec<OutputGroup> = (0..40)
        .map(|i| {
            let output = Output::with_fees(utxo(100_000 + 7 * i, 100 + (i as i32 * 11) % 17), 0);
            group(&CoinSelectionParams::default(), output.unwrap())
        })
        .collect();
    let result = coin_grinder(&mut pool, 1_950_000, 0, 100_000).unwrap();
    assert!(!result.algo_completed());
    assert_eq!(result.selections_evaluated(), TOTAL_TRIES);
}

#[test]
fn sums_stop_at_the_limits() {
    let groups = [coin(i64::MAX), coin(i64::MAX - 1)];
    let mut result = SelectionResult::new(i64::MAX, SelectionAlgorithm::Manual);
    for group in &groups {
        result.add_input(group).unwrap();
    }
    assert_eq!(result.selected_value(), i64::MAX);
    assert_eq!(result.selected_effective_value(), Ok(i64::MAX));
    // Exact within: the sum less the target fits.
    assert_eq!(result.change(0, 0), Ok(i64::MAX - 1));
    assert_eq!(result.change(0, i64::MIN), Ok(i64::MAX));
    result.recalculate_waste(i64::MAX, 5, 0).unwrap();
    assert_eq!(result.waste(), Some(i64::MAX - 1));
    result.recalculate_waste(0, i64::MAX, 0).unwrap();
    assert_eq!(result.waste(), Some(i64::MAX));
    let mut other = SelectionResult::new(i64::MAX, SelectionAlgorithm::Manual);
    other.add_input(&coin(1)).unwrap();
    result.merge(&other).unwrap();
    assert_eq!(result.target(), i64::MAX);

    let mut low = SelectionResult::new(i64::MAX, SelectionAlgorithm::Manual);
    low.add_input(&coin(i64::MIN)).unwrap();
    low.add_input(&coin(i64::MIN)).unwrap();
    assert_eq!(low.selected_value(), i64::MIN);
    assert_eq!(low.change(i64::MIN, i64::MAX), Ok(0));

    let mut group = groups[0].clone();
    let heavy = Output::with_feerate(
        utxo(i64::MAX, i32::MAX),
        FeeRate::from_sat_per_kvb(i64::MAX),
    );
    assert_eq!(heavy.fee(), Ok(i64::MAX));
    assert_eq!(heavy.effective_value(), Ok(0));
    for _ in 0..3 {
        group
            .insert(Arc::new(heavy.clone()), u64::MAX, u64::MAX)
            .unwrap();
    }
    assert_eq!(group.value, i64::MAX);
    assert_eq!(group.fee, i64::MAX);
    assert_eq!(group.ancestors, u64::MAX);
    // More than Core's 32 bits have.
    assert_eq!(group.weight, 40 + 3 * 4 * i64::from(i32::MAX));
    let set: OutputSet = [Arc::new(heavy)].into_iter().collect();
    result.add_inputs(&set, true).unwrap();
    assert_eq!(result.weight(), 40 * 3 + 4 * i64::from(i32::MAX));

    let mut bumped = Output::with_fees(utxo(i64::MIN, 10), i64::MAX).unwrap();
    bumped.apply_bump_fee(i64::MAX).unwrap();
    assert_eq!(bumped.fee(), Ok(i64::MAX));
    assert_eq!(bumped.effective_value(), Ok(i64::MIN));
}

#[test]
fn change_targets() {
    let target = |payment: i64, fee: i64| generate_change_target(payment, fee, &mut context(1));
    for payment in [i64::MIN, -1, 0, 25_000] {
        assert_eq!(target(payment, 7), 50_007);
    }
    // The first with a choice.
    for number in 0..100 {
        let of = |payment: i64| generate_change_target(payment, 7, &mut context(number));
        assert!((50_007..50_009).contains(&of(25_001)));
        assert!((50_007..80_007).contains(&of(40_000)));
        for payment in [500_000, 500_001, i64::MAX] {
            assert!((50_007..1_000_007).contains(&of(payment)));
        }
    }
    assert_eq!(target(i64::MAX, i64::MAX), i64::MAX);
    assert_eq!(target(0, i64::MIN), i64::MIN + 50_000);
}

/// Anything at all.
#[test]
fn nothing_panics() {
    let mut rng = Rng::new(1);
    let extremes = [
        i64::MIN,
        i64::MIN + 1,
        -1,
        0,
        1,
        2,
        50_000,
        i64::from(i32::MAX),
        i64::MAX - 1,
        i64::MAX,
    ];
    let number = |rng: &mut Rng| {
        if rng.one_in(2) {
            *rng.pick(&extremes)
        } else {
            (rng.next() as i64) >> rng.below(64)
        }
    };
    let mut results = 0;
    for _ in 0..3000 {
        let positive = rng.one_in(2);
        let pool: Vec<OutputGroup> = (0..rng.below(6))
            .map(|_| {
                let mut group = coin(0);
                group.value = number(&mut rng);
                group.effective_value = number(&mut rng);
                if positive {
                    group.value = group.value.saturating_abs().max(1);
                    group.effective_value = group.effective_value.saturating_abs().max(1);
                }
                group.fee = number(&mut rng);
                group.long_term_fee = number(&mut rng);
                group.weight = number(&mut rng);
                group.subtract_fee_outputs = rng.one_in(3);
                group
            })
            .collect();
        let target = number(&mut rng);
        let extra = number(&mut rng);
        let max_weight = (rng.next() as i32) >> rng.below(32);
        for result in all(&pool, target, extra, max_weight).into_iter().flatten() {
            let mut result = result;
            results += 1;
            let _ = result.change(number(&mut rng), number(&mut rng));
            let _ = result.set_bump_fee_discount(number(&mut rng));
            let _ = result.recalculate_waste(number(&mut rng), number(&mut rng), number(&mut rng));
        }
    }
    assert!(results > 300, "{results}");
}
