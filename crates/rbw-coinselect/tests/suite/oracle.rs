//! Branch and Bound and CoinGrinder against every subset: `bnb_finds_min_waste` and `coin_grinder_is_optimal` of
//! `core:src/wallet/test/fuzz/coinselection.cpp`, over all small pools and over some larger ones, and stricter.
//!
//! The subsets Branch and Bound looks at are told here in another way than by its walk: in the order of the groups, of
//! groups with the same amount only the first ones are in, and without the last group the target is not reached. Of those
//! in the window and under the weight limit it must give the one with the least waste, the last one if there are several.

use std::sync::Arc;

use rbw_coinselect::{
    CoinSelectionParams, Output, OutputGroup, SelectionError, SelectionResult, coin_grinder,
    select_coins_bnb,
};
use rbw_keys::OutPoint;

use crate::common::{group, outpoints, sat_per_vb, utxo};
use crate::rng::Rng;

/// The fee rates: above, below and at the long-term one, and none.
const REGIMES: [(i64, i64); 4] = [(3, 1), (1, 3), (2, 2), (0, 2)];

fn params(regime: (i64, i64)) -> CoinSelectionParams {
    CoinSelectionParams {
        effective_feerate: sat_per_vb(regime.0),
        long_term_feerate: sat_per_vb(regime.1),
        ..CoinSelectionParams::default()
    }
}

/// A group of one coin with an effective value and a size.
fn make(params: &CoinSelectionParams, amount: i64, size: i32) -> OutputGroup {
    let fee = params.effective_feerate.fee(size);
    group(
        params,
        Output::with_feerate(utxo(amount + fee, size), params.effective_feerate),
    )
}

/// Groups in the order a search looks at them, for pools that are too small for an unstable sort.
fn ordered(pool: &[OutputGroup], tie: fn(&OutputGroup) -> i64) -> Vec<OutputGroup> {
    assert!(pool.len() <= 16);
    let mut pool = pool.to_vec();
    pool.sort_by_key(|group| (-group.selection_amount(), tie(group)));
    pool
}

/// A subset of ordered groups.
struct Subset {
    indexes: Vec<usize>,
    amount: i64,
    weight: i64,
    waste: i64,
}

/// Every subset but the empty one.
fn subsets(pool: &[OutputGroup]) -> impl Iterator<Item = Subset> {
    (1_u32..1 << pool.len()).map(|bits| {
        let indexes: Vec<usize> = (0..pool.len()).filter(|i| bits >> i & 1 == 1).collect();
        let sum = |of: fn(&OutputGroup) -> i64| indexes.iter().map(|&i| of(&pool[i])).sum::<i64>();
        Subset {
            amount: sum(OutputGroup::selection_amount),
            weight: sum(|group| group.weight),
            waste: sum(|group| group.fee - group.long_term_fee),
            indexes,
        }
    })
}

fn selected(pool: &[OutputGroup], subset: &Subset) -> Vec<OutPoint> {
    let mut outpoints: Vec<OutPoint> = subset
        .indexes
        .iter()
        .flat_map(|&i| &pool[i].outputs)
        .map(|output| output.outpoint())
        .collect();
    outpoints.sort_unstable();
    outpoints
}

/// Whether a subset that is in the window loses its claim without its last group.
fn is_minimal(pool: &[OutputGroup], subset: &Subset, target: i64) -> bool {
    let last = *subset.indexes.last().unwrap();
    subset.amount - pool[last].selection_amount() < target
}

/// Whether the groups of each amount that are in are the first ones.
fn takes_the_first(pool: &[OutputGroup], subset: &Subset) -> bool {
    subset.indexes.iter().all(|&i| {
        i == 0
            || pool[i - 1].selection_amount() != pool[i].selection_amount()
            || subset.indexes.contains(&(i - 1))
    })
}

/// What was asked for.
#[derive(Clone, Copy)]
struct Question {
    target: i64,
    /// The cost of change, or the change to aim for.
    extra: i64,
    max_weight: i32,
}

fn check_bnb(pool: &[OutputGroup], question: Question) -> Result<SelectionResult, SelectionError> {
    let Question {
        target,
        extra,
        max_weight,
    } = question;
    let mut sorted = pool.to_vec();
    let result = select_coins_bnb(&mut sorted, target, extra, max_weight);
    let pool = ordered(pool, |group| group.fee - group.long_term_fee);

    let window = target..=target + extra;
    let candidates: Vec<Subset> = subsets(&pool)
        .filter(|subset| window.contains(&subset.amount) && is_minimal(&pool, subset, target))
        .collect();
    let least_waste = candidates.iter().map(|s| s.waste + s.amount).min();
    let allowed = || {
        candidates.iter().filter(|subset| {
            subset.weight <= i64::from(max_weight) && takes_the_first(&pool, subset)
        })
    };
    // The walk comes by the subsets in the order of their positions, with the first group before the second.
    let expected = allowed().min_by(|a, b| {
        (a.waste + a.amount)
            .cmp(&(b.waste + b.amount))
            .then_with(|| b.indexes.cmp(&a.indexes))
    });
    match (&result, expected) {
        (Ok(result), Some(expected)) => {
            assert_eq!(outpoints(result), selected(&pool, expected));
            assert_eq!(result.weight(), expected.weight);
            assert!(result.algo_completed());
            if max_weight == i32::MAX {
                // Core's claim: no minimal subset at all has less waste.
                assert_eq!(Some(expected.waste + expected.amount), least_waste);
            }
        }
        (Err(error), None) => {
            if max_weight == i32::MAX {
                assert_eq!(*error, SelectionError::NoSolution);
                assert!(candidates.is_empty());
            } else if candidates.iter().any(|s| takes_the_first(&pool, s)) {
                assert_eq!(*error, SelectionError::MaxWeightExceeded);
            }
            let total: i64 = pool.iter().map(OutputGroup::selection_amount).sum();
            if total < target {
                assert_eq!(*error, SelectionError::NoSolution);
            }
        }
        (Ok(_), None) => panic!("found what is not there"),
        (Err(_), Some(_)) => panic!("did not find what is there"),
    }
    result
}

fn check_coin_grinder(
    pool: &[OutputGroup],
    question: Question,
) -> Result<SelectionResult, SelectionError> {
    let Question {
        target,
        extra,
        max_weight,
    } = question;
    let mut sorted = pool.to_vec();
    let result = coin_grinder(&mut sorted, target, extra, max_weight);
    let pool = ordered(pool, |group| group.weight);

    let best = subsets(&pool)
        .filter(|subset| subset.amount >= target + extra)
        .map(|subset| (subset.weight, subset.amount))
        .min();
    match (&result, best) {
        (Ok(result), Some((weight, amount))) => {
            assert_eq!(result.weight(), weight);
            assert_eq!(result.selected_effective_value().unwrap(), amount);
            assert!(weight <= i64::from(max_weight));
            assert!(result.algo_completed());
            // Whole groups, as the sums are those of their coins.
            assert!(
                subsets(&pool).any(|subset| subset.weight == weight
                    && selected(&pool, &subset) == outpoints(result))
            );
        }
        (Err(error), Some((weight, _))) => {
            assert!(weight > i64::from(max_weight));
            assert_eq!(*error, SelectionError::MaxWeightExceeded);
        }
        (Err(error), None) => assert_eq!(*error, SelectionError::NoSolution),
        (Ok(_), None) => panic!("found what is not there"),
    }
    result
}

/// Every pool of up to four coins, of four amounts and two sizes each, whatever the order.
fn small_pools(params: &CoinSelectionParams) -> Vec<Vec<OutputGroup>> {
    let kinds: Vec<(i64, i32)> = (1..=4).flat_map(|a| [(a, 1), (a, 2)]).collect();
    let mut pools: Vec<Vec<usize>> = vec![Vec::new()];
    let mut all = Vec::new();
    for _ in 0..4 {
        pools = pools
            .iter()
            .flat_map(|pool| {
                (pool.last().copied().unwrap_or(0)..kinds.len())
                    .map(|kind| [pool.as_slice(), &[kind]].concat())
            })
            .collect();
        all.extend(pools.iter().map(|pool| {
            pool.iter()
                .map(|&kind| make(params, kinds[kind].0, kinds[kind].1))
                .collect()
        }));
    }
    assert_eq!(all.len(), 8 + 36 + 120 + 330);
    all
}

/// How often there was a selection, none, and one that was too heavy.
#[derive(Default)]
struct Found([usize; 3]);

impl Found {
    fn count(&mut self, result: &Result<SelectionResult, SelectionError>) {
        self.0[match result {
            Ok(_) => 0,
            Err(SelectionError::NoSolution) => 1,
            Err(_) => 2,
        }] += 1;
    }

    fn check(&self, least: usize) {
        assert!(self.0.iter().all(|&count| count >= least), "{:?}", self.0);
    }
}

#[test]
fn bnb_small_pools() {
    let mut found = Found::default();
    for regime in REGIMES {
        for pool in small_pools(&params(regime)) {
            for target in 1..=17 {
                for extra in 0..=2 {
                    for max_weight in [i32::MAX, 8, 16, 20] {
                        let question = Question {
                            target,
                            extra,
                            max_weight,
                        };
                        found.count(&check_bnb(&pool, question));
                    }
                }
            }
        }
    }
    found.check(1000);
}

#[test]
fn coin_grinder_small_pools() {
    let mut found = Found::default();
    // Fee rates do not change what it does.
    for pool in small_pools(&params(REGIMES[0])) {
        for target in 1..=17 {
            for extra in [0, 1] {
                for max_weight in [i32::MAX, 3, 4, 8, 12, 16, 20] {
                    let question = Question {
                        target,
                        extra,
                        max_weight,
                    };
                    found.count(&check_coin_grinder(&pool, question));
                }
            }
        }
    }
    found.check(1000);
}

/// Pools of up to ten coins.
#[test]
fn random_pools() {
    let mut rng = Rng::new(1);
    let mut bnb = Found::default();
    let mut grinder = Found::default();
    for _ in 0..600 {
        let params = params(*rng.pick(&REGIMES));
        let span = *rng.pick(&[4, 12, 1000]);
        let sizes = *rng.pick(&[1, 4, 200]);
        let pool: Vec<OutputGroup> = (0..1 + rng.below(10))
            .map(|_| {
                let amount = 1 + i64::try_from(rng.below(span)).unwrap();
                make(
                    &params,
                    amount,
                    1 + i32::try_from(rng.below(sizes)).unwrap(),
                )
            })
            .collect();
        let total: i64 = pool.iter().map(OutputGroup::selection_amount).sum();
        let weight: i64 = pool.iter().map(|group| group.weight).sum();
        for _ in 0..4 {
            let question = Question {
                target: 1 + i64::try_from(rng.next() % total.unsigned_abs()).unwrap(),
                extra: i64::try_from(rng.below(span)).unwrap() / 2,
                max_weight: if rng.one_in(2) {
                    i32::MAX
                } else {
                    i32::try_from(rng.next() % weight.unsigned_abs()).unwrap()
                },
            };
            bnb.count(&check_bnb(&pool, question));
            grinder.count(&check_coin_grinder(&pool, question));
        }
    }
    bnb.check(100);
    grinder.check(100);
}

/// Groups of several coins are taken whole, and the recipients' paying the fee makes the amounts the values.
#[test]
fn groups_of_coins() {
    let mut rng = Rng::new(2);
    let mut bnb = Found::default();
    for _ in 0..300 {
        let mut params = params(*rng.pick(&REGIMES));
        params.subtract_fee_outputs = rng.one_in(2);
        let pool: Vec<OutputGroup> = (0..1 + rng.below(7))
            .map(|_| {
                let mut group = OutputGroup::new(&params);
                for _ in 0..1 + rng.below(3) {
                    let size = 1 + i32::try_from(rng.below(4)).unwrap();
                    let amount = 1 + i64::try_from(rng.below(6)).unwrap();
                    let fee = params.effective_feerate.fee(size);
                    let coin = utxo(amount + fee, size);
                    let output = Output::with_feerate(coin, params.effective_feerate);
                    group.insert(Arc::new(output), 0, 0).unwrap();
                }
                group
            })
            .collect();
        let total: i64 = pool.iter().map(OutputGroup::selection_amount).sum();
        for _ in 0..4 {
            let question = Question {
                target: 1 + i64::try_from(rng.next() % total.unsigned_abs()).unwrap(),
                extra: i64::try_from(rng.below(4)).unwrap(),
                max_weight: *rng.pick(&[i32::MAX, 40, 60]),
            };
            bnb.count(&check_bnb(&pool, question));
        }
    }
    bnb.check(50);
}

/// What Branch and Bound misses, in Core as here: of two coins of the same amount the heavier one is first at a low fee
/// rate, it is too heavy, and the lighter one is passed over as a clone.
#[test]
fn bnb_misses_the_lighter_clone() {
    let params = params((1, 3));
    let light = make(&params, 5, 1);
    let heavy = make(&params, 5, 10);
    let select = |pool: &[OutputGroup], max_weight: i32| {
        select_coins_bnb(&mut pool.to_vec(), 5, 0, max_weight)
    };
    assert!(select(std::slice::from_ref(&light), 4).is_ok());
    assert_eq!(
        select(&[light.clone(), heavy.clone()], 4).unwrap_err(),
        SelectionError::MaxWeightExceeded
    );
    // Both are light enough: the heavier one wastes less.
    let result = select(&[light, heavy], 40).unwrap();
    assert_eq!(result.weight(), 40);
}
