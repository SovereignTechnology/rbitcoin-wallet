//! `core:src/wallet/test/coinselection_tests.cpp`.

use rbw_coinselect::{
    CHANGE_LOWER, CoinSelectionParams, FastRandomContext, FeeRate, Output, OutputGroup,
    SelectionAlgorithm, SelectionError, TOTAL_TRIES, select_coins_bnb, select_coins_srd,
};

use crate::common::{CENT, MAX_STANDARD_TX_WEIGHT, amounts, context, group, utxo};

const P2WPKH_INPUT_VSIZE: i32 = 68;
const P2WPKH_OUTPUT_VSIZE: i32 = 31;

const FEERATES: [i64; 10] = [0, 1, 99, 100, 315, 1000, 2345, 10_292, 59_764, 1_500_000];

/// `init_cs_params`.
fn params(effective_feerate: i64) -> CoinSelectionParams {
    let effective_feerate = FeeRate::from_sat_per_kvb(effective_feerate);
    let discard_feerate = FeeRate::from_sat_per_kvb(3000);
    let change_fee = effective_feerate.fee(P2WPKH_OUTPUT_VSIZE);
    let min_viable_change = discard_feerate.fee(P2WPKH_INPUT_VSIZE);
    CoinSelectionParams {
        change_output_size: P2WPKH_OUTPUT_VSIZE,
        change_spend_size: P2WPKH_INPUT_VSIZE,
        min_change_target: 50_000,
        min_viable_change,
        change_fee,
        cost_of_change: min_viable_change + change_fee,
        effective_feerate,
        long_term_feerate: FeeRate::from_sat_per_kvb(10_000),
        discard_feerate,
        tx_noinputs_size: 11 + P2WPKH_OUTPUT_VSIZE,
        ..CoinSelectionParams::default()
    }
}

fn default_params() -> CoinSelectionParams {
    params(5000)
}

/// `MakeCoin`, of an effective value.
fn make_coin(amount: i64, params: &CoinSelectionParams, vsize: i32) -> OutputGroup {
    let fees = params.effective_feerate.fee(vsize);
    let output = Output::with_fees(utxo(amount + fees, vsize), fees).unwrap();
    group(params, output)
}

/// `AddCoins`.
fn add_coins(pool: &mut Vec<OutputGroup>, coins: &[i64], params: &CoinSelectionParams) {
    pool.extend(
        coins
            .iter()
            .map(|&amount| make_coin(amount, params, P2WPKH_INPUT_VSIZE)),
    );
}

/// `AddDuplicateCoins`.
fn add_duplicates(
    pool: &mut Vec<OutputGroup>,
    count: usize,
    amount: i64,
    params: &CoinSelectionParams,
) {
    add_coins(pool, &vec![amount; count], params);
}

/// `TestBnBSuccess` and `TestBnBFail`, with a limit of weight and the size the expected coins have.
struct Bnb<'a> {
    params: &'a CoinSelectionParams,
    vsize: i32,
    max_weight: i32,
}

impl<'a> Bnb<'a> {
    fn new(params: &'a CoinSelectionParams) -> Self {
        Self {
            params,
            vsize: P2WPKH_INPUT_VSIZE,
            max_weight: MAX_STANDARD_TX_WEIGHT,
        }
    }

    fn success(&self, pool: &mut [OutputGroup], target: i64, expected: &[i64], tries: usize) {
        let fee = self.params.effective_feerate.fee(self.vsize);
        let mut expected: Vec<i64> = expected.iter().map(|amount| amount + fee).collect();
        expected.sort_unstable();
        let result =
            select_coins_bnb(pool, target, self.params.cost_of_change, self.max_weight).unwrap();
        assert_eq!(amounts(&result), expected);
        assert_eq!(result.selected_value(), expected.iter().sum::<i64>());
        assert!(result.weight() <= i64::from(self.max_weight));
        assert_eq!(result.selections_evaluated(), tries);
        assert_eq!(result.algo(), SelectionAlgorithm::Bnb);
        assert_eq!(result.target(), target);
        assert!(result.algo_completed());
    }

    fn fail(&self, pool: &mut [OutputGroup], target: i64) -> SelectionError {
        select_coins_bnb(pool, target, self.params.cost_of_change, self.max_weight).unwrap_err()
    }
}

#[test]
fn bnb_test() {
    for feerate in FEERATES {
        let params = params(feerate);
        let bnb = Bnb::new(&params);
        let cost_of_change = params.cost_of_change;
        let mut pool = Vec::new();

        // Nothing there.
        assert_eq!(bnb.fail(&mut pool, CENT), SelectionError::NoSolution);

        add_coins(&mut pool, &[CENT, 3 * CENT, 5 * CENT], &params);

        // The smallest, the middle one, the biggest, two, all.
        bnb.success(&mut pool, CENT, &[CENT], 3);
        bnb.success(&mut pool, 3 * CENT, &[3 * CENT], 3);
        bnb.success(&mut pool, 5 * CENT, &[5 * CENT], 2);
        bnb.success(&mut pool, 4 * CENT, &[CENT, 3 * CENT], 4);
        bnb.success(&mut pool, 9 * CENT, &[CENT, 3 * CENT, 5 * CENT], 5);

        // The upper bound, and one satoshi less.
        bnb.success(&mut pool, 4 * CENT - cost_of_change, &[CENT, 3 * CENT], 4);
        assert_eq!(
            bnb.fail(&mut pool, 4 * CENT - cost_of_change - 1),
            SelectionError::NoSolution
        );

        // The weight, and one unit less.
        let at_limit = Bnb {
            max_weight: 4 * 2 * P2WPKH_INPUT_VSIZE,
            ..Bnb::new(&params)
        };
        at_limit.success(&mut pool, 4 * CENT, &[CENT, 3 * CENT], 4);
        let above_limit = Bnb {
            max_weight: 4 * 2 * P2WPKH_INPUT_VSIZE - 1,
            ..Bnb::new(&params)
        };
        assert_eq!(
            above_limit.fail(&mut pool, 4 * CENT),
            SelectionError::MaxWeightExceeded
        );

        // The smallest is too big, nothing in the window, more than there is.
        for target in [CENT / 2, 7 * CENT, 10 * CENT] {
            assert_eq!(bnb.fail(&mut pool, target), SelectionError::NoSolution);
        }

        // Equivalent selections are skipped.
        let mut clones = Vec::new();
        add_coins(&mut clones, &[2 * CENT, 7 * CENT, 7 * CENT], &params);
        add_duplicates(&mut clones, 50_000, 5 * CENT, &params);
        bnb.success(&mut clones, 16 * CENT, &[2 * CENT, 7 * CENT, 7 * CENT], 16);

        // As much branching as possible: only the eight smallest are in the window, and the search comes to them last.
        let mut doppelgangers = Vec::new();
        let smallest: Vec<i64> = (0..8).map(|i| CENT + i).collect();
        let larger: Vec<i64> = (8..17).map(|i| CENT + cost_of_change + i).collect();
        add_coins(&mut doppelgangers, &smallest, &params);
        add_coins(&mut doppelgangers, &larger, &params);
        bnb.success(&mut doppelgangers, 8 * CENT, &smallest, 51_765);
        add_coins(&mut doppelgangers, &[CENT + cost_of_change + 17], &params);
        bnb.success(&mut doppelgangers, 8 * CENT, &smallest, 87_957);
        add_coins(&mut doppelgangers, &[CENT + cost_of_change + 18], &params);
        assert_eq!(
            bnb.fail(&mut doppelgangers, 8 * CENT),
            SelectionError::NoSolution
        );
    }
}

#[test]
fn bnb_exhaustion_with_solution_test() {
    let params = default_params();
    let target = 800_000;
    let mut pool: Vec<OutputGroup> = (0..19)
        .map(|i| make_coin(100_000 + i, &params, P2WPKH_INPUT_VSIZE))
        .collect();
    let result = select_coins_bnb(
        &mut pool,
        target,
        params.cost_of_change,
        MAX_STANDARD_TX_WEIGHT,
    )
    .unwrap();
    assert!(result.selected_effective_value().unwrap() > target + 28);
    assert_eq!(result.input_set().len(), 8);
    assert_eq!(result.selections_evaluated(), 100_000);
    assert_eq!(result.selections_evaluated(), TOTAL_TRIES);
    assert!(!result.algo_completed());
}

#[test]
fn bnb_feerate_sensitivity_test() {
    let low = default_params();
    let high = params(25_000);
    let coins = [2 * CENT, 3 * CENT, 5 * CENT, 10 * CENT];
    let mut low_pool = Vec::new();
    let mut high_pool = Vec::new();
    add_coins(&mut low_pool, &coins, &low);
    add_coins(&mut high_pool, &coins, &high);

    // Many inputs at a low fee rate, one at a high one.
    Bnb::new(&low).success(&mut low_pool, 10 * CENT, &[2 * CENT, 3 * CENT, 5 * CENT], 6);
    Bnb::new(&high).success(&mut high_pool, 10 * CENT, &[10 * CENT], 5);

    // Two heavy inputs at a low fee rate, two light ones at a high one.
    for amount in [6 * CENT, 7 * CENT] {
        low_pool.push(make_coin(amount, &low, 500));
        high_pool.push(make_coin(amount, &high, 500));
    }
    let heavy = Bnb {
        vsize: 500,
        ..Bnb::new(&low)
    };
    heavy.success(&mut low_pool, 13 * CENT, &[6 * CENT, 7 * CENT], 18);
    Bnb::new(&high).success(&mut high_pool, 13 * CENT, &[3 * CENT, 10 * CENT], 9);
}

/// `TestSRDSuccess`.
fn srd_success(
    pool: &[OutputGroup],
    target: i64,
    params: &CoinSelectionParams,
    rng: &mut FastRandomContext,
    max_weight: i32,
) {
    let result = select_coins_srd(pool, target, params.change_fee, rng, max_weight).unwrap();
    let expected = target + params.change_fee + CHANGE_LOWER;
    assert!(result.selected_effective_value().unwrap() >= expected);
    assert!(result.weight() <= i64::from(max_weight));
    // Not in Core's test.
    assert_eq!(result.target(), target);
    assert_eq!(result.algo(), SelectionAlgorithm::Srd);
    assert!(result.change(1, params.change_fee).unwrap() >= CHANGE_LOWER);
}

/// `TestSRDFail`.
fn srd_fail(
    pool: &[OutputGroup],
    target: i64,
    params: &CoinSelectionParams,
    rng: &mut FastRandomContext,
    max_weight: i32,
) -> SelectionError {
    select_coins_srd(pool, target, params.change_fee, rng, max_weight).unwrap_err()
}

/// Core draws other random numbers on every run; here it is 20 fixed ones for each fee rate.
#[test]
fn srd_test() {
    const MAX: i32 = MAX_STANDARD_TX_WEIGHT;
    for (number, feerate) in (0_u64..).zip(FEERATES) {
        let params = params(feerate);
        let mut pool = Vec::new();
        let rng = &mut context(number);
        assert_eq!(
            srd_fail(&pool, CENT, &params, rng, MAX),
            SelectionError::NoSolution
        );
        add_coins(&mut pool, &[CENT, 3 * CENT, 5 * CENT], &params);
        let least_change = 9 * CENT - params.change_fee - CHANGE_LOWER;
        for _ in 0..20 {
            for target in [21_000, CENT, 3_125_000, 4 * CENT, 7 * CENT, least_change] {
                srd_success(&pool, target, &params, rng, MAX);
            }
            // One satoshi more, more than there is, everything.
            for target in [least_change + 1, 9 * CENT + 1, 9 * CENT] {
                assert_eq!(
                    srd_fail(&pool, target, &params, rng, MAX),
                    SelectionError::NoSolution
                );
            }
        }

        add_duplicates(&mut pool, 100, 5 * CENT, &params);
        add_duplicates(&mut pool, 3, 7 * CENT, &params);
        for _ in 0..20 {
            // The most valuable ones that are light enough.
            srd_success(
                &pool,
                20 * CENT,
                &params,
                rng,
                4 * 4 * (P2WPKH_INPUT_VSIZE - 1),
            );
            assert_eq!(
                srd_fail(&pool, 25 * CENT, &params, rng, 4 * 3 * P2WPKH_INPUT_VSIZE),
                SelectionError::MaxWeightExceeded
            );
            // Core makes a pool with a lighter coin for this, and then uses the other pool.
            srd_success(
                &pool,
                9 * CENT,
                &params,
                rng,
                4 * 3 * (P2WPKH_INPUT_VSIZE - 1),
            );
        }
    }
}

/// What the last case of Core's `srd_test` is about: of equal coins the heavier one is put back.
#[test]
fn srd_prefers_the_lighter_of_equal_coins() {
    let params = default_params();
    let mut pool = Vec::new();
    add_duplicates(&mut pool, 20, 5 * CENT, &params);
    for _ in 0..2 {
        pool.push(make_coin(5 * CENT, &params, P2WPKH_INPUT_VSIZE - 1));
    }
    // It takes three coins, and only both of the lighter ones with another are light enough.
    let max_weight = 4 * (3 * P2WPKH_INPUT_VSIZE - 2);
    for number in 0..50 {
        let result = select_coins_srd(
            &pool,
            14 * CENT,
            params.change_fee,
            &mut context(number),
            max_weight,
        )
        .unwrap();
        assert_eq!(result.weight(), i64::from(max_weight));
    }
}
