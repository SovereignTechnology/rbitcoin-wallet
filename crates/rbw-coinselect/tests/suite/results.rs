//! Selections: what [`SelectionResult`] keeps, merges and compares, the texts, and what is never shown.

use std::cmp::Ordering;
use std::sync::Arc;

use rbw_coinselect::order::shuffle;
use rbw_coinselect::{
    CoinSelectionParams, FastRandomContext, Groups, MAX_WEIGHT_EXCEEDED, Output, OutputGroup,
    OutputGroupTypeMap, OutputSet, OutputType, SelectionAlgorithm, SelectionError, SelectionResult,
    Violation, least_waste,
};
use rbw_keys::{OutPoint, Script};

use crate::common::{amounts, context, group, outpoints, utxo};
use crate::rng::Rng;

const MANUAL: SelectionAlgorithm = SelectionAlgorithm::Manual;

/// A group of a coin with a fee.
fn coin(value: i64, fee: i64) -> OutputGroup {
    group(
        &CoinSelectionParams::default(),
        Output::with_fees(utxo(value, 10), fee).unwrap(),
    )
}

/// The same with the recipients paying the fee.
fn sffo(value: i64, fee: i64) -> OutputGroup {
    OutputGroup {
        subtract_fee_outputs: true,
        ..coin(value, fee)
    }
}

fn selection(target: i64, groups: &[OutputGroup]) -> SelectionResult {
    let mut result = SelectionResult::new(target, MANUAL);
    for group in groups {
        result.add_input(group).unwrap();
    }
    result
}

#[test]
fn a_new_selection() {
    let mut result = SelectionResult::new(5, SelectionAlgorithm::Srd);
    assert_eq!(result.target(), 5);
    assert_eq!(result.algo(), SelectionAlgorithm::Srd);
    assert_eq!(result.weight(), 0);
    assert_eq!(result.waste(), None);
    assert!(result.algo_completed());
    assert_eq!(result.selections_evaluated(), 0);
    assert_eq!(result.selected_value(), 0);
    assert_eq!(result.selected_effective_value(), Ok(0));
    assert_eq!(result.total_bump_fees(), 0);
    assert!(result.input_set().is_empty());
    assert_eq!(result.recalculate_waste(0, 0, 0), Err(Violation::NoInputs));
    result.set_algo_completed(false);
    result.set_selections_evaluated(17);
    assert!(!result.algo_completed());
    assert_eq!(result.selections_evaluated(), 17);
}

#[test]
fn an_output_is_in_a_selection_once() {
    let shared = coin(100, 1);
    let mut result = selection(0, std::slice::from_ref(&shared));
    let other = coin(50, 1);
    let mut both = other.clone();
    both.outputs.extend(shared.outputs.clone());
    let mut twice = other.clone();
    twice.outputs.extend(other.outputs.clone());
    for group in [&shared, &both, &twice] {
        assert_eq!(result.add_input(group), Err(Violation::SharedInputs));
        assert_eq!(amounts(&result), [100]);
        assert_eq!(result.weight(), shared.weight);
        // The fee mode of a group that was refused is not taken.
        let mut group = (*group).clone();
        group.subtract_fee_outputs = true;
        assert_eq!(result.add_input(&group), Err(Violation::SharedInputs));
        assert_eq!(result.change(0, 9), Ok(90));
    }
    let set: OutputSet = shared.outputs.iter().cloned().collect();
    assert_eq!(result.add_inputs(&set, true), Err(Violation::SharedInputs));
    assert_eq!(result.change(0, 9), Ok(90));
    let mut same = selection(7, &[shared, other.clone()]);
    assert_eq!(result.merge(&same), Err(Violation::SharedInputs));
    assert_eq!(result.target(), 0);
    assert_eq!(amounts(&result), [100]);
    assert_eq!(same.merge(&result), Err(Violation::SharedInputs));
    assert_eq!(same.target(), 7);
    // Two with one outpoint are the same one, whatever else they are.
    let mut impostor = utxo(3, 10);
    impostor.outpoint = other.outputs[0].outpoint();
    let impostor = group(
        &CoinSelectionParams::default(),
        Output::with_fees(impostor, 0).unwrap(),
    );
    assert_eq!(same.add_input(&impostor), Err(Violation::SharedInputs));
}

#[test]
fn clear() {
    let mut result = selection(10, &[coin(100, 4)]);
    result.set_bump_fee_discount(3).unwrap();
    result.set_selections_evaluated(8);
    result.set_algo_completed(false);
    result.recalculate_waste(1000, 0, 0).unwrap();
    assert!(result.waste().is_some());
    result.clear();
    assert!(result.input_set().is_empty());
    assert_eq!(result.waste(), None);
    assert_eq!(result.weight(), 0);
    // All else stays, the discount too.
    assert_eq!(result.target(), 10);
    assert_eq!(result.selected_effective_value(), Ok(3));
    assert_eq!(result.selections_evaluated(), 8);
    assert!(!result.algo_completed());
    // And that effective values count.
    assert_eq!(result.change(i64::MIN, 0), Ok(3 - 10));
}

#[test]
fn add_inputs() {
    let outputs = [(100, 10), (200, -1), (300, 5)]
        .map(|(value, size)| Arc::new(Output::with_fees(utxo(value, size), 0).unwrap()));
    let set: OutputSet = outputs.into_iter().collect();
    let mut result = SelectionResult::new(50, MANUAL);
    result.add_inputs(&set, false).unwrap();
    // One of unknown size has no weight.
    assert_eq!(result.weight(), 60);
    assert_eq!(amounts(&result), [100, 200, 300]);
    // Effective values, so the fee for the change is taken off; and then not.
    assert_eq!(result.change(0, 30), Ok(520));
    let mut result = SelectionResult::new(50, MANUAL);
    result.add_inputs(&set, true).unwrap();
    assert_eq!(result.change(0, 30), Ok(550));
}

/// The last group decides.
#[test]
fn effective_values_or_values() {
    assert_eq!(selection(50, &[coin(100, 7)]).change(0, 3), Ok(40));
    assert_eq!(selection(50, &[sffo(100, 7)]).change(0, 3), Ok(50));
    assert_eq!(
        selection(50, &[coin(100, 7), sffo(100, 7)]).change(0, 3),
        Ok(150)
    );
    assert_eq!(
        selection(50, &[sffo(100, 7), coin(100, 7)]).change(0, 3),
        Ok(133)
    );
}

#[test]
fn change() {
    let result = selection(50, &[coin(100, 7)]);
    // At least what is viable.
    assert_eq!(result.change(40, 3), Ok(40));
    assert_eq!(result.change(41, 3), Ok(0));
    assert_eq!(result.change(40, 4), Ok(0));
    // Below zero is no change, if no less than zero is viable.
    assert_eq!(result.change(0, 100), Ok(0));
    assert_eq!(result.change(-1000, 100), Ok(-57));
    // The discount is there to be spent.
    let mut result = result;
    result.set_bump_fee_discount(5).unwrap();
    assert_eq!(result.change(40, 3), Ok(45));
}

#[test]
fn discounts_and_bump_fees() {
    let mut result = selection(50, &[coin(100, 7)]);
    assert_eq!(
        result.set_bump_fee_discount(-1),
        Err(Violation::NegativeBumpFeeDiscount)
    );
    assert_eq!(result.selected_effective_value(), Ok(93));
    result.set_bump_fee_discount(5).unwrap();
    result.set_bump_fee_discount(2).unwrap();
    // The last one counts.
    assert_eq!(result.selected_effective_value(), Ok(95));
    assert_eq!(result.selected_value(), 100);
    assert_eq!(result.total_bump_fees(), -2);

    let bumped = |bump_fee: i64| {
        let mut output = Output::with_fees(utxo(100, 10), 7).unwrap();
        output.apply_bump_fee(bump_fee).unwrap();
        group(&CoinSelectionParams::default(), output)
    };
    let mut result = selection(50, &[bumped(11), bumped(13)]);
    assert_eq!(result.total_bump_fees(), 24);
    result.set_bump_fee_discount(4).unwrap();
    assert_eq!(result.total_bump_fees(), 20);
    assert_eq!(result.selected_effective_value(), Ok(200 - 14 - 24 + 4));
}

#[test]
fn waste() {
    // What is left over without change, from the effective values or the values.
    let mut result = selection(80, &[coin(100, 7)]);
    result.recalculate_waste(20, 1000, 3).unwrap();
    assert_eq!(result.waste(), Some(7 + 13));
    let mut result = selection(80, &[sffo(100, 7)]);
    result.recalculate_waste(21, 1000, 3).unwrap();
    assert_eq!(result.waste(), Some(7 + 20));
    // With change, its cost.
    result.recalculate_waste(20, 1000, 3).unwrap();
    assert_eq!(result.waste(), Some(7 + 1000));
    // Change below zero is change too: Core asks whether it is zero.
    let mut result = selection(95, &[coin(100, 7)]);
    result.recalculate_waste(-2, 1000, 0).unwrap();
    assert_eq!(result.waste(), Some(7 + 1000));
    // Less than the target. The waste of before stays, where Core ends.
    assert_eq!(
        result.recalculate_waste(0, 1000, 0),
        Err(Violation::BelowTarget)
    );
    assert_eq!(result.waste(), Some(7 + 1000));
    // Just the target.
    let mut result = selection(93, &[coin(100, 7)]);
    result.recalculate_waste(1, 1000, 0).unwrap();
    assert_eq!(result.waste(), Some(7));
}

/// A coin without a fee can only come in as one of the user's.
#[test]
fn a_selection_of_a_coin_without_a_fee() {
    let set: OutputSet = [Arc::new(Output::new(utxo(100, 10)))].into_iter().collect();
    for subtract_fee_outputs in [false, true] {
        let mut result = SelectionResult::new(0, MANUAL);
        result.add_inputs(&set, subtract_fee_outputs).unwrap();
        assert_eq!(result.selected_value(), 100);
        assert_eq!(result.selected_effective_value(), Err(Violation::NoFee));
        assert_eq!(result.recalculate_waste(0, 0, 0), Err(Violation::NoFee));
        let change = result.change(0, 0);
        assert_eq!(
            change,
            if subtract_fee_outputs {
                Ok(100)
            } else {
                Err(Violation::NoFee)
            }
        );
    }
}

#[test]
fn merge() {
    let mut result = selection(10, &[sffo(100, 7)]);
    result.recalculate_waste(1, 0, 0).unwrap();
    result.set_selections_evaluated(3);
    let mut other = SelectionResult::new(20, SelectionAlgorithm::Bnb);
    other.add_input(&coin(200, 9)).unwrap();
    other.set_bump_fee_discount(1).unwrap();
    other.set_selections_evaluated(5);
    other.set_algo_completed(false);
    let weight = result.weight() + other.weight();

    result.merge(&other).unwrap();
    assert_eq!(result.target(), 30);
    assert_eq!(amounts(&result), [100, 200]);
    assert_eq!(result.weight(), weight);
    // The algorithm of the one that has one.
    assert_eq!(result.algo(), SelectionAlgorithm::Bnb);
    // Effective values from now on, as one of them has them. The other's discount is not taken.
    assert_eq!(result.change(0, 0), Ok(300 - 16 - 30));
    // Not the counts, and the waste is an old one.
    assert_eq!(result.selections_evaluated(), 3);
    assert!(result.algo_completed());
    assert_eq!(result.waste(), Some(7));

    // One that is not manual stays.
    let mut knapsack = SelectionResult::new(1, SelectionAlgorithm::Knapsack);
    knapsack.add_input(&coin(5, 0)).unwrap();
    knapsack.merge(&result).unwrap();
    assert_eq!(knapsack.algo(), SelectionAlgorithm::Knapsack);
    // Two of values stay of values.
    let mut values = selection(10, &[sffo(100, 7)]);
    values.merge(&selection(10, &[sffo(100, 7)])).unwrap();
    assert_eq!(values.change(0, 50), Ok(180));
    assert_eq!(values.algo(), MANUAL);
}

#[test]
fn compare() {
    let with = |target: i64, coins: usize| {
        let each = 90 / i64::try_from(coins).unwrap();
        let groups: Vec<OutputGroup> = (0..coins).map(|_| coin(each, 0)).collect();
        let mut result = selection(target, &groups);
        result.recalculate_waste(1000, 0, 0).unwrap();
        result
    };
    let (less, more) = (with(80, 1), with(70, 3));
    assert_eq!(less.waste(), Some(10));
    assert_eq!(more.waste(), Some(20));
    assert_eq!(less.compare(&more), Some(Ordering::Less));
    assert_eq!(more.compare(&less), Some(Ordering::Greater));
    // More inputs if the waste is the same.
    let many = with(80, 2);
    assert_eq!(many.compare(&less), Some(Ordering::Less));
    assert_eq!(less.compare(&many), Some(Ordering::Greater));
    assert_eq!(less.compare(&less.clone()), Some(Ordering::Equal));
    let unknown = selection(80, &[coin(90, 0)]);
    assert_eq!(unknown.compare(&less), None);
    assert_eq!(less.compare(&unknown), None);

    assert!(least_waste(&[]).is_none());
    let best = |results: &[SelectionResult]| least_waste(results).map(outpoints);
    assert_eq!(
        best(&[more.clone(), less.clone(), many.clone()]),
        Some(outpoints(&many))
    );
    assert_eq!(best(&[many.clone(), more.clone()]), Some(outpoints(&many)));
    // The first of equal ones.
    let same = with(80, 2);
    assert_eq!(best(&[many.clone(), same.clone()]), Some(outpoints(&many)));
    assert_eq!(best(&[same.clone(), many]), Some(outpoints(&same)));
    // One alone needs no waste, two do.
    assert!(best(std::slice::from_ref(&unknown)).is_some());
    assert!(best(&[unknown, less]).is_none());
}

#[test]
fn shuffled_input_vector() {
    let groups: Vec<OutputGroup> = (0..20).map(|value| coin(value, 0)).collect();
    let result = selection(0, &groups);
    let shuffled = |seed: u64| -> Vec<OutPoint> {
        result
            .shuffled_input_vector(&mut context(seed))
            .iter()
            .map(|coin| coin.outpoint())
            .collect()
    };
    // The set's order, shuffled as anything is.
    let mut expected = outpoints(&result);
    assert!(expected.is_sorted());
    shuffle(&mut expected, &mut context(1));
    assert_eq!(shuffled(1), expected);
    assert_ne!(shuffled(1), shuffled(2));
    let mut sorted = shuffled(2);
    sorted.sort_unstable();
    assert_eq!(sorted, outpoints(&result));
}

#[test]
fn names_and_texts() {
    let names = [
        SelectionAlgorithm::Bnb,
        SelectionAlgorithm::Knapsack,
        SelectionAlgorithm::Srd,
        SelectionAlgorithm::Cg,
        SelectionAlgorithm::Manual,
    ]
    .map(SelectionAlgorithm::name);
    assert_eq!(names, ["bnb", "knapsack", "srd", "cg", "manual"]);

    let text = "The inputs size exceeds the maximum weight. Please try sending a smaller amount or manually consolidating \
                your wallet's UTXOs";
    assert_eq!(MAX_WEIGHT_EXCEEDED, text);
    assert_eq!(SelectionError::MaxWeightExceeded.text(), text);
    assert_eq!(SelectionError::MaxWeightExceeded.to_string(), text);
    // Core's empty error.
    assert_eq!(SelectionError::NoSolution.text(), "");
    assert_eq!(SelectionError::NoSolution.to_string(), "");
    let violations = [
        Violation::NoFee,
        Violation::FeesAndSize,
        Violation::NegativeBumpFee,
        Violation::NegativeBumpFeeDiscount,
        Violation::NoInputs,
        Violation::BelowTarget,
        Violation::SharedInputs,
        Violation::NonPositiveGroup,
        Violation::EmptyPool,
    ];
    let mut texts = violations.map(|violation| violation.to_string()).to_vec();
    for (violation, text) in violations.into_iter().zip(&texts) {
        assert_eq!(SelectionError::from(violation).text(), text);
        assert!(!text.is_empty());
    }
    texts.sort_unstable();
    texts.dedup();
    assert_eq!(texts.len(), violations.len());
    assert_eq!(
        Violation::SharedInputs.text(),
        "Shared UTXOs among selection results"
    );
}

/// Numbers of coins and nothing about them.
#[test]
fn debug_shows_nothing() {
    let mut coin = utxo(1_234_567, 68);
    coin.txout.script_pub_key = Script::from(vec![0xab; 22]);
    assert_eq!(format!("{coin:?}"), "Utxo(<redacted>)");
    let output = Output::with_fees(coin, 99).unwrap();
    assert_eq!(format!("{output:?}"), "Output(<redacted>)");
    let group = group(&CoinSelectionParams::default(), output);
    assert_eq!(format!("{group:?}"), "OutputGroup(1 outputs)");
    let set: OutputSet = group.outputs.iter().cloned().collect();
    assert_eq!(format!("{set:?}"), "OutputSet(1 outputs)");
    let result = selection(5_555_555, std::slice::from_ref(&group));
    assert_eq!(format!("{result:?}"), "SelectionResult(manual, 1 inputs)");
    let groups = Groups {
        positive: vec![group.clone()],
        mixed: Vec::new(),
    };
    assert_eq!(
        format!("{groups:?}"),
        "Groups { positive: [OutputGroup(1 outputs)], mixed: [] }"
    );
    let mut map = OutputGroupTypeMap::default();
    map.push(&group, OutputType::Bech32, true, true);
    let shown = format!("{map:#?}");
    assert!(shown.contains("OutputGroup(1 outputs)"));
    assert!(!shown.contains("1234") && !shown.contains("272"));
    let params = CoinSelectionParams {
        min_change_target: 777_777,
        ..CoinSelectionParams::default()
    };
    assert_eq!(format!("{params:?}"), "CoinSelectionParams(<redacted>)");
    let mut rng = FastRandomContext::new(&Rng::new(1).array());
    rng.randbits(3);
    assert_eq!(format!("{rng:?}"), "FastRandomContext(<redacted>)");
}
