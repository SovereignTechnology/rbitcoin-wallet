//! The Knapsack solver, the oldest of the four (`core:src/wallet/coinselection.cpp:664-821`).

use crate::bnb::descending;
use crate::error::SelectionError;
use crate::group::OutputGroup;
use crate::order::{shuffle, sort_by};
use crate::random::FastRandomContext;
use crate::result::{SelectionAlgorithm, SelectionResult};

/// The tries of one approximation (`core:src/wallet/coinselection.cpp:678`).
const ITERATIONS: usize = 1000;

/// `KnapsackSolver` (`core:src/wallet/coinselection.cpp:726-821`): a group of exactly the target; else all smaller groups if
/// they are exactly the target; else the better of the smallest group above the target and its change, and of a random
/// approximation from the smaller ones. Shuffles the groups. They may count for nothing, or for less than nothing.
pub fn knapsack_solver(
    groups: &mut [OutputGroup],
    target_value: i64,
    change_target: i64,
    rng: &mut FastRandomContext,
    max_selection_weight: i32,
) -> Result<SelectionResult, SelectionError> {
    let mut result = SelectionResult::new(target_value, SelectionAlgorithm::Knapsack);
    let target = i128::from(target_value);
    let target_and_change = target + i128::from(change_target);
    let max_weight = i64::from(max_selection_weight);
    let mut max_weight_exceeded = false;
    let mut lowest_larger: Option<&OutputGroup> = None;
    let mut applicable: Vec<&OutputGroup> = Vec::new();
    let mut total = 0;

    shuffle(groups, rng);

    for group in &*groups {
        if group.weight > max_weight {
            max_weight_exceeded = true;
            continue;
        }
        let amount = i128::from(group.selection_amount());
        if amount == target {
            result.add_input(group)?;
            return Ok(result);
        }
        if amount < target_and_change {
            applicable.push(group);
            total += amount;
        } else if lowest_larger
            .is_none_or(|lowest| group.selection_amount() < lowest.selection_amount())
        {
            lowest_larger = Some(group);
        }
    }

    if total == target {
        for group in &applicable {
            result.add_input(group)?;
        }
        if result.weight() <= max_weight {
            return Ok(result);
        }
        max_weight_exceeded = true;
        result.clear();
    }

    if total < target {
        let Some(lowest_larger) = lowest_larger else {
            return Err(if max_weight_exceeded {
                SelectionError::MaxWeightExceeded
            } else {
                SelectionError::NoSolution
            });
        };
        result.add_input(lowest_larger)?;
        return Ok(result);
    }

    sort_by(&mut applicable, |a, b| descending(a, b));
    let mut best = approximate_best_subset(rng, &applicable, total, target, max_selection_weight);
    if best.amount != target && total >= target_and_change {
        best = approximate_best_subset(
            rng,
            &applicable,
            total,
            target_and_change,
            max_selection_weight,
        );
    }

    // The larger group, if the approximation leaves too little change or is no closer.
    if let Some(lowest_larger) = lowest_larger
        && ((best.amount != target && best.amount < target_and_change)
            || i128::from(lowest_larger.selection_amount()) <= best.amount)
    {
        result.add_input(lowest_larger)?;
        return Ok(result);
    }
    for (group, _) in applicable.iter().zip(&best.included).filter(|pair| *pair.1) {
        result.add_input(group)?;
    }
    if result.weight() > max_weight {
        let Some(lowest_larger) = lowest_larger else {
            return Err(SelectionError::MaxWeightExceeded);
        };
        result.clear();
        result.add_input(lowest_larger)?;
    }
    Ok(result)
}

/// What [`approximate_best_subset`] found.
struct Subset {
    /// Whether each group is in it.
    included: Vec<bool>,
    /// The sum.
    amount: i128,
}

/// `ApproximateBestSubset` (`core:src/wallet/coinselection.cpp:676-724`): the subset nearest to the target, not below it,
/// that a number of random tries gave. It is all groups, whatever their weight, if no try was better.
fn approximate_best_subset(
    rng: &mut FastRandomContext,
    groups: &[&OutputGroup],
    total: i128,
    target: i128,
    max_selection_weight: i32,
) -> Subset {
    let max_weight = i128::from(max_selection_weight);
    let mut best = Subset {
        included: vec![true; groups.len()],
        amount: total,
    };
    let mut included = Vec::with_capacity(groups.len());
    for _ in 0..ITERATIONS {
        if best.amount == target {
            break;
        }
        included.clear();
        included.resize(groups.len(), false);
        let mut amount = 0;
        let mut weight = 0;
        let mut reached_target = false;
        for pass in 0..2 {
            if reached_target {
                break;
            }
            for (index, group) in groups.iter().enumerate() {
                // At random in the first pass, all the others in the second.
                let include = if pass == 0 {
                    rng.randbool()
                } else {
                    !included[index]
                };
                if !include {
                    continue;
                }
                amount += i128::from(group.selection_amount());
                weight += i128::from(group.weight);
                included[index] = true;
                if amount >= target && weight <= max_weight {
                    reached_target = true;
                    if amount < best.amount {
                        best.amount = amount;
                        best.included.clone_from(&included);
                    }
                    amount -= i128::from(group.selection_amount());
                    weight -= i128::from(group.weight);
                    included[index] = false;
                }
            }
        }
    }
    best
}
