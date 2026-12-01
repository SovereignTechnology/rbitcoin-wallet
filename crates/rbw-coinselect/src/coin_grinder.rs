//! CoinGrinder: the lightest selection that leaves change (`core:src/wallet/coinselection.cpp:40-50`, `:277-599`).

use std::cmp::Ordering;

use rbw_keys::amount::MAX_MONEY;

use crate::error::{SelectionError, Violation};
use crate::group::OutputGroup;
use crate::order::sort_by;
use crate::result::{SelectionAlgorithm, SelectionResult};
use crate::search::{Step, TOTAL_TRIES, Walk, nodes};

/// The order of `descending_effval_weight` (`core:src/wallet/coinselection.cpp:40-50`): the greater amount first, then the
/// lighter.
pub(crate) fn descending_effval_weight(a: &OutputGroup, b: &OutputGroup) -> Ordering {
    b.selection_amount()
        .cmp(&a.selection_amount())
        .then_with(|| a.weight.cmp(&b.weight))
}

/// `CoinGrinder` (`core:src/wallet/coinselection.cpp:399-599`): the groups of the least weight whose sum is the target and
/// the change, and of those the ones with the least sum. Sorts the groups. It looks at [`TOTAL_TRIES`] selections at
/// most.
///
/// Every group must count for more than zero.
pub fn coin_grinder(
    pool: &mut [OutputGroup],
    selection_target: i64,
    change_target: i64,
    max_selection_weight: i32,
) -> Result<SelectionResult, SelectionError> {
    sort_by(pool, descending_effval_weight);
    let nodes = nodes(pool)?;
    let target = i128::from(selection_target) + i128::from(change_target);
    let max_weight = i128::from(max_selection_weight);

    // The least weight among the nodes after each one.
    let mut tail_weights = Vec::with_capacity(nodes.len());
    let mut least_weight = i128::from(i64::MAX);
    for node in nodes.iter().rev() {
        tail_weights.push(least_weight);
        least_weight = least_weight.min(node.weight);
    }
    tail_weights.reverse();

    let available = nodes.first().map_or(0, |node| node.amount + node.rest);
    if available < target {
        return Err(SelectionError::NoSolution);
    }

    let mut walk = Walk::new(&nodes);
    let mut best: Option<Vec<usize>> = None;
    let mut best_amount = i128::from(MAX_MONEY);
    let mut best_weight = max_weight;
    let mut max_weight_exceeded = false;
    let mut tries = 0;
    let mut result = SelectionResult::new(selection_target, SelectionAlgorithm::Cg);

    loop {
        let node = walk.select_next().ok_or(Violation::EmptyPool)?;
        tries += 1;
        let tail_weight = walk
            .selection
            .last()
            .and_then(|&tail| tail_weights.get(tail))
            .copied()
            .unwrap_or_default();
        // Nothing after this node is lighter, so leaving it out for another one does not help.
        let shift_or_cut = if node.weight <= tail_weight {
            Step::Cut
        } else {
            Step::Shift
        };
        let step = if walk.amount + node.rest < target {
            Step::Cut
        } else if walk.weight > best_weight {
            if walk.weight > max_weight {
                max_weight_exceeded = true;
            }
            shift_or_cut
        } else if walk.amount >= target {
            if walk.weight < best_weight
                || (walk.weight == best_weight && walk.amount < best_amount)
            {
                best = Some(walk.selection.clone());
                best_weight = walk.weight;
                best_amount = walk.amount;
            }
            Step::Shift
        } else if best.is_some()
            && walk.weight + tail_weight * nodes_needed(target - walk.amount, node.amount)
                > best_weight
        {
            shift_or_cut
        } else {
            Step::Explore
        };
        if tries >= TOTAL_TRIES {
            result.set_algo_completed(false);
            break;
        }
        if !walk.advance(step) {
            break;
        }
    }
    result.set_selections_evaluated(tries);

    let Some(best) = best else {
        return Err(if max_weight_exceeded {
            SelectionError::MaxWeightExceeded
        } else {
            SelectionError::NoSolution
        });
    };
    for group in best.into_iter().filter_map(|index| pool.get(index)) {
        result.add_input(group)?;
    }
    Ok(result)
}

/// How many nodes of an amount, the greatest that can follow, the missing sum needs at least. Both are above zero, and
/// there is enough after this node, so it is not more than the nodes there are and the product above fits.
fn nodes_needed(missing: i128, amount: i128) -> i128 {
    (missing + amount - 1) / amount
}
