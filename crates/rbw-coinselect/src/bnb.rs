//! Branch and Bound: a selection that needs no change (`core:src/wallet/coinselection.cpp:28-274`).

use std::cmp::Ordering;

use rbw_keys::amount::MAX_MONEY;

use crate::error::{SelectionError, Violation};
use crate::group::OutputGroup;
use crate::order::sort_by;
use crate::result::{SelectionAlgorithm, SelectionResult};
use crate::search::{Step, TOTAL_TRIES, Walk, nodes};

/// The order of `descending` (`core:src/wallet/coinselection.cpp:28-38`): the greater amount first, then what adds less to
/// the waste.
pub(crate) fn descending(a: &OutputGroup, b: &OutputGroup) -> Ordering {
    b.selection_amount()
        .cmp(&a.selection_amount())
        .then_with(|| a.fee_difference().cmp(&b.fee_difference()))
}

/// `SelectCoinsBnB` (`core:src/wallet/coinselection.cpp:115-274`): the groups with the least waste whose sum is the target or
/// up to `cost_of_change` more, and whose weight is not above the limit. Sorts the groups.
///
/// The search tries inclusion first and looks at [`TOTAL_TRIES`] selections at most. It looks at no selection that has
/// something left over without its smallest group, as its waste is taken to be more, and of groups of the same amount only
/// at those that add the least to the waste. Two things follow, in Core as here. At a low fee rate, where an input makes
/// the waste less, more inputs could be better than the selection that is found. And a heavier group can come before a
/// lighter one of the same amount, so that the search finds nothing under the weight limit where the lighter one would
/// do.
///
/// Every group must count for more than zero.
pub fn select_coins_bnb(
    pool: &mut [OutputGroup],
    selection_target: i64,
    cost_of_change: i64,
    max_selection_weight: i32,
) -> Result<SelectionResult, SelectionError> {
    sort_by(pool, descending);
    let nodes = nodes(pool)?;
    let target = i128::from(selection_target);
    let highest = target + i128::from(cost_of_change);
    let max_weight = i128::from(max_selection_weight);

    let available = nodes.first().map_or(0, |node| node.amount + node.rest);
    if available < target {
        return Err(SelectionError::NoSolution);
    }
    let is_feerate_high = pool
        .first()
        .is_some_and(|group| group.fee > group.long_term_fee);

    let mut walk = Walk::new(&nodes);
    let mut best: Option<Vec<usize>> = None;
    let mut best_waste = i128::from(MAX_MONEY);
    let mut max_weight_exceeded = false;
    let mut tries = 0;
    let mut result = SelectionResult::new(selection_target, SelectionAlgorithm::Bnb);

    loop {
        let node = walk.select_next().ok_or(Violation::EmptyPool)?;
        tries += 1;
        let step = if walk.amount + node.rest < target {
            Step::Cut
        } else if walk.weight > max_weight {
            max_weight_exceeded = true;
            Step::Shift
        } else if walk.amount > highest || (is_feerate_high && walk.waste > best_waste) {
            Step::Shift
        } else if walk.amount >= target {
            let waste = walk.waste + (walk.amount - target);
            if waste <= best_waste {
                best = Some(walk.selection.clone());
                best_waste = waste;
            }
            Step::Shift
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
