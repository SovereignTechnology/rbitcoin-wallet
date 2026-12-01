//! Single Random Draw: groups in a random order until there is enough (`core:src/wallet/coinselection.cpp:601-662`).

use std::cmp::Ordering;

use crate::change::CHANGE_LOWER;
use crate::coin_grinder::descending_effval_weight;
use crate::error::{SelectionError, Violation};
use crate::group::OutputGroup;
use crate::order::{Heap, shuffle};
use crate::random::FastRandomContext;
use crate::result::{SelectionAlgorithm, SelectionResult};

/// `SelectCoinsSRD` (`core:src/wallet/coinselection.cpp:610-662`): draws groups until their sum is the target, the fee for a
/// change output and [`CHANGE_LOWER`]. When they get too heavy, the ones that count for the least are put back, the
/// heavier of equal ones first. They are not drawn again, so there can be a selection that is not found.
///
/// Every group must count for more than zero. Unlike the others this leaves the groups in their order.
pub fn select_coins_srd(
    pool: &[OutputGroup],
    target_value: i64,
    change_fee: i64,
    rng: &mut FastRandomContext,
    max_selection_weight: i32,
) -> Result<SelectionResult, SelectionError> {
    if pool.iter().any(|group| group.selection_amount() <= 0) {
        return Err(Violation::NonPositiveGroup.into());
    }
    let mut result = SelectionResult::new(target_value, SelectionAlgorithm::Srd);
    let target = i128::from(target_value) + i128::from(CHANGE_LOWER) + i128::from(change_fee);
    let max_weight = i128::from(max_selection_weight);

    let mut order: Vec<&OutputGroup> = pool.iter().collect();
    shuffle(&mut order, rng);

    // The greatest is the last in order: the least amount, then the heaviest.
    let mut heap = Heap::new(|a: &&OutputGroup, b: &&OutputGroup| {
        descending_effval_weight(a, b) == Ordering::Less
    });
    let mut amount = 0;
    let mut weight = 0;
    let mut max_weight_exceeded = false;
    for group in order {
        heap.push(group);
        amount += i128::from(group.selection_amount());
        weight += i128::from(group.weight);

        while weight > max_weight {
            max_weight_exceeded = true;
            let Some(removed) = heap.pop() else {
                break;
            };
            amount -= i128::from(removed.selection_amount());
            weight -= i128::from(removed.weight);
        }

        if amount >= target {
            while let Some(selected) = heap.pop() {
                result.add_input(selected)?;
            }
            return Ok(result);
        }
    }
    Err(if max_weight_exceeded {
        SelectionError::MaxWeightExceeded
    } else {
        SelectionError::NoSolution
    })
}
