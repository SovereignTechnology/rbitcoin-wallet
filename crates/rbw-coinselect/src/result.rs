//! What an algorithm selected: `SelectionResult` (`core:src/wallet/coinselection.h`).

use std::cmp::Ordering;
use std::fmt;
use std::sync::Arc;

use crate::error::Violation;
use crate::group::OutputGroup;
use crate::order::shuffle;
use crate::output::{Output, OutputSet};
use crate::random::FastRandomContext;
use crate::{WITNESS_SCALE_FACTOR, clamp};

/// `SelectionAlgorithm` (`core:src/wallet/coinselection.h:310-317`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectionAlgorithm {
    /// Branch and Bound.
    Bnb,
    /// The Knapsack solver.
    Knapsack,
    /// Single Random Draw.
    Srd,
    /// CoinGrinder.
    Cg,
    /// The user's choice.
    Manual,
}

impl SelectionAlgorithm {
    /// `GetAlgorithmName` (`core:src/wallet/coinselection.cpp:1030-1041`).
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bnb => "bnb",
            Self::Knapsack => "knapsack",
            Self::Srd => "srd",
            Self::Cg => "cg",
            Self::Manual => "manual",
        }
    }
}

/// Selected outputs, and what they were selected for: `SelectionResult` (`core:src/wallet/coinselection.h:328-448`).
#[derive(Clone)]
pub struct SelectionResult {
    inputs: OutputSet,
    target: i64,
    algo: SelectionAlgorithm,
    use_effective: bool,
    waste: Option<i64>,
    algo_completed: bool,
    selections_evaluated: usize,
    weight: i64,
    bump_fee_discount: i64,
}

impl SelectionResult {
    /// An empty selection for a target: the recipients' amounts and the fee for everything but the inputs
    /// (`core:src/wallet/coinselection.h:362-363`).
    pub const fn new(target: i64, algo: SelectionAlgorithm) -> Self {
        Self {
            inputs: OutputSet::new(),
            target,
            algo,
            use_effective: false,
            waste: None,
            algo_completed: true,
            selections_evaluated: 0,
            weight: 0,
            bump_fee_discount: 0,
        }
    }

    /// `GetSelectedValue` (`core:src/wallet/coinselection.cpp:954-957`): the sum of the amounts.
    pub fn selected_value(&self) -> i64 {
        clamp(self.value_sum())
    }

    /// `GetSelectedEffectiveValue` (`core:src/wallet/coinselection.cpp:959-962`): the sum of the effective values, and the
    /// bump fee discount.
    pub fn selected_effective_value(&self) -> Result<i64, Violation> {
        self.effective_value_sum().map(clamp)
    }

    /// `GetTotalBumpFees` (`core:src/wallet/coinselection.cpp:964-967`): the sum of the bump fees, less the discount.
    pub fn total_bump_fees(&self) -> i64 {
        let fees: i128 = self
            .inputs
            .iter()
            .map(|output| i128::from(output.ancestor_bump_fees()))
            .sum();
        clamp(fees - i128::from(self.bump_fee_discount))
    }

    fn value_sum(&self) -> i128 {
        self.inputs
            .iter()
            .map(|output| i128::from(output.value()))
            .sum()
    }

    fn effective_value_sum(&self) -> Result<i128, Violation> {
        self.inputs
            .iter()
            .try_fold(i128::from(self.bump_fee_discount), |sum, output| {
                Ok(sum + i128::from(output.effective_value()?))
            })
    }

    /// `Clear` (`core:src/wallet/coinselection.cpp:969-974`): forgets inputs, waste and weight, and nothing else.
    pub fn clear(&mut self) {
        self.inputs = OutputSet::new();
        self.waste = None;
        self.weight = 0;
    }

    /// `AddInput` (`core:src/wallet/coinselection.cpp:976-983`): adds the outputs of a group. The last call decides
    /// whether effective values count.
    pub fn add_input(&mut self, group: &OutputGroup) -> Result<(), Violation> {
        self.insert_inputs(group.outputs.iter())?;
        self.use_effective = !group.subtract_fee_outputs;
        self.weight = self.weight.saturating_add(group.weight);
        Ok(())
    }

    /// `AddInputs` (`core:src/wallet/coinselection.cpp:985-994`).
    pub fn add_inputs(
        &mut self,
        inputs: &OutputSet,
        subtract_fee_outputs: bool,
    ) -> Result<(), Violation> {
        self.insert_inputs(inputs.iter())?;
        self.use_effective = !subtract_fee_outputs;
        for output in inputs.iter() {
            let bytes = i64::from(output.utxo().input_bytes.max(0));
            self.weight = self.weight.saturating_add(bytes * WITNESS_SCALE_FACTOR);
        }
        Ok(())
    }

    /// `InsertInputs` (`core:src/wallet/coinselection.h:350-359`). Core throws after it has put them together; here
    /// nothing changes.
    fn insert_inputs<'a>(
        &mut self,
        outputs: impl Iterator<Item = &'a Arc<Output>>,
    ) -> Result<(), Violation> {
        let mut new = OutputSet::new();
        for output in outputs {
            if self.inputs.contains(&output.outpoint()) || !new.insert(Arc::clone(output)) {
                return Err(Violation::SharedInputs);
            }
        }
        for output in new.iter() {
            self.inputs.insert(Arc::clone(output));
        }
        Ok(())
    }

    /// `SetBumpFeeDiscount` (`core:src/wallet/coinselection.cpp:894-899`): what the bump fees of the outputs, each reckoned
    /// for itself, are too much for all of them.
    pub fn set_bump_fee_discount(&mut self, discount: i64) -> Result<(), Violation> {
        if discount < 0 {
            return Err(Violation::NegativeBumpFeeDiscount);
        }
        self.bump_fee_discount = discount;
        Ok(())
    }

    /// `RecalculateWaste` (`core:src/wallet/coinselection.cpp:901-927`): what spending these inputs now costs more than
    /// later, with the cost of the change or, without change, with what is left over.
    pub fn recalculate_waste(
        &mut self,
        min_viable_change: i64,
        change_cost: i64,
        change_fee: i64,
    ) -> Result<(), Violation> {
        if self.inputs.is_empty() {
            return Err(Violation::NoInputs);
        }
        let mut waste = -i128::from(self.bump_fee_discount);
        for output in self.inputs.iter() {
            waste += i128::from(output.fee()?) - i128::from(output.long_term_fee());
        }
        if self.change_sum(min_viable_change, change_fee)? != 0 {
            waste += i128::from(change_cost);
        } else {
            let selected = if self.use_effective {
                self.effective_value_sum()?
            } else {
                self.value_sum()
            };
            let excess = selected - i128::from(self.target);
            if excess < 0 {
                return Err(Violation::BelowTarget);
            }
            waste += excess;
        }
        self.waste = Some(clamp(waste));
        Ok(())
    }

    /// `GetWaste` (`core:src/wallet/coinselection.cpp:949-952`). `None` before [`SelectionResult::recalculate_waste`], where
    /// Core asserts.
    pub const fn waste(&self) -> Option<i64> {
        self.waste
    }

    /// `SetAlgoCompleted` (`core:src/wallet/coinselection.cpp:929-932`).
    pub const fn set_algo_completed(&mut self, completed: bool) {
        self.algo_completed = completed;
    }

    /// `GetAlgoCompleted` (`core:src/wallet/coinselection.cpp:934-937`): false if the algorithm reached its limit of tries,
    /// so that there can be a better selection.
    pub const fn algo_completed(&self) -> bool {
        self.algo_completed
    }

    /// `SetSelectionsEvaluated` (`core:src/wallet/coinselection.cpp:939-942`).
    pub const fn set_selections_evaluated(&mut self, attempts: usize) {
        self.selections_evaluated = attempts;
    }

    /// `GetSelectionsEvaluated` (`core:src/wallet/coinselection.cpp:944-947`): the tries. Zero for an algorithm that does
    /// not count them, where Core has an uninitialized number.
    pub const fn selections_evaluated(&self) -> usize {
        self.selections_evaluated
    }

    /// `Merge` (`core:src/wallet/coinselection.cpp:996-1008`): adds another selection and its target. The waste, the
    /// discount and the counts stay as they are.
    pub fn merge(&mut self, other: &Self) -> Result<(), Violation> {
        self.insert_inputs(other.inputs.iter())?;
        self.target = self.target.saturating_add(other.target);
        self.use_effective |= other.use_effective;
        if self.algo == SelectionAlgorithm::Manual {
            self.algo = other.algo;
        }
        self.weight = self.weight.saturating_add(other.weight);
        Ok(())
    }

    /// `GetInputSet` (`core:src/wallet/coinselection.cpp:1010-1013`).
    pub const fn input_set(&self) -> &OutputSet {
        &self.inputs
    }

    /// `GetShuffledInputVector` (`core:src/wallet/coinselection.cpp:1015-1020`): the inputs in the order of the transaction.
    ///
    /// Core shuffles with a context of its own that it seeds from the operating system, not with the one it selected
    /// with. The caller should do the same: the two orders say something about each other otherwise.
    pub fn shuffled_input_vector(&self, rng: &mut FastRandomContext) -> Vec<Arc<Output>> {
        let mut outputs: Vec<_> = self.inputs.iter().cloned().collect();
        shuffle(&mut outputs, rng);
        outputs
    }

    /// `operator<` (`core:src/wallet/coinselection.cpp:1022-1028`): the one with less waste is less, and of two with the
    /// same waste the one with more inputs. `None` if one has no waste, where Core asserts.
    pub fn compare(&self, other: &Self) -> Option<Ordering> {
        let (waste, other_waste) = (self.waste?, other.waste?);
        Some(
            waste
                .cmp(&other_waste)
                .then_with(|| other.inputs.len().cmp(&self.inputs.len())),
        )
    }

    /// `GetChange` (`core:src/wallet/coinselection.cpp:1043-1060`): the amount of the change output, zero for none.
    pub fn change(&self, min_viable_change: i64, change_fee: i64) -> Result<i64, Violation> {
        self.change_sum(min_viable_change, change_fee).map(clamp)
    }

    fn change_sum(&self, min_viable_change: i64, change_fee: i64) -> Result<i128, Violation> {
        let change = if self.use_effective {
            self.effective_value_sum()? - i128::from(self.target) - i128::from(change_fee)
        } else {
            self.value_sum() - i128::from(self.target)
        };
        Ok(if change < i128::from(min_viable_change) {
            0
        } else {
            change
        })
    }

    /// `GetTarget` (`core:src/wallet/coinselection.h:443`).
    pub const fn target(&self) -> i64 {
        self.target
    }

    /// `GetAlgo` (`core:src/wallet/coinselection.h:445`).
    pub const fn algo(&self) -> SelectionAlgorithm {
        self.algo
    }

    /// `GetWeight` (`core:src/wallet/coinselection.h:447`): the weight of the inputs.
    pub const fn weight(&self) -> i64 {
        self.weight
    }
}

impl fmt::Debug for SelectionResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SelectionResult({}, {} inputs)",
            self.algo.name(),
            self.inputs.len()
        )
    }
}

/// The least of some results, the first of equal ones: what `std::min_element` gives Core
/// (`core:src/wallet/spend.cpp:712`, `:808`). `None` if there is none, or if one of several has no waste.
pub fn least_waste(results: &[SelectionResult]) -> Option<&SelectionResult> {
    let (first, rest) = results.split_first()?;
    let mut best = first;
    for result in rest {
        if result.compare(best)? == Ordering::Less {
            best = result;
        }
    }
    Some(best)
}
