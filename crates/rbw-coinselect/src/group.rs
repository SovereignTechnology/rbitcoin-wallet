//! Candidates and what the wallet says about a selection: `OutputGroup`, `CoinEligibilityFilter`,
//! `CoinSelectionParams`, `OutputGroupTypeMap` (`core:src/wallet/coinselection.h`).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use rbw_keys::transaction::CURRENT_VERSION;

use crate::WITNESS_SCALE_FACTOR;
use crate::error::Violation;
use crate::feerate::FeeRate;
use crate::output::Output;

/// `OutputType` (`core:src/outputtype.h:18-24`): the kinds of outputs that are not mixed in one selection if it can be
/// helped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OutputType {
    /// P2PKH, and everything else without a witness.
    Legacy,
    /// A segwit output in P2SH.
    P2shSegwit,
    /// Witness version 0.
    Bech32,
    /// Witness version 1.
    Bech32m,
    /// Anything else.
    Unknown,
}

/// `CoinSelectionParams` (`core:src/wallet/coinselection.h:132-194`), without the random numbers, which are an argument
/// of the functions that use them.
#[derive(Clone)]
pub struct CoinSelectionParams {
    /// The size of a change output.
    pub change_output_size: i32,
    /// The virtual size of the input that spends a change output.
    pub change_spend_size: i32,
    /// The least change Knapsack and CoinGrinder aim for (`m_min_change_target`).
    pub min_change_target: i64,
    /// The least amount a change output is made for.
    pub min_viable_change: i64,
    /// The fee for the change output (`m_change_fee`).
    pub change_fee: i64,
    /// The fee for the change output and for spending it later (`m_cost_of_change`).
    pub cost_of_change: i64,
    /// The fee rate of the transaction (`m_effective_feerate`).
    pub effective_feerate: FeeRate,
    /// The fee rate at which change will be spent some time (`m_long_term_feerate`).
    pub long_term_feerate: FeeRate,
    /// Change that costs more than it is worth to spend at this fee rate is left to the fee (`m_discard_feerate`).
    pub discard_feerate: FeeRate,
    /// The size of the transaction without inputs and change.
    pub tx_noinputs_size: i32,
    /// Whether the recipients pay the fee (`m_subtract_fee_outputs`). An output then counts with its full amount.
    pub subtract_fee_outputs: bool,
    /// Whether outputs of one script are spent together or not at all (`m_avoid_partial_spends`).
    pub avoid_partial_spends: bool,
    /// Whether unsafe outputs may be spent (`m_include_unsafe_inputs`).
    pub include_unsafe_inputs: bool,
    /// The version of the transaction (`m_version`).
    pub version: u32,
    /// The greatest weight of the transaction (`m_max_tx_weight`).
    pub max_tx_weight: Option<i32>,
}

impl Default for CoinSelectionParams {
    /// `CoinSelectionParams(rng)` (`core:src/wallet/coinselection.h:192-193`).
    fn default() -> Self {
        Self {
            change_output_size: 0,
            change_spend_size: 0,
            min_change_target: 0,
            min_viable_change: 0,
            change_fee: 0,
            cost_of_change: 0,
            effective_feerate: FeeRate::default(),
            long_term_feerate: FeeRate::default(),
            discard_feerate: FeeRate::default(),
            tx_noinputs_size: 0,
            subtract_fee_outputs: false,
            avoid_partial_spends: false,
            include_unsafe_inputs: false,
            version: CURRENT_VERSION,
            max_tx_weight: None,
        }
    }
}

impl fmt::Debug for CoinSelectionParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoinSelectionParams(<redacted>)")
    }
}

/// `CoinEligibilityFilter` (`core:src/wallet/coinselection.h:199-223`): which groups may be used. The order is that of
/// the fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CoinEligibilityFilter {
    /// The least confirmations of outputs this wallet sent to itself.
    pub conf_mine: i32,
    /// The least confirmations of other outputs.
    pub conf_theirs: i32,
    /// The most unconfirmed ancestors of a group.
    pub max_ancestors: u64,
    /// The largest cluster an output of a group may be in.
    pub max_cluster_count: u64,
    /// Whether the last, not full, group of a script may be used when there are full ones.
    pub include_partial_groups: bool,
}

impl CoinEligibilityFilter {
    /// The filter with one limit for ancestors and cluster, without partial groups
    /// (`core:src/wallet/coinselection.h:215`).
    pub const fn new(conf_mine: i32, conf_theirs: i32, max_ancestors: u64) -> Self {
        Self {
            conf_mine,
            conf_theirs,
            max_ancestors,
            max_cluster_count: max_ancestors,
            include_partial_groups: false,
        }
    }
}

/// Outputs that are selected together or not at all: `OutputGroup` (`core:src/wallet/coinselection.h:226-268`).
#[derive(Clone)]
pub struct OutputGroup {
    /// The outputs (`m_outputs`).
    pub outputs: Vec<Arc<Output>>,
    /// Whether this wallet sent all of them to itself (`m_from_me`).
    pub from_me: bool,
    /// The sum of the amounts (`m_value`).
    pub value: i64,
    /// The least confirmations (`m_depth`), 999 at most.
    pub depth: i32,
    /// The sum of the unconfirmed ancestors (`m_ancestors`), too many where outputs share some.
    pub ancestors: u64,
    /// The largest cluster an output is in (`m_max_cluster_count`).
    pub max_cluster_count: u64,
    /// The sum of the effective values.
    pub effective_value: i64,
    /// The fee to spend all of them.
    pub fee: i64,
    /// The fee to spend all of them at the long-term fee rate.
    pub long_term_fee: i64,
    /// The long-term fee rate (`m_long_term_feerate`).
    pub long_term_feerate: FeeRate,
    /// Whether the recipients pay the fee (`m_subtract_fee_outputs`).
    pub subtract_fee_outputs: bool,
    /// The weight of the inputs that spend them (`m_weight`).
    pub weight: i64,
}

impl Default for OutputGroup {
    fn default() -> Self {
        Self {
            outputs: Vec::new(),
            from_me: true,
            value: 0,
            depth: 999,
            ancestors: 0,
            max_cluster_count: 0,
            effective_value: 0,
            fee: 0,
            long_term_fee: 0,
            long_term_feerate: FeeRate::from_sat_per_kvb(0),
            subtract_fee_outputs: false,
            weight: 0,
        }
    }
}

impl OutputGroup {
    /// An empty group (`core:src/wallet/coinselection.h:260-263`).
    pub fn new(params: &CoinSelectionParams) -> Self {
        Self {
            long_term_feerate: params.long_term_feerate,
            subtract_fee_outputs: params.subtract_fee_outputs,
            ..Self::default()
        }
    }

    /// `Insert` (`core:src/wallet/coinselection.cpp:829-854`): adds an output that has a fee, and sets its long-term fee.
    ///
    /// Core sets it in the output that every holder of the pointer sees. Here it is set in the group's own copy if it
    /// was another.
    pub fn insert(
        &mut self,
        output: Arc<Output>,
        ancestors: u64,
        cluster_count: u64,
    ) -> Result<(), Violation> {
        let fee = output.fee()?;
        let effective_value = output.effective_value()?;
        let utxo = output.utxo();
        let input_bytes = utxo.input_bytes;
        let long_term_fee = if input_bytes < 0 {
            0
        } else {
            self.long_term_feerate.fee(input_bytes)
        };
        self.fee = self.fee.saturating_add(fee);
        self.long_term_fee = self.long_term_fee.saturating_add(long_term_fee);
        self.effective_value = self.effective_value.saturating_add(effective_value);
        self.from_me &= utxo.from_me;
        self.value = self.value.saturating_add(output.value());
        self.depth = self.depth.min(utxo.depth);
        self.ancestors = self.ancestors.saturating_add(ancestors);
        self.max_cluster_count = self.max_cluster_count.max(cluster_count);
        self.weight = self
            .weight
            .saturating_add(i64::from(input_bytes.max(0)) * WITNESS_SCALE_FACTOR);
        let mut output = output;
        if output.long_term_fee() != long_term_fee {
            Arc::make_mut(&mut output).set_long_term_fee(long_term_fee);
        }
        self.outputs.push(output);
        Ok(())
    }

    /// `EligibleForSpending` (`core:src/wallet/coinselection.cpp:856-861`).
    pub fn eligible_for_spending(&self, filter: &CoinEligibilityFilter) -> bool {
        let least_depth = if self.from_me {
            filter.conf_mine
        } else {
            filter.conf_theirs
        };
        self.depth >= least_depth
            && self.ancestors <= filter.max_ancestors
            && self.max_cluster_count <= filter.max_cluster_count
    }

    /// `GetSelectionAmount` (`core:src/wallet/coinselection.cpp:863-866`): what it counts for.
    pub const fn selection_amount(&self) -> i64 {
        if self.subtract_fee_outputs {
            self.value
        } else {
            self.effective_value
        }
    }

    /// What it adds to the waste. A difference of two `i64`, so it can need more bits.
    pub(crate) fn fee_difference(&self) -> i128 {
        i128::from(self.fee) - i128::from(self.long_term_fee)
    }
}

impl fmt::Debug for OutputGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OutputGroup({} outputs)", self.outputs.len())
    }
}

/// `Groups` (`core:src/wallet/coinselection.h:270-275`).
#[derive(Clone, Debug, Default)]
pub struct Groups {
    /// Groups that count for more than zero, made of outputs that each do (`positive_group`).
    pub positive: Vec<OutputGroup>,
    /// Groups that may hold any outputs (`mixed_group`).
    pub mixed: Vec<OutputGroup>,
}

/// Groups by the type of their outputs: `OutputGroupTypeMap` (`core:src/wallet/coinselection.h:278-290`).
#[derive(Clone, Debug, Default)]
pub struct OutputGroupTypeMap {
    /// The groups of each type.
    pub groups_by_type: BTreeMap<OutputType, Groups>,
    /// All groups.
    pub all_groups: Groups,
}

impl OutputGroupTypeMap {
    /// `Push` (`core:src/wallet/coinselection.cpp:868-881`). A type counts in [`OutputGroupTypeMap::types_count`] even if
    /// neither flag adds its group.
    pub fn push(
        &mut self,
        group: &OutputGroup,
        output_type: OutputType,
        insert_positive: bool,
        insert_mixed: bool,
    ) {
        if group.outputs.is_empty() {
            return;
        }
        let groups = self.groups_by_type.entry(output_type).or_default();
        if insert_positive && group.selection_amount() > 0 {
            groups.positive.push(group.clone());
            self.all_groups.positive.push(group.clone());
        }
        if insert_mixed {
            groups.mixed.push(group.clone());
            self.all_groups.mixed.push(group.clone());
        }
    }

    /// `TypesCount` (`core:src/wallet/coinselection.h:289`).
    pub fn types_count(&self) -> usize {
        self.groups_by_type.len()
    }
}

/// `FilteredOutputGroups` (`core:src/wallet/coinselection.h:292`): what each filter lets through.
pub type FilteredOutputGroups = BTreeMap<CoinEligibilityFilter, OutputGroupTypeMap>;
