//! What Branch and Bound and CoinGrinder share: the groups in order and the walk over their subsets.

use crate::error::Violation;
use crate::group::OutputGroup;

/// `TOTAL_TRIES` (`core:src/wallet/coinselection.cpp:113`): the selections an algorithm looks at before it takes the best
/// so far.
pub const TOTAL_TRIES: usize = 100_000;

/// A group, as far as a search looks at it.
pub(crate) struct Node {
    /// What it counts for. Above zero.
    pub(crate) amount: i128,
    /// Its weight.
    pub(crate) weight: i128,
    /// What it adds to the waste.
    pub(crate) waste: i128,
    /// The sum of the amounts of all nodes after it: the lookahead.
    pub(crate) rest: i128,
}

/// The nodes of sorted groups. Core requires each to count for something (`core:src/wallet/coinselection.cpp:127`, `:415`).
pub(crate) fn nodes(pool: &[OutputGroup]) -> Result<Vec<Node>, Violation> {
    let mut rest = 0;
    let mut nodes = Vec::with_capacity(pool.len());
    for group in pool.iter().rev() {
        let amount = i128::from(group.selection_amount());
        if amount <= 0 {
            return Err(Violation::NonPositiveGroup);
        }
        nodes.push(Node {
            amount,
            weight: i128::from(group.weight),
            waste: group.fee_difference(),
            rest,
        });
        rest += amount;
    }
    nodes.reverse();
    Ok(nodes)
}

/// Where to go after a selection was looked at.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// Add the next node.
    Explore,
    /// Leave the last node out and go on after it.
    Shift,
    /// Leave the last node out, then the one before as well, and go on after that.
    Cut,
}

/// The walk. A selection is the positions of its nodes, ascending.
pub(crate) struct Walk<'a> {
    nodes: &'a [Node],
    /// The nodes that are in.
    pub(crate) selection: Vec<usize>,
    /// The sum of their amounts.
    pub(crate) amount: i128,
    /// The sum of their weights.
    pub(crate) weight: i128,
    /// The sum of their parts of the waste.
    pub(crate) waste: i128,
    /// The node to add next.
    next: usize,
}

impl<'a> Walk<'a> {
    /// At the empty selection.
    pub(crate) const fn new(nodes: &'a [Node]) -> Self {
        Self {
            nodes,
            selection: Vec::new(),
            amount: 0,
            weight: 0,
            waste: 0,
            next: 0,
        }
    }

    /// Adds the next node and gives it. `None` if there is none, where [`Walk::advance`] never leads to.
    pub(crate) fn select_next(&mut self) -> Option<&'a Node> {
        let node = self.nodes.get(self.next)?;
        self.amount += node.amount;
        self.weight += node.weight;
        self.waste += node.waste;
        self.selection.push(self.next);
        self.next += 1;
        Some(node)
    }

    /// Takes the last node out and gives its position.
    fn deselect_last(&mut self) -> Option<usize> {
        let last = self.selection.pop()?;
        let node = self.nodes.get(last)?;
        self.amount -= node.amount;
        self.weight -= node.weight;
        self.waste -= node.waste;
        Some(last)
    }

    /// Goes on to the next selection that is worth a look. False when there is none (`core:src/wallet/coinselection.cpp:219-260`,
    /// `:546-585`).
    pub(crate) fn advance(&mut self, step: Step) -> bool {
        // After the last node there is nothing to add, with the last node or without it.
        if step == Step::Cut || self.next == self.nodes.len() {
            self.deselect_last();
        } else if step == Step::Explore {
            return true;
        }
        while let Some(omitted) = self.deselect_last() {
            // A node with the amount of the one that was left out gives nothing better: the nodes are sorted so that it
            // is worse or the same.
            let omitted = self.nodes.get(omitted..).unwrap_or_default();
            let Some(first) = omitted.first() else {
                return false;
            };
            let clones = omitted
                .iter()
                .take_while(|node| node.amount == first.amount)
                .count();
            if clones < omitted.len() {
                self.next = self.nodes.len() - omitted.len() + clones;
                return true;
            }
            // Only such nodes were left.
        }
        false
    }
}
