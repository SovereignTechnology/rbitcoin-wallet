//! Why there is no selection, and what a caller did that Core ends its process for.

use std::fmt;

/// The text of [`SelectionError::MaxWeightExceeded`] (`core:src/wallet/coinselection.cpp:21-26`).
pub const MAX_WEIGHT_EXCEEDED: &str = "The inputs size exceeds the maximum weight. Please try sending a smaller amount \
                                       or manually consolidating your wallet's UTXOs";

/// Why an algorithm gave no selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectionError {
    /// `util::Error()`: it found none, and says no more.
    NoSolution,
    /// `ErrorMaxWeightExceeded`: it found none, and left out something on the way for being too heavy.
    MaxWeightExceeded,
    /// It was called in a way Core does not allow.
    Violation(Violation),
}

impl SelectionError {
    /// The error string of Core's result: empty where Core gives no reason. The wallet decides by that
    /// (`core:src/wallet/spend.cpp:696`).
    pub const fn text(&self) -> &'static str {
        match self {
            Self::NoSolution => "",
            Self::MaxWeightExceeded => MAX_WEIGHT_EXCEEDED,
            Self::Violation(violation) => violation.text(),
        }
    }
}

impl fmt::Display for SelectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text())
    }
}

impl std::error::Error for SelectionError {}

impl From<Violation> for SelectionError {
    fn from(violation: Violation) -> Self {
        Self::Violation(violation)
    }
}

/// What Core asserts, assumes or throws for. Every one is a mistake of the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
    /// An output has no fee, as it was made without a fee rate (`assert`, `core:src/wallet/coinselection.h:110`, `:118`,
    /// `:124`).
    NoFee,
    /// The fees of an output are negative, or are not zero although its size is unknown, or its size is zero (`assert`,
    /// `core:src/wallet/coinselection.h:96`).
    FeesAndSize,
    /// A bump fee is negative (`assert`, `core:src/wallet/coinselection.h:108`).
    NegativeBumpFee,
    /// A bump fee discount is negative (`assert`, `core:src/wallet/coinselection.cpp:897`).
    NegativeBumpFeeDiscount,
    /// The waste of a selection without inputs (`assert`, `core:src/wallet/coinselection.cpp:904`).
    NoInputs,
    /// The waste of a selection without change that does not reach its target (`assert`,
    /// `core:src/wallet/coinselection.cpp:922`).
    BelowTarget,
    /// An output twice in one selection (`throw`, `core:src/wallet/coinselection.h:357`).
    SharedInputs,
    /// A group that adds nothing where only positive groups are allowed (`Assume`, `core:src/wallet/coinselection.cpp:127`,
    /// `:415`, `:632`).
    NonPositiveGroup,
    /// No groups, and a target that is reached without any. Core reads beyond the end of an empty list
    /// (`core:src/wallet/coinselection.cpp:169`, `:500`).
    EmptyPool,
}

impl Violation {
    /// A text.
    pub const fn text(&self) -> &'static str {
        match self {
            Self::NoFee => "Output without a fee",
            Self::FeesAndSize => "Fees that do not go with the input size",
            Self::NegativeBumpFee => "Negative bump fee",
            Self::NegativeBumpFeeDiscount => "Negative bump fee discount",
            Self::NoInputs => "Selection without inputs",
            Self::BelowTarget => "Selection below its target",
            Self::SharedInputs => "Shared UTXOs among selection results",
            Self::NonPositiveGroup => "Group without a positive amount",
            Self::EmptyPool => "No groups to select from",
        }
    }
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text())
    }
}

impl std::error::Error for Violation {}
