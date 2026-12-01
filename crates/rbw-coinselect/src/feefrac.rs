//! A fee and the size it is for: the parts of `FeeFrac` (`core:src/util/feefrac.h`) that a fee rate is made of.

use std::cmp::Ordering;

use crate::clamp;

/// `FeeFrac` (`core:src/util/feefrac.h:20-176`). Two are equal when both numbers are; the order of the rates they denote
/// is [`FeeFrac::cmp_by_ratio`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FeeFrac {
    /// The fee in satoshis.
    pub fee: i64,
    /// The size. Zero means empty, and then the fee is zero too.
    pub size: i32,
}

impl FeeFrac {
    /// A fee for a size (`core:src/util/feefrac.h:95`).
    pub const fn new(fee: i64, size: i32) -> Self {
        Self { fee, size }
    }

    /// `IsEmpty` (`core:src/util/feefrac.h:101-103`).
    pub const fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// `EvaluateFeeDown` (`core:src/util/feefrac.h:173`): the fee at this rate for `at_size`, rounded towards minus
    /// infinity.
    ///
    /// Core requires a positive size and a size of zero or more to evaluate at (`Assume`,
    /// `core:src/util/feefrac.h:156-157`), and a result of 64 bits. Here the result is zero without a positive size,
    /// exact for a negative `at_size`, and the nearest `i64` where it needs more bits.
    pub fn evaluate_fee_down(&self, at_size: i32) -> i64 {
        self.evaluate(at_size, |fee, size| fee.div_euclid(size))
    }

    /// `EvaluateFeeUp` (`core:src/util/feefrac.h:175`): [`FeeFrac::evaluate_fee_down`], rounded towards plus infinity.
    pub fn evaluate_fee_up(&self, at_size: i32) -> i64 {
        self.evaluate(at_size, |fee, size| -(-fee).div_euclid(size))
    }

    /// `EvaluateFee` (`core:src/util/feefrac.h:153-169`). Core's faster way for small fees gives the same.
    fn evaluate(&self, at_size: i32, divide: impl Fn(i128, i128) -> i128) -> i64 {
        if self.size <= 0 {
            return 0;
        }
        clamp(divide(mul(self.fee, at_size), i128::from(self.size)))
    }

    /// The order of `ByRatio` (`core:src/util/feefrac.h:216-267`): by rate, whatever the sizes. An empty one is equal to
    /// any other, so this is not an order of all of them.
    pub fn cmp_by_ratio(&self, other: &Self) -> Ordering {
        mul(self.fee, other.size).cmp(&mul(other.fee, self.size))
    }
}

/// `FeeFrac::Mul` (`core:src/util/feefrac.h:64-67`).
fn mul(fee: i64, size: i32) -> i128 {
    i128::from(fee) * i128::from(size)
}
