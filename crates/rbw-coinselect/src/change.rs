//! The change to aim for.

use crate::random::FastRandomContext;

/// `CHANGE_LOWER` (`core:src/wallet/coinselection.h:23`): the least change to aim for, the fee for it aside.
pub const CHANGE_LOWER: i64 = 50_000;

/// `CHANGE_UPPER` (`core:src/wallet/coinselection.h:25`): the limit of the change to aim for, the fee for it aside.
pub const CHANGE_UPPER: i64 = 1_000_000;

/// `GenerateChangeTarget` (`core:src/wallet/coinselection.cpp:883-892`): a change amount, with the fee for the output, that
/// says little about the payment. It is [`CHANGE_LOWER`] for a payment of half of that or less, and else a random amount
/// from there to twice the payment, below [`CHANGE_UPPER`].
pub fn generate_change_target(
    payment_value: i64,
    change_fee: i64,
    rng: &mut FastRandomContext,
) -> i64 {
    let mut target = CHANGE_LOWER;
    if payment_value > CHANGE_LOWER / 2 {
        let upper_bound = payment_value.saturating_mul(2).min(CHANGE_UPPER);
        // Between 2 and 950'000.
        let range = upper_bound.abs_diff(CHANGE_LOWER);
        // Below the range.
        target += rng.randrange(range) as i64;
    }
    target.saturating_add(change_fee)
}
