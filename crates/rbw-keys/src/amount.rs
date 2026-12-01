//! Amounts in satoshis: `CAmount` (`core:src/consensus/amount.h:12`).
//!
//! The RPC layer has the same limits with its own error codes (`rbw-rpc-model`, `amount_from_value`); a test holds the
//! two equal.

use rbw_coreutil::parse_fixed_point;

/// `COIN` (`core:src/consensus/amount.h:15`): the satoshis in one BTC.
pub const COIN: i64 = 100_000_000;

/// `MAX_MONEY` (`core:src/consensus/amount.h:26`): no amount above this is valid.
pub const MAX_MONEY: i64 = 21_000_000 * COIN;

/// `MoneyRange` (`core:src/consensus/amount.h:27`): `0 <= value <= MAX_MONEY`.
pub const fn money_range(value: i64) -> bool {
    value >= 0 && value <= MAX_MONEY
}

/// The satoshis a decimal BTC amount denotes, with the two checks `AmountFromValue` makes of its text
/// (`core:src/rpc/util.cpp:108-111`): what `ParseFixedPoint` accepts with 8 decimals, and [`money_range`].
pub fn parse_amount(text: &str) -> Option<i64> {
    parse_fixed_point(text, 8).filter(|&amount| money_range(amount))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_amount_limits() {
        assert_eq!(parse_amount("0"), Some(0));
        assert_eq!(parse_amount("0.00000001"), Some(1));
        assert_eq!(parse_amount("20999999.99999999"), Some(MAX_MONEY - 1));
        assert_eq!(parse_amount("21000000"), Some(MAX_MONEY));
        for bad in [
            "21000000.00000001",
            "-0.00000001",
            "0.000000001",
            "",
            ".5",
            "+1",
            "1 ",
        ] {
            assert_eq!(parse_amount(bad), None, "{bad}");
        }
    }
}
