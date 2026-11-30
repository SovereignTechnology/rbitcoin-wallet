//! Amounts in RPC arguments and results: ports of `AmountFromValue` and `ParseFeeRate`
//! (`core:src/rpc/util.cpp:103-120`) and of `ValueFromAmount` (`core:src/core_io.cpp:283-294`).
//!
//! No floating point is involved in either direction: an amount is read from the text the JSON number
//! or string had in the request, and written as text.

use rbw_coreutil::parse_fixed_point;
use rbw_json::Value;

use crate::error::{RpcError, RpcErrorCode};

/// `COIN` (`core:src/consensus/amount.h:15`): the satoshis in one BTC.
pub const COIN: i64 = 100_000_000;

/// `MAX_MONEY` (`core:src/consensus/amount.h:26`): no amount above this is valid.
pub const MAX_MONEY: i64 = 21_000_000 * COIN;

/// `MoneyRange` (`core:src/consensus/amount.h:27`): `0 <= value <= MAX_MONEY`.
pub const fn money_range(value: i64) -> bool {
    value >= 0 && value <= MAX_MONEY
}

/// `AmountFromValue(value)` with its default of 8 decimals (`core:src/rpc/util.h:121`): BTC to satoshis.
pub fn amount_from_value(value: &Value) -> Result<i64, RpcError> {
    amount_from_value_decimals(value, 8)
}

/// `AmountFromValue(value, decimals)` (`core:src/rpc/util.cpp:103-113`): the fixed-point integer a JSON
/// number or string denotes. Every failure is -3 (`RPC_TYPE_ERROR`):
///
/// * `Amount is not a number or string` for any other JSON type (`:105-106`);
/// * `Invalid amount` when the text is not what `ParseFixedPoint` accepts
///   ([`rbw_coreutil::parse_fixed_point`]: no leading `+`, no `.5`, no digit below the last decimal
///   place, and so on) (`:108-109`);
/// * `Amount out of range` when the result is negative or above [`MAX_MONEY`] (`:110-111`). The range is
///   in units of the result, so with fewer decimals than 8 it is not 21 million BTC.
///
/// A number is read from its source text and a string from its bytes, the same way; `"0.1"` and `0.1`
/// are the same amount.
pub fn amount_from_value_decimals(value: &Value, decimals: u32) -> Result<i64, RpcError> {
    let type_error = |text: &str| RpcError::new(RpcErrorCode::TypeError, text);
    if !value.is_num() && !value.is_str() {
        return Err(type_error("Amount is not a number or string"));
    }
    // `getValStr()` is bytes; text that is not UTF-8 holds a byte no amount has, so it fails as it
    // does in Core.
    let amount = value
        .val_str()
        .and_then(|text| parse_fixed_point(text, decimals))
        .ok_or_else(|| type_error("Invalid amount"))?;
    if !money_range(amount) {
        return Err(type_error("Amount out of range"));
    }
    Ok(amount)
}

/// `ParseFeeRate` (`core:src/rpc/util.cpp:115-120`): a fee rate given in BTC/kvB, as satoshis per kvB
/// (the value Core wraps in `CFeeRate`). The errors of [`amount_from_value`], and -8
/// (`RPC_INVALID_PARAMETER`) `Fee rates larger than or equal to 1BTC/kvB are not accepted` from 1 BTC up.
pub fn parse_fee_rate(json: &Value) -> Result<i64, RpcError> {
    let val = amount_from_value(json)?;
    if val >= COIN {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Fee rates larger than or equal to 1BTC/kvB are not accepted",
        ));
    }
    Ok(val)
}

/// The text of `ValueFromAmount` (`core:src/core_io.cpp:283-294`), `strprintf("%s%d.%08d", ...)`: `-`
/// for a negative amount, the whole BTC, a point, and exactly eight digits: `0.00010000`,
/// `-1.50000000`, `0.00000000`. Defined for every `i64`.
pub fn amount_text(amount: i64) -> String {
    // Division by a positive constant truncates toward zero in both languages, so quotient and
    // remainder carry the amount's sign and neither overflows.
    let quotient = (amount / COIN).unsigned_abs();
    let remainder = (amount % COIN).unsigned_abs();
    let sign = if amount < 0 { "-" } else { "" };
    format!("{sign}{quotient}.{remainder:08}")
}

/// `ValueFromAmount` (`core:src/core_io.cpp:283-294`): satoshis as the JSON number Core writes, whose
/// text is [`amount_text`].
pub fn value_from_amount(amount: i64) -> Value {
    // `amount_text` is always a JSON number, so the fallback is never taken.
    Value::num_str(&amount_text(amount)).unwrap_or_default()
}
