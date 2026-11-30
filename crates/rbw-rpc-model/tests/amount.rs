//! Amounts: `spec/01-transport.md` TR-060 to TR-062.
//!
//! Core's own cases (`rpc_parse_monetary_values`, `rpc_format_monetary_values`) are in
//! `tests/core_vectors.rs`; the parser's grammar is tested in `rbw-coreutil`. Here: the three error texts,
//! the limits, both JSON types, and the two answers the Core 32.1 binary gave the probe
//! (`conformance/probes/core-32.1/results/results.json`, `wallet_errors`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rbw_json::Value;
use rbw_rpc_model::{
    COIN, MAX_MONEY, RpcError, RpcErrorCode, amount_from_value, amount_from_value_decimals,
    amount_text, money_range, parse_fee_rate, value_from_amount,
};

const RESULTS_JSON: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../conformance/probes/core-32.1/results/results.json"
));

fn json(text: &str) -> Value {
    Value::read(text).unwrap()
}

fn type_error(text: &str) -> RpcError {
    RpcError::new(RpcErrorCode::TypeError, text)
}

/// `core:src/consensus/amount.h:15-27`.
#[test]
fn money_range_is_zero_to_21_million_coins() {
    assert_eq!(COIN, 100_000_000);
    assert_eq!(MAX_MONEY, 2_100_000_000_000_000);
    for (value, inside) in [
        (i64::MIN, false),
        (-1, false),
        (0, true),
        (1, true),
        (MAX_MONEY - 1, true),
        (MAX_MONEY, true),
        (MAX_MONEY + 1, false),
        (i64::MAX, false),
    ] {
        assert_eq!(money_range(value), inside, "{value}");
    }
}

/// `core:src/rpc/util.cpp:105-106`.
#[test]
fn tr061_an_amount_is_a_number_or_a_string() {
    for text in [
        "null",
        "true",
        "false",
        "[]",
        "[1]",
        "{}",
        r#"{"amount": 1}"#,
    ] {
        assert_eq!(
            amount_from_value(&json(text)),
            Err(type_error("Amount is not a number or string")),
            "{text}"
        );
    }
    // The same text is the same amount, as a number or as a string (`getValStr`, `:108`).
    for text in [
        "0",
        "1",
        "0.1",
        "0.00000001",
        "1e-8",
        "20999999.99999999",
        "21000000",
        "2.1E7",
        "-0",
    ] {
        let number = amount_from_value(&json(text));
        let string = amount_from_value(&Value::str(text));
        assert!(number.is_ok(), "{text}");
        assert_eq!(number, string, "{text}");
    }
    assert_eq!(amount_from_value(&json("0.1")), Ok(10_000_000));
    assert_eq!(amount_from_value(&json(r#""0.1""#)), Ok(10_000_000));
    assert_eq!(amount_from_value(&json("-0")), Ok(0));
}

/// `core:src/rpc/util.cpp:108-109`: whatever `ParseFixedPoint` rejects.
#[test]
fn tr061_invalid_amount() {
    let invalid = Err(type_error("Invalid amount"));
    // Only a string can carry these; a JSON number never has this text.
    for text in [
        "", " ", " 1", "1 ", "+1", ".5", "5.", "01", "1e", "1e+", "0x10", "1,5", "NaN", "inf",
        "1.0.0", "--1", "1_000", "\u{ff11}", "1\0",
    ] {
        assert_eq!(amount_from_value(&Value::str(text)), invalid, "{text:?}");
    }
    // Bytes that are not UTF-8.
    assert_eq!(amount_from_value(&Value::str(vec![b'1', 0xff])), invalid);
    // Finer than a satoshi, as a number and as a string.
    for text in ["0.000000001", "1e-9", "0.123456789", "1.000000001"] {
        assert_eq!(amount_from_value(&json(text)), invalid, "{text}");
        assert_eq!(amount_from_value(&Value::str(text)), invalid, "{text}");
    }
    // Too large for the parser at all: 18 digits is its limit, before the range is looked at.
    for text in ["10000000000", "1e10", "92233720368.54775807", "1e400"] {
        assert_eq!(amount_from_value(&json(text)), invalid, "{text}");
    }
    // The message is fixed text: nothing of the value is in it.
    let secret = Value::str("PRIVATE-KEY-MATERIAL-that-is-not-an-amount");
    assert_eq!(
        amount_from_value(&secret).unwrap_err().message,
        b"Invalid amount"
    );
}

/// `core:src/rpc/util.cpp:110-111`. Recorded: `send_bad_amount`, sendtoaddress with amount -1.
#[test]
fn tr061_amount_out_of_range() {
    let out_of_range = Err(type_error("Amount out of range"));
    assert_eq!(amount_from_value(&json("21000000")), Ok(MAX_MONEY));
    assert_eq!(amount_from_value(&json("21000000.00000000")), Ok(MAX_MONEY));
    assert_eq!(
        amount_from_value(&json("20999999.99999999")),
        Ok(MAX_MONEY - 1)
    );
    assert_eq!(amount_from_value(&json("21000000.00000001")), out_of_range);
    assert_eq!(amount_from_value(&json("21000001")), out_of_range);
    assert_eq!(
        amount_from_value(&json("9999999999.99999999")),
        out_of_range
    );
    assert_eq!(amount_from_value(&json("-0.00000001")), out_of_range);
    assert_eq!(amount_from_value(&json("-1")), out_of_range);
    assert_eq!(amount_from_value(&Value::str("-21000000")), out_of_range);

    let results = Value::read(RESULTS_JSON).unwrap();
    let recorded = results
        .find_value("wallet_errors")
        .find_value("send_bad_amount");
    let error = amount_from_value(&json("-1")).unwrap_err();
    assert_eq!(
        recorded.find_value("error").write(),
        error.to_value().write()
    );
    assert_eq!(
        recorded.find_value("http").get_int::<u16>().unwrap(),
        error.http_status()
    );
    // Recorded: `amount_as_string`, sendtoaddress with amount "0.0001", was accepted.
    assert!(
        results
            .find_value("wallet_errors")
            .find_value("amount_as_string")
            .find_value("error")
            .is_null()
    );
    assert_eq!(amount_from_value(&json(r#""0.0001""#)), Ok(10_000));
}

/// `AmountFromValue(value, decimals)`: the range is in units of the result.
#[test]
fn amounts_with_other_decimals() {
    assert_eq!(amount_from_value_decimals(&json("1.234"), 3), Ok(1234));
    assert_eq!(
        amount_from_value_decimals(&json("1.2345"), 3),
        Err(type_error("Invalid amount"))
    );
    assert_eq!(amount_from_value_decimals(&json("25"), 0), Ok(25));
    assert_eq!(
        amount_from_value_decimals(&json("0.5"), 0),
        Err(type_error("Invalid amount"))
    );
    assert_eq!(
        amount_from_value_decimals(&json("2100000000000"), 3),
        Ok(MAX_MONEY)
    );
    assert_eq!(
        amount_from_value_decimals(&json("2100000000000.001"), 3),
        Err(type_error("Amount out of range"))
    );
    assert_eq!(
        amount_from_value_decimals(&json("-0.001"), 3),
        Err(type_error("Amount out of range"))
    );
    assert_eq!(
        amount_from_value_decimals(&json("true"), 3),
        Err(type_error("Amount is not a number or string"))
    );
    for text in ["0", "0.5", "1", "20999999.99999999"] {
        assert_eq!(
            amount_from_value(&json(text)),
            amount_from_value_decimals(&json(text), 8)
        );
    }
}

/// TR-062, `core:src/rpc/util.cpp:115-120`.
#[test]
fn tr062_fee_rates() {
    assert_eq!(parse_fee_rate(&json("0")), Ok(0));
    assert_eq!(parse_fee_rate(&json("0.00001")), Ok(1000));
    assert_eq!(parse_fee_rate(&json(r#""0.99999999""#)), Ok(99_999_999));
    let too_high = Err(RpcError::new(
        RpcErrorCode::InvalidParameter,
        "Fee rates larger than or equal to 1BTC/kvB are not accepted",
    ));
    assert_eq!(parse_fee_rate(&json("1")), too_high);
    assert_eq!(parse_fee_rate(&json("1.00000000")), too_high);
    assert_eq!(parse_fee_rate(&json("21000000")), too_high);
    // The amount's own errors come first.
    assert_eq!(
        parse_fee_rate(&json("21000000.1")),
        Err(type_error("Amount out of range"))
    );
    assert_eq!(
        parse_fee_rate(&json("-0.1")),
        Err(type_error("Amount out of range"))
    );
    assert_eq!(
        parse_fee_rate(&json("0.000000001")),
        Err(type_error("Invalid amount"))
    );
    assert_eq!(
        parse_fee_rate(&json("null")),
        Err(type_error("Amount is not a number or string"))
    );
}

/// TR-060, `core:src/core_io.cpp:283-294`: a JSON number with exactly eight decimals.
#[test]
fn tr060_amounts_are_written_with_eight_decimals() {
    // The examples of TR-060.
    assert_eq!(amount_text(10_000), "0.00010000");
    assert_eq!(amount_text(-150_000_000), "-1.50000000");
    assert_eq!(amount_text(0), "0.00000000");
    assert_eq!(amount_text(-1), "-0.00000001");
    assert_eq!(amount_text(MAX_MONEY), "21000000.00000000");

    let value = value_from_amount(123_456_789);
    assert!(value.is_num());
    assert_eq!(value.write(), b"1.23456789");
    assert_eq!(value.val_str(), Some("1.23456789"));
    // In a result object it is a bare number, never a string.
    let mut object = Value::object();
    object
        .push_kv("amount", value_from_amount(-COIN / 2))
        .unwrap();
    assert_eq!(object.write(), br#"{"amount":-0.50000000}"#);

    // Written and read back, over the range and at its ends.
    let mut amounts = vec![
        0,
        1,
        9,
        10,
        99_999_999,
        COIN,
        COIN + 1,
        MAX_MONEY - 1,
        MAX_MONEY,
    ];
    amounts.extend((0..60).map(|i| (MAX_MONEY / 61) * i + i));
    for amount in amounts {
        let value = value_from_amount(amount);
        let written = String::from_utf8(value.write()).unwrap();
        let (whole, fraction) = written.split_once('.').unwrap();
        assert_eq!(fraction.len(), 8, "{written}");
        assert!(whole == "0" || !whole.starts_with('0'), "{written}");
        assert_eq!(amount_from_value(&value), Ok(amount), "{written}");
        assert_eq!(
            amount_from_value(&Value::read(&written).unwrap()),
            Ok(amount)
        );
        if amount != 0 {
            assert_eq!(amount_text(-amount), format!("-{written}"));
        }
    }
}
