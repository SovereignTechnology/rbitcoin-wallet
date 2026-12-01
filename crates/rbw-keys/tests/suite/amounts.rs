//! The amount limits here and those of the RPC layer are the same numbers, and the same texts are amounts.

use rbw_json::Value;
use rbw_keys::amount;
use rbw_rpc_model::{COIN, MAX_MONEY, amount_from_value, money_range};

#[test]
fn the_limits_of_the_rpc_layer() {
    assert_eq!(amount::COIN, COIN);
    assert_eq!(amount::MAX_MONEY, MAX_MONEY);
    for value in [
        i64::MIN,
        -1,
        0,
        1,
        MAX_MONEY - 1,
        MAX_MONEY,
        MAX_MONEY + 1,
        i64::MAX,
    ] {
        assert_eq!(amount::money_range(value), money_range(value), "{value}");
    }
    for text in [
        "0",
        "1",
        "0.5",
        "0.00000001",
        "0.000000001",
        "1e-8",
        "1e8",
        "-1",
        "20999999.99999999",
        "21000000",
        "21000000.00000001",
        "1.",
        ".1",
        "01",
        "",
        " 1",
        "x",
    ] {
        assert_eq!(
            amount::parse_amount(text),
            amount_from_value(&Value::str(text)).ok(),
            "{text}"
        );
    }
}
