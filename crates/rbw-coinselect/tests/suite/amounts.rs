//! `core:src/test/amount_tests.cpp`. `MoneyRangeTest` is with the amounts, in `rbw-keys`.

use rbw_coinselect::{FeeFrac, FeeRate, FeeRateFormat};
use rbw_keys::amount::MAX_MONEY;

const fn rate(sat_per_kvb: i64) -> FeeRate {
    FeeRate::from_sat_per_kvb(sat_per_kvb)
}

const fn paid(fee: i64, virtual_bytes: i32) -> FeeRate {
    FeeRate::from_fee(fee, virtual_bytes)
}

#[test]
fn get_fee() {
    let expect = |sat_per_kvb: i64, fees: &[(i32, i64)]| {
        for (virtual_bytes, fee) in fees {
            assert_eq!(
                rate(sat_per_kvb).fee(*virtual_bytes),
                *fee,
                "{sat_per_kvb} for {virtual_bytes}"
            );
        }
    };
    expect(0, &[(0, 0), (100_000, 0)]);
    expect(
        1000,
        &[
            (0, 0),
            (1, 1),
            (121, 121),
            (999, 999),
            (1000, 1000),
            (9000, 9000),
        ],
    );
    expect(
        -1000,
        &[
            (0, 0),
            (1, -1),
            (121, -121),
            (999, -999),
            (1000, -1000),
            (9000, -9000),
        ],
    );
    // Rounded up.
    expect(
        123,
        &[
            (0, 0),
            (8, 1),
            (9, 2),
            (121, 15),
            (122, 16),
            (999, 123),
            (1000, 123),
            (9000, 1107),
        ],
    );
    // And -1 where that is zero.
    expect(-123, &[(0, 0), (8, -1), (9, -1)]);

    // Core's other constructor.
    assert_eq!(
        rate(1000).fee(100),
        FeeRate::from_fee_frac(rate(1000).fee_frac()).fee(100)
    );
}

#[test]
fn full_constructor() {
    for (fee, virtual_bytes) in [(-1, 0), (0, 0), (1, 0), (1, -1000)] {
        assert!(paid(fee, virtual_bytes) == rate(0));
        // Not only equal, which the empty rate is to any.
        assert!(paid(fee, virtual_bytes).fee_frac().is_empty());
        assert!(
            FeeRate::from_fee_frac(FeeFrac::new(fee, virtual_bytes))
                .fee_frac()
                .is_empty()
        );
        assert_eq!(paid(fee, virtual_bytes).fee(1000), 0);
    }
    assert!(paid(-1, 1000) == rate(-1));
    assert!(paid(0, 1000) == rate(0));
    assert!(paid(1, 1000) == rate(1));
    assert!(paid(1, 1001) > rate(0));
    assert!(paid(1, 1001) < rate(1));
    assert!(paid(2, 1001) > rate(1));
    assert!(paid(2, 1001) < rate(2));
    assert!(paid(26, 789) > rate(32));
    assert!(paid(26, 789) < rate(33));
    assert!(paid(27, 789) > rate(34));
    assert!(paid(27, 789) < rate(35));
    // The largest size.
    assert_eq!(paid(MAX_MONEY, i32::MAX).sat_per_kvb(), 977_888_703);
    assert_eq!(paid(26, 789).sat_per_kvb(), 32);
    assert_eq!(paid(-26, 789).sat_per_kvb(), -33);
    assert_eq!(paid(26, 789).fee_frac(), FeeFrac::new(26, 789));
}

#[test]
fn multiplication() {
    let check = |factor: i32, base: i64, product: i64| {
        assert!(factor * rate(base) == rate(product));
        assert!(rate(base) * factor == rate(product));
        assert_eq!((rate(base) * factor).sat_per_kvb(), product);
    };
    check(0, 1000, 0);
    check(3, 1000, 3000);
    check(-3, 1000, -3000);
    check(2, 1000, 2000);
    check(1_000_000, 1000, 1_000_000_000);
    check(2, i64::from(i32::MAX), i64::from(i32::MAX) * 2);
    check(5, 0, 0);
    // The size stays.
    assert_eq!((paid(26, 789) * 3).fee_frac(), FeeFrac::new(78, 789));
    assert_eq!((3 * paid(26, 789)).fee_frac(), FeeFrac::new(78, 789));
    // At the limit of 64 bits, where Core's product overflows.
    assert_eq!(
        (rate(i64::MAX) * 2).fee_frac(),
        FeeFrac::new(i64::MAX, 1000)
    );
    assert_eq!(
        (-2 * rate(i64::MAX)).fee_frac(),
        FeeFrac::new(i64::MIN, 1000)
    );
}

#[test]
fn binary_operators() {
    let mut a = rate(1);
    let b = rate(2);
    assert!(a < b);
    assert!(b > a);
    assert!(a == rate(1));
    assert!(a <= b);
    assert!(a <= rate(1));
    assert!(b >= a);
    assert!(b >= rate(2));
    let copy = a;
    a += copy;
    assert!(a == b);
    assert_eq!(a.to_string(), "0.00000002 BTC/kvB");

    // Each is rounded down to 1000 virtual bytes first.
    let mut sum = paid(26, 789);
    sum += paid(27, 789);
    assert_eq!(sum.fee_frac(), FeeFrac::new(32 + 34, 1000));
    let mut sum = rate(i64::MAX);
    sum += rate(1);
    assert_eq!(sum.sat_per_kvb(), i64::MAX);
}

/// Core's `operator<=>` says equal for a rate of nothing and any other.
#[test]
fn the_empty_rate_is_equal_to_any() {
    for other in [rate(-5), rate(0), rate(5), FeeRate::default()] {
        assert!(FeeRate::default() == other);
        assert!(FeeRate::default() >= other);
        assert!(FeeRate::default() <= other);
    }
    assert_eq!(FeeRate::default().fee(1000), 0);
    // Core divides by zero here.
    assert_eq!(FeeRate::default().sat_per_kvb(), 0);
    assert_eq!(FeeRate::default().to_string(), "0.00000000 BTC/kvB");
}

#[test]
fn to_string() {
    for (sat_per_kvb, btc_kvb, sat_vb) in [
        (1, "0.00000001 BTC/kvB", "0.001 sat/vB"),
        (0, "0.00000000 BTC/kvB", "0.000 sat/vB"),
        (-1, "-0.00000001 BTC/kvB", "-0.001 sat/vB"),
        (-1000, "-0.00001000 BTC/kvB", "-1.000 sat/vB"),
        // Not in Core's test.
        (123_456_789, "1.23456789 BTC/kvB", "123456.789 sat/vB"),
        (
            i64::MIN,
            "-92233720368.54775808 BTC/kvB",
            "-9223372036854775.808 sat/vB",
        ),
    ] {
        let rate = rate(sat_per_kvb);
        assert_eq!(rate.to_string(), btc_kvb);
        assert_eq!(rate.to_text(FeeRateFormat::BtcKvb), btc_kvb);
        assert_eq!(rate.to_text(FeeRateFormat::SatVb), sat_vb);
    }
}
