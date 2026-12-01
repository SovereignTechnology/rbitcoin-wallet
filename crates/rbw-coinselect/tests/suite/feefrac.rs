//! `feefrac_operators` of `core:src/test/feefrac_tests.cpp`, the part about evaluation and `ByRatio`. Sums, differences and
//! `ByRatioNegSize` are not used by coin selection and are not here.

use std::cmp::Ordering;

use rbw_coinselect::FeeFrac;

use crate::rng::Rng;

const fn frac(fee: i64, size: i32) -> FeeFrac {
    FeeFrac::new(fee, size)
}

#[test]
fn evaluate() {
    const MAX: i32 = i32::MAX;
    // The size, the fee rounded down and up.
    let check = |frac: FeeFrac, fees: &[(i32, i64, i64)]| {
        for (at_size, down, up) in fees {
            assert_eq!(
                frac.evaluate_fee_down(*at_size),
                *down,
                "{frac:?} {at_size}"
            );
            assert_eq!(frac.evaluate_fee_up(*at_size), *up, "{frac:?} {at_size}");
        }
    };
    check(
        frac(0, 1),
        &[(0, 0, 0), (1, 0, 0), (1_000_000, 0, 0), (MAX, 0, 0)],
    );
    check(
        frac(1000, 100),
        &[
            (0, 0, 0),
            (1, 10, 10),
            (100_000_000, 1_000_000_000, 1_000_000_000),
            (MAX, i64::from(MAX) * 10, i64::from(MAX) * 10),
        ],
    );
    check(
        frac(-1001, 100),
        &[
            (0, 0, 0),
            (1, -11, -10),
            (2, -21, -20),
            (3, -31, -30),
            (100, -1001, -1001),
            (101, -1012, -1011),
            (100_000_000, -1_001_000_000, -1_001_000_000),
            (100_000_001, -1_001_000_011, -1_001_000_010),
            (MAX, -21_496_311_307, -21_496_311_306),
        ],
    );
    check(
        frac(4_611_686_000_000, 4_000_000),
        &[
            (0, 0, 0),
            (1, 1_152_921, 1_152_922),
            (2, 2_305_843, 2_305_843),
            (1_548_031_267, 1_784_758_530_396_540, 1_784_758_530_396_541),
        ],
    );
    // Around the limit of Core's faster way.
    check(
        frac(0x1_ffff_ffff, 123_456_789),
        &[(98_765_432, 6_871_947_728, 6_871_947_729)],
    );
    check(
        frac(0x2_0000_0000, 123_456_789),
        &[(98_765_432, 6_871_947_729, 6_871_947_730)],
    );
    check(
        frac(0x2_0000_0001, 123_456_789),
        &[(98_765_432, 6_871_947_730, 6_871_947_731)],
    );
    check(
        frac(2_100_000_000_000_000, MAX),
        &[
            (0, 0, 0),
            (1, 977_888, 977_889),
            (2, 1_955_777, 1_955_778),
            (3, 2_933_666, 2_933_667),
            (1_256_796_054, 1_229_006_664_189_047, 1_229_006_664_189_048),
            (MAX, 2_100_000_000_000_000, 2_100_000_000_000_000),
        ],
    );
    // An overflow Core had.
    assert_eq!(
        frac(0x7fff_fffd_ffff_fffb, 0x7fff_fffd).evaluate_fee_down(MAX),
        i64::MAX
    );
}

#[test]
fn by_ratio() {
    let (p1, p2, p3) = (frac(1000, 100), frac(500, 300), frac(2000, 200));
    let empty = FeeFrac::default();
    assert_eq!(empty, frac(0, 0));
    assert!(empty.is_empty());
    assert!(!frac(0, 1).is_empty());
    assert_eq!(p1, p1);
    assert_ne!(p1, p3);
    assert_ne!(p2, p3);
    assert_eq!(p1.cmp_by_ratio(&p3), Ordering::Equal);
    assert_eq!(p1.cmp_by_ratio(&p2), Ordering::Greater);
    assert_eq!(p2.cmp_by_ratio(&p1), Ordering::Less);
    assert_eq!(p1.cmp_by_ratio(&empty), Ordering::Equal);
    assert_eq!(empty.cmp_by_ratio(&empty), Ordering::Equal);
    assert_eq!(
        frac(4_611_686_000_000, 4_000_000).cmp_by_ratio(&frac(184_467_440_000_000, 100_000)),
        Ordering::Less
    );
    // Products of more than 64 bits.
    assert_eq!(
        frac(i64::MAX, i32::MAX).cmp_by_ratio(&frac(i64::MAX - 1, i32::MAX)),
        Ordering::Greater
    );
    assert_eq!(
        frac(i64::MIN, i32::MAX).cmp_by_ratio(&frac(i64::MAX, 1)),
        Ordering::Less
    );
}

/// Both roundings are the ones that were asked for.
#[test]
fn roundings() {
    let mut rng = Rng::new(1);
    for _ in 0..20_000 {
        let fee = (rng.next() as i64) >> rng.below(63);
        let size = ((rng.next() as u32 >> 1) >> rng.below(31)).max(1) as i32;
        let at_size = ((rng.next() as u32 >> 1) >> rng.below(31)) as i32;
        let frac = frac(fee, size);
        let product = i128::from(fee) * i128::from(at_size);
        let exact = |fee: i64| i128::from(fee) * i128::from(size);
        if product.abs() >= i128::from(i64::MAX) {
            continue;
        }
        let (down, up) = (
            frac.evaluate_fee_down(at_size),
            frac.evaluate_fee_up(at_size),
        );
        assert!(exact(down) <= product && product < exact(down + 1));
        assert!(exact(up) >= product && product > exact(up - 1));
    }
}

/// What Core does not allow.
#[test]
fn out_of_range() {
    for size in [0, -1, i32::MIN] {
        assert_eq!(frac(5, size).evaluate_fee_down(7), 0);
        assert_eq!(frac(5, size).evaluate_fee_up(7), 0);
    }
    assert_eq!(frac(3, 2).evaluate_fee_down(-3), -5);
    assert_eq!(frac(3, 2).evaluate_fee_up(-3), -4);
    assert_eq!(frac(i64::MAX, 1).evaluate_fee_down(2), i64::MAX);
    assert_eq!(frac(i64::MAX, 1).evaluate_fee_up(i32::MAX), i64::MAX);
    assert_eq!(frac(i64::MIN, 1).evaluate_fee_down(2), i64::MIN);
    assert_eq!(frac(i64::MIN, 1).evaluate_fee_up(i32::MAX), i64::MIN);
    assert_eq!(frac(i64::MIN, 1).evaluate_fee_up(-1), i64::MAX);
}
