//! Fee rates: `CFeeRate` (`core:src/policy/feerate.h`, `core:src/policy/feerate.cpp`).

use std::cmp::Ordering;
use std::fmt;
use std::ops::{AddAssign, Mul};

use rbw_keys::amount::COIN;

use crate::feefrac::FeeFrac;

/// `CURRENCY_UNIT` (`core:src/policy/feerate.h:19`).
pub const CURRENCY_UNIT: &str = "BTC";

/// `CURRENCY_ATOM` (`core:src/policy/feerate.h:20`).
pub const CURRENCY_ATOM: &str = "sat";

/// `FeeRateFormat` (`core:src/policy/feerate.h:22-25`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeeRateFormat {
    /// BTC for 1000 virtual bytes.
    BtcKvb,
    /// Satoshis for a virtual byte.
    SatVb,
}

/// A fee for a number of virtual bytes: `CFeeRate` (`core:src/policy/feerate.h:31-89`). The default is no fee for no
/// bytes, which is also what a rate for zero bytes or fewer becomes.
///
/// Two rates are compared by what they ask for one byte (`core:src/policy/feerate.h:72-79`). The default is then equal
/// to every rate, as in Core, so this equality is not transitive and there is no `Eq` and no `Ord`.
#[derive(Clone, Copy, Debug, Default)]
pub struct FeeRate(FeeFrac);

impl FeeRate {
    /// `CFeeRate(I)` (`core:src/policy/feerate.h:41`): satoshis for 1000 virtual bytes.
    pub const fn from_sat_per_kvb(rate: i64) -> Self {
        Self(FeeFrac::new(rate, 1000))
    }

    /// `CFeeRate(const CAmount&, int32_t)` (`core:src/policy/feerate.cpp:12-19`): the rate at which `fee` was paid for
    /// `virtual_bytes`.
    pub const fn from_fee(fee: i64, virtual_bytes: i32) -> Self {
        if virtual_bytes > 0 {
            Self(FeeFrac::new(fee, virtual_bytes))
        } else {
            Self(FeeFrac::new(0, 0))
        }
    }

    /// `CFeeRate(const FeePerVSize&)` (`core:src/policy/feerate.h:57`).
    pub const fn from_fee_frac(frac: FeeFrac) -> Self {
        Self::from_fee(frac.fee, frac.size)
    }

    /// `GetFee` (`core:src/policy/feerate.cpp:21-28`): the fee for `virtual_bytes`, rounded up. A negative rate that
    /// rounds to zero gives -1.
    ///
    /// Core requires `virtual_bytes` of zero or more and a fee of 64 bits; [`FeeFrac::evaluate_fee_down`] says what there
    /// is otherwise.
    pub fn fee(&self, virtual_bytes: i32) -> i64 {
        if self.0.is_empty() {
            return 0;
        }
        let fee = self.0.evaluate_fee_up(virtual_bytes);
        if fee == 0 && virtual_bytes != 0 && self.0.fee < 0 {
            return -1;
        }
        fee
    }

    /// `GetFeePerVSize` (`core:src/policy/feerate.h:66`).
    pub const fn fee_frac(&self) -> FeeFrac {
        self.0
    }

    /// `GetFeePerK` (`core:src/policy/feerate.h:71`): the satoshis for 1000 virtual bytes, rounded towards minus
    /// infinity. Zero for the default, where Core divides by zero.
    pub fn sat_per_kvb(&self) -> i64 {
        self.0.evaluate_fee_down(1000)
    }

    /// `ToString` (`core:src/policy/feerate.cpp:30-45`).
    pub fn to_text(&self, format: FeeRateFormat) -> String {
        let rate = self.sat_per_kvb();
        let sign = if rate < 0 { "-" } else { "" };
        let (divisor, decimals, unit, size) = match format {
            FeeRateFormat::BtcKvb => (COIN.unsigned_abs(), 8, CURRENCY_UNIT, "kvB"),
            FeeRateFormat::SatVb => (1000, 3, CURRENCY_ATOM, "vB"),
        };
        let rate = rate.unsigned_abs();
        let (quotient, remainder) = (rate / divisor, rate % divisor);
        format!("{sign}{quotient}.{remainder:0decimals$} {unit}/{size}")
    }
}

impl fmt::Display for FeeRate {
    /// `ToString` with its default argument: BTC/kvB.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_text(FeeRateFormat::BtcKvb))
    }
}

impl PartialEq for FeeRate {
    fn eq(&self, other: &Self) -> bool {
        self.0.cmp_by_ratio(&other.0) == Ordering::Equal
    }
}

impl PartialOrd for FeeRate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.0.cmp_by_ratio(&other.0))
    }
}

impl AddAssign for FeeRate {
    /// `operator+=` (`core:src/policy/feerate.h:80-83`): the sum of both rates for 1000 virtual bytes, each rounded down.
    fn add_assign(&mut self, other: Self) {
        *self = Self::from_sat_per_kvb(self.sat_per_kvb().saturating_add(other.sat_per_kvb()));
    }
}

impl Mul<i32> for FeeRate {
    type Output = Self;

    /// `operator*` (`core:src/policy/feerate.h:85`).
    fn mul(self, factor: i32) -> Self {
        Self::from_fee(self.0.fee.saturating_mul(i64::from(factor)), self.0.size)
    }
}

impl Mul<FeeRate> for i32 {
    type Output = FeeRate;

    /// `operator*` (`core:src/policy/feerate.h:86`).
    fn mul(self, rate: FeeRate) -> FeeRate {
        rate * self
    }
}
