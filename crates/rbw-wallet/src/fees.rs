//! Which fee rate the wallet pays (`core:src/wallet/fees.cpp`, `core:src/wallet/fees.h`).

use rbw_coinselect::FeeRate;

use crate::chain::ChainError;
use crate::coincontrol::{CoinControl, FeeEstimateMode};
use crate::wallet::Environment;

/// `FeeReason` (`core:src/util/fees.h:25-31`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeeReason {
    /// The node expects it to be enough.
    FeeRateEstimator,
    /// The mempool takes nothing less.
    MempoolMin,
    /// The caller said so.
    UserSpecified,
    /// `-fallbackfee`.
    Fallback,
    /// `-mintxfee`, or the node relays nothing less.
    Required,
}

impl FeeReason {
    /// `StringForFeeReason` (`core:src/common/messages.cpp:27-41`).
    pub fn text(self) -> &'static str {
        match self {
            Self::FeeRateEstimator => "Fee Rate Estimator",
            Self::MempoolMin => "Mempool Min Fee",
            Self::UserSpecified => "User Specified Fee",
            Self::Fallback => "Fallback fee",
            Self::Required => "Minimum Required Fee",
        }
    }
}

/// `MinimumFeeRateResult` (`core:src/wallet/fees.h`).
#[derive(Debug, Clone, Copy)]
pub struct MinimumFeeRate {
    /// `fee_rate`.
    pub fee_rate: FeeRate,
    /// `fee_reason`.
    pub reason: FeeReason,
    /// `returned_target`, of an estimate.
    pub returned_target: Option<i32>,
}

impl MinimumFeeRate {
    /// `GetMinimumFee` (`core:src/wallet/fees.cpp:22-25`).
    pub fn fee(&self, virtual_bytes: i32) -> i64 {
        self.fee_rate.fee(virtual_bytes)
    }
}

/// The greater rate: `std::max`.
fn greater(one: FeeRate, other: FeeRate) -> FeeRate {
    if one < other { other } else { one }
}

/// `GetRequiredFee` (`core:src/wallet/fees.cpp:16-19`).
pub fn required_fee(wallet: &Environment, virtual_bytes: i32) -> Result<i64, ChainError> {
    Ok(required_fee_rate(wallet)?.fee(virtual_bytes))
}

/// `GetRequiredFeeRate` (`core:src/wallet/fees.cpp:27-30`).
pub fn required_fee_rate(wallet: &Environment) -> Result<FeeRate, ChainError> {
    let relay = FeeRate::from_sat_per_kvb(wallet.chain.relay_min_fee()?);
    Ok(greater(
        FeeRate::from_sat_per_kvb(wallet.args.min_fee),
        relay,
    ))
}

/// `GetMinimumFeeRate` (`core:src/wallet/fees.cpp:32-88`).
pub fn minimum_fee_rate(
    wallet: &Environment,
    coin_control: &CoinControl,
) -> Result<MinimumFeeRate, ChainError> {
    let result = |fee_rate, reason, returned_target| {
        Ok(MinimumFeeRate {
            fee_rate,
            reason,
            returned_target,
        })
    };
    if let Some(fee_rate) = coin_control.fee_rate {
        if coin_control.override_fee_rate {
            return result(fee_rate, FeeReason::UserSpecified, None);
        }
        let required = required_fee_rate(wallet)?;
        if required > fee_rate {
            return result(required, FeeReason::Required, None);
        }
        return result(fee_rate, FeeReason::UserSpecified, None);
    }

    let target = coin_control
        .confirm_target
        .unwrap_or(wallet.args.confirm_target);
    // "By default estimates are economical iff we are signaling opt-in-RBF"
    let conservative = match coin_control.fee_mode {
        FeeEstimateMode::Conservative => true,
        FeeEstimateMode::Economical => false,
        FeeEstimateMode::Unset => !coin_control
            .signal_bip125_rbf
            .unwrap_or(wallet.args.signal_rbf),
    };
    let estimation = wallet.chain.fee_rate_estimate(target, conservative)?;
    let mut fee_rate = FeeRate::from_sat_per_kvb(estimation.map_or(0, |one| one.fee_rate));
    let mut reason = FeeReason::FeeRateEstimator;
    let mut returned_target = estimation.map(|one| one.returned_target);
    if fee_rate == FeeRate::from_sat_per_kvb(0) {
        fee_rate = FeeRate::from_sat_per_kvb(wallet.args.fallback_fee);
        reason = FeeReason::Fallback;
        returned_target = None;
        if !wallet.args.allow_fallback_fee() {
            return result(fee_rate, FeeReason::Fallback, None);
        }
    }

    let mempool_minimum = FeeRate::from_sat_per_kvb(wallet.chain.mempool_min_fee()?);
    if fee_rate < mempool_minimum {
        fee_rate = mempool_minimum;
        reason = FeeReason::MempoolMin;
        returned_target = None;
    }

    let required = required_fee_rate(wallet)?;
    if required > fee_rate {
        return result(required, FeeReason::Required, None);
    }
    result(fee_rate, reason, returned_target)
}

/// `GetDiscardRate` (`core:src/wallet/fees.cpp:90-100`).
pub fn discard_rate(wallet: &Environment) -> Result<FeeRate, ChainError> {
    let highest = wallet.chain.maximum_fee_estimation_target_blocks()?;
    let estimation = wallet.chain.fee_rate_estimate(highest, false)?;
    let own = FeeRate::from_sat_per_kvb(wallet.args.discard_rate);
    let estimated = FeeRate::from_sat_per_kvb(estimation.map_or(0, |one| one.fee_rate));
    let rate = if estimated == FeeRate::from_sat_per_kvb(0) || own < estimated {
        own
    } else {
        estimated
    };
    let dust = FeeRate::from_sat_per_kvb(wallet.chain.relay_dust_fee()?);
    Ok(greater(rate, dust))
}
