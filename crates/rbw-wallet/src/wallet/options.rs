//! The options a wallet is loaded with: `LoadWalletArgs` (`core:src/wallet/wallet.cpp:3007-3131`).

use rbw_coinselect::FeeRate;
use rbw_coreutil::{locale_independent_atoi, trim_string};
use rbw_descriptor::OutputType;
use rbw_ipc::WalletOption;
use rbw_keys::amount::{COIN, money_range};
use rbw_spkm::DEFAULT_KEYPOOL_SIZE;
use rbw_walletdb::log::Log;

use crate::chain::{Chain, ChainError};
use crate::fees::clamp_node_minimum;

/// `HIGH_TX_FEE_PER_KB` (`core:src/wallet/wallet.h:139`).
const HIGH_TX_FEE_PER_KB: i64 = COIN / 100;
/// `HIGH_MAX_TX_FEE` (`core:src/wallet/wallet.h:141`).
const HIGH_MAX_TX_FEE: i64 = 100 * HIGH_TX_FEE_PER_KB;
/// `HIGH_APS_FEE` (`core:src/wallet/wallet.h:122`).
const HIGH_APS_FEE: i64 = COIN / 10000;

/// The options the process was given.
#[derive(Clone, Copy)]
pub struct Options<'a>(pub &'a [WalletOption]);

impl std::fmt::Debug for Options<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Options(<redacted>)")
    }
}

impl Options<'_> {
    /// `GetArg`.
    pub fn get(&self, name: &str) -> Option<String> {
        self.0
            .iter()
            .rev()
            .find(|option| option.name == name)
            .map(|option| String::from_utf8_lossy(&option.value).into_owned())
    }

    /// `GetBoolArg` (`core:src/common/args.cpp:55-60`, `:571-587`).
    pub fn get_bool(&self, name: &str) -> Option<bool> {
        self.get(name)
            .map(|value| value.is_empty() || locale_independent_atoi::<i32>(&value) != 0)
    }

    /// `GetIntArg`.
    pub fn get_int(&self, name: &str) -> Option<i64> {
        self.get(name)
            .map(|value| locale_independent_atoi::<i64>(&value))
    }
}

/// What the options say of one wallet. Fee rates are in satoshis per 1000 virtual bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletArgs {
    /// `m_default_address_type`.
    pub address_type: OutputType,
    /// `m_default_change_type`.
    pub change_type: Option<OutputType>,
    /// `m_min_fee`.
    pub min_fee: i64,
    /// `m_max_aps_fee`.
    pub max_aps_fee: i64,
    /// `m_fallback_fee`.
    pub fallback_fee: i64,
    /// `m_discard_rate`.
    pub discard_rate: i64,
    /// `m_default_max_tx_fee`.
    pub max_tx_fee: i64,
    /// The ceiling for feerates the node reports (`estimatesmartfee`, `mempoolminfee`, the relay
    /// minimum and with it the floor of `-maxtxfee`, the incremental relay fee, the dust rate), in
    /// the same unit as `min_fee` (satoshis per 1000 virtual bytes).
    /// Not a Core option: `-rbwmaxfeerate`. The node is trusted for chain validity, not for
    /// what the user should pay.
    pub max_fee_rate: i64,
    /// The user's own `-minrelaytxfee`, 0 without one. The ceiling is for the node's word, and up to this rate the
    /// relay minimum is the user's.
    pub relay_min_fee: i64,
    /// `m_consolidate_feerate`.
    pub consolidate_feerate: i64,
    /// `m_confirm_target`.
    pub confirm_target: u32,
    /// `m_spend_zero_conf_change`.
    pub spend_zero_conf_change: bool,
    /// `m_signal_rbf`.
    pub signal_rbf: bool,
    /// `m_keypool_size`.
    pub keypool_size: i64,
    /// `m_notify_tx_changed_script` is set. Its text stays with the launcher.
    pub notify_tx_changed: bool,
    /// What `SetBroadcastTransactions` was given.
    pub broadcast: bool,
    /// `-walletcrosschain`, which `AttachChain` reads (`core:src/wallet/wallet.cpp:3240`).
    pub cross_chain: bool,
    /// `-avoidpartialspends`, which `CCoinControl()` reads (`core:src/wallet/coincontrol.cpp:10-13`).
    pub avoid_partial_spends: bool,
    /// `-walletrejectlongchains`, which coin selection reads (`core:src/wallet/spend.cpp:881`, `:1424`).
    pub reject_long_chains: bool,
}

/// The default ceiling for node-reported feerates: 1000 sat/vB.
const DEFAULT_MAX_FEE_RATE: i64 = 1_000_000;

impl Default for WalletArgs {
    /// Core's defaults (`core:src/wallet/wallet.h:104-141`), plus `-maxfeerate`.
    fn default() -> Self {
        Self {
            address_type: OutputType::Bech32,
            change_type: None,
            min_fee: 1000,
            max_aps_fee: 0,
            fallback_fee: 0,
            discard_rate: 10_000,
            max_tx_fee: COIN / 10,
            max_fee_rate: DEFAULT_MAX_FEE_RATE,
            relay_min_fee: 0,
            consolidate_feerate: 10_000,
            confirm_target: 6,
            spend_zero_conf_change: true,
            signal_rbf: true,
            keypool_size: i64::from(DEFAULT_KEYPOOL_SIZE),
            notify_tx_changed: false,
            broadcast: true,
            cross_chain: false,
            avoid_partial_spends: false,
            reject_long_chains: true,
        }
    }
}

impl WalletArgs {
    /// `m_allow_fallback_fee`.
    pub fn allow_fallback_fee(&self) -> bool {
        self.fallback_fee != 0
    }

    /// `LoadWalletArgs` (`core:src/wallet/wallet.cpp:3007-3131`). The inner error is Core's text. A node rate that is
    /// capped is logged in `log` (`spec/03b` WT-507).
    pub fn load(
        options: &Options<'_>,
        chain: &dyn Chain,
        log: &Log,
        warnings: &mut Vec<String>,
    ) -> Result<Result<Self, String>, ChainError> {
        let mut args = Self::default();

        let output_type = |name: &str| options.get(name).filter(|text| !text.is_empty());
        if let Some(text) = output_type("-addresstype") {
            let Some(parsed) = OutputType::from_name(&text) else {
                return Ok(Err(format!("Unknown address type '{text}'")));
            };
            args.address_type = parsed;
        }
        if let Some(text) = output_type("-changetype") {
            let Some(parsed) = OutputType::from_name(&text) else {
                return Ok(Err(format!("Unknown change type '{text}'")));
            };
            args.change_type = Some(parsed);
        }

        if let Some(text) = options.get("-mintxfee") {
            let Some(fee) = parse_money(&text) else {
                return Ok(Err(amount_error("mintxfee", &text)));
            };
            if fee > HIGH_TX_FEE_PER_KB {
                warnings.push(format!(
                    "{} This is the minimum transaction fee you pay on every transaction.",
                    amount_high("-mintxfee")
                ));
            }
            args.min_fee = fee;
        }

        if let Some(text) = options.get("-maxapsfee") {
            if text == "-1" {
                args.max_aps_fee = -1;
            } else if let Some(fee) = parse_money(&text) {
                if fee > HIGH_APS_FEE {
                    warnings.push(format!(
                        "{} This is the maximum transaction fee you pay (in addition to the normal fee) to prioritize partial spend avoidance over regular coin selection.",
                        amount_high("-maxapsfee")
                    ));
                }
                args.max_aps_fee = fee;
            } else {
                return Ok(Err(amount_error("maxapsfee", &text)));
            }
        }

        if let Some(text) = options.get("-fallbackfee") {
            let Some(fee) = parse_money(&text) else {
                return Ok(Err(amount_error("fallbackfee", &text)));
            };
            if fee > HIGH_TX_FEE_PER_KB {
                warnings.push(format!(
                    "{} This is the transaction fee you may pay when fee estimates are not available.",
                    amount_high("-fallbackfee")
                ));
            }
            args.fallback_fee = fee;
        }

        if let Some(text) = options.get("-discardfee") {
            let Some(fee) = parse_money(&text) else {
                return Ok(Err(amount_error("discardfee", &text)));
            };
            if fee > HIGH_TX_FEE_PER_KB {
                warnings.push(format!(
                    "{} This is the transaction fee you may discard if change is smaller than dust at this level",
                    amount_high("-discardfee")
                ));
            }
            args.discard_rate = fee;
        }

        if let Some(text) = options.get("-rbwmaxfeerate") {
            let Some(fee) = parse_money(&text) else {
                return Ok(Err(amount_error("rbwmaxfeerate", &text)));
            };
            if fee < 0 {
                return Ok(Err(amount_error("rbwmaxfeerate", &text)));
            }
            if fee > HIGH_TX_FEE_PER_KB {
                warnings.push(format!(
                    "{} The wallet will never pay more than this fee rate, but it is well above what is normally needed.",
                    amount_high("-rbwmaxfeerate")
                ));
            }
            args.max_fee_rate = fee;
        }

        if let Some(text) = options.get("-minrelaytxfee") {
            let Some(fee) = parse_money(&text) else {
                return Ok(Err(amount_error("minrelaytxfee", &text)));
            };
            args.relay_min_fee = fee;
        }

        if let Some(text) = options.get("-maxtxfee") {
            let Some(fee) = parse_money(&text) else {
                return Ok(Err(amount_error("maxtxfee", &text)));
            };
            if fee > HIGH_MAX_TX_FEE {
                warnings.push(
                    "-maxtxfee is set very high! Fees this large could be paid on a single transaction."
                        .to_owned(),
                );
            }
            // The floor is the node's relay minimum, capped as every rate the node reports is (`spec/03b` WT-507):
            // a node that reports more cannot refuse a -maxtxfee the ceiling allows. -rbwmaxfeerate and
            // -minrelaytxfee are read above.
            let relay_min_fee = clamp_node_minimum(
                log,
                &args,
                FeeRate::from_sat_per_kvb(chain.relay_min_fee()?),
                "minrelaytxfee",
            )
            .sat_per_kvb();
            if fee < relay_min_fee {
                return Ok(Err(format!(
                    "Invalid amount for -maxtxfee=<amount>: '{text}' (must be at least the minrelay fee of {} to prevent stuck transactions)",
                    fee_rate_string(relay_min_fee)
                )));
            }
            args.max_tx_fee = fee;
        }

        if let Some(text) = options.get("-consolidatefeerate") {
            let Some(fee) = parse_money(&text) else {
                return Ok(Err(amount_error("consolidatefeerate", &text)));
            };
            args.consolidate_feerate = fee;
        }

        if chain.relay_min_fee()? > HIGH_TX_FEE_PER_KB {
            warnings.push(format!(
                "{} The wallet will avoid paying less than the minimum relay fee.",
                amount_high("-minrelaytxfee")
            ));
        }

        if let Some(target) = options.get_int("-txconfirmtarget") {
            // The conversion of a C++ integer to `unsigned int`.
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            {
                args.confirm_target = target as u32;
            }
        }
        if let Some(value) = options.get_bool("-spendzeroconfchange") {
            args.spend_zero_conf_change = value;
        }
        if let Some(value) = options.get_bool("-walletrbf") {
            warnings.push(
                "-walletrbf is deprecated and will be fully removed in the next release."
                    .to_owned(),
            );
            args.signal_rbf = value;
        }
        if let Some(size) = options.get_int("-keypool") {
            args.keypool_size = size.max(1);
        }
        args.notify_tx_changed = options
            .get("-walletnotify")
            .is_some_and(|command| !command.is_empty());
        if let Some(value) = options.get_bool("-walletbroadcast") {
            args.broadcast = value;
        }
        if let Some(value) = options.get_bool("-walletcrosschain") {
            args.cross_chain = value;
        }
        if let Some(value) = options.get_bool("-avoidpartialspends") {
            args.avoid_partial_spends = value;
        }
        if let Some(value) = options.get_bool("-walletrejectlongchains") {
            args.reject_long_chains = value;
        }
        Ok(Ok(args))
    }
}

/// `AmountHighWarn` (`core:src/common/messages.cpp:153-156`).
fn amount_high(option: &str) -> String {
    format!("{option} is set very high!")
}

/// `AmountErrMsg` (`core:src/common/messages.cpp:158-161`). Core's other texts for amounts come out the same.
fn amount_error(option: &str, value: &str) -> String {
    format!("Invalid amount for -{option}=<amount>: '{value}'")
}

/// `CFeeRate::ToString` of satoshis per 1000 virtual bytes (`core:src/policy/feerate.cpp:30-45`).
pub fn fee_rate_string(fee_rate: i64) -> String {
    let sign = if fee_rate < 0 { "-" } else { "" };
    let absolute = fee_rate.unsigned_abs();
    let coin = COIN.unsigned_abs();
    format!(
        "{sign}{}.{:08} BTC/kvB",
        absolute.checked_div(coin).unwrap_or_default(),
        absolute.checked_rem(coin).unwrap_or_default()
    )
}

/// `FormatMoney` (`core:src/util/moneystr.cpp:19-42`).
pub fn format_money(amount: i64) -> String {
    let absolute = amount.unsigned_abs();
    let coin = COIN.unsigned_abs();
    let whole = absolute.checked_div(coin).unwrap_or_default();
    let fraction = format!("{:08}", absolute.checked_rem(coin).unwrap_or_default());
    // At least two decimals stay.
    let mut fraction = fraction.as_str();
    while fraction.len() > 2 && fraction.ends_with('0') {
        fraction = fraction.strip_suffix('0').unwrap_or(fraction);
    }
    let sign = if amount < 0 { "-" } else { "" };
    format!("{sign}{whole}.{fraction}")
}

/// `ParseMoney` (`core:src/util/moneystr.cpp:45-92`).
pub fn parse_money(text: &str) -> Option<i64> {
    if text.contains('\0') {
        return None;
    }
    let text = trim_string(text);
    if text.is_empty() {
        return None;
    }
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    if !digits(whole) || !digits(fraction) || whole.len() > 10 || fraction.len() > 8 {
        return None;
    }
    let units: i64 = format!("{fraction:0<8}").parse().ok()?;
    let whole: i64 = if whole.is_empty() {
        0
    } else {
        whole.parse().ok()?
    };
    let value = whole.checked_mul(COIN)?.checked_add(units)?;
    money_range(value).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbw_keys::amount::MAX_MONEY;

    #[test]
    fn money() {
        for (text, amount) in [
            ("0.0", Some(0)),
            (".", Some(0)),
            ("1.", Some(COIN)),
            (" 1.25 ", Some(125_000_000)),
            (".5", Some(50_000_000)),
            ("0.00000001", Some(1)),
            ("0.000000001", None),
            ("21000000", Some(MAX_MONEY)),
            ("21000000.00000001", None),
            ("12345678901", None),
            ("-1", None),
            ("1 2", None),
            ("1.2.3", None),
            ("", None),
            ("  ", None),
            ("1\0", None),
        ] {
            assert_eq!(parse_money(text), amount, "{text}");
        }
        for (amount, text) in [
            (0, "0.00"),
            (1, "0.00000001"),
            (COIN, "1.00"),
            (-COIN / 4, "-0.25"),
            (123_456_000, "1.23456"),
        ] {
            assert_eq!(format_money(amount), text);
        }
        assert_eq!(fee_rate_string(1000), "0.00001000 BTC/kvB");
    }
}
