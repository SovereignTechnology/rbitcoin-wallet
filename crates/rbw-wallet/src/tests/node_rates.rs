//! The feerates the node reports are capped at `-rbwmaxfeerate`, and the ones the user sets are not (`spec/03b` WT-507).
//! One test for each source; the bump's sources are in `bump_rpc.rs` (WT-610).

use std::sync::Arc;
use std::sync::atomic::Ordering;

use rbw_coinselect::FeeRate;
use rbw_ipc::WalletOption;
use rbw_keys::params;

use super::{Fixture, Lines, NOW, call};
use crate::chain::{Chain, Host};
use crate::coincontrol::CoinControl;
use crate::fees::{FeeReason, discard_rate, minimum_fee_rate, required_fee_rate};
use crate::played::{PlayedChain, PlayedHost};
use crate::wallet::{Environment, WalletArgs};

/// The default ceiling: 0.01 BTC/kvB, 1000 sat/vB.
const CEILING: i64 = 1_000_000;
/// What a broken or hostile node says: 2 BTC/kvB.
const INFLATED: i64 = 200_000_000;
/// A rate under the ceiling: 20 sat/vB.
const UNDER: i64 = 20_000;

/// A wallet's environment on a node that is played, whose log is `lines`.
fn environment(chain: &Arc<PlayedChain>, lines: &Lines, args: WalletArgs) -> Environment {
    let chain: Arc<dyn Chain> = chain.clone();
    let host: Arc<dyn Host> = PlayedHost::new(NOW);
    Environment {
        name: b"w".to_vec(),
        chain,
        host,
        log: lines.log(),
        params: &params::REGTEST,
        args,
        copies_dir: None,
    }
}

/// The rate and the reason of `GetMinimumFeeRate`.
fn minimum(env: &Environment, control: &CoinControl) -> (i64, FeeReason) {
    let minimum = minimum_fee_rate(env, control).unwrap();
    (minimum.fee_rate.sat_per_kvb(), minimum.reason)
}

fn rate(sat_per_kvb: i64) -> FeeRate {
    FeeRate::from_sat_per_kvb(sat_per_kvb)
}

/// The warning names the option, what the node said and the ceiling.
#[track_caller]
fn warned(lines: &Lines, what: &str) -> usize {
    lines.count(&format!(
        "The node reported a {what} of {INFLATED} sat/kvB, above the -rbwmaxfeerate ceiling of {CEILING}; using the ceiling"
    ))
}

#[test]
fn the_default_ceiling() {
    assert_eq!(WalletArgs::default().max_fee_rate, CEILING);
}

/// `estimatesmartfee`, for the rate to pay and for the discard rate.
#[test]
fn an_estimate_is_capped() {
    let chain = PlayedChain::new(0);
    let lines = Lines::default();
    chain.policy(|policy| policy.estimate = Some(|_, _| Some(INFLATED)));
    let env = environment(&chain, &lines, WalletArgs::default());
    let control = CoinControl::new(&env.args);
    assert_eq!(
        minimum(&env, &control),
        (CEILING, FeeReason::FeeRateEstimator)
    );
    assert_eq!(warned(&lines, "estimatesmartfee"), 1);

    // The discard rate is the smaller one of the estimate and -discardfee: a -discardfee above the ceiling meets the
    // capped estimate, not the node's.
    lines.clear();
    let args = WalletArgs {
        discard_rate: 2 * CEILING,
        ..WalletArgs::default()
    };
    let env = environment(&chain, &lines, args);
    assert_eq!(discard_rate(&env).unwrap().sat_per_kvb(), CEILING);
    assert_eq!(warned(&lines, "estimatesmartfee"), 1);

    // Under the ceiling the estimate is the node's, and nothing is logged.
    lines.clear();
    chain.policy(|policy| policy.estimate = Some(|_, _| Some(UNDER)));
    let env = environment(&chain, &lines, WalletArgs::default());
    assert_eq!(
        minimum(&env, &control),
        (UNDER, FeeReason::FeeRateEstimator)
    );
    assert_eq!(lines.count("-rbwmaxfeerate"), 0);
}

/// `getmempoolinfo`'s `mempoolminfee`. The cap never raises it.
#[test]
fn the_mempool_minimum_is_capped() {
    let chain = PlayedChain::new(0);
    let lines = Lines::default();
    chain.policy(|policy| {
        policy.estimate = Some(|_, _| Some(UNDER));
        policy.mempool_min_fee = INFLATED;
    });
    let env = environment(&chain, &lines, WalletArgs::default());
    let control = CoinControl::new(&env.args);
    assert_eq!(minimum(&env, &control), (CEILING, FeeReason::MempoolMin));
    assert_eq!(warned(&lines, "mempoolminfee"), 1);

    lines.clear();
    chain.policy(|policy| policy.mempool_min_fee = CEILING / 2);
    assert_eq!(
        minimum(&env, &control),
        (CEILING / 2, FeeReason::MempoolMin)
    );
    assert_eq!(lines.count("-rbwmaxfeerate"), 0);
}

/// The node's relay minimum, of which the required rate is made (`GetRequiredFeeRate`).
#[test]
fn the_relay_minimum_is_capped() {
    let chain = PlayedChain::new(0);
    let lines = Lines::default();
    chain.relay_min_fee.store(INFLATED, Ordering::Relaxed);
    chain.policy(|policy| policy.estimate = Some(|_, _| Some(UNDER)));
    let env = environment(&chain, &lines, WalletArgs::default());
    assert_eq!(required_fee_rate(&env).unwrap().sat_per_kvb(), CEILING);
    assert_eq!(warned(&lines, "minrelaytxfee"), 1);
    let control = CoinControl::new(&env.args);
    assert_eq!(minimum(&env, &control), (CEILING, FeeReason::Required));

    // Under the ceiling it is the node's.
    lines.clear();
    chain.relay_min_fee.store(CEILING / 2, Ordering::Relaxed);
    assert_eq!(required_fee_rate(&env).unwrap().sat_per_kvb(), CEILING / 2);
    assert_eq!(lines.count("-rbwmaxfeerate"), 0);
}

/// With `-minrelaytxfee` the least the node takes is the user's own rate, also above the ceiling. The node cannot say
/// more than that, and its estimates stay under the ceiling.
#[test]
fn the_users_own_relay_minimum_is_not_capped() {
    const OWN: i64 = 3 * CEILING;
    let chain = PlayedChain::new(0);
    let lines = Lines::default();
    let own = |relay_min_fee| WalletArgs {
        relay_min_fee,
        ..WalletArgs::default()
    };
    let says = |relay: i64, mempool: i64| {
        chain.relay_min_fee.store(relay, Ordering::Relaxed);
        chain.policy(|policy| policy.mempool_min_fee = mempool);
    };
    chain.policy(|policy| policy.estimate = Some(|_, _| Some(UNDER)));
    let env = environment(&chain, &lines, own(OWN));
    let control = CoinControl::new(&env.args);

    says(OWN, 0);
    assert_eq!(required_fee_rate(&env).unwrap().sat_per_kvb(), OWN);
    assert_eq!(minimum(&env, &control), (OWN, FeeReason::Required));
    says(OWN, OWN);
    assert_eq!(minimum(&env, &control), (OWN, FeeReason::MempoolMin));
    assert_eq!(lines.count("The node reported"), 0);

    // What the node says beyond it is the node's word.
    for (relay, mempool, what, reason) in [
        (INFLATED, 0, "minrelaytxfee", FeeReason::Required),
        (OWN, INFLATED, "mempoolminfee", FeeReason::MempoolMin),
    ] {
        lines.clear();
        says(relay, mempool);
        assert_eq!(minimum(&env, &control), (OWN, reason));
        assert_eq!(
            lines.count(&format!(
                "The node reported a {what} of {INFLATED} sat/kvB, above the -minrelaytxfee of {OWN} that it was given; using that"
            )),
            1
        );
    }

    // It raises the ceiling for nothing else.
    lines.clear();
    says(0, 0);
    chain.policy(|policy| policy.estimate = Some(|_, _| Some(INFLATED)));
    assert_eq!(
        minimum(&env, &control),
        (CEILING, FeeReason::FeeRateEstimator)
    );
    assert_eq!(warned(&lines, "estimatesmartfee"), 1);

    // One under the ceiling does not lower it.
    lines.clear();
    says(INFLATED, 0);
    let env = environment(&chain, &lines, own(UNDER));
    assert_eq!(required_fee_rate(&env).unwrap().sat_per_kvb(), CEILING);
    assert_eq!(warned(&lines, "minrelaytxfee"), 1);
}

/// The dust rate, which the discard rate is at least.
#[test]
fn the_dust_rate_is_capped() {
    let chain = PlayedChain::new(0);
    let lines = Lines::default();
    chain.policy(|policy| policy.dust_fee = INFLATED);
    let env = environment(&chain, &lines, WalletArgs::default());
    assert_eq!(discard_rate(&env).unwrap().sat_per_kvb(), CEILING);
    assert_eq!(warned(&lines, "dustrelayfee"), 1);
}

/// A rate the user set is the user's: `-mintxfee`, `-fallbackfee` and a `fee_rate` are bounded by `-maxtxfee` only.
#[test]
fn rates_the_user_set_are_not_capped() {
    let chain = PlayedChain::new(0);
    let lines = Lines::default();
    let above = 2 * CEILING;

    let env = environment(
        &chain,
        &lines,
        WalletArgs {
            min_fee: above,
            ..WalletArgs::default()
        },
    );
    assert_eq!(required_fee_rate(&env).unwrap().sat_per_kvb(), above);

    let env = environment(
        &chain,
        &lines,
        WalletArgs {
            fallback_fee: above,
            ..WalletArgs::default()
        },
    );
    let control = CoinControl::new(&env.args);
    assert_eq!(minimum(&env, &control), (above, FeeReason::Fallback));

    // Even while the node's estimate is capped.
    chain.policy(|policy| policy.estimate = Some(|_, _| Some(INFLATED)));
    let env = environment(&chain, &lines, WalletArgs::default());
    for override_fee_rate in [false, true] {
        let mut control = CoinControl::new(&env.args);
        control.fee_rate = Some(rate(above));
        control.override_fee_rate = override_fee_rate;
        assert_eq!(minimum(&env, &control), (above, FeeReason::UserSpecified));
    }
    assert_eq!(lines.count("-rbwmaxfeerate"), 0);
}

/// The floor `-maxtxfee` is held against at load (`core:src/wallet/wallet.cpp:3096`) is the relay minimum for 1000
/// virtual bytes, capped like the relay minimum itself.
#[test]
fn the_floor_of_maxtxfee_is_capped() {
    let fixture = Fixture::new();
    fixture
        .chain
        .relay_min_fee
        .store(INFLATED, Ordering::Relaxed);
    let create = |name: &str, options: &[(&str, &str)]| {
        let mut config = fixture.config_of(name);
        for (name, value) in options {
            config.options.push(WalletOption {
                name: (*name).to_owned(),
                value: value.as_bytes().to_vec(),
            });
        }
        let process = fixture.process_with(config);
        call(&process, "createwallet", &format!("[{name:?}]")).map_err(|error| error.to_string())
    };
    // 0.05 BTC is far under what the node says, and over the ceiling's 0.01 BTC.
    create("w", &[("-maxtxfee", "0.05")]).unwrap();
    assert_eq!(warned(&fixture.lines, "minrelaytxfee"), 1);

    // Under the capped floor it is refused, with the floor that was held against it.
    let error = create("v", &[("-maxtxfee", "0.005")]).unwrap_err();
    assert!(
        error.contains(
            "Invalid amount for -maxtxfee=<amount>: '0.005' (must be at least the minrelay fee of 0.01000000 BTC/kvB to prevent stuck transactions)"
        ),
        "{error}"
    );

    // With the user's own -minrelaytxfee the floor is that.
    let own = ("-minrelaytxfee", "0.03");
    let error = create("u", &[own, ("-maxtxfee", "0.02")]).unwrap_err();
    assert!(
        error.contains("(must be at least the minrelay fee of 0.03000000 BTC/kvB to prevent stuck transactions)"),
        "{error}"
    );
    create("t", &[own, ("-maxtxfee", "0.05")]).unwrap();

    // The launcher has read the amount before; one that is none is refused here too.
    let error = create("s", &[("-minrelaytxfee", "much")]).unwrap_err();
    assert!(
        error.contains("Invalid amount for -minrelaytxfee=<amount>: 'much'"),
        "{error}"
    );
}
