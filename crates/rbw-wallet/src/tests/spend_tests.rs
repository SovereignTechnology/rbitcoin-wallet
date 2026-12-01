//! `core:src/wallet/test/spend_tests.cpp`, `group_outputs_tests.cpp`, what `coinselector_tests.cpp` needs a wallet for, and what
//! `wallet_tests.cpp` has of spending.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rbw_coinselect::{
    CoinEligibilityFilter, CoinSelectionParams, FastRandomContext, FeeRate, Output, OutputType,
    SelectionAlgorithm, SelectionResult, Utxo,
};
use rbw_descriptor::{FlatSigningProvider, OutputType as AddressType};
use rbw_keys::{Destination, OutPoint, PubKey, Script, Transaction, TxOut, script_for_destination};
use rbw_walletdb::flags::WalletFlags;
use rbw_walletdb::wallet_tx::{BlockHash, TxState};

use super::core_tests::{chain_100, scan};
use super::{COIN, add_key, key, mock_wallet, raw_pub_key, set_flag, synced_wallet};
use crate::coincontrol::CoinControl;
use crate::played::{PlayedChain, PlayedHost};
use crate::policy::MAX_STANDARD_TX_WEIGHT;
use crate::spend::{
    CoinFilterParams, CoinsResult, CreatedTransaction, Recipient, SelectionFilter, SpendError,
    available_coins, create_transaction, fetch_selected_inputs, group_outputs, list_coins,
    maximum_signed_input_size, maximum_signed_input_size_with, select_coins,
};
use crate::wallet::{CommitDetails, State, Storage, Wallet};

const CENT: i64 = COIN / 100;

/// `NewWallet`: a wallet with descriptors of its own.
fn new_wallet() -> Arc<Wallet> {
    own_descriptors(mock_wallet(&PlayedChain::new(1), &PlayedHost::new(1)))
}

fn own_descriptors(wallet: Arc<Wallet>) -> Arc<Wallet> {
    set_flag(&wallet, WalletFlags::DESCRIPTORS);
    wallet
        .lock_and(|st, state| state.setup_wallet_generation(st))
        .unwrap();
    wallet
}

/// `CreateSyncedWallet` (`core:src/wallet/test/util.cpp:20-47`).
fn wallet_of(chain: &Arc<PlayedChain>, host: &Arc<PlayedHost>) -> Arc<Wallet> {
    let wallet = own_descriptors(synced_wallet(chain, host));
    add_key(&wallet, &key(1));
    scan(&wallet, chain.hash_at(0), 0, false);
    wallet
}

fn new_destination(st: &Storage, state: &mut State, kind: AddressType) -> Destination {
    state.new_destination(st, kind, b"").unwrap().unwrap()
}

fn rate(sat_per_kvb: i64) -> FeeRate {
    FeeRate::from_sat_per_kvb(sat_per_kvb)
}

/// A coin of a transaction of its own.
struct NewCoin {
    value: i64,
    rate: i64,
    depth: i32,
    from_me: bool,
    size: Option<i32>,
    script: Script,
}

/// Core's defaults in `add_coin`: a day old, from others, not spendable.
fn coin(value: i64) -> NewCoin {
    NewCoin {
        value,
        rate: 0,
        depth: 6 * 24,
        from_me: false,
        size: None,
        script: Script::new(),
    }
}

/// `add_coin`. Core puts the transaction into the wallet, where nothing looks for it.
fn add(coins: &mut CoinsResult, st: &Storage, state: &State, new: NewCoin) {
    let lock_time = u32::try_from(coins.size()).unwrap() + 1;
    let tx = Transaction {
        lock_time,
        outputs: vec![TxOut {
            value: new.value,
            script_pub_key: new.script,
        }],
        ..Transaction::default()
    };
    let txout = tx.outputs[0].clone();
    let input_bytes = new
        .size
        .unwrap_or_else(|| maximum_signed_input_size(st, state, &txout, None));
    let utxo = Utxo {
        outpoint: OutPoint {
            txid: tx.txid(),
            index: 0,
        },
        txout,
        depth: new.depth,
        input_bytes,
        solvable: true,
        safe: true,
        time: 0,
        from_me: new.from_me,
    };
    coins.add(
        OutputType::Bech32,
        Output::with_feerate(utxo, rate(new.rate)),
    );
}

/// [`add`], to a new address of the wallet's.
fn add_spendable(coins: &mut CoinsResult, st: &Storage, state: &mut State, new: NewCoin) {
    let script = script_for_destination(&new_destination(st, state, AddressType::Bech32));
    add(coins, st, state, NewCoin { script, ..new });
}

fn values(result: &SelectionResult) -> Vec<i64> {
    let mut values: Vec<i64> = result
        .input_set()
        .iter()
        .map(|coin| coin.utxo().txout.value)
        .collect();
    values.sort_unstable();
    values
}

fn select(
    st: &Storage,
    available: &CoinsResult,
    preset: &CoinsResult,
    target: i64,
    control: &CoinControl,
    params: &CoinSelectionParams,
) -> Result<SelectionResult, SpendError> {
    let mut rng = FastRandomContext::deterministic();
    let mut available = available.clone();
    select_coins(
        st,
        &mut available,
        preset,
        target,
        control,
        params,
        &mut rng,
    )
}

/// `max_signed_input_size_uses_external_outpoint`.
#[test]
fn max_signed_input_size_uses_external_outpoint() {
    let wallet = new_wallet();
    let key = key(7);
    let pub_key = key.pub_key();
    let mut provider = FlatSigningProvider::new();
    provider.pub_keys.insert(pub_key.id(), pub_key);
    provider.keys.insert(pub_key.id(), key);
    let output = TxOut {
        value: COIN,
        script_pub_key: script_for_destination(&Destination::pub_key_hash(&pub_key)),
    };
    let outpoint = OutPoint {
        index: 0,
        ..OutPoint::default()
    };
    wallet.lock_and(|st, _| {
        let mut control = CoinControl::new(&st.args);
        control.select(outpoint).output = Some(output.clone());
        let size = |outpoint: &OutPoint| {
            maximum_signed_input_size_with(st, &output, outpoint, Some(&provider), Some(&control))
        };
        let low_r = size(&OutPoint::default());
        assert_eq!(size(&outpoint), low_r + 1);
    });
}

/// `SubtractFee`.
#[test]
fn subtract_fee() {
    let (chain, host, coinbase_key) = chain_100();
    chain.mine(&raw_pub_key(&coinbase_key), &[]);
    let wallet = wallet_of(&chain, &host);
    let check = |leftover: i64| -> i64 {
        let amount = 50 * COIN - leftover;
        let recipient = Recipient {
            destination: Destination::PubKey(PubKey::INVALID),
            amount,
            subtract_fee: true,
        };
        wallet.lock_and(|st, state| {
            let mut control = CoinControl::new(&st.args);
            control.fee_rate = Some(rate(10_000));
            control.override_fee_rate = true;
            // Change is so dear that there is none.
            control.change_type = Some(AddressType::Legacy);
            let made = create_transaction(st, state, &[recipient], None, &control, true).unwrap();
            assert_eq!(made.tx.outputs.len(), 1);
            assert_eq!(made.tx.outputs[0].value, amount + leftover - made.fee);
            assert!(made.fee > 0);
            made.fee
        })
    };
    let fee = check(0);
    assert_eq!(check(123), fee);
    assert_eq!(check(fee), fee);
    assert_eq!(check(fee + 123), fee);
}

/// `wallet_duplicated_preset_inputs_test`.
#[test]
fn duplicated_preset_inputs() {
    let (chain, host, coinbase_key) = chain_100();
    for _ in 0..4 {
        chain.mine(&raw_pub_key(&coinbase_key), &[]);
    }
    let wallet = wallet_of(&chain, &host);
    wallet.lock_and(|st, state| {
        let params = CoinFilterParams::default();
        let control = CoinControl::new(&st.args);
        let coins = available_coins(st, state, Some(&control), None, &params).unwrap();
        assert_eq!(coins.size(), 4);
        let mut control = CoinControl::new(&st.args);
        control.allow_other_inputs = true;
        control.fee_rate = Some(rate(1000));
        for coin in &coins.all()[..3] {
            control.select(coin.outpoint());
        }
        for subtract_fee in [true, false] {
            let recipient = Recipient {
                destination: new_destination(st, state, AddressType::Bech32),
                amount: 299 * COIN,
                subtract_fee,
            };
            let error =
                create_transaction(st, state, &[recipient], None, &control, true).unwrap_err();
            assert_eq!(error.to_string(), "Insufficient funds");
        }
    });
}

/// The parts of `bnb_search_test` that make a whole selection (`core:src/wallet/test/coinselector_tests.cpp:208-271`).
#[test]
fn selections_with_bnb() {
    let mut params = CoinSelectionParams {
        change_output_size: 31,
        change_spend_size: 68,
        change_fee: rate(3000).fee(31),
        cost_of_change: rate(3000).fee(68) + rate(3000).fee(31),
        min_viable_change: rate(3000).fee(68),
        effective_feerate: rate(0),
        long_term_feerate: rate(1000),
        discard_feerate: rate(1000),
        ..CoinSelectionParams::default()
    };

    /// Coins of a wallet of these values, of which one is selected.
    fn coins(
        wallet: &Wallet,
        rate: i64,
        values: [i64; 3],
        preset: usize,
    ) -> (CoinsResult, CoinsResult, CoinControl) {
        let mut available = CoinsResult::default();
        wallet.lock_and(|st, state| {
            for value in values {
                let new = NewCoin {
                    rate,
                    ..coin(value)
                };
                add_spendable(&mut available, st, state, new);
            }
        });
        let mut control = CoinControl::new(&wallet.args);
        control.allow_other_inputs = true;
        let one = available.all()[preset].clone();
        control.select(one.outpoint());
        available.erase(&BTreeSet::from([one.outpoint()]));
        let mut selected = CoinsResult::default();
        selected.add(OutputType::Bech32, one);
        (available, selected, control)
    }

    let wallet = new_wallet();
    let (available, selected, control) = coins(&wallet, 0, [5 * CENT, 3 * CENT, 2 * CENT], 0);
    let result = wallet
        .lock_and(|st, _| select(st, &available, &selected, 10 * CENT, &control, &params))
        .unwrap();
    assert_eq!(result.selections_evaluated(), 3);

    // A coin that was selected is spent even if another would be better.
    let wallet = new_wallet();
    params.effective_feerate = rate(5000);
    params.long_term_feerate = rate(3000);
    let fee = rate(5000).fee(68);
    let (available, selected, control) = coins(
        &wallet,
        5000,
        [10 * CENT + fee, 9 * CENT + fee, CENT + fee],
        1,
    );
    let result = wallet
        .lock_and(|st, _| select(st, &available, &selected, 10 * CENT, &control, &params))
        .unwrap();
    assert_eq!(values(&result), [CENT + fee, 9 * CENT + fee]);
    assert_eq!(result.selections_evaluated(), 2);
}

/// `bnb_sffo_restriction`.
#[test]
fn bnb_sffo_restriction() {
    let wallet = new_wallet();
    let mut params = CoinSelectionParams {
        change_output_size: 31,
        change_spend_size: 68,
        effective_feerate: rate(3000),
        long_term_feerate: rate(1000),
        discard_feerate: rate(1000),
        subtract_fee_outputs: true,
        change_fee: rate(3000).fee(31),
        ..CoinSelectionParams::default()
    };
    params.cost_of_change = rate(1000).fee(68) + params.change_fee;
    params.min_change_target = params.cost_of_change + 1;
    let cost = params.cost_of_change;
    let mut available = CoinsResult::default();
    let result = wallet.lock_and(|st, state| {
        state
            .set_last_block_processed(st, 300, BlockHash::ZERO)
            .unwrap();
        for value in [COIN + cost, COIN / 2 + cost, COIN / 2] {
            let new = NewCoin {
                rate: 3000,
                depth: 6,
                from_me: true,
                ..coin(value)
            };
            add_spendable(&mut available, st, state, new);
        }
        let control = CoinControl::new(&st.args);
        let none = CoinsResult::default();
        select(st, &available, &none, COIN, &control, &params).unwrap()
    });
    assert_ne!(result.algo(), SelectionAlgorithm::Bnb);
    assert_eq!(result.input_set().len(), 2);
}

/// `SelectCoins_test`, five times and not a hundred.
#[test]
fn selections_reach_the_target() {
    let wallet = new_wallet();
    let mut rng = FastRandomContext::deterministic();
    let params = CoinSelectionParams {
        change_output_size: 34,
        change_spend_size: 148,
        min_change_target: CENT,
        cost_of_change: 1,
        min_viable_change: 1,
        ..CoinSelectionParams::default()
    };
    for _ in 0..5 {
        wallet.lock_and(|st, state| {
            let mut available = CoinsResult::default();
            let mut balance = 0;
            for _ in 0..1000 {
                // Exponential, a hundredth of 10000000 on average.
                let uniform = f64::from(rng.rand32() >> 8) / f64::from(1u32 << 24);
                let value = (-(1.0 - uniform).ln() * 100_000.0) as i64;
                add(&mut available, st, state, coin(value));
                balance += value;
            }
            let range = u64::try_from(balance - 1000).unwrap();
            let target = i64::try_from(rng.randrange(range)).unwrap() + 1000;
            let control = CoinControl::new(&st.args);
            let none = CoinsResult::default();
            let result = select(st, &available, &none, target, &control, &params).unwrap();
            assert!(result.selected_value() >= target);
        });
    }
}

/// `check_max_selection_weight`, with sizes and scripts that are given in the place of 5000 new addresses.
#[test]
fn check_max_selection_weight() {
    let wallet = new_wallet();
    let params = CoinSelectionParams {
        change_output_size: 34,
        change_spend_size: 68,
        min_change_target: CENT,
        tx_noinputs_size: 10 + 34,
        ..CoinSelectionParams::default()
    };
    let target = 49 * COIN + COIN / 2;
    let max_weight =
        MAX_STANDARD_TX_WEIGHT - 4 * (params.tx_noinputs_size + params.change_output_size);
    let check = |groups: &[(usize, i64)]| {
        wallet.lock_and(|st, state| {
            let mut available = CoinsResult::default();
            for (count, value) in groups {
                for _ in 0..*count {
                    let number = u32::try_from(available.size()).unwrap();
                    let mut hash = [0; 20];
                    hash[..4].copy_from_slice(&number.to_le_bytes());
                    let new = NewCoin {
                        size: Some(68),
                        script: Script::new().op(0).data(&hash),
                        ..coin(*value)
                    };
                    add(&mut available, st, state, new);
                }
            }
            let control = CoinControl::new(&st.args);
            let none = CoinsResult::default();
            let result = select(st, &available, &none, target, &control, &params);
            if let Ok(result) = &result {
                let size = 10 + 34 + 68 * result.input_set().len();
                assert!(size * 4 <= usize::try_from(MAX_STANDARD_TX_WEIGHT).unwrap());
                assert!(result.selected_value() >= target);
                assert!(result.weight() <= i64::from(max_weight));
            }
            result.map(|result| values(&result))
        })
    };
    let spent = check(&[(1515, 3_300_000), (1, 50 * COIN)]).unwrap();
    assert!(spent.contains(&(50 * COIN)));
    let spent = check(&[(400, 6_250_000), (2000, 2_500_000)]).unwrap();
    assert!(spent.contains(&6_250_000) && spent.contains(&2_500_000));
    // All 1515 of them are too heavy.
    assert!(check(&[(1515, 3_300_000)]).is_err());
}

/// `SelectCoins_effective_value_test`.
#[test]
fn preset_inputs_count_with_their_effective_value() {
    let wallet = new_wallet();
    let params = CoinSelectionParams {
        change_output_size: 34,
        change_spend_size: 148,
        min_change_target: 1000,
        effective_feerate: rate(3000),
        long_term_feerate: rate(1000),
        discard_feerate: rate(1000),
        ..CoinSelectionParams::default()
    };
    wallet.lock_and(|st, state| {
        let mut available = CoinsResult::default();
        add(&mut available, st, state, coin(100_000));
        let one = available.all().remove(0);
        let mut control = CoinControl::new(&st.args);
        control.allow_other_inputs = false;
        control.set_input_weight(one.outpoint(), 148);
        control.select(one.outpoint()).output = Some(one.utxo().txout.clone());
        let preset = fetch_selected_inputs(st, state, &control, &params).unwrap();
        available.erase(&BTreeSet::from([one.outpoint()]));
        let error = select(st, &available, &preset, 99_900, &control, &params).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("The preselected coins total amount does not cover")
        );
        // It is enough for its effective value: 148 weight units are 37 vbytes, for 111 satoshis.
        assert!(select(st, &available, &preset, 99_889, &control, &params).is_ok());
        assert!(select(st, &available, &preset, 99_890, &control, &params).is_err());
    });
}

/// `wallet_coinsresult_test`.
#[test]
fn erased_coins() {
    let wallet = new_wallet();
    wallet.lock_and(|st, state| {
        let mut coins = CoinsResult::default();
        for _ in 0..10 {
            add(&mut coins, st, state, coin(COIN));
        }
        let gone: BTreeSet<OutPoint> = coins.all()[..2]
            .iter()
            .map(rbw_coinselect::Output::outpoint)
            .collect();
        coins.erase(&gone);
        assert!(
            !coins
                .all()
                .iter()
                .any(|coin| gone.contains(&coin.outpoint()))
        );
        assert_eq!(coins.size(), 8);
        assert_eq!(coins.total_amount(), 8 * COIN);
    });
}

/// `outputs_grouping_tests`.
#[test]
fn outputs_grouping() {
    const BASIC: CoinEligibilityFilter = CoinEligibilityFilter::new(1, 6, 0);
    let wallet = new_wallet();
    let mut pool = CoinsResult::default();
    let add_to = |pool: &mut CoinsResult, count: usize, new: &dyn Fn() -> NewCoin| {
        wallet.lock_and(|st, state| {
            let script = script_for_destination(&new_destination(st, state, AddressType::Bech32));
            for _ in 0..count {
                let script = script.clone();
                add(pool, st, state, NewCoin { script, ..new() });
            }
        });
    };
    let mine = |value| NewCoin {
        depth: 6,
        from_me: true,
        ..coin(value)
    };
    let verify = |pool: &CoinsResult, filter, with: usize, without: usize, positive: bool| {
        for (avoid_partial_spends, expected) in [(false, with), (true, without)] {
            let params = CoinSelectionParams {
                min_change_target: CENT,
                avoid_partial_spends,
                ..CoinSelectionParams::default()
            };
            let filters = [SelectionFilter::new(filter)];
            let (filtered, _) =
                group_outputs(wallet.chain.as_ref(), pool, &params, &filters).unwrap();
            let groups = &filtered[&filter].groups_by_type[&OutputType::Bech32];
            let groups = if positive {
                &groups.positive
            } else {
                &groups.mixed
            };
            assert_eq!(groups.len(), expected);
        }
    };

    // Ten transactions to one script, and ten to another.
    add_to(&mut pool, 10, &|| mine(10 * COIN));
    verify(&pool, BASIC, 10, 1, true);
    add_to(&mut pool, 10, &|| mine(5 * COIN));
    verify(&pool, BASIC, 20, 2, true);

    // One that costs more than it is worth.
    add_to(&mut pool, 1, &|| NewCoin {
        rate: 100,
        ..mine(1)
    });
    let last = pool.coins[&OutputType::Bech32].last().unwrap();
    assert!(last.effective_value().unwrap() <= 0);
    verify(&pool, BASIC, 20, 2, true);
    verify(&pool, BASIC, 21, 3, false);

    // Others' with too few confirmations, and the wallet's own with none.
    add_to(&mut pool, 1, &|| NewCoin {
        from_me: false,
        depth: 5,
        ..mine(6 * COIN)
    });
    verify(&pool, BASIC, 21, 3, false);
    add_to(&mut pool, 1, &|| NewCoin {
        depth: 0,
        ..mine(6 * COIN)
    });
    verify(&pool, BASIC, 21, 3, false);

    // A hundred are a group, and one more is in a group that is not full.
    add_to(&mut pool, 101, &|| mine(9 * COIN));
    verify(&pool, BASIC, 21 + 101, 4, false);
    let partial = CoinEligibilityFilter {
        include_partial_groups: true,
        ..BASIC
    };
    verify(&pool, partial, 21 + 101, 5, false);
}

/// `ListCoinsTestingSetup`.
struct Coins {
    chain: Arc<PlayedChain>,
    wallet: Arc<Wallet>,
}

impl Coins {
    fn new() -> Self {
        let (chain, host, coinbase_key) = chain_100();
        chain.mine(&raw_pub_key(&coinbase_key), &[]);
        // Core's test wallet may take its fallback fee, which is nothing.
        chain.policy(|policy| policy.estimate = Some(|_, _| Some(1)));
        let wallet = wallet_of(&chain, &host);
        Self { chain, wallet }
    }

    /// `AddTx`.
    fn add_tx(&self, recipient: Recipient) -> Transaction {
        let CreatedTransaction { tx, .. } = self.wallet.lock_and(|st, state| {
            let control = CoinControl::new(&st.args);
            let made = create_transaction(st, state, &[recipient], None, &control, true).unwrap();
            state
                .commit_transaction(st, &made.tx, &CommitDetails::default())
                .unwrap();
            made
        });
        self.chain
            .mine(&raw_pub_key(&key(1)), std::slice::from_ref(&tx));
        let (block, height) = self.chain.tip();
        self.wallet.lock_and(|st, state| {
            state.set_last_block_processed(st, height, block).unwrap();
            let confirmed = TxState::Confirmed {
                block,
                height,
                position: 1,
            };
            state
                .add_to_wallet(st, &tx, confirmed, None, false)
                .unwrap();
        });
        tx
    }

    /// The only address of `ListCoins`, and how many coins it has.
    fn list(&self) -> (Destination, usize) {
        let list = self
            .wallet
            .lock_and(|st, state| list_coins(st, state))
            .unwrap();
        assert_eq!(list.len(), 1);
        let (address, coins) = list.into_iter().next().unwrap();
        (address, coins.len())
    }

    fn available(&self) -> CoinsResult {
        self.wallet
            .lock_and(|st, state| {
                let params = CoinFilterParams::default();
                available_coins(st, state, None, None, &params)
            })
            .unwrap()
    }
}

/// `ListCoinsTest`.
#[test]
fn list_coins_() {
    let coins = Coins::new();
    let address = Destination::pub_key_hash(&key(1).pub_key());
    assert_eq!(coins.list(), (address.clone(), 1));
    assert_eq!(coins.available().total_amount(), 50 * COIN);

    // The change is below the address that it is from.
    coins.add_tx(Recipient {
        destination: Destination::PubKey(PubKey::INVALID),
        amount: COIN,
        subtract_fee: false,
    });
    assert_eq!(coins.list(), (address.clone(), 2));

    // Locked coins are not available, and are listed.
    let available = coins.available();
    assert_eq!(available.size(), 2);
    coins.wallet.lock_and(|st, state| {
        for coin in available.all() {
            state.lock_coin(st, coin.outpoint(), false).unwrap();
        }
    });
    assert_eq!(coins.available().size(), 0);
    assert_eq!(coins.list(), (address, 2));
}

/// `BasicOutputTypesTest`.
#[test]
fn basic_output_types() {
    let coins = Coins::new();
    // A P2PK output is of no type that has addresses.
    let available = coins.available();
    assert_eq!(available.size(), 1);
    assert_eq!(available.coins[&OutputType::Unknown].len(), 1);

    let mut expected = BTreeMap::from([(OutputType::Unknown, 1)]);
    for (kind, address) in [
        (OutputType::Legacy, AddressType::Legacy),
        (OutputType::P2shSegwit, AddressType::P2shSegwit),
        (OutputType::Bech32, AddressType::Bech32),
        (OutputType::Bech32m, AddressType::Bech32m),
    ] {
        // The payment, and the change that looks like it.
        expected.insert(kind, 2);
        let destination = coins
            .wallet
            .lock_and(|st, state| new_destination(st, state, address));
        let tx = coins.add_tx(Recipient {
            destination,
            amount: COIN,
            subtract_fee: true,
        });
        coins.wallet.lock_and(|st, state| {
            let params = CoinFilterParams {
                skip_locked: false,
                ..CoinFilterParams::default()
            };
            let available = available_coins(st, state, None, None, &params).unwrap();
            let found: BTreeMap<OutputType, usize> = available
                .coins
                .iter()
                .map(|(kind, coins)| (*kind, coins.len()))
                .collect();
            assert_eq!(found, expected);
            for index in 0..u32::try_from(tx.outputs.len()).unwrap() {
                let coin = crate::played::out(&tx, index);
                state.lock_coin(st, coin, false).unwrap();
            }
        });
    }
}

/// `wallet_disableprivkeys`.
#[test]
fn no_addresses_without_keys() {
    let wallet = mock_wallet(&PlayedChain::new(0), &PlayedHost::new(1));
    set_flag(&wallet, WalletFlags::DESCRIPTORS);
    set_flag(&wallet, WalletFlags::DISABLE_PRIVATE_KEYS);
    wallet.lock_and(|st, state| {
        let destination = state.new_destination(st, AddressType::Bech32, b"").unwrap();
        assert!(destination.is_err());
    });
}
