//! Coins and groups.

use std::cell::Cell;
use std::sync::Arc;

use rbw_coinselect::{
    CoinSelectionParams, FastRandomContext, FeeRate, Output, OutputGroup, SelectionResult, Utxo,
};
use rbw_keys::{OutPoint, Script, TxOut, Txid};

use crate::rng::Rng;

/// `CENT` (`core:src/test/util/setup_common.h:41`).
pub const CENT: i64 = 1_000_000;

/// `MAX_STANDARD_TX_WEIGHT` (`core:src/policy/policy.h:38`).
pub const MAX_STANDARD_TX_WEIGHT: i32 = 400_000;

thread_local! {
    static NEXT: Cell<u64> = const { Cell::new(0) };
}

/// An outpoint no other coin of the test has.
pub fn outpoint() -> OutPoint {
    let number = NEXT.with(|next| next.replace(next.get() + 1));
    OutPoint {
        txid: Txid(Rng::new(number).array()),
        index: 0,
    }
}

/// A confirmed coin from others.
pub fn utxo(value: i64, input_bytes: i32) -> Utxo {
    Utxo {
        outpoint: outpoint(),
        txout: TxOut {
            value,
            script_pub_key: Script::new(),
        },
        depth: 1,
        input_bytes,
        solvable: true,
        safe: true,
        time: 0,
        from_me: false,
    }
}

/// A group of one coin.
pub fn group(params: &CoinSelectionParams, output: Output) -> OutputGroup {
    let mut group = OutputGroup::new(params);
    group.insert(Arc::new(output), 0, 0).unwrap();
    group
}

/// The amounts of the selected coins, sorted.
pub fn amounts(result: &SelectionResult) -> Vec<i64> {
    let mut amounts: Vec<i64> = result.input_set().iter().map(|coin| coin.value()).collect();
    amounts.sort_unstable();
    amounts
}

/// The selected coins.
pub fn outpoints(result: &SelectionResult) -> Vec<OutPoint> {
    result
        .input_set()
        .iter()
        .map(|coin| coin.outpoint())
        .collect()
}

/// A context for a number.
pub fn context(number: u64) -> FastRandomContext {
    FastRandomContext::new(&Rng::new(number).array())
}

/// A whole number of satoshis for a virtual byte.
pub fn sat_per_vb(rate: i64) -> FeeRate {
    FeeRate::from_sat_per_kvb(rate * 1000)
}
