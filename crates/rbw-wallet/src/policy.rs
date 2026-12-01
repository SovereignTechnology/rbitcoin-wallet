//! What the wallet needs of `core:src/policy/policy.h`, `core:src/policy/policy.cpp` and `core:src/policy/truc_policy.h`.

use rbw_coinselect::{FeeRate, WITNESS_SCALE_FACTOR};
use rbw_keys::serialize::SizeCounter;
use rbw_keys::{Script, Transaction, TxIn, TxOut};
use rbw_sign::{transaction_weight, virtual_transaction_size};

/// `MAX_STANDARD_TX_WEIGHT` (`core:src/policy/policy.h:38`).
pub const MAX_STANDARD_TX_WEIGHT: i32 = 400_000;

/// `MIN_STANDARD_TX_NONWITNESS_SIZE` (`core:src/policy/policy.h:40`).
pub const MIN_STANDARD_TX_NONWITNESS_SIZE: i32 = 65;

/// `DUST_RELAY_TX_FEE` (`core:src/policy/policy.h:68`), in satoshis per 1000 virtual bytes.
pub const DUST_RELAY_TX_FEE: i64 = 3000;

/// `DEFAULT_ANCESTOR_LIMIT` (`core:src/policy/policy.h:76`).
pub const DEFAULT_ANCESTOR_LIMIT: u32 = 25;

/// `DEFAULT_DESCENDANT_LIMIT` (`core:src/policy/policy.h:78`).
pub const DEFAULT_DESCENDANT_LIMIT: u32 = 25;

/// `TRUC_MAX_WEIGHT` (`core:src/policy/truc_policy.h:29-30`).
pub const TRUC_MAX_WEIGHT: i32 = 40_000;

/// `TRUC_CHILD_MAX_WEIGHT` (`core:src/policy/truc_policy.h:32-33`).
pub const TRUC_CHILD_MAX_WEIGHT: i32 = 4_000;

/// `WITNESS_SCALE_FACTOR`, for what is an `int` in Core.
pub const SCALE: i32 = 4;

/// `GetSizeOfCompactSize` (`core:src/serialize.h:291-297`).
pub fn size_of_compact_size(size: u64) -> i64 {
    match size {
        0..=252 => 1,
        253..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// A number of things, for [`size_of_compact_size`].
pub fn count(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// A size as the `int` Core has for it, at its limits where it does not fit.
pub fn int(size: i64) -> i32 {
    i32::try_from(size).unwrap_or(if size < 0 { i32::MIN } else { i32::MAX })
}

/// `GetSerializeSize` of an output.
pub fn output_size(output: &TxOut) -> i64 {
    let mut counter = SizeCounter(0);
    output.serialize(&mut counter);
    i64::try_from(counter.0).unwrap_or(i64::MAX)
}

/// `GetVirtualTransactionSize` of a weight, without signature operations (`core:src/policy/policy.cpp:395-398`).
pub fn virtual_size(weight: i64) -> i64 {
    virtual_transaction_size(weight, 0, 0)
}

/// `GetVirtualTransactionSize` of a transaction (`core:src/policy/policy.cpp:400-403`).
pub fn virtual_size_of(transaction: &Transaction) -> i64 {
    virtual_size(transaction_weight(transaction))
}

/// `GetTransactionInputWeight` (`core:src/consensus/validation.h:147-151`).
pub fn input_weight(input: &TxIn) -> i64 {
    let item = |len: usize| {
        let len = count(len);
        size_of_compact_size(len).saturating_add(i64::try_from(len).unwrap_or(i64::MAX))
    };
    // The previous output and the sequence number.
    let base = item(input.script_sig.as_bytes().len()).saturating_add(36 + 4);
    let items = size_of_compact_size(count(input.witness.len()));
    let witness = input
        .witness
        .iter()
        .fold(items, |sum, one| sum.saturating_add(item(one.len())));
    base.saturating_mul(i64::from(SCALE))
        .saturating_add(witness)
}

/// `GetDustThreshold` (`core:src/policy/policy.cpp:27-64`).
pub fn dust_threshold(output: &TxOut, dust_relay_fee: FeeRate) -> i64 {
    if output.script_pub_key.is_unspendable() {
        return 0;
    }
    // An input without its script: previous output, length of the script, sequence.
    const BARE: i64 = 32 + 4 + 1 + 4;
    // "a 33 bytes public key + an ECDSA signature"
    const SCRIPT: i64 = 107;
    let script = if output.script_pub_key.witness_program().is_some() {
        SCRIPT / WITNESS_SCALE_FACTOR
    } else {
        SCRIPT
    };
    let size = output_size(output).saturating_add(BARE + script);
    dust_relay_fee.fee(int(size))
}

/// `IsDust` (`core:src/policy/policy.cpp:66-69`).
pub fn is_dust(output: &TxOut, dust_relay_fee: FeeRate) -> bool {
    output.value < dust_threshold(output, dust_relay_fee)
}

/// An output of nothing to a script: what Core takes the size of a change output from.
pub fn prototype(script_pub_key: Script) -> TxOut {
    TxOut {
        value: 0,
        script_pub_key,
    }
}

#[cfg(test)]
mod tests {
    use rbw_keys::opcode::OP_RETURN;

    use super::*;

    /// What `core:src/wallet/rpc/spend.cpp:659-662` expects.
    #[test]
    fn weight_of_an_input() {
        let mut input = TxIn::default();
        assert_eq!(input_weight(&input), 165);
        input.witness = vec![vec![0; 72], vec![0; 33]];
        assert_eq!(input_weight(&input), 164 + 1 + 73 + 34);
        input.script_sig = Script::from(vec![0; 23]);
        assert_eq!(input_weight(&input), 164 + 92 + 1 + 73 + 34);
    }

    /// The numbers in the comment of `core:src/policy/policy.cpp:33-42`.
    #[test]
    fn dust() {
        let rate = FeeRate::from_sat_per_kvb(DUST_RELAY_TX_FEE);
        let p2pkh = Script::new()
            .op(0x76)
            .op(0xa9)
            .data(&[1; 20])
            .op(0x88)
            .op(0xac);
        let p2wpkh = Script::new().op(0).data(&[1; 20]);
        assert_eq!(dust_threshold(&prototype(p2pkh), rate), 546);
        assert_eq!(dust_threshold(&prototype(p2wpkh.clone()), rate), 294);
        assert_eq!(
            dust_threshold(&prototype(Script::new().op(OP_RETURN)), rate),
            0
        );
        let output = |value| TxOut {
            value,
            script_pub_key: p2wpkh.clone(),
        };
        assert!(is_dust(&output(293), rate));
        assert!(!is_dust(&output(294), rate));
        assert!(is_dust(&output(-1), FeeRate::from_sat_per_kvb(0)));
    }

    #[test]
    fn compact_sizes() {
        for (size, bytes) in [(0, 1), (252, 1), (253, 3), (65_535, 3), (65_536, 5)] {
            assert_eq!(size_of_compact_size(size), bytes);
        }
        assert_eq!(size_of_compact_size(1 << 32), 9);
        assert_eq!(output_size(&prototype(Script::new())), 9);
    }
}
