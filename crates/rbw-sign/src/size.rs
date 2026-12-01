//! Weights and virtual sizes.

use rbw_keys::Transaction;
use rbw_keys::serialize::SizeCounter;
use rbw_script::WITNESS_SCALE_FACTOR;

/// `DEFAULT_BYTES_PER_SIGOP` (`core:src/policy/policy.h:50`).
pub const DEFAULT_BYTES_PER_SIG_OP: u32 = 20;

/// The size of a transaction as it is serialized.
fn serialized_size(transaction: &Transaction, with_witness: bool) -> i64 {
    let mut counter = SizeCounter(0);
    transaction.serialize(&mut counter, with_witness);
    i64::try_from(counter.0).unwrap_or(i64::MAX)
}

/// `GetTransactionWeight` (`core:src/consensus/validation.h:139-142`).
pub fn transaction_weight(transaction: &Transaction) -> i64 {
    serialized_size(transaction, false)
        .saturating_mul(WITNESS_SCALE_FACTOR.saturating_sub(1))
        .saturating_add(serialized_size(transaction, true))
}

/// `GetVirtualTransactionSize` (`core:src/policy/policy.cpp:395-398`): a weight, or what stands for it when there are many
/// signature checks, in virtual bytes, rounded up. Without either, 0 for `sig_op_cost` and `bytes_per_sig_op`.
pub fn virtual_transaction_size(weight: i64, sig_op_cost: i64, bytes_per_sig_op: u32) -> i64 {
    let of_sig_ops = sig_op_cost.saturating_mul(i64::from(bytes_per_sig_op));
    let weight = weight.max(of_sig_ops);
    weight.saturating_add(WITNESS_SCALE_FACTOR.saturating_sub(1)) / WITNESS_SCALE_FACTOR
}
