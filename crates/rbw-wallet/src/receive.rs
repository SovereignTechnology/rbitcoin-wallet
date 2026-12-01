//! What the wallet receives, spends and owns (`core:src/wallet/receive.cpp`). Its functions of a `CWallet` are the [`State`]'s.

use std::collections::{BTreeMap, BTreeSet};

use rbw_keys::amount::money_range;
use rbw_keys::{Destination, Script, Transaction, TxOut, Txid, extract_destination};
use rbw_walletdb::flags::WalletFlags;

use crate::error::WalletError;
use crate::transaction::{CachableAmount, WalletTx};
use crate::wallet::{SpendType, State, Storage};

/// `COutputEntry` (`core:src/wallet/receive.h:30-35`).
#[derive(Clone, PartialEq, Eq)]
pub struct OutputEntry {
    /// Where to.
    pub destination: Destination,
    /// How much.
    pub amount: i64,
    /// Which output.
    pub vout: u32,
    /// Its script.
    pub script: Script,
}

impl std::fmt::Debug for OutputEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OutputEntry(<redacted>)")
    }
}

/// What `CachedTxGetAmounts` gives.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TxAmounts {
    /// `listReceived`.
    pub received: Vec<OutputEntry>,
    /// `listSent`.
    pub sent: Vec<OutputEntry>,
    /// `nFee`.
    pub fee: i64,
}

/// `Balance` (`core:src/wallet/receive.h:45-51`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Balance {
    /// `m_mine_trusted`.
    pub trusted: i64,
    /// `m_mine_untrusted_pending`.
    pub untrusted_pending: i64,
    /// `m_mine_immature`.
    pub immature: i64,
    /// `m_mine_used`.
    pub used: i64,
    /// `m_mine_nonmempool`.
    pub nonmempool: i64,
}

/// Groups of addresses with a common owner.
pub type Groupings = BTreeSet<BTreeSet<Destination>>;

fn out_of_range(function: &str) -> WalletError {
    WalletError::Exception(format!("{function}: value out of range"))
}

/// The sum of amounts, each of them and every partial sum in range.
fn sum(
    amounts: impl Iterator<Item = Result<i64, WalletError>>,
    function: &str,
) -> Result<i64, WalletError> {
    let mut total: i64 = 0;
    for amount in amounts {
        total = total.saturating_add(amount?);
        if !money_range(total) {
            return Err(out_of_range(function));
        }
    }
    Ok(total)
}

/// `CTransaction::GetValueOut` (`core:src/primitives/transaction.cpp:97-106`).
pub fn value_out(tx: &Transaction) -> Result<i64, WalletError> {
    let mut total: i64 = 0;
    for out in &tx.outputs {
        let next = total.saturating_add(out.value);
        if !money_range(out.value) || !money_range(next) {
            return Err(out_of_range("GetValueOut"));
        }
        total = next;
    }
    Ok(total)
}

impl State {
    /// `OutputGetCredit` (`core:src/wallet/receive.cpp:34-40`).
    pub fn output_credit(&self, st: &Storage, out: &TxOut) -> Result<i64, WalletError> {
        if !money_range(out.value) {
            return Err(out_of_range("OutputGetCredit"));
        }
        Ok(if st.is_mine(&out.script_pub_key) {
            out.value
        } else {
            0
        })
    }

    /// `TxGetCredit` (`core:src/wallet/receive.cpp:42-52`).
    pub fn tx_credit(&self, st: &Storage, tx: &Transaction) -> Result<i64, WalletError> {
        sum(
            tx.outputs.iter().map(|out| self.output_credit(st, out)),
            "TxGetCredit",
        )
    }

    /// `ScriptIsChange` (`core:src/wallet/receive.cpp:54-74`).
    pub fn script_is_change(&self, st: &Storage, script: &Script) -> bool {
        if !st.is_mine(script) {
            return false;
        }
        let (found, destination) = extract_destination(script);
        !found || self.find_address_book_entry(&destination, false).is_none()
    }

    /// `OutputIsChange`.
    pub fn output_is_change(&self, st: &Storage, out: &TxOut) -> bool {
        self.script_is_change(st, &out.script_pub_key)
    }

    /// `OutputGetChange` (`core:src/wallet/receive.cpp:81-87`).
    pub fn output_change(&self, st: &Storage, out: &TxOut) -> Result<i64, WalletError> {
        if !money_range(out.value) {
            return Err(out_of_range("OutputGetChange"));
        }
        Ok(if self.output_is_change(st, out) {
            out.value
        } else {
            0
        })
    }

    /// `TxGetChange` (`core:src/wallet/receive.cpp:89-100`).
    pub fn tx_change(&self, st: &Storage, tx: &Transaction) -> Result<i64, WalletError> {
        sum(
            tx.outputs.iter().map(|out| self.output_change(st, out)),
            "TxGetChange",
        )
    }

    /// `CachedTxGetCredit` (`core:src/wallet/receive.cpp:112-122`).
    pub fn cached_tx_credit(
        &self,
        st: &Storage,
        tx: &WalletTx,
        avoid_reuse: bool,
    ) -> Result<i64, WalletError> {
        if self.is_immature_coin_base(tx) {
            return Ok(0);
        }
        cached(tx, &tx.credit, avoid_reuse, || self.tx_credit(st, tx.tx()))
    }

    /// `CachedTxGetDebit` (`core:src/wallet/receive.cpp:124-130`).
    pub fn cached_tx_debit(&self, tx: &WalletTx, avoid_reuse: bool) -> Result<i64, WalletError> {
        if tx.tx().inputs.is_empty() {
            return Ok(0);
        }
        cached(tx, &tx.debit, avoid_reuse, || self.debit(tx.tx()))
    }

    /// `CachedTxGetChange` (`core:src/wallet/receive.cpp:132-139`).
    pub fn cached_tx_change(&self, st: &Storage, tx: &WalletTx) -> Result<i64, WalletError> {
        if let Some(change) = tx.change_cached.get() {
            return Ok(change);
        }
        let change = self.tx_change(st, tx.tx())?;
        tx.change_cached.set(Some(change));
        Ok(change)
    }

    /// `CachedTxGetAmounts` (`core:src/wallet/receive.cpp:141-196`).
    pub fn cached_tx_amounts(
        &self,
        st: &Storage,
        tx: &WalletTx,
        include_change: bool,
    ) -> Result<TxAmounts, WalletError> {
        let mut amounts = TxAmounts::default();
        let debit = self.cached_tx_debit(tx, false)?;
        if debit > 0 {
            amounts.fee = debit.saturating_sub(value_out(tx.tx())?);
        }
        for (index, out) in (0u32..).zip(&tx.tx().outputs) {
            let mine = st.is_mine(&out.script_pub_key);
            if debit > 0 {
                if !include_change && self.output_is_change(st, out) {
                    continue;
                }
            } else if !mine {
                continue;
            }
            let (found, mut destination) = extract_destination(&out.script_pub_key);
            if !found && !out.script_pub_key.is_unspendable() {
                st.wallet_log(format!(
                    "CWalletTx::GetAmounts: Unknown transaction type found, txid {}",
                    tx.txid()
                ));
                destination = Destination::None(Script::new());
            }
            let entry = OutputEntry {
                destination,
                amount: out.value,
                vout: index,
                script: out.script_pub_key.clone(),
            };
            if debit > 0 {
                amounts.sent.push(entry.clone());
            }
            if mine {
                amounts.received.push(entry);
            }
        }
        Ok(amounts)
    }

    /// `CachedTxIsFromMe` (`core:src/wallet/receive.cpp:198-204`).
    pub fn cached_tx_is_from_me(&self, tx: &WalletTx) -> bool {
        if let Some(from_me) = tx.cached_from_me.get() {
            return from_me;
        }
        let from_me = self.is_from_me(tx.tx());
        tx.cached_from_me.set(Some(from_me));
        from_me
    }

    /// `CachedTxIsTrusted` (`core:src/wallet/receive.cpp:206-241`). It goes as deep as unconfirmed transactions of the mempool depend on each
    /// other.
    pub fn cached_tx_is_trusted_with(
        &self,
        st: &Storage,
        tx: &WalletTx,
        trusted_parents: &mut BTreeSet<Txid>,
    ) -> bool {
        if trusted_parents.contains(&tx.txid()) || tx.is_confirmed() {
            return true;
        }
        if tx.is_block_conflicted()
            || !st.args.spend_zero_conf_change
            || !self.cached_tx_is_from_me(tx)
            || !tx.in_mempool()
        {
            return false;
        }
        for input in &tx.tx().inputs {
            let Some(parent) = self.wallet_tx(&input.prevout.txid) else {
                return false;
            };
            // Core does not look whether there is such an output.
            let Some(out) = usize::try_from(input.prevout.index)
                .ok()
                .and_then(|index| parent.tx().outputs.get(index))
            else {
                return false;
            };
            if !st.is_mine(&out.script_pub_key) {
                return false;
            }
            if trusted_parents.contains(&parent.txid()) {
                continue;
            }
            if !self.cached_tx_is_trusted_with(st, parent, trusted_parents) {
                return false;
            }
            trusted_parents.insert(parent.txid());
        }
        true
    }

    /// `CachedTxIsTrusted`.
    pub fn cached_tx_is_trusted(&self, st: &Storage, tx: &WalletTx) -> bool {
        self.cached_tx_is_trusted_with(st, tx, &mut BTreeSet::new())
    }

    /// `GetBalance` (`core:src/wallet/receive.cpp:250-304`).
    pub fn balance(
        &self,
        st: &Storage,
        min_depth: i32,
        avoid_reuse: bool,
        include_nonmempool: bool,
    ) -> Balance {
        let mut balance = Balance::default();
        let allow_used = !avoid_reuse || !st.is_flag_set(WalletFlags::AVOID_REUSE);
        let mut trusted_parents = BTreeSet::new();
        for (outpoint, out) in self.txos() {
            let Some(tx) = self.wallet_tx(&outpoint.txid) else {
                continue;
            };
            let trusted = self.cached_tx_is_trusted_with(st, tx, &mut trusted_parents);
            let depth = self.depth(tx);
            let nonmempool_spent = match self.how_spent(outpoint) {
                SpendType::Confirmed | SpendType::Mempool => continue,
                SpendType::NonMempool if !include_nonmempool => continue,
                SpendType::NonMempool => true,
                SpendType::Unspent => false,
            };
            let mut bucket = if self.is_immature_coin_base(tx) && tx.is_confirmed() {
                &mut balance.immature
            } else if trusted && depth >= min_depth {
                &mut balance.trusted
            } else if !trusted && tx.in_mempool() {
                &mut balance.untrusted_pending
            } else {
                continue;
            };
            if !allow_used && self.is_spent_key(&out.script_pub_key) {
                bucket = &mut balance.used;
            }
            *bucket = bucket.saturating_add(out.value);
            if nonmempool_spent {
                balance.nonmempool = balance.nonmempool.saturating_sub(out.value);
            }
        }
        balance
    }

    /// `GetAddressBalances` (`core:src/wallet/receive.cpp:306-333`).
    pub fn address_balances(&self, st: &Storage) -> BTreeMap<Destination, i64> {
        let mut balances: BTreeMap<Destination, i64> = BTreeMap::new();
        let mut trusted_parents = BTreeSet::new();
        for (outpoint, out) in self.txos() {
            let Some(tx) = self.wallet_tx(&outpoint.txid) else {
                continue;
            };
            if !self.cached_tx_is_trusted_with(st, tx, &mut trusted_parents)
                || self.is_immature_coin_base(tx)
                || self.depth(tx) < i32::from(!self.cached_tx_is_from_me(tx))
            {
                continue;
            }
            let (true, destination) = extract_destination(&out.script_pub_key) else {
                continue;
            };
            let amount = if self.is_spent(outpoint) {
                0
            } else {
                out.value
            };
            let balance = balances.entry(destination).or_default();
            *balance = balance.saturating_add(amount);
        }
        balances
    }

    /// `GetAddressGroupings` (`core:src/wallet/receive.cpp:335-428`). Core puts the groups together by pointers to them; here by their numbers.
    pub fn address_groupings(&self, st: &Storage) -> Groupings {
        let mut groupings = Groupings::new();
        for tx in self.txs.values() {
            let mut grouping = BTreeSet::new();
            let mut any_mine = false;
            for input in &tx.tx().inputs {
                let Some(out) = self.output(&input.prevout) else {
                    continue;
                };
                if !st.is_mine(&out.script_pub_key) {
                    continue;
                }
                if let (true, destination) = extract_destination(&out.script_pub_key) {
                    grouping.insert(destination);
                    any_mine = true;
                }
            }
            if any_mine {
                for out in &tx.tx().outputs {
                    if self.output_is_change(st, out)
                        && let (true, destination) = extract_destination(&out.script_pub_key)
                    {
                        grouping.insert(destination);
                    }
                }
            }
            if !grouping.is_empty() {
                groupings.insert(grouping);
            }
            for out in &tx.tx().outputs {
                if st.is_mine(&out.script_pub_key)
                    && let (true, destination) = extract_destination(&out.script_pub_key)
                {
                    groupings.insert(BTreeSet::from([destination]));
                }
            }
        }
        merge(&groupings)
    }
}

/// The groups that have an address in common become one.
fn merge(groupings: &Groupings) -> Groupings {
    let mut groups: BTreeMap<usize, BTreeSet<Destination>> = BTreeMap::new();
    let mut group_of: BTreeMap<Destination, usize> = BTreeMap::new();
    for (number, grouping) in groupings.iter().enumerate() {
        let hits: BTreeSet<usize> = grouping
            .iter()
            .filter_map(|destination| group_of.get(destination).copied())
            .collect();
        let mut merged = grouping.clone();
        for hit in hits {
            merged.extend(groups.remove(&hit).unwrap_or_default());
        }
        for destination in &merged {
            group_of.insert(destination.clone(), number);
        }
        groups.insert(number, merged);
    }
    groups.into_values().collect()
}

/// `GetCachableAmount` (`core:src/wallet/receive.cpp:102-110`).
fn cached(
    tx: &WalletTx,
    amount: &CachableAmount,
    avoid_reuse: bool,
    compute: impl FnOnce() -> Result<i64, WalletError>,
) -> Result<i64, WalletError> {
    if let Some(amount) = amount.get(avoid_reuse) {
        return Ok(amount);
    }
    let value = compute()?;
    amount.set(avoid_reuse, value);
    tx.is_cache_empty.set(false);
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(n: u8) -> Destination {
        Destination::PubKeyHash([n; 20])
    }

    #[test]
    fn groups_with_a_common_address_become_one() {
        let set = |numbers: &[u8]| numbers.iter().map(|n| address(*n)).collect::<BTreeSet<_>>();
        let groupings = Groupings::from([
            set(&[1]),
            set(&[2]),
            set(&[1, 3]),
            set(&[3, 2]),
            set(&[7, 8]),
            set(&[9]),
        ]);
        assert_eq!(
            merge(&groupings),
            Groupings::from([set(&[1, 2, 3]), set(&[7, 8]), set(&[9])])
        );
        assert_eq!(merge(&Groupings::new()), Groupings::new());
    }

    #[test]
    fn the_value_of_a_transaction_is_in_range() {
        let tx = |values: &[i64]| Transaction {
            outputs: values
                .iter()
                .map(|value| TxOut {
                    value: *value,
                    script_pub_key: Script::new(),
                })
                .collect(),
            ..Transaction::default()
        };
        assert_eq!(value_out(&tx(&[1, 2])), Ok(3));
        let wrong = Err(out_of_range("GetValueOut"));
        assert_eq!(value_out(&tx(&[-1])), wrong);
        let max = rbw_keys::amount::MAX_MONEY;
        assert_eq!(value_out(&tx(&[max])), Ok(max));
        assert_eq!(value_out(&tx(&[max, 1])), wrong);
    }
}
