//! An unspent output as a candidate: `COutput` and `OutputSet` (`core:src/wallet/coinselection.h`).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use rbw_keys::{OutPoint, TxOut};

use crate::error::Violation;
use crate::feerate::FeeRate;

/// What the wallet knows of one of its unspent outputs: the arguments of `COutput`'s constructors
/// (`core:src/wallet/coinselection.h:75`).
#[derive(Clone)]
pub struct Utxo {
    /// Which output.
    pub outpoint: OutPoint,
    /// The output.
    pub txout: TxOut,
    /// Confirmations. Zero means unconfirmed, and below zero the confirmations of a transaction in conflict with it.
    pub depth: i32,
    /// The size in virtual bytes of a signed input that spends it, -1 if it is not known.
    pub input_bytes: i32,
    /// Whether the wallet knows how to spend it, the keys aside.
    pub solvable: bool,
    /// Whether it is safe to spend. An unconfirmed output from others, or of a replacement, is not.
    pub safe: bool,
    /// The wallet's time of the transaction.
    pub time: i64,
    /// Whether this wallet sent the transaction.
    pub from_me: bool,
}

impl fmt::Debug for Utxo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Utxo(<redacted>)")
    }
}

/// An unspent output and what it costs to spend it: `COutput` (`core:src/wallet/coinselection.h:28-128`).
#[derive(Clone)]
pub struct Output {
    utxo: Utxo,
    fee: Option<i64>,
    long_term_fee: i64,
    ancestor_bump_fees: i64,
}

impl Output {
    /// An output without a fee and so without an effective value (`core:src/wallet/coinselection.h:75`).
    pub const fn new(utxo: Utxo) -> Self {
        Self {
            utxo,
            fee: None,
            long_term_fee: 0,
            ancestor_bump_fees: 0,
        }
    }

    /// An output that is spent at a fee rate (`core:src/wallet/coinselection.h:75-90`). The fee is zero if the size is
    /// not known.
    pub fn with_feerate(utxo: Utxo, feerate: FeeRate) -> Self {
        let fee = if utxo.input_bytes < 0 {
            0
        } else {
            feerate.fee(utxo.input_bytes)
        };
        Self {
            fee: Some(fee),
            ..Self::new(utxo)
        }
    }

    /// An output that is spent for these fees (`core:src/wallet/coinselection.h:92-99`). Core allows no fees for an output
    /// of unknown size and any from zero up for one of a size above zero.
    pub fn with_fees(utxo: Utxo, fees: i64) -> Result<Self, Violation> {
        let allowed = (utxo.input_bytes < 0 && fees == 0) || (utxo.input_bytes > 0 && fees >= 0);
        if !allowed {
            return Err(Violation::FeesAndSize);
        }
        Ok(Self {
            fee: Some(fees),
            ..Self::new(utxo)
        })
    }

    /// What the wallet knows of it.
    pub const fn utxo(&self) -> &Utxo {
        &self.utxo
    }

    /// Which output.
    pub const fn outpoint(&self) -> OutPoint {
        self.utxo.outpoint
    }

    /// The amount of the output.
    pub const fn value(&self) -> i64 {
        self.utxo.txout.value
    }

    /// `ApplyBumpFee` (`core:src/wallet/coinselection.h:106-114`): adds what the unconfirmed ancestors need to get to the
    /// fee rate. A second call adds its fee as well and forgets the first in [`Output::ancestor_bump_fees`], as in Core.
    pub fn apply_bump_fee(&mut self, bump_fee: i64) -> Result<(), Violation> {
        if bump_fee < 0 {
            return Err(Violation::NegativeBumpFee);
        }
        let fee = self.fee()?;
        self.ancestor_bump_fees = bump_fee;
        self.fee = Some(fee.saturating_add(bump_fee));
        Ok(())
    }

    /// `GetFee` (`core:src/wallet/coinselection.h:116-120`): the fee to spend it, with the bump fee.
    pub fn fee(&self) -> Result<i64, Violation> {
        self.fee.ok_or(Violation::NoFee)
    }

    /// `GetEffectiveValue` (`core:src/wallet/coinselection.h:122-126`): the amount without the fee.
    pub fn effective_value(&self) -> Result<i64, Violation> {
        Ok(self.value().saturating_sub(self.fee()?))
    }

    /// `HasEffectiveValue` (`core:src/wallet/coinselection.h:128`).
    pub const fn has_effective_value(&self) -> bool {
        self.fee.is_some()
    }

    /// `long_term_fee`: the fee to spend it at the long-term fee rate. Zero before it is in a group.
    pub const fn long_term_fee(&self) -> i64 {
        self.long_term_fee
    }

    /// Sets [`Output::long_term_fee`]. A group does this for its outputs.
    pub const fn set_long_term_fee(&mut self, fee: i64) {
        self.long_term_fee = fee;
    }

    /// `ancestor_bump_fees`: the bump fee that was last applied.
    pub const fn ancestor_bump_fees(&self) -> i64 {
        self.ancestor_bump_fees
    }
}

impl fmt::Debug for Output {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Output(<redacted>)")
    }
}

/// Outputs by outpoint: `OutputSet` (`core:src/wallet/coinselection.h:321-326`). The order is that of the outpoints,
/// which is that of the bytes of the txid in memory and then of the index.
#[derive(Clone, Default)]
pub struct OutputSet(BTreeMap<OutPoint, Arc<Output>>);

impl OutputSet {
    /// An empty set.
    pub const fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// Adds an output, unless one with its outpoint is there. True if it was added.
    pub fn insert(&mut self, output: Arc<Output>) -> bool {
        let outpoint = output.outpoint();
        if self.0.contains_key(&outpoint) {
            return false;
        }
        self.0.insert(outpoint, output);
        true
    }

    /// Whether an output is in the set.
    pub fn contains(&self, outpoint: &OutPoint) -> bool {
        self.0.contains_key(outpoint)
    }

    /// The number of outputs.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The outputs in order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &Arc<Output>> {
        self.0.values()
    }
}

impl FromIterator<Arc<Output>> for OutputSet {
    fn from_iter<I: IntoIterator<Item = Arc<Output>>>(outputs: I) -> Self {
        let mut set = Self::new();
        for output in outputs {
            set.insert(output);
        }
        set
    }
}

impl fmt::Debug for OutputSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OutputSet({} outputs)", self.len())
    }
}
