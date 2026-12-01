//! A wallet transaction: the `tx` record and its witness variants (`CWalletTx`, `spec/05` sections 4.6 and 4.7).

use std::collections::BTreeMap;
use std::fmt;

use rbw_coreutil::locale_independent_atoi;
use rbw_keys::serialize::{
    DeserializeError, Reader, Sink, SizeCounter, write_bytes, write_compact_size,
};
use rbw_keys::transaction::{Transaction, Txid, Wtxid};

use crate::codec::{DecodeError, end, read_i32, read_slice};

/// The hash of a block, in memory order. `Display` is the reversed hexadecimal users see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct BlockHash(pub [u8; 32]);

impl BlockHash {
    /// `uint256::ZERO`.
    pub const ZERO: Self = Self([0; 32]);
    /// `uint256::ONE` (`core:src/uint256.cpp:35`): the byte 1 and 31 zeros.
    pub const ONE: Self = {
        let mut bytes = [0; 32];
        bytes[0] = 1;
        Self(bytes)
    };
}

impl fmt::Display for BlockHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut reversed = self.0;
        reversed.reverse();
        f.write_str(&rbw_coreutil::hex_str(&reversed))
    }
}

/// `TxState` (`core:src/wallet/transaction.h:29-81`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxState {
    /// In a block of the active chain. The height is not stored: it is -1 until the chain is asked.
    Confirmed {
        /// The block.
        block: BlockHash,
        /// Its height, or -1.
        height: i32,
        /// The position in it.
        position: i32,
    },
    /// In the mempool. It is stored as [`TxState::Inactive`].
    InMempool,
    /// In conflict with a block's transaction.
    BlockConflicted {
        /// The block.
        block: BlockHash,
        /// Its height, or -1.
        height: i32,
    },
    /// In neither.
    Inactive {
        /// The user gave it up.
        abandoned: bool,
    },
    /// Any other pair of hash and index, kept as it is (WF-064).
    Unrecognized {
        /// The stored hash.
        block: BlockHash,
        /// The stored index.
        index: i32,
    },
}

impl TxState {
    /// `TxStateInterpretSerialized` (`core:src/wallet/transaction.h:87-100`).
    pub fn from_stored(block: BlockHash, index: i32) -> Self {
        if block == BlockHash::ZERO {
            if index == 0 {
                return Self::Inactive { abandoned: false };
            }
        } else if block == BlockHash::ONE {
            if index == -1 {
                return Self::Inactive { abandoned: true };
            }
        } else if index >= 0 {
            return Self::Confirmed {
                block,
                height: -1,
                position: index,
            };
        } else if index == -1 {
            return Self::BlockConflicted { block, height: -1 };
        }
        Self::Unrecognized { block, index }
    }

    /// `TxStateSerializedBlockHash` and `TxStateSerializedIndex` (`core:src/wallet/transaction.h:103-125`).
    pub fn stored(self) -> (BlockHash, i32) {
        match self {
            Self::Inactive { abandoned: true } => (BlockHash::ONE, -1),
            Self::Inactive { abandoned: false } | Self::InMempool => (BlockHash::ZERO, 0),
            Self::Confirmed {
                block, position, ..
            } => (block, position),
            Self::BlockConflicted { block, .. } => (block, -1),
            Self::Unrecognized { block, index } => (block, index),
        }
    }
}

/// A transaction that is not a witness variant of the one it was given to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotAVariant;

/// `CWalletTx` without what is only in memory but the states of [`TxState`]. `Debug` shows nothing of it.
#[derive(Clone, PartialEq, Eq)]
pub struct WalletTx {
    txid: Txid,
    wtxid: Wtxid,
    canonical: Transaction,
    /// The other witness variants.
    others: BTreeMap<Wtxid, Transaction>,
    /// The state.
    pub state: TxState,
    /// `from`, obsolete.
    pub from: Option<Vec<u8>>,
    /// `message`, obsolete.
    pub message: Option<Vec<u8>>,
    /// `comment`, from the `comment` argument of `sendtoaddress`.
    pub comment: Option<Vec<u8>>,
    /// `to`, from its `comment_to` argument.
    pub comment_to: Option<Vec<u8>>,
    /// The transaction this one replaces.
    pub replaces: Option<Txid>,
    /// The transaction that replaces this one.
    pub replaced_by: Option<Txid>,
    /// Messages of BIP 21 links.
    pub messages: Vec<Vec<u8>>,
    /// BIP 70 payment requests.
    pub payment_requests: Vec<Vec<u8>>,
    /// The position in the list of transactions, -1 when there is none.
    pub order_pos: i64,
    /// When the wallet first saw it.
    pub time_received: u32,
    /// The time that is shown, 0 when it is `time_received`.
    pub time_smart: u32,
}

impl fmt::Debug for WalletTx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WalletTx(<redacted>)")
    }
}

/// `GetTransactionWeight` (`core:src/consensus/validation.h`): three times the size without witnesses and the size with.
fn weight(tx: &Transaction) -> usize {
    let mut stripped = SizeCounter::default();
    tx.serialize(&mut stripped, false);
    stripped.0.saturating_mul(3).saturating_add(tx.total_size())
}

/// `CMerkleTx::Unserialize` (`core:src/wallet/transaction.h:174-187`): read and forgotten.
fn skip_merkle_tx(reader: &mut Reader<'_>) -> Result<(), DeserializeError> {
    Transaction::unserialize(reader, true)?;
    reader.array::<32>()?;
    reader.vector(|r| r.array::<32>())?;
    read_i32(reader)?;
    Ok(())
}

impl WalletTx {
    /// A new one (`core:src/wallet/transaction.h:239-245`), with no position and no times.
    pub fn new(tx: Transaction, state: TxState) -> Self {
        Self {
            txid: tx.txid(),
            wtxid: tx.wtxid(),
            canonical: tx,
            others: BTreeMap::new(),
            state,
            from: None,
            message: None,
            comment: None,
            comment_to: None,
            replaces: None,
            replaced_by: None,
            messages: Vec::new(),
            payment_requests: Vec::new(),
            order_pos: -1,
            time_received: 0,
            time_smart: 0,
        }
    }

    /// `GetHash`.
    pub fn txid(&self) -> Txid {
        self.txid
    }

    /// `GetWitnessHash`: of the canonical variant.
    pub fn wtxid(&self) -> Wtxid {
        self.wtxid
    }

    /// `GetTx`: the canonical variant.
    pub fn tx(&self) -> &Transaction {
        &self.canonical
    }

    /// `GetTxs`: every witness variant, in the order of their identifiers.
    pub fn variants(&self) -> BTreeMap<Wtxid, &Transaction> {
        self.others
            .iter()
            .map(|(id, tx)| (*id, tx))
            .chain([(self.wtxid, &self.canonical)])
            .collect()
    }

    /// Adds a witness variant. `false` when it is known.
    pub fn add_variant(&mut self, tx: Transaction) -> Result<bool, NotAVariant> {
        if tx.txid() != self.txid {
            return Err(NotAVariant);
        }
        let id = tx.wtxid();
        if id == self.wtxid || self.others.contains_key(&id) {
            return Ok(false);
        }
        self.others.insert(id, tx);
        Ok(true)
    }

    /// Makes the variant the canonical one: the one a block confirmed (`core:src/wallet/transaction.cpp:69-75`). `false` when
    /// there is no such variant.
    pub fn set_canonical(&mut self, wtxid: Wtxid) -> bool {
        if wtxid == self.wtxid {
            return true;
        }
        let Some(tx) = self.others.remove(&wtxid) else {
            return false;
        };
        let before = std::mem::replace(&mut self.canonical, tx);
        self.others.insert(self.wtxid, before);
        self.wtxid = wtxid;
        true
    }

    /// `RecomputeCanonical` (`core:src/wallet/transaction.cpp:98-108`), for a transaction that no block confirms: a variant with
    /// a witness before one without, then the least weight, then the lowest identifier. Whether it changed.
    pub fn recompute_canonical(&mut self) -> bool {
        let best = self
            .variants()
            .into_iter()
            .min_by_key(|(id, tx)| (!tx.has_witness(), weight(tx), *id))
            .map_or(self.wtxid, |(id, _)| id);
        best != self.wtxid && self.set_canonical(best)
    }

    /// `isInactive`, for an abandoned one too (`core:src/wallet/transaction.h`).
    pub fn is_inactive(&self) -> bool {
        matches!(self.state, TxState::Inactive { .. })
    }

    /// `isAbandoned`.
    pub fn is_abandoned(&self) -> bool {
        matches!(self.state, TxState::Inactive { abandoned: true })
    }

    /// `Serialize` (`core:src/wallet/transaction.h:273-304`): the value of the `tx` record.
    pub fn encode(&self) -> Vec<u8> {
        let mut strings: BTreeMap<&[u8], Vec<u8>> = BTreeMap::new();
        for (name, value) in [
            ("from", &self.from),
            ("message", &self.message),
            ("comment", &self.comment),
            ("to", &self.comment_to),
        ] {
            if let Some(value) = value {
                strings.insert(name.as_bytes(), value.clone());
            }
        }
        for (name, value) in [
            ("replaces_txid", self.replaces),
            ("replaced_by_txid", self.replaced_by),
        ] {
            if let Some(value) = value {
                strings.insert(name.as_bytes(), value.to_string().into_bytes());
            }
        }
        strings.insert(b"fromaccount", Vec::new());
        if self.order_pos != -1 {
            strings.insert(b"n", self.order_pos.to_string().into_bytes());
        }
        if self.time_smart != 0 {
            strings.insert(b"timesmart", self.time_smart.to_string().into_bytes());
        }
        let count = |len: usize| u64::try_from(len).unwrap_or(u64::MAX);
        let (block, index) = self.state.stored();

        let mut out = Vec::new();
        self.canonical.serialize(&mut out, true);
        out.put(&block.0);
        write_compact_size(&mut out, 0);
        out.put(&index.to_le_bytes());
        write_compact_size(&mut out, 0);
        write_compact_size(&mut out, count(strings.len()));
        for (name, value) in &strings {
            write_bytes(&mut out, name);
            write_bytes(&mut out, value);
        }
        write_compact_size(
            &mut out,
            count(
                self.messages
                    .len()
                    .saturating_add(self.payment_requests.len()),
            ),
        );
        for (name, list) in [
            ("Message", &self.messages),
            ("PaymentRequest", &self.payment_requests),
        ] {
            for value in list {
                write_bytes(&mut out, name.as_bytes());
                write_bytes(&mut out, value);
            }
        }
        out.put(&0_u32.to_le_bytes());
        out.put(&self.time_received.to_le_bytes());
        out.put(&[0, 0]);
        out
    }

    /// `Unserialize` (`core:src/wallet/transaction.h:306-349`), without the variants. Bytes after the last field are refused
    /// (WF-040).
    ///
    /// The old vectors of merkle branches and earlier transactions are read and dropped, as in Core; so are the
    /// names `fromaccount` and `spent`. A name that is there twice counts with its first value, as in a `std::map`.
    pub fn decode(value: &[u8]) -> Result<Self, DecodeError> {
        let mut reader = Reader::new(value);
        let reader = &mut reader;
        let tx = Transaction::unserialize(reader, true)?;
        let block = BlockHash(reader.array()?);
        reader.vector(|r| r.array::<32>())?;
        let index = read_i32(reader)?;
        reader.vector(skip_merkle_tx)?;
        let mut strings: BTreeMap<&[u8], &[u8]> = BTreeMap::new();
        for _ in 0..reader.compact_size()? {
            let name = read_slice(reader)?;
            let value = read_slice(reader)?;
            strings.entry(name).or_insert(value);
        }
        let messages = reader.vector(|r| Ok((read_slice(r)?, read_slice(r)?)))?;
        reader.u32()?;
        let time_received = reader.u32()?;
        reader.u8()?;
        reader.u8()?;

        let mut out = Self::new(tx, TxState::from_stored(block, index));
        out.time_received = time_received;
        for (name, value) in strings {
            let number = || locale_independent_atoi::<i64>(&String::from_utf8_lossy(value));
            let txid = || std::str::from_utf8(value).ok().and_then(Txid::from_hex);
            match name {
                b"fromaccount" | b"spent" => {}
                b"n" => out.order_pos = number(),
                b"timesmart" => {
                    // The assignment of an `int64_t` to an `unsigned int`.
                    let [a, b, c, d, ..] = number().to_le_bytes();
                    out.time_smart = u32::from_le_bytes([a, b, c, d]);
                }
                b"from" => out.from = Some(value.to_vec()),
                b"message" => out.message = Some(value.to_vec()),
                b"comment" => out.comment = Some(value.to_vec()),
                b"to" => out.comment_to = Some(value.to_vec()),
                b"replaces_txid" => out.replaces = txid(),
                b"replaced_by_txid" => out.replaced_by = txid(),
                _ => {
                    return Err(DecodeError::Rule(
                        "Unexpected value in CWalletTx strings value map",
                    ));
                }
            }
        }
        for (name, value) in messages {
            match name {
                b"Message" => out.messages.push(value.to_vec()),
                b"PaymentRequest" => out.payment_requests.push(value.to_vec()),
                _ => {
                    return Err(DecodeError::Rule(
                        "Unknown type in CWalletTx messages and requests vector",
                    ));
                }
            }
        }
        end(reader)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests;
