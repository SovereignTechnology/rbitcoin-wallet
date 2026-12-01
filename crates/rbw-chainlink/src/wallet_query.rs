//! The name and the operands of a wallet's question.

use crate::block::RawTransaction;
use crate::hash::{BlockHash, OutPoint, Txid};
use crate::query::COINS_MAX;
use crate::tx::txid_of;
use crate::wallet::{ENTRIES_MAX, FILTERS_MAX, TRANSACTIONS_MAX};
use crate::wire::{Reader, put_hash, put_out_point, put_txid};

/// A question that only a wallet process asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WalletQuery {
    WaitForTip {
        known: BlockHash,
        millis: u32,
    },
    State,
    MaxTime(BlockHash),
    FirstAtLeast {
        min_time: i64,
        min_height: u32,
    },
    Mempool,
    Transactions(Vec<Txid>),
    MempoolEntries(Vec<Txid>),
    MempoolCluster(Txid),
    Spenders(Vec<OutPoint>),
    Policy,
    FeeEstimate {
        target: u32,
        conservative: bool,
    },
    HasFilters,
    Filters {
        first: BlockHash,
        count: u32,
    },
    Broadcast {
        transaction: RawTransaction,
        any_fee: bool,
    },
}

impl WalletQuery {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::WaitForTip { .. } => "wait_for_tip",
            Self::State => "state",
            Self::MaxTime(_) => "max_time",
            Self::FirstAtLeast { .. } => "first_at_least",
            Self::Mempool => "mempool",
            Self::Transactions(_) => "transactions",
            Self::MempoolEntries(_) => "mempool_entries",
            Self::MempoolCluster(_) => "mempool_cluster",
            Self::Spenders(_) => "spenders",
            Self::Policy => "policy",
            Self::FeeEstimate { .. } => "fee_estimate",
            Self::HasFilters => "has_filters",
            Self::Filters { .. } => "filters",
            Self::Broadcast { .. } => "broadcast",
        }
    }

    pub(crate) fn operands(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::State | Self::Mempool | Self::Policy | Self::HasFilters => {}
            Self::WaitForTip { known, millis } => {
                put_hash(&mut out, known);
                out.extend_from_slice(&millis.to_be_bytes());
            }
            Self::MaxTime(hash) => put_hash(&mut out, hash),
            Self::FirstAtLeast {
                min_time,
                min_height,
            } => {
                out.extend_from_slice(&min_time.to_be_bytes());
                out.extend_from_slice(&min_height.to_be_bytes());
            }
            Self::Transactions(txids) | Self::MempoolEntries(txids) => {
                for txid in txids {
                    put_txid(&mut out, txid);
                }
            }
            Self::MempoolCluster(txid) => put_txid(&mut out, txid),
            Self::Spenders(outputs) => {
                for output in outputs {
                    put_out_point(&mut out, output);
                }
            }
            Self::FeeEstimate {
                target,
                conservative,
            } => {
                out.extend_from_slice(&target.to_be_bytes());
                out.push(u8::from(*conservative));
            }
            Self::Filters { first, count } => {
                put_hash(&mut out, first);
                out.extend_from_slice(&count.to_be_bytes());
            }
            Self::Broadcast {
                transaction,
                any_fee,
            } => {
                out.push(u8::from(*any_fee));
                out.extend_from_slice(transaction.bytes());
            }
        }
        out
    }

    /// The question of this name with these operands, if it is one.
    pub(crate) fn read(name: &[u8], operands: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(operands);
        let query = match name {
            b"wait_for_tip" => Self::WaitForTip {
                known: reader.block_hash()?,
                millis: reader.u32()?,
            },
            b"state" => Self::State,
            b"max_time" => Self::MaxTime(reader.block_hash()?),
            b"first_at_least" => Self::FirstAtLeast {
                min_time: reader.i64()?,
                min_height: reader.u32()?,
            },
            b"mempool" => Self::Mempool,
            b"transactions" => Self::Transactions(txids(&mut reader, TRANSACTIONS_MAX)?),
            b"mempool_entries" => Self::MempoolEntries(txids(&mut reader, ENTRIES_MAX)?),
            b"mempool_cluster" => Self::MempoolCluster(reader.txid()?),
            b"spenders" => {
                let count = operands.len() / 36;
                if count > COINS_MAX {
                    return None;
                }
                let outputs = (0..count)
                    .map(|_| reader.out_point())
                    .collect::<Option<_>>()?;
                Self::Spenders(outputs)
            }
            b"policy" => Self::Policy,
            b"fee_estimate" => Self::FeeEstimate {
                target: reader.u32()?,
                conservative: reader.flag()?,
            },
            b"has_filters" => Self::HasFilters,
            b"filters" => {
                let first = reader.block_hash()?;
                let count = reader.u32()?;
                if count > FILTERS_MAX {
                    return None;
                }
                Self::Filters { first, count }
            }
            b"broadcast" => {
                let any_fee = reader.flag()?;
                let bytes = reader.rest().to_vec();
                let txid = txid_of(&bytes)?;
                Self::Broadcast {
                    transaction: RawTransaction::checked(bytes, &txid)?,
                    any_fee,
                }
            }
            _ => return None,
        };
        reader.end(query)
    }
}

/// All that is left, as txids.
fn txids(reader: &mut Reader<'_>, max: usize) -> Option<Vec<Txid>> {
    let rest = reader.rest();
    if !rest.len().is_multiple_of(32) || rest.len() / 32 > max {
        return None;
    }
    let mut reader = Reader::new(rest);
    (0..rest.len() / 32).map(|_| reader.txid()).collect()
}

#[cfg(test)]
mod tests {
    use rbw_coreutil::try_parse_hex;

    use super::WalletQuery;
    use crate::block::RawTransaction;
    use crate::hash::{BlockHash, OutPoint, Txid};
    use crate::query::{COINS_MAX, Query};
    use crate::tx::txid_of;
    use crate::wallet::{ENTRIES_MAX, FILTERS_MAX, TRANSACTIONS_MAX};

    /// The coinbase of block 0 (`core:src/kernel/chainparams.cpp:37-68`).
    const COINBASE: &str = concat!(
        "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d",
        "04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e20",
        "6272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a0100",
        "0000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4",
        "f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000"
    );

    fn transaction() -> RawTransaction {
        let bytes = try_parse_hex(COINBASE).unwrap();
        let txid = txid_of(&bytes).unwrap();
        RawTransaction::checked(bytes, &txid).unwrap()
    }

    fn txids(count: usize) -> Vec<Txid> {
        (0..count)
            .map(|n| Txid::from_bytes([(n % 251) as u8; 32]))
            .collect()
    }

    fn outputs(count: usize) -> Vec<OutPoint> {
        txids(count)
            .into_iter()
            .map(|txid| OutPoint { txid, vout: 7 })
            .collect()
    }

    #[test]
    fn a_question_is_read_as_it_was_written() {
        for query in [
            WalletQuery::WaitForTip {
                known: BlockHash::from_bytes([1; 32]),
                millis: u32::MAX,
            },
            WalletQuery::State,
            WalletQuery::MaxTime(BlockHash::from_bytes([2; 32])),
            WalletQuery::FirstAtLeast {
                min_time: -7200,
                min_height: 3,
            },
            WalletQuery::Mempool,
            WalletQuery::Transactions(txids(1)),
            WalletQuery::Transactions(txids(TRANSACTIONS_MAX)),
            WalletQuery::MempoolEntries(txids(2)),
            WalletQuery::MempoolEntries(txids(ENTRIES_MAX)),
            WalletQuery::MempoolCluster(Txid::from_bytes([3; 32])),
            WalletQuery::Spenders(outputs(1)),
            WalletQuery::Spenders(outputs(COINS_MAX)),
            WalletQuery::Policy,
            WalletQuery::FeeEstimate {
                target: 1008,
                conservative: true,
            },
            WalletQuery::HasFilters,
            WalletQuery::Filters {
                first: BlockHash::from_bytes([4; 32]),
                count: FILTERS_MAX,
            },
            WalletQuery::Broadcast {
                transaction: transaction(),
                any_fee: true,
            },
        ] {
            let operands = query.operands();
            let name = query.name().as_bytes();
            assert_eq!(WalletQuery::read(name, &operands).as_ref(), Some(&query));
            // Not with a byte more, nor with one less; and never a question that another process may ask.
            let more = [&operands[..], b"\0"].concat();
            assert_eq!(WalletQuery::read(name, &more), None, "{}", query.name());
            if let Some((_, less)) = operands.split_last() {
                assert_eq!(WalletQuery::read(name, less), None, "{}", query.name());
            }
            assert_eq!(Query::read(name, &operands), None, "{}", query.name());
        }
    }

    #[test]
    fn lists_have_an_end() {
        for (name, len) in [
            (&b"transactions"[..], 32 * (TRANSACTIONS_MAX + 1)),
            (b"mempool_entries", 32 * (ENTRIES_MAX + 1)),
            (b"spenders", 36 * (COINS_MAX + 1)),
        ] {
            assert_eq!(WalletQuery::read(name, &vec![0; len]), None);
            // None of them is a question, and it is cheap to answer.
            assert!(WalletQuery::read(name, b"").is_some());
        }
        let many = [&[4; 32][..], &(FILTERS_MAX + 1).to_be_bytes()].concat();
        assert_eq!(WalletQuery::read(b"filters", &many), None);
        assert_eq!(WalletQuery::read(b"best_hash", b""), None);
        assert_eq!(WalletQuery::read(b"", b""), None);
        assert_eq!(WalletQuery::read(b"broadcast", b"\x01"), None);
        assert_eq!(WalletQuery::read(b"broadcast", b""), None);
    }
}
