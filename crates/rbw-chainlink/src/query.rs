//! A question's name and operands.

use crate::hash::{BlockHash, OutPoint, Txid};
use crate::wallet::{FILTERS_MAX, TRANSACTIONS_MAX};
use crate::wire::{Reader, put_hash, put_out_point, put_txid};

/// How many outputs one question may name: what a batch to the node holds (`spec/04` CS-081).
pub const COINS_MAX: usize = 1000;

/// A question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Query {
    BestHash,
    HashAt(u32),
    Header(BlockHash),
    RawBlock(BlockHash),
    Coins {
        outputs: Vec<OutPoint>,
        include_mempool: bool,
    },
    RawTransaction(Txid),
    TransactionBlock(Txid),
    Mempool,
    Transactions(Vec<Txid>),
    HasFilters,
    Filters {
        first: BlockHash,
        count: u32,
    },
}

impl Query {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::BestHash => "best_hash",
            Self::HashAt(_) => "hash_at",
            Self::Header(_) => "header",
            Self::RawBlock(_) => "raw_block",
            Self::Coins { .. } => "coins",
            Self::RawTransaction(_) => "raw_transaction",
            Self::TransactionBlock(_) => "transaction_block",
            Self::Mempool => "mempool",
            Self::Transactions(_) => "transactions",
            Self::HasFilters => "has_filters",
            Self::Filters { .. } => "filters",
        }
    }

    pub(crate) fn operands(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::BestHash | Self::Mempool | Self::HasFilters => {}
            Self::HashAt(height) => out.extend_from_slice(&height.to_be_bytes()),
            Self::Header(hash) | Self::RawBlock(hash) => put_hash(&mut out, hash),
            Self::Coins {
                outputs,
                include_mempool,
            } => {
                out.push(u8::from(*include_mempool));
                for output in outputs {
                    put_out_point(&mut out, output);
                }
            }
            Self::RawTransaction(txid) | Self::TransactionBlock(txid) => put_txid(&mut out, txid),
            Self::Transactions(txids) => {
                for txid in txids {
                    put_txid(&mut out, txid);
                }
            }
            Self::Filters { first, count } => {
                put_hash(&mut out, first);
                out.extend_from_slice(&count.to_be_bytes());
            }
        }
        out
    }

    /// The question of this name with these operands, if it is one.
    pub(crate) fn read(name: &[u8], operands: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(operands);
        let query = match name {
            b"best_hash" => Self::BestHash,
            b"hash_at" => Self::HashAt(reader.u32()?),
            b"header" => Self::Header(reader.block_hash()?),
            b"raw_block" => Self::RawBlock(reader.block_hash()?),
            b"coins" => {
                let include_mempool = reader.flag()?;
                let count = operands.len().checked_sub(1)? / 36;
                if count > COINS_MAX {
                    return None;
                }
                let outputs = (0..count)
                    .map(|_| reader.out_point())
                    .collect::<Option<_>>()?;
                Self::Coins {
                    outputs,
                    include_mempool,
                }
            }
            b"raw_transaction" => Self::RawTransaction(reader.txid()?),
            b"transaction_block" => Self::TransactionBlock(reader.txid()?),
            b"mempool" => Self::Mempool,
            b"transactions" => Self::Transactions(txids(&mut reader, TRANSACTIONS_MAX)?),
            b"has_filters" => Self::HasFilters,
            b"filters" => {
                let first = reader.block_hash()?;
                let count = reader.u32()?;
                if count > FILTERS_MAX {
                    return None;
                }
                Self::Filters { first, count }
            }
            _ => return None,
        };
        reader.end(query)
    }
}

/// All that is left, as txids.
pub(crate) fn txids(reader: &mut Reader<'_>, max: usize) -> Option<Vec<Txid>> {
    let rest = reader.rest();
    if !rest.len().is_multiple_of(32) || rest.len() / 32 > max {
        return None;
    }
    let mut reader = Reader::new(rest);
    (0..rest.len() / 32).map(|_| reader.txid()).collect()
}

#[cfg(test)]
mod tests {
    use super::{COINS_MAX, Query};
    use crate::hash::{BlockHash, OutPoint, Txid};
    use crate::wallet::{FILTERS_MAX, TRANSACTIONS_MAX};

    fn output(n: u8) -> OutPoint {
        OutPoint {
            txid: Txid::from_bytes([n; 32]),
            vout: u32::from(n),
        }
    }

    #[test]
    fn a_question_is_read_as_it_was_written() {
        let coins = |count: usize, include_mempool| Query::Coins {
            outputs: (0..count).map(|n| output((n % 251) as u8)).collect(),
            include_mempool,
        };
        for query in [
            Query::BestHash,
            Query::HashAt(0),
            Query::HashAt(u32::MAX),
            Query::Header(BlockHash::from_bytes([1; 32])),
            Query::RawBlock(BlockHash::from_bytes([2; 32])),
            coins(0, true),
            coins(1, false),
            coins(COINS_MAX, true),
            Query::RawTransaction(Txid::from_bytes([3; 32])),
            Query::TransactionBlock(Txid::from_bytes([4; 32])),
            Query::Mempool,
            Query::Transactions(vec![Txid::from_bytes([5; 32])]),
            Query::Transactions(vec![Txid::from_bytes([6; 32]); TRANSACTIONS_MAX]),
            Query::HasFilters,
            Query::Filters {
                first: BlockHash::from_bytes([7; 32]),
                count: FILTERS_MAX,
            },
        ] {
            let operands = query.operands();
            let read = Query::read(query.name().as_bytes(), &operands);
            assert_eq!(read.as_ref(), Some(&query), "{}", query.name());
            // Not with a byte more, nor with one less.
            let more = [&operands[..], b"\0"].concat();
            assert_eq!(Query::read(query.name().as_bytes(), &more), None);
            if let Some((_, less)) = operands.split_last() {
                assert_eq!(Query::read(query.name().as_bytes(), less), None);
            }
        }
    }

    #[test]
    fn anything_else_is_no_question() {
        assert_eq!(Query::read(b"", b""), None);
        assert_eq!(Query::read(b"stop", b""), None);
        assert_eq!(Query::read(b"coins", b""), None);
        assert_eq!(Query::read(b"coins", b"\x02"), None);
        let mut many = vec![0];
        many.resize(1 + 36 * (COINS_MAX + 1), 0);
        assert_eq!(Query::read(b"coins", &many), None);
        // None of them is a question, and it is cheap to answer.
        assert!(Query::read(b"transactions", b"").is_some());
        let many = vec![0; 32 * (TRANSACTIONS_MAX + 1)];
        assert_eq!(Query::read(b"transactions", &many), None);
        let many = [&[4; 32][..], &(FILTERS_MAX + 1).to_be_bytes()].concat();
        assert_eq!(Query::read(b"filters", &many), None);
    }
}
