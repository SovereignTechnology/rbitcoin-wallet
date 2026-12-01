//! A question's name and operands.

use crate::hash::{BlockHash, OutPoint, Txid};
use crate::wire::{Reader, put_hash, put_out_point};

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
        }
    }

    pub(crate) fn operands(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::BestHash => {}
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
            Self::RawTransaction(txid) | Self::TransactionBlock(txid) => {
                out.extend_from_slice(txid.as_bytes());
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
            _ => return None,
        };
        reader.end(query)
    }
}

#[cfg(test)]
mod tests {
    use super::{COINS_MAX, Query};
    use crate::hash::{BlockHash, OutPoint, Txid};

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
    }
}
