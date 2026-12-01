//! Between the types of the link to `rbw-chain` and those of the wallet.

use rbw_chainlink as link;
use rbw_keys::serialize::Reader;
use rbw_keys::transaction::OutPoint;
use rbw_keys::{Transaction, Txid};
use rbw_walletdb::wallet_tx::BlockHash;

/// Where a block's transactions begin.
const HEADER_SIZE: usize = link::HEADER_SIZE;

pub(crate) fn block_hash(hash: &link::BlockHash) -> BlockHash {
    BlockHash(*hash.as_bytes())
}

pub(crate) fn to_link(hash: &BlockHash) -> link::BlockHash {
    link::BlockHash::from_bytes(hash.0)
}

pub(crate) fn txid(txid: &link::Txid) -> Txid {
    Txid(*txid.as_bytes())
}

pub(crate) fn txid_to_link(txid: &Txid) -> link::Txid {
    link::Txid::from_bytes(txid.0)
}

pub(crate) fn out_point_to_link(output: &OutPoint) -> link::OutPoint {
    link::OutPoint {
        txid: txid_to_link(&output.txid),
        vout: output.index,
    }
}

/// The transaction in these bytes; `None` when they are none. The link has compared its txid.
pub(crate) fn transaction(raw: &link::RawTransaction) -> Option<Transaction> {
    let mut reader = Reader::new(raw.bytes());
    let transaction = Transaction::unserialize(&mut reader, /* allow_witness */ true).ok()?;
    reader.is_empty().then_some(transaction)
}

/// What the node takes the transaction as.
pub(crate) fn to_raw(transaction: &Transaction) -> Option<link::RawTransaction> {
    link::RawTransaction::checked(transaction.to_bytes(), &txid_to_link(&transaction.txid()))
}

/// The transactions of a block; `None` when what is behind its header is no list of them.
pub(crate) fn transactions(block: &link::RawBlock) -> Option<Vec<Transaction>> {
    let mut reader = Reader::new(block.bytes().get(HEADER_SIZE..)?);
    let transactions = reader
        .vector(|reader| Transaction::unserialize(reader, /* allow_witness */ true))
        .ok()?;
    reader.is_empty().then_some(transactions)
}

/// Parents before children, else as they come.
pub(crate) fn parents_first(transactions: Vec<Transaction>) -> Vec<(Txid, Transaction)> {
    use std::collections::HashMap;

    let mut left: Vec<Option<(Txid, Transaction)>> = transactions
        .into_iter()
        .map(|transaction| Some((transaction.txid(), transaction)))
        .collect();
    let at: HashMap<Txid, usize> = left
        .iter()
        .enumerate()
        .filter_map(|(at, entry)| entry.as_ref().map(|(txid, _)| (*txid, at)))
        .collect();
    let mut out = Vec::with_capacity(left.len());
    // The way down to a parent that is left, and how many inputs of each on it were looked at.
    let mut way: Vec<(usize, usize)> = Vec::new();
    for first in 0..left.len() {
        way.push((first, 0));
        while let Some((here, input)) = way.last_mut() {
            let Some((_, transaction)) = left.get(*here).and_then(Option::as_ref) else {
                way.pop();
                continue;
            };
            let parent = transaction
                .inputs
                .get(*input)
                .map(|spent| at.get(&spent.prevout.txid).copied());
            match parent {
                Some(parent) => {
                    *input = input.saturating_add(1);
                    // Nothing spends itself: a txid cannot be in what it is the hash of.
                    if let Some(parent) = parent {
                        way.push((parent, 0));
                    }
                }
                None => {
                    let here = *here;
                    way.pop();
                    out.extend(left.get_mut(here).and_then(Option::take));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbw_keys::{TxIn, TxOut};

    fn spending(prevouts: &[OutPoint], value: i64) -> Transaction {
        Transaction {
            inputs: prevouts
                .iter()
                .map(|prevout| TxIn {
                    prevout: *prevout,
                    ..TxIn::default()
                })
                .collect(),
            outputs: vec![TxOut {
                value,
                ..TxOut::default()
            }],
            ..Transaction::default()
        }
    }

    fn output(transaction: &Transaction) -> OutPoint {
        OutPoint {
            txid: transaction.txid(),
            index: 0,
        }
    }

    #[test]
    fn parents_come_first_and_everything_comes_once() {
        let elsewhere = OutPoint {
            txid: Txid([7; 32]),
            index: 1,
        };
        let a = spending(&[elsewhere], 1);
        let b = spending(&[output(&a)], 2);
        let c = spending(&[output(&a), output(&b)], 3);
        let d = spending(&[elsewhere], 4);
        for order in [
            [&a, &b, &c, &d],
            [&d, &c, &b, &a],
            [&c, &a, &d, &b],
            [&b, &c, &a, &d],
        ] {
            let sorted = parents_first(order.into_iter().cloned().collect());
            assert_eq!(sorted.len(), 4);
            let place = |of: &Transaction| {
                let txid = of.txid();
                sorted.iter().position(|(other, _)| *other == txid)
            };
            assert!(place(&a) < place(&b));
            assert!(place(&b) < place(&c));
            assert!(place(&d).is_some());
            assert!(sorted.iter().all(|(txid, tx)| tx.txid() == *txid));
        }
    }

    #[test]
    fn a_long_chain_is_no_deep_call() {
        let mut chain = vec![spending(
            &[OutPoint {
                txid: Txid([1; 32]),
                index: 0,
            }],
            1,
        )];
        for value in 2..20_000 {
            let last = chain.last().map(output).unwrap_or_default();
            chain.push(spending(&[last], value));
        }
        chain.reverse();
        let sorted = parents_first(chain.clone());
        chain.reverse();
        assert_eq!(
            sorted.into_iter().map(|(_, tx)| tx).collect::<Vec<_>>(),
            chain
        );
    }

    #[test]
    fn a_transaction_is_the_same_on_the_other_side() {
        let transaction = spending(
            &[OutPoint {
                txid: Txid([9; 32]),
                index: 3,
            }],
            5,
        );
        let raw = to_raw(&transaction).unwrap();
        assert_eq!(super::transaction(&raw), Some(transaction));
    }
}
