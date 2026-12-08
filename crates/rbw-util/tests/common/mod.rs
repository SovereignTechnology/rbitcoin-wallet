//! A chain in a list, for the methods that ask about one.

#![allow(dead_code)]

use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, Sender};
use std::time::Duration;

use rbw_chainlink::{
    BasicFilter, BlockFilter, BlockHash, ChainSource, Coin, Header, Mempool, OutPoint, QueryError,
    RawBlock, RawTransaction, Txid, sha256d,
};
use rbw_keys::amount::COIN;
use rbw_keys::transaction::decode_tx;
use rbw_keys::{Script, TxOut};

/// A transaction that differs from the others by `seed`, with this many outputs.
pub fn transaction(seed: u32, outputs: u8) -> RawTransaction {
    let mut raw = 2u32.to_le_bytes().to_vec();
    raw.push(1);
    raw.extend_from_slice(&[0x11; 32]);
    raw.extend_from_slice(&seed.to_le_bytes());
    raw.push(0);
    raw.extend_from_slice(&[0xff; 4]);
    raw.push(outputs);
    for _ in 0..outputs {
        raw.extend_from_slice(&1u64.to_le_bytes());
        raw.extend_from_slice(&[1, 0x51]);
    }
    raw.extend_from_slice(&[0; 4]);
    let txid = Txid::from_bytes(sha256d(&[&raw]));
    RawTransaction::checked(raw, &txid).unwrap()
}

pub fn merkle_root(transactions: &[RawTransaction]) -> [u8; 32] {
    let mut level: Vec<[u8; 32]> = transactions.iter().map(|t| *t.txid().as_bytes()).collect();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| sha256d(&[&pair[0], pair.last().unwrap()]))
            .collect();
    }
    level[0]
}

/// A block of these.
pub fn block(nonce: u32, transactions: &[RawTransaction]) -> RawBlock {
    block_with_root(nonce, transactions, merkle_root(transactions))
}

pub fn block_with_root(nonce: u32, transactions: &[RawTransaction], root: [u8; 32]) -> RawBlock {
    let mut raw = vec![0x20; 36];
    raw.extend_from_slice(&root);
    raw.extend_from_slice(&[0x33; 8]);
    raw.extend_from_slice(&nonce.to_le_bytes());
    let hash = BlockHash::from_bytes(sha256d(&[&raw]));
    raw.push(u8::try_from(transactions.len()).unwrap());
    for transaction in transactions {
        raw.extend_from_slice(transaction.bytes());
    }
    RawBlock::unchecked(raw, &hash).unwrap()
}

/// How long one end of a [`Gate`] waits for the other, so that a test that fails does not hang.
pub const PATIENCE: Duration = Duration::from_secs(60);

/// Says that something was asked for, and waits.
pub struct Gate {
    pub asked: Mutex<Sender<()>>,
    pub go: Mutex<Receiver<()>>,
}

/// What the chain holds; every question that came.
#[derive(Default)]
pub struct List {
    /// The blocks that were connected, in order.
    pub active: Vec<BlockHash>,
    pub blocks: HashMap<BlockHash, RawBlock>,
    /// Blocks off the active chain.
    pub stale: BTreeSet<BlockHash>,
    /// Blocks of which the node has the header alone.
    pub headers_only: BTreeSet<BlockHash>,
    pub transactions: HashMap<Txid, RawTransaction>,
    /// The blocks of the transactions that are in one.
    pub blocks_of: HashMap<Txid, BlockHash>,
    pub unspent: BTreeSet<(Txid, u32)>,
    /// What the node lists of its mempool.
    pub mempool: Option<Vec<Txid>>,
    /// The filters of blocks, if there is an index of them.
    pub filters: Option<HashMap<BlockHash, BasicFilter>>,
    /// Filters are asked for, and then waited for.
    pub gate: Option<Gate>,
    pub fails: Mutex<Option<QueryError>>,
    pub asked: Mutex<Vec<&'static str>>,
}

impl List {
    /// Adds a block of the active chain with these, all of their outputs unspent.
    pub fn connect(&mut self, nonce: u32, transactions: &[RawTransaction]) -> BlockHash {
        let block = block(nonce, transactions);
        let hash = *block.hash();
        self.active.push(hash);
        self.blocks.insert(hash, block);
        for transaction in transactions {
            let txid = *transaction.txid();
            self.transactions.insert(txid, transaction.clone());
            self.blocks_of.insert(txid, hash);
            for vout in 0..transaction.output_count() {
                self.unspent.insert((txid, vout));
            }
        }
        hash
    }

    /// Spends every output of it.
    pub fn spend(&mut self, txid: &Txid) {
        self.unspent.retain(|(of, _)| of != txid);
    }

    /// The output of a transaction that is known.
    fn output(&self, out_point: &OutPoint) -> Option<TxOut> {
        let raw = self.transactions.get(&out_point.txid)?;
        let transaction = decode_tx(raw.bytes(), false, true)?;
        let index = usize::try_from(out_point.vout).unwrap();
        transaction.outputs.get(index).cloned()
    }

    pub fn take_asked(&self) -> Vec<&'static str> {
        std::mem::take(&mut self.asked.lock().unwrap())
    }

    fn note(&self, question: &'static str) -> Result<(), QueryError> {
        self.asked.lock().unwrap().push(question);
        self.fails.lock().unwrap().clone().map_or(Ok(()), Err)
    }
}

impl ChainSource for List {
    fn best_hash(&self) -> Result<BlockHash, QueryError> {
        self.note("best_hash")?;
        Ok(*self.active.last().unwrap())
    }

    fn hash_at(&self, height: u32) -> Result<Option<BlockHash>, QueryError> {
        self.note("hash_at")?;
        Ok(self.active.get(usize::try_from(height).unwrap()).copied())
    }

    fn header(&self, hash: &BlockHash) -> Result<Option<Header>, QueryError> {
        self.note("header")?;
        Ok(self.blocks.get(hash).map(|block| {
            let only = self.headers_only.contains(hash);
            Header {
                hash: *hash,
                prev: Some(block.prev()),
                height: self
                    .active
                    .iter()
                    .position(|it| it == hash)
                    .map_or(Some(1), |at| u32::try_from(at).ok()),
                confirmations: if self.stale.contains(hash) || only {
                    -1
                } else {
                    1
                },
                time: 0,
                median_time: 0,
                chain_work: [0; 32],
                tx_count: if only {
                    0
                } else {
                    u32::try_from(block.txids().unwrap().len()).unwrap()
                },
                bytes: block.header().try_into().unwrap(),
            }
        }))
    }

    fn raw_block(&self, hash: &BlockHash) -> Result<RawBlock, QueryError> {
        self.note("raw_block")?;
        if self.headers_only.contains(hash) {
            return Err(QueryError::BlockUnavailable);
        }
        let block = self.blocks.get(hash).cloned();
        block.ok_or(QueryError::BlockUnknown)
    }

    fn coins(
        &self,
        outputs: &[OutPoint],
        include_mempool: bool,
    ) -> Result<Vec<Option<Coin>>, QueryError> {
        self.note("coins")?;
        assert!(!include_mempool, "Core looks at the chain alone");
        assert!(outputs.len() <= rbw_chainlink::COINS_MAX);
        Ok(outputs
            .iter()
            .map(|output| {
                let unspent = self.unspent.contains(&(output.txid, output.vout));
                let spent = self.output(output).unwrap_or(TxOut {
                    value: 1,
                    script_pub_key: Script::from([0x51].as_slice()),
                });
                unspent.then(|| Coin {
                    value: spent.value,
                    value_text: format!("{}.{:08}", spent.value / COIN, spent.value % COIN),
                    script: spent.script_pub_key.as_bytes().to_vec(),
                    coinbase: false,
                    confirmations: 1,
                    best_block: BlockHash::from_bytes([1; 32]),
                })
            })
            .collect())
    }

    fn raw_transaction(&self, txid: &Txid) -> Result<Option<RawTransaction>, QueryError> {
        self.note("raw_transaction")?;
        Ok(self.transactions.get(txid).cloned())
    }

    fn transaction_block(&self, txid: &Txid) -> Result<Option<BlockHash>, QueryError> {
        self.note("transaction_block")?;
        Ok(self.blocks_of.get(txid).copied())
    }

    fn mempool(&self) -> Result<Option<Mempool>, QueryError> {
        self.note("mempool")?;
        Ok(self
            .mempool
            .clone()
            .map(|txids| Mempool { sequence: 1, txids }))
    }

    fn transactions(&self, txids: &[Txid]) -> Result<Vec<Option<RawTransaction>>, QueryError> {
        self.note("transactions")?;
        assert!(txids.len() <= rbw_chainlink::TRANSACTIONS_MAX);
        Ok(txids
            .iter()
            .map(|txid| self.transactions.get(txid).cloned())
            .collect())
    }

    fn has_filters(&self) -> Result<bool, QueryError> {
        self.note("has_filters")?;
        Ok(self.filters.is_some())
    }

    fn filters(&self, first: &BlockHash, count: u32) -> Result<Vec<BlockFilter>, QueryError> {
        self.note("filters")?;
        if let Some(Gate { asked, go }) = &self.gate {
            asked.lock().unwrap().send(()).unwrap();
            go.lock().unwrap().recv_timeout(PATIENCE).unwrap();
        }
        assert!((1..=rbw_chainlink::FILTERS_MAX).contains(&count));
        let at = self.active.iter().position(|it| it == first).unwrap();
        let filters = self.filters.as_ref().unwrap();
        Ok(self.active[at..]
            .iter()
            .take(usize::try_from(count).unwrap())
            .map(|block| BlockFilter {
                block: *block,
                filter: filters.get(block).cloned(),
            })
            .collect())
    }
}
