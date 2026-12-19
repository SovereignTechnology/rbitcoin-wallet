//! A node the tests play, behind what `rbw-chain` answers.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rbw_chainlink::{
    Ancestor, BasicFilter, BlockFilter, BlockHash, Broadcast, ChainSource, ChainState, Coin,
    FeeEstimate, Header, Mempool, MempoolEntry, OutPoint, Policy, QueryError, RawBlock,
    RawTransaction, Txid, WalletChain, merkle_root, pow_ok, sha256d, txid_of,
};
use rbw_keys::serialize::{Sink, write_compact_size};
use rbw_keys::{Transaction, TxIn, TxOut};

use crate::convert;

#[derive(Clone)]
struct Block {
    header: [u8; 80],
    prev: Option<BlockHash>,
    height: u32,
    time: u32,
    txs: Vec<Transaction>,
}

#[derive(Default)]
pub(crate) struct Inner {
    blocks: HashMap<BlockHash, Block>,
    active: Vec<BlockHash>,
    mempool: Option<Vec<Transaction>>,
    /// What the node says it takes, if that is not the usual.
    pub(crate) policy: Option<Policy>,
    /// The estimate of the lower kind.
    pub(crate) estimate: Option<i64>,
    made: u32,
    asked: BTreeMap<&'static str, usize>,
    hook: Option<Hook>,
    forgotten: HashSet<BlockHash>,
    pub(crate) away: bool,
    pub(crate) refuse: Option<(i32, String)>,
    pub(crate) sent: Vec<(Txid, bool)>,
    pub(crate) pruned: Option<u32>,
    pub(crate) initial_download: bool,
    /// There is an index of filters, and these blocks are not in it.
    pub(crate) unfiltered: Option<HashSet<BlockHash>>,
}

/// Called with the name of each question before it is answered.
type Hook = Arc<dyn Fn(&PlayedNode, &'static str) + Send + Sync>;

#[derive(Default)]
pub(crate) struct PlayedNode {
    inner: Mutex<Inner>,
    moved: Condvar,
}

/// A transaction that spends these outputs and has `outputs` of its own, of 1000 satoshis and what `n` says.
pub(crate) fn spend(inputs: &[rbw_keys::OutPoint], outputs: usize, n: u32) -> Transaction {
    Transaction {
        inputs: inputs
            .iter()
            .map(|prevout| TxIn {
                prevout: *prevout,
                sequence: u32::MAX,
                ..TxIn::default()
            })
            .collect(),
        outputs: vec![
            TxOut {
                value: 1000,
                ..TxOut::default()
            };
            outputs
        ],
        lock_time: n,
        ..Transaction::default()
    }
}

pub(crate) fn out(transaction: &Transaction, index: u32) -> rbw_keys::OutPoint {
    rbw_keys::OutPoint {
        txid: transaction.txid(),
        index,
    }
}

/// An output of nobody's.
pub(crate) fn elsewhere(n: u8) -> rbw_keys::OutPoint {
    rbw_keys::OutPoint {
        txid: rbw_keys::Txid([n; 32]),
        index: 0,
    }
}

impl PlayedNode {
    /// A chain of a genesis block and `blocks` more, with an empty mempool.
    pub(crate) fn new(blocks: usize) -> Arc<Self> {
        let node = Arc::new(Self::default());
        node.lock().mempool = Some(Vec::new());
        for _ in 0..=blocks {
            node.mine(&[]);
        }
        node
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn ask(&self, name: &'static str) -> Result<MutexGuard<'_, Inner>, QueryError> {
        let hook = {
            let mut inner = self.lock();
            let count = inner.asked.entry(name).or_default();
            *count = count.saturating_add(1);
            inner.hook.clone()
        };
        if let Some(hook) = hook {
            hook(self, name);
        }
        let inner = self.lock();
        if inner.away {
            return Err(QueryError::NotServing);
        }
        Ok(inner)
    }

    /// How often a question was asked.
    pub(crate) fn asked(&self, name: &'static str) -> usize {
        self.lock().asked.get(name).copied().unwrap_or_default()
    }

    /// `hook` is called before each question is answered.
    pub(crate) fn hook(&self, hook: impl Fn(&Self, &'static str) + Send + Sync + 'static) {
        self.lock().hook = Some(Arc::new(hook));
    }

    pub(crate) fn unhook(&self) {
        self.lock().hook = None;
    }

    /// Something happens once, before the `nth` answer from now on to a question of this name.
    pub(crate) fn once(
        &self,
        question: &'static str,
        nth: usize,
        act: impl Fn(&Self) + Send + Sync + 'static,
    ) {
        let at = self.asked(question).saturating_add(nth);
        self.hook(move |node, name| {
            if name == question && node.asked(question) == at {
                act(node);
            }
        });
    }

    /// The tip.
    pub(crate) fn tip(&self) -> BlockHash {
        *self.lock().active.last().unwrap()
    }

    pub(crate) fn at(&self, height: usize) -> BlockHash {
        self.lock().active[height]
    }

    /// A block on the tip with these transactions, which leave the mempool with what contradicts them.
    pub(crate) fn mine(&self, txs: &[Transaction]) -> BlockHash {
        let prev = self.lock().active.last().copied();
        let hash = self.make(prev, txs);
        self.lock().active.push(hash);
        self.clean(txs);
        self.moved.notify_all();
        hash
    }

    /// A block that is nowhere yet.
    fn make(&self, prev: Option<BlockHash>, txs: &[Transaction]) -> BlockHash {
        let mut inner = self.lock();
        inner.made = inner.made.saturating_add(1);
        let made = inner.made;
        let height = prev.map_or(0, |prev| inner.blocks[&prev].height + 1);
        let coinbase = Transaction {
            inputs: vec![TxIn {
                prevout: rbw_keys::OutPoint {
                    txid: rbw_keys::Txid([0; 32]),
                    index: u32::MAX,
                },
                script_sig: made.to_le_bytes().to_vec().into(),
                ..TxIn::default()
            }],
            outputs: vec![TxOut {
                value: 5000,
                ..TxOut::default()
            }],
            ..Transaction::default()
        };
        // After the birthday of any wallet a test makes: a wallet does not look into a block from before it
        // (`core:src/wallet/wallet.cpp:1582-1584`), and one at 1_000_000 hid every payment of the tests.
        let time = 2_000_000_000 + 600 * made;
        let mut all = vec![coinbase];
        all.extend_from_slice(txs);
        let txids: Vec<Txid> = all
            .iter()
            .map(|tx| txid_of(&tx.to_bytes()).expect("the fixture's transactions parse"))
            .collect();
        let root = merkle_root(&txids);
        let mut header = [0u8; 80];
        header[..4].copy_from_slice(&1u32.to_le_bytes());
        if let Some(prev) = &prev {
            header[4..36].copy_from_slice(prev.as_bytes());
        }
        header[36..68].copy_from_slice(&root);
        header[68..72].copy_from_slice(&time.to_le_bytes());
        header[72..76].copy_from_slice(&0x207f_ffffu32.to_le_bytes());
        let hash = loop {
            let hash = BlockHash::from_bytes(sha256d(&[&header]));
            if pow_ok(&header, None) {
                break hash;
            }
            let nonce = u32::from_le_bytes(header[76..80].try_into().unwrap()).wrapping_add(1);
            header[76..80].copy_from_slice(&nonce.to_le_bytes());
        };
        inner.blocks.insert(
            hash,
            Block {
                header,
                prev,
                height,
                time,
                txs: all,
            },
        );
        hash
    }

    fn clean(&self, txs: &[Transaction]) {
        let spent: HashSet<rbw_keys::OutPoint> = txs
            .iter()
            .flat_map(|tx| tx.inputs.iter().map(|input| input.prevout))
            .collect();
        let mined: HashSet<rbw_keys::Txid> = txs.iter().map(Transaction::txid).collect();
        let mut inner = self.lock();
        let Some(mempool) = &mut inner.mempool else {
            return;
        };
        let mut gone = HashSet::new();
        loop {
            let before = gone.len();
            mempool.retain(|tx| {
                let mine = mined.contains(&tx.txid());
                let contradicts = tx.inputs.iter().any(|input| {
                    spent.contains(&input.prevout) || gone.contains(&input.prevout.txid)
                });
                if contradicts && !mine {
                    gone.insert(tx.txid());
                }
                !contradicts && !mine
            });
            if gone.len() == before {
                break;
            }
        }
    }

    /// Another chain: from `height` up, blocks with these transactions. The transactions of the blocks that go come back into the
    /// mempool unless they are in the new ones.
    pub(crate) fn reorganize(&self, height: usize, blocks: &[&[Transaction]]) {
        let mut back = Vec::new();
        let mut prev = {
            let mut inner = self.lock();
            let gone = inner.active.split_off(height);
            for hash in &gone {
                back.extend(inner.blocks[hash].txs.iter().skip(1).cloned());
            }
            inner.active.last().copied()
        };
        if let Some(mempool) = &mut self.lock().mempool {
            mempool.extend(back);
        }
        for txs in blocks {
            let hash = self.make(prev, txs);
            self.lock().active.push(hash);
            self.clean(txs);
            prev = Some(hash);
        }
        self.moved.notify_all();
    }

    /// Into the mempool.
    pub(crate) fn submit(&self, transaction: &Transaction) {
        if let Some(mempool) = &mut self.lock().mempool {
            mempool.push(transaction.clone());
        }
    }

    /// Out of the mempool.
    pub(crate) fn evict(&self, transaction: &Transaction) {
        if let Some(mempool) = &mut self.lock().mempool {
            mempool.retain(|other| other != transaction);
        }
    }

    /// The node shows no mempool, or an empty one.
    pub(crate) fn show_mempool(&self, show: bool) {
        self.lock().mempool = show.then(Vec::new);
    }

    /// The whole mempool.
    pub(crate) fn fill_mempool(&self, transactions: Vec<Transaction>) {
        self.lock().mempool = Some(transactions);
    }

    /// The node has lost a block that is not on its chain.
    pub(crate) fn forget(&self, hash: BlockHash) {
        self.lock().forgotten.insert(hash);
    }
}

impl Inner {
    fn known(&self, hash: &BlockHash) -> Option<&Block> {
        if self.forgotten.contains(hash) {
            return None;
        }
        self.blocks.get(hash)
    }

    fn is_active(&self, hash: &BlockHash) -> bool {
        self.active.contains(hash)
    }

    fn max_time(&self, hash: &BlockHash) -> Option<i64> {
        let mut block = self.known(hash)?;
        let mut max = block.time;
        while let Some(prev) = &block.prev {
            block = self.blocks.get(prev)?;
            max = max.max(block.time);
        }
        Some(i64::from(max))
    }

    /// The transactions of the mempool and the chain.
    fn everything(&self) -> impl Iterator<Item = &Transaction> {
        self.mempool
            .iter()
            .flatten()
            .chain(self.active.iter().flat_map(|hash| &self.blocks[hash].txs))
    }

    fn anywhere(&self, txid: &Txid) -> Option<&Transaction> {
        let txid = convert::txid(txid);
        self.everything().find(|tx| tx.txid() == txid)
    }

    fn entry(&self, txid: &Txid) -> Option<MempoolEntry> {
        let mempool = self.mempool.as_ref()?;
        let txid = convert::txid(txid);
        let tx = mempool.iter().find(|tx| tx.txid() == txid)?;
        let depends: Vec<Txid> = mempool
            .iter()
            .filter(|other| {
                tx.inputs
                    .iter()
                    .any(|input| input.prevout.txid == other.txid())
            })
            .map(|other| convert::txid_to_link(&other.txid()))
            .collect();
        let spent_by: Vec<Txid> = mempool
            .iter()
            .filter(|other| other.inputs.iter().any(|input| input.prevout.txid == txid))
            .map(|other| convert::txid_to_link(&other.txid()))
            .collect();
        Some(MempoolEntry {
            size: 100,
            fee: 10,
            modified_fee: 10,
            ancestor_count: depends.len() as u64 + 1,
            ancestor_size: 100 * (depends.len() as u64 + 1),
            ancestor_fees: 10 * (depends.len() as i64 + 1),
            descendant_count: spent_by.len() as u64 + 1,
            descendant_size: 100 * (spent_by.len() as u64 + 1),
            descendant_fees: 10 * (spent_by.len() as i64 + 1),
            time: 1,
            replaceable: tx.inputs.iter().any(|input| input.sequence < 0xffff_fffe),
            depends,
            spent_by,
        })
    }
}

impl ChainSource for PlayedNode {
    fn best_hash(&self) -> Result<BlockHash, QueryError> {
        Ok(*self.ask("best_hash")?.active.last().unwrap())
    }

    fn hash_at(&self, height: u32) -> Result<Option<BlockHash>, QueryError> {
        Ok(self.ask("hash_at")?.active.get(height as usize).copied())
    }

    fn header(&self, hash: &BlockHash) -> Result<Option<Header>, QueryError> {
        let inner = self.ask("header")?;
        let Some(block) = inner.known(hash) else {
            return Ok(None);
        };
        let confirmations = if inner.is_active(hash) {
            inner.active.len() as i64 - i64::from(block.height)
        } else {
            -1
        };
        Ok(Some(Header {
            hash: *hash,
            prev: block.prev,
            height: Some(block.height),
            confirmations,
            time: block.time,
            median_time: i64::from(block.time) - 3000,
            chain_work: [0; 32],
            tx_count: block.txs.len() as u32,
            bytes: block.header,
        }))
    }

    fn raw_block(&self, hash: &BlockHash) -> Result<RawBlock, QueryError> {
        let inner = self.ask("raw_block")?;
        let block = inner.known(hash).ok_or(QueryError::BlockUnknown)?;
        if inner.pruned.is_some_and(|height| block.height < height) {
            return Err(QueryError::BlockPruned);
        }
        let mut bytes = block.header.to_vec();
        write_compact_size(&mut bytes, block.txs.len() as u64);
        for tx in &block.txs {
            bytes.put(&tx.to_bytes());
        }
        RawBlock::checked(bytes, hash).ok_or(QueryError::BlockUnavailable)
    }

    fn coins(
        &self,
        outputs: &[OutPoint],
        include_mempool: bool,
    ) -> Result<Vec<Option<Coin>>, QueryError> {
        assert!(!include_mempool && outputs.len() <= rbw_chainlink::COINS_MAX);
        let inner = self.ask("coins")?;
        let spent: HashSet<rbw_keys::OutPoint> = inner
            .active
            .iter()
            .flat_map(|hash| &inner.blocks[hash].txs)
            .flat_map(|tx| tx.inputs.iter().map(|input| input.prevout))
            .collect();
        Ok(outputs
            .iter()
            .map(|output| {
                let (height, at, tx) = inner.active.iter().enumerate().find_map(|(h, hash)| {
                    let txs = &inner.blocks[hash].txs;
                    let at = txs
                        .iter()
                        .position(|tx| convert::txid_to_link(&tx.txid()) == output.txid)?;
                    Some((h, at, &txs[at]))
                })?;
                if spent.contains(&out(tx, output.vout)) {
                    return None;
                }
                let of = tx.outputs.get(output.vout as usize)?;
                Some(Coin {
                    value: of.value,
                    value_text: String::new(),
                    script: of.script_pub_key.as_bytes().to_vec(),
                    coinbase: at == 0,
                    confirmations: (inner.active.len() - height) as u32,
                    best_block: *inner.active.last().unwrap(),
                })
            })
            .collect())
    }

    fn raw_transaction(&self, txid: &Txid) -> Result<Option<RawTransaction>, QueryError> {
        Ok(self
            .ask("raw_transaction")?
            .anywhere(txid)
            .and_then(convert::to_raw))
    }

    fn transaction_block(&self, _txid: &Txid) -> Result<Option<BlockHash>, QueryError> {
        panic!("a wallet does not ask this")
    }

    fn mempool(&self) -> Result<Option<Mempool>, QueryError> {
        let inner = self.ask("mempool")?;
        Ok(inner.mempool.as_ref().map(|mempool| Mempool {
            sequence: 1,
            txids: mempool
                .iter()
                .map(|tx| convert::txid_to_link(&tx.txid()))
                .collect(),
        }))
    }

    fn transactions(&self, txids: &[Txid]) -> Result<Vec<Option<RawTransaction>>, QueryError> {
        assert!(txids.len() <= rbw_chainlink::TRANSACTIONS_MAX);
        let inner = self.ask("transactions")?;
        let all: HashMap<Txid, &Transaction> = inner
            .everything()
            .map(|tx| (convert::txid_to_link(&tx.txid()), tx))
            .collect();
        Ok(txids
            .iter()
            .map(|txid| all.get(txid).copied().and_then(convert::to_raw))
            .collect())
    }

    fn has_filters(&self) -> Result<bool, QueryError> {
        Ok(self.ask("has_filters")?.unfiltered.is_some())
    }

    /// Filters of the outputs' scripts: the inputs spend nothing that is in a block.
    fn filters(&self, first: &BlockHash, count: u32) -> Result<Vec<BlockFilter>, QueryError> {
        assert!(count <= rbw_chainlink::FILTERS_MAX);
        let inner = self.ask("filters")?;
        let blocks: Vec<BlockHash> = match inner.active.iter().position(|it| it == first) {
            Some(at) => inner.active[at..]
                .iter()
                .take(count as usize)
                .copied()
                .collect(),
            None if inner.blocks.contains_key(first) => vec![*first],
            None => Vec::new(),
        };
        Ok(blocks
            .into_iter()
            .map(|block| {
                let there = inner
                    .unfiltered
                    .as_ref()
                    .is_some_and(|without| !without.contains(&block));
                let outputs = inner.blocks[&block].txs.iter().flat_map(|tx| &tx.outputs);
                let scripts = outputs.map(|output| output.script_pub_key.as_bytes());
                let filter = there.then(|| {
                    BasicFilter::of_scripts(scripts.filter(|script| !script.is_empty()), &block)
                });
                BlockFilter { block, filter }
            })
            .collect())
    }
}

impl WalletChain for PlayedNode {
    fn wait_for_tip(&self, known: &BlockHash, wait: Duration) -> Result<(), QueryError> {
        let until = Instant::now() + wait;
        let mut inner = self.ask("wait_for_tip")?;
        while inner.active.last() == Some(known) {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            inner = self
                .moved
                .wait_timeout(inner, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        Ok(())
    }

    fn state(&self) -> Result<ChainState, QueryError> {
        let inner = self.ask("state")?;
        Ok(ChainState {
            blocks: inner.active.len() as u32 - 1,
            headers: inner.active.len() as u32 - 1,
            initial_download: inner.initial_download,
            pruned: inner.pruned.is_some(),
            prune_height: inner.pruned,
        })
    }

    fn max_time(&self, hash: &BlockHash) -> Result<Option<i64>, QueryError> {
        Ok(self.ask("max_time")?.max_time(hash))
    }

    fn first_at_least(
        &self,
        min_time: i64,
        min_height: u32,
    ) -> Result<Option<BlockHash>, QueryError> {
        let inner = self.ask("first_at_least")?;
        Ok(inner
            .active
            .iter()
            .skip(min_height as usize)
            .find(|hash| inner.max_time(hash).is_some_and(|time| time >= min_time))
            .copied())
    }

    /// As `rbw-chain` answers it: of a block of the active chain alone.
    fn ancestors(
        &self,
        block: &BlockHash,
        from: u32,
        count: u32,
    ) -> Result<Option<Vec<Ancestor>>, QueryError> {
        assert!(count <= rbw_chainlink::ANCESTORS_MAX);
        let inner = self.ask("ancestors")?;
        if inner.known(block).is_none() || !inner.is_active(block) {
            return Ok(None);
        }
        let mut ancestors = Vec::new();
        let mut at = Some(*block);
        while let Some(hash) = at {
            let of = &inner.blocks[&hash];
            if of.height < from {
                break;
            }
            if of.height - from < count {
                ancestors.push(Ancestor {
                    hash,
                    max_time: inner.max_time(&hash).unwrap(),
                });
            }
            at = of.prev;
        }
        ancestors.reverse();
        Ok(Some(ancestors))
    }

    fn mempool_entries(&self, txids: &[Txid]) -> Result<Vec<Option<MempoolEntry>>, QueryError> {
        assert!(txids.len() <= rbw_chainlink::ENTRIES_MAX);
        let inner = self.ask("mempool_entries")?;
        Ok(txids.iter().map(|txid| inner.entry(txid)).collect())
    }

    fn mempool_cluster(&self, txid: &Txid) -> Result<Option<Vec<Txid>>, QueryError> {
        let inner = self.ask("mempool_cluster")?;
        if inner.entry(txid).is_none() {
            return Ok(None);
        }
        let mut all = vec![*txid];
        let mut at = 0;
        while let Some(entry) = all.get(at).and_then(|txid| inner.entry(txid)) {
            for next in entry.depends.into_iter().chain(entry.spent_by) {
                if !all.contains(&next) {
                    all.push(next);
                }
            }
            at += 1;
        }
        Ok(Some(all))
    }

    fn spenders(&self, outputs: &[OutPoint]) -> Result<Vec<Option<Txid>>, QueryError> {
        assert!(outputs.len() <= rbw_chainlink::COINS_MAX);
        let inner = self.ask("spenders")?;
        Ok(outputs
            .iter()
            .map(|output| {
                let spends = |tx: &&Transaction| {
                    tx.inputs
                        .iter()
                        .any(|input| convert::out_point_to_link(&input.prevout) == *output)
                };
                let spender = inner.mempool.iter().flatten().find(spends)?;
                Some(convert::txid_to_link(&spender.txid()))
            })
            .collect())
    }

    fn policy(&self) -> Result<Policy, QueryError> {
        let inner = self.ask("policy")?;
        Ok(inner.policy.unwrap_or(Policy {
            mempool_min_fee: 200,
            min_relay_fee: 100,
            incremental_relay_fee: 50,
            cluster_count: 64,
            cluster_size: 101_000,
        }))
    }

    fn fee_estimate(&self, target: u32, conservative: bool) -> Result<FeeEstimate, QueryError> {
        let inner = self.ask("fee_estimate")?;
        Ok(FeeEstimate {
            rate: inner
                .estimate
                .map(|rate| if conservative { 2 * rate } else { rate }),
            blocks: target,
        })
    }

    fn broadcast(
        &self,
        transaction: &RawTransaction,
        any_fee: bool,
    ) -> Result<Broadcast, QueryError> {
        let mut inner = self.ask("broadcast")?;
        inner.sent.push((*transaction.txid(), any_fee));
        if let Some((code, reason)) = inner.refuse.clone() {
            return Ok(Broadcast::Refused { code, reason });
        }
        let transaction = convert::transaction(transaction).unwrap();
        if let Some(mempool) = &mut inner.mempool
            && !mempool.contains(&transaction)
        {
            mempool.push(transaction);
        }
        Ok(Broadcast::Accepted)
    }
}
