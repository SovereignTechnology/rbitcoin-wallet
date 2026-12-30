//! A chain the tests play: blocks, reorganizations, a mempool, and the calls a wallet gets about them, in the order of
//! `spec/04a` CC-205. Calls wait in a queue until [`PlayedChain::deliver`], as Core's do.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};

use rbw_coinselect::FeeRate;
use rbw_keys::hash::hash256;
use rbw_keys::transaction::{MAX_SEQUENCE_NONFINAL, OutPoint};
use rbw_keys::{Script, Transaction, TxIn, TxOut, Txid};
use rbw_signerlink::Signer;
use rbw_walletdb::records::Locator;
use rbw_walletdb::wallet_tx::BlockHash;

use crate::chain::{
    Ancestry, BlockInfo, Chain, ChainError, Coin, CommonAncestor, FeeRateEstimation, FoundBlock,
    Host, PackageLimits, RbfState, RemovalReason, TxBroadcast,
};
use crate::error::WalletError;
use crate::mini_miner::{Cluster, MempoolTx, MiniMiner};
use crate::policy::{DUST_RELAY_TX_FEE, virtual_size_of};
use crate::wallet::Wallet;

#[derive(Clone)]
struct Block {
    hash: BlockHash,
    header: Vec<u8>,
    prev: Option<BlockHash>,
    height: i32,
    time: i64,
    max_time: i64,
    txs: Arc<Vec<Transaction>>,
    pruned: bool,
}

#[derive(Clone)]
enum Event {
    Connected(BlockHash),
    Disconnected(BlockHash),
    Added(Transaction),
    Removed(Transaction, RemovalReason),
    Tip,
}

#[derive(Default)]
struct Inner {
    blocks: BTreeMap<BlockHash, Block>,
    active: Vec<BlockHash>,
    mempool: Vec<Transaction>,
    events: VecDeque<Event>,
    wallets: Vec<Weak<Wallet>>,
    filters: Option<BTreeMap<BlockHash, BTreeSet<Vec<u8>>>>,
    made: u32,
    /// What the next broadcast answers, when it is a refusal.
    refuse: Option<String>,
    broadcast: Vec<(Txid, TxBroadcast)>,
    messages: Vec<String>,
    policy: Policy,
    /// What `find_coins` says of these coins while they are there, instead of the outputs: a node that lies.
    misreported: BTreeMap<OutPoint, TxOut>,
    /// What `find_transactions` gives for these txids instead of the transactions: nothing, or another one.
    answers: BTreeMap<Txid, Option<Transaction>>,
}

/// What the node is told, and what it expects.
#[derive(Clone)]
pub(crate) struct Policy {
    pub(crate) mempool_min_fee: i64,
    pub(crate) incremental_fee: i64,
    pub(crate) dust_fee: i64,
    pub(crate) limits: PackageLimits,
    pub(crate) cluster_count: usize,
    pub(crate) cluster_size: i64,
    /// The estimate of each target and kind, satoshis per 1000 virtual bytes: `(target, conservative)`.
    pub(crate) estimate: Option<fn(u32, bool) -> Option<i64>>,
    /// There is no mini miner, as with too large a cluster.
    pub(crate) no_bump_fees: bool,
    /// The node is in its initial block download.
    pub(crate) syncing: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            mempool_min_fee: 0,
            incremental_fee: 100,
            dust_fee: DUST_RELAY_TX_FEE,
            limits: PackageLimits {
                ancestors: 25,
                descendants: 25,
            },
            cluster_count: 64,
            cluster_size: 101_000,
            estimate: None,
            no_bump_fees: false,
            syncing: false,
        }
    }
}

/// The chain.
#[derive(Default)]
pub(crate) struct PlayedChain {
    inner: Mutex<Inner>,
    pub(crate) shutdown: AtomicBool,
    /// The chain does not answer.
    pub(crate) away: AtomicBool,
    pub(crate) relay_min_fee: AtomicI64,
    when_read: Mutex<Option<WhenRead>>,
}

/// What happens when a block is read for the next time, before it is.
type WhenRead = (BlockHash, Box<dyn FnOnce() + Send>);

/// A transaction that spends these and pays these.
pub(crate) fn tx(inputs: &[OutPoint], outputs: &[(i64, Script)]) -> Transaction {
    Transaction {
        inputs: inputs
            .iter()
            .map(|prevout| TxIn {
                prevout: *prevout,
                sequence: MAX_SEQUENCE_NONFINAL,
                ..TxIn::default()
            })
            .collect(),
        outputs: outputs
            .iter()
            .map(|(value, script)| TxOut {
                value: *value,
                script_pub_key: script.clone(),
            })
            .collect(),
        ..Transaction::default()
    }
}

/// An output of a transaction.
pub(crate) fn out(tx: &Transaction, index: u32) -> OutPoint {
    OutPoint {
        txid: tx.txid(),
        index,
    }
}

/// A script that is nobody's.
pub(crate) fn foreign(n: u8) -> Script {
    Script::new().op(0).data(&[n; 20])
}

impl PlayedChain {
    /// A chain of a genesis block and `blocks` more, ten minutes apart from 1,000,000.
    pub(crate) fn new(blocks: usize) -> Arc<Self> {
        let chain = Arc::new(Self::default());
        for _ in 0..=blocks {
            chain.mine(&foreign(0xee), &[]);
        }
        chain.lock().events.clear();
        chain
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn ask(&self) -> Result<MutexGuard<'_, Inner>, ChainError> {
        if self.away.load(Ordering::Relaxed) {
            return Err(ChainError::Away("The node does not answer".to_owned()));
        }
        Ok(self.lock())
    }

    /// There are block filters. As BIP158's, each holds the scripts its block pays and those of the outputs it spends,
    /// leaving out an empty one.
    pub(crate) fn with_filters(&self) {
        let mut inner = self.lock();
        let map = {
            let blocks = &inner.blocks;
            let outputs: BTreeMap<OutPoint, &TxOut> = blocks
                .values()
                .flat_map(|block| block.txs.iter())
                .flat_map(|tx| {
                    let txid = tx.txid();
                    (0u32..)
                        .zip(&tx.outputs)
                        .map(move |(index, out)| (OutPoint { txid, index }, out))
                })
                .collect();
            blocks
                .values()
                .map(|block| {
                    let paid = block.txs.iter().flat_map(|tx| &tx.outputs);
                    let spent = block
                        .txs
                        .iter()
                        .filter(|tx| !tx.is_coin_base())
                        .flat_map(|tx| &tx.inputs)
                        .filter_map(|input| outputs.get(&input.prevout).copied());
                    let scripts = paid
                        .chain(spent)
                        .map(|out| out.script_pub_key.as_bytes().to_vec())
                        .filter(|script| !script.is_empty())
                        .collect();
                    (block.hash, scripts)
                })
                .collect()
        };
        inner.filters = Some(map);
    }

    /// There are block filters, made without `hidden`: a node that lies in them.
    pub(crate) fn with_filters_hiding(&self, hidden: &Script) {
        self.with_filters();
        let mut inner = self.lock();
        for scripts in inner.filters.iter_mut().flat_map(BTreeMap::values_mut) {
            scripts.remove(hidden.as_bytes());
        }
    }

    /// Something happens when the block at a height is read for the next time.
    pub(crate) fn when_read(&self, height: usize, then: impl FnOnce() + Send + 'static) {
        *self.when_read.lock().unwrap() = Some((self.hash_at(height), Box::new(then)));
    }

    pub(crate) fn tip(&self) -> (BlockHash, i32) {
        let inner = self.lock();
        let hash = *inner.active.last().unwrap();
        (hash, i32::try_from(inner.active.len()).unwrap() - 1)
    }

    pub(crate) fn hash_at(&self, height: usize) -> BlockHash {
        self.lock().active[height]
    }

    /// The header of a block of the active chain, and its transactions.
    pub(crate) fn block_at(&self, height: usize) -> (Vec<u8>, Vec<Transaction>) {
        let inner = self.lock();
        let block = &inner.blocks[&inner.active[height]];
        (block.header.clone(), block.txs.to_vec())
    }

    pub(crate) fn broadcasts(&self) -> Vec<(Txid, TxBroadcast)> {
        self.lock().broadcast.clone()
    }

    pub(crate) fn messages(&self) -> Vec<String> {
        self.lock().messages.clone()
    }

    pub(crate) fn refuse(&self, text: &str) {
        self.lock().refuse = Some(text.to_owned());
    }

    /// From now on the node says that the coin is this output, value and script, as long as it has the coin.
    pub(crate) fn misreport(&self, coin: OutPoint, output: TxOut) {
        self.lock().misreported.insert(coin, output);
    }

    /// From now on the node does not give this transaction, as when it keeps it back or has pruned it.
    pub(crate) fn withhold(&self, txid: Txid) {
        self.lock().answers.insert(txid, None);
    }

    /// From now on the node gives another transaction when asked for this one.
    pub(crate) fn substitute(&self, txid: Txid, other: Transaction) {
        self.lock().answers.insert(txid, Some(other));
    }

    /// Changes what the node is told and expects.
    pub(crate) fn policy(&self, change: impl FnOnce(&mut Policy)) {
        change(&mut self.lock().policy);
    }

    /// The transactions of the mempool.
    pub(crate) fn mempool(&self) -> Vec<Transaction> {
        self.lock().mempool.clone()
    }

    /// A block on the tip, whose coinbase pays 50 coins to the script.
    pub(crate) fn mine(&self, script: &Script, txs: &[Transaction]) -> Transaction {
        self.mine_at(script, txs, None)
    }

    pub(crate) fn mine_at(
        &self,
        script: &Script,
        txs: &[Transaction],
        time: Option<i64>,
    ) -> Transaction {
        let mut inner = self.lock();
        let prev = inner.active.last().copied();
        let height = i32::try_from(inner.active.len()).unwrap();
        inner.made += 1;
        let mut coinbase = tx(
            &[OutPoint::default()],
            &[(50 * 100_000_000, script.clone())],
        );
        coinbase.inputs[0].script_sig = Script::new().int(i64::from(inner.made)).int(0x1234);
        coinbase.inputs[0].sequence = u32::MAX;
        let mut all = vec![coinbase.clone()];
        all.extend(txs.iter().cloned());
        let time = time.unwrap_or(1_000_000 + i64::from(height) * 600);
        let parent = prev.map_or(0, |hash| inner.blocks[&hash].max_time);
        let header = header(prev, &all, time, inner.made);
        let hash = BlockHash(hash256(&header));
        let block = Block {
            hash,
            header,
            prev,
            height,
            time,
            max_time: parent.max(time),
            txs: Arc::new(all),
            pruned: false,
        };
        Self::connect(&mut inner, block);
        inner.events.push_back(Event::Tip);
        coinbase
    }

    fn connect(inner: &mut Inner, block: Block) {
        let mined: BTreeSet<Txid> = block.txs.iter().map(Transaction::txid).collect();
        let spent: BTreeSet<OutPoint> = block
            .txs
            .iter()
            .flat_map(|tx| &tx.inputs)
            .map(|input| input.prevout)
            .collect();
        let (gone, left): (Vec<_>, Vec<_>) = std::mem::take(&mut inner.mempool)
            .into_iter()
            .partition(|tx| {
                mined.contains(&tx.txid())
                    || tx.inputs.iter().any(|input| spent.contains(&input.prevout))
            });
        inner.mempool = left;
        for tx in gone {
            if !mined.contains(&tx.txid()) {
                inner
                    .events
                    .push_back(Event::Removed(tx, RemovalReason::Conflict));
            }
        }
        inner.events.push_back(Event::Connected(block.hash));
        inner.active.push(block.hash);
        inner.blocks.insert(block.hash, block);
    }

    /// The last `count` blocks go, and their transactions go back to the mempool when `readmit`.
    pub(crate) fn disconnect(&self, count: usize, readmit: bool) {
        let mut inner = self.lock();
        for _ in 0..count {
            let hash = inner.active.pop().unwrap();
            inner.events.push_back(Event::Disconnected(hash));
            if readmit {
                let txs = inner.blocks[&hash].txs.clone();
                for tx in txs.iter().skip(1) {
                    inner.mempool.push(tx.clone());
                    inner.events.push_back(Event::Added(tx.clone()));
                }
            }
        }
        inner.events.push_back(Event::Tip);
    }

    /// A block that was disconnected comes back.
    pub(crate) fn reconnect(&self, hash: &BlockHash) {
        let mut inner = self.lock();
        let block = inner.blocks[hash].clone();
        Self::connect(&mut inner, block);
        inner.events.push_back(Event::Tip);
    }

    /// The block's data is gone.
    pub(crate) fn prune(&self, height: usize) {
        let mut inner = self.lock();
        let hash = inner.active[height];
        inner.blocks.get_mut(&hash).unwrap().pruned = true;
    }

    /// A block that is known and in no chain.
    pub(crate) fn add_block(&self, time: i64) -> BlockHash {
        let mut inner = self.lock();
        inner.made += 1;
        let hash = BlockHash(hash256(&inner.made.to_be_bytes()));
        let block = Block {
            hash,
            header: Vec::new(),
            prev: None,
            height: 0,
            time,
            max_time: time,
            txs: Arc::new(Vec::new()),
            pruned: false,
        };
        inner.blocks.insert(hash, block);
        hash
    }

    /// The transaction comes into the mempool.
    pub(crate) fn add_to_mempool(&self, tx: &Transaction) {
        let mut inner = self.lock();
        inner.mempool.push(tx.clone());
        inner.events.push_back(Event::Added(tx.clone()));
    }

    /// The transaction leaves the mempool.
    pub(crate) fn remove_from_mempool(&self, txid: &Txid, reason: RemovalReason) {
        let mut inner = self.lock();
        let (gone, left): (Vec<_>, Vec<_>) = std::mem::take(&mut inner.mempool)
            .into_iter()
            .partition(|tx| tx.txid() == *txid);
        inner.mempool = left;
        for tx in gone {
            inner.events.push_back(Event::Removed(tx, reason));
        }
    }

    /// Makes the calls that wait.
    pub(crate) fn deliver(&self) {
        self.try_deliver().unwrap();
    }

    /// The same, up to the first that fails.
    pub(crate) fn try_deliver(&self) -> Result<(), WalletError> {
        loop {
            let (event, wallets) = {
                let mut inner = self.lock();
                let Some(event) = inner.events.pop_front() else {
                    return Ok(());
                };
                (event, inner.wallets.clone())
            };
            for wallet in wallets.iter().filter_map(Weak::upgrade) {
                match &event {
                    Event::Connected(hash) => {
                        let block = self.lock().blocks[hash].clone();
                        wallet.block_connected(&info(&block))?;
                    }
                    Event::Disconnected(hash) => {
                        let block = self.lock().blocks[hash].clone();
                        wallet.block_disconnected(&info(&block))?;
                    }
                    Event::Added(tx) => wallet.transaction_added_to_mempool(tx)?,
                    Event::Removed(tx, reason) => {
                        wallet.transaction_removed_from_mempool(tx, *reason)?;
                    }
                    Event::Tip => wallet.updated_block_tip(),
                }
            }
        }
    }
}

/// A header as Core's, without any work in it.
fn header(prev: Option<BlockHash>, txs: &[Transaction], time: i64, nonce: u32) -> Vec<u8> {
    let mut level: Vec<[u8; 32]> = txs.iter().map(|tx| tx.txid().0).collect();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| hash256(&[pair[0], pair[pair.len() - 1]].concat()))
            .collect();
    }
    let mut header = 4i32.to_le_bytes().to_vec();
    header.extend_from_slice(&prev.unwrap_or_default().0);
    header.extend_from_slice(&level[0]);
    header.extend_from_slice(&u32::try_from(time).unwrap().to_le_bytes());
    header.extend_from_slice(&0x207f_ffffu32.to_le_bytes());
    header.extend_from_slice(&nonce.to_le_bytes());
    header
}

fn info(block: &Block) -> BlockInfo<'_> {
    BlockInfo {
        hash: block.hash,
        prev_hash: block.prev,
        height: block.height,
        transactions: &block.txs,
        time: block.time,
        chain_time_max: block.max_time,
    }
}

impl Inner {
    /// The mempool, as a mini miner has it.
    fn entries(&self) -> Cluster {
        let created: BTreeMap<Txid, &Transaction> = self
            .active
            .iter()
            .flat_map(|hash| self.blocks[hash].txs.iter())
            .chain(&self.mempool)
            .map(|tx| (tx.txid(), tx))
            .collect();
        let pool: BTreeSet<Txid> = self.mempool.iter().map(Transaction::txid).collect();
        self.mempool
            .iter()
            .map(|tx| {
                let txid = tx.txid();
                let paid: i64 = tx.outputs.iter().map(|out| out.value).sum();
                let spent: Option<i64> = tx
                    .inputs
                    .iter()
                    .map(|input| {
                        let parent = created.get(&input.prevout.txid)?;
                        Some(parent.outputs.get(input.prevout.index as usize)?.value)
                    })
                    .sum();
                // Where the inputs are not known a thousand.
                let fee = spent.map_or(1000, |spent| spent - paid);
                let entry = MempoolTx {
                    size: virtual_size_of(tx),
                    modified_fee: fee,
                    parents: tx
                        .inputs
                        .iter()
                        .map(|input| input.prevout.txid)
                        .filter(|parent| pool.contains(parent))
                        .collect(),
                };
                (txid, entry)
            })
            .collect()
    }

    /// The transactions that are connected with these.
    fn cluster(entries: &Cluster, from: &BTreeSet<Txid>) -> BTreeSet<Txid> {
        let mut all: BTreeSet<Txid> = from
            .iter()
            .filter(|txid| entries.contains_key(txid))
            .copied()
            .collect();
        loop {
            let before = all.len();
            for (txid, entry) in entries {
                if all.contains(txid) {
                    all.extend(entry.parents.iter().copied());
                } else if entry.parents.iter().any(|parent| all.contains(parent)) {
                    all.insert(*txid);
                }
            }
            if all.len() == before {
                return all;
            }
        }
    }

    /// What spends the coins of a transaction leaves the mempool, and what spends that.
    fn replace(&mut self, tx: &Transaction) {
        let mut gone: BTreeSet<OutPoint> = tx.inputs.iter().map(|input| input.prevout).collect();
        loop {
            let found = self
                .mempool
                .iter()
                .position(|one| one.inputs.iter().any(|input| gone.contains(&input.prevout)));
            let Some(index) = found else {
                return;
            };
            let old = self.mempool.remove(index);
            for index in 0..u32::try_from(old.outputs.len()).unwrap() {
                gone.insert(out(&old, index));
            }
            self.events
                .push_back(Event::Removed(old, RemovalReason::Replaced));
        }
    }

    fn mini_miner(&self, outpoints: &[OutPoint]) -> MiniMiner {
        let entries = self.entries();
        let wanted: BTreeSet<Txid> = outpoints
            .iter()
            .map(|outpoint| outpoint.txid)
            .filter(|txid| entries.contains_key(txid))
            .collect();
        let txids = Self::cluster(&entries, &wanted);
        let mut cluster = entries;
        cluster.retain(|txid, _| txids.contains(txid));
        let spenders = self
            .mempool
            .iter()
            .flat_map(|tx| {
                let txid = tx.txid();
                tx.inputs.iter().map(move |input| (input.prevout, txid))
            })
            .filter(|(prevout, _)| outpoints.contains(prevout))
            .collect();
        let cluster = (!self.policy.no_bump_fees).then_some(&cluster);
        MiniMiner::new(outpoints, cluster, &wanted, &spenders)
    }

    fn is_active(&self, block: &Block) -> bool {
        usize::try_from(block.height)
            .ok()
            .and_then(|height| self.active.get(height))
            == Some(&block.hash)
    }

    fn found(&self, block: &Block) -> FoundBlock {
        let active = self.is_active(block);
        let next = usize::try_from(block.height + 1)
            .ok()
            .and_then(|height| self.active.get(height))
            .copied()
            .filter(|_| active);
        FoundBlock {
            hash: block.hash,
            height: block.height,
            time: block.time,
            max_time: block.max_time,
            mtp_time: block.time,
            in_active_chain: active,
            next,
        }
    }

    fn ancestor(&self, block: &BlockHash, height: i32) -> Option<&Block> {
        let mut block = self.blocks.get(block)?;
        if height < 0 || height > block.height {
            return None;
        }
        while block.height > height {
            block = self.blocks.get(&block.prev?)?;
        }
        Some(block)
    }
}

impl Chain for PlayedChain {
    fn height(&self) -> Result<Option<i32>, ChainError> {
        let inner = self.ask()?;
        Ok(i32::try_from(inner.active.len())
            .ok()
            .and_then(|len| len.checked_sub(1))
            .filter(|height| *height >= 0))
    }

    fn block_hash(&self, height: i32) -> Result<Option<BlockHash>, ChainError> {
        let inner = self.ask()?;
        Ok(usize::try_from(height)
            .ok()
            .and_then(|height| inner.active.get(height))
            .copied())
    }

    fn have_block_on_disk(&self, height: i32) -> Result<bool, ChainError> {
        let hash = self.block_hash(height)?;
        Ok(hash.is_some_and(|hash| !self.lock().blocks[&hash].pruned))
    }

    fn find_locator_fork(&self, locator: &Locator) -> Result<Option<i32>, ChainError> {
        let inner = self.ask()?;
        for hash in &locator.0 {
            if let Some(block) = inner.blocks.get(hash)
                && inner.is_active(block)
            {
                return Ok(Some(block.height));
            }
        }
        Ok((!inner.active.is_empty()).then_some(0))
    }

    fn has_block_filter_index(&self) -> Result<bool, ChainError> {
        Ok(self.ask()?.filters.is_some())
    }

    fn block_filter_matches_any(
        &self,
        block: &BlockHash,
        scripts: &BTreeSet<Vec<u8>>,
    ) -> Result<Option<bool>, ChainError> {
        let inner = self.ask()?;
        let filter = inner.filters.as_ref().and_then(|map| map.get(block));
        Ok(filter.map(|filter| !filter.is_disjoint(scripts)))
    }

    fn find_block(&self, hash: &BlockHash) -> Result<Option<FoundBlock>, ChainError> {
        let inner = self.ask()?;
        Ok(inner.blocks.get(hash).map(|block| inner.found(block)))
    }

    fn locator(&self, hash: &BlockHash) -> Result<Option<Locator>, ChainError> {
        let inner = self.ask()?;
        let Some(block) = inner.blocks.get(hash) else {
            return Ok(None);
        };
        let tip = u32::try_from(block.height).unwrap_or_default();
        Ok(Some(Locator(
            Locator::heights(tip)
                .into_iter()
                .filter_map(|height| inner.ancestor(hash, i32::try_from(height).ok()?))
                .map(|block| block.hash)
                .collect(),
        )))
    }

    fn block(&self, hash: &BlockHash) -> Result<Option<Vec<Transaction>>, ChainError> {
        let then = self
            .when_read
            .lock()
            .unwrap()
            .take_if(|(block, _)| block == hash);
        if let Some((_, then)) = then {
            then();
        }
        let inner = self.ask()?;
        Ok(inner
            .blocks
            .get(hash)
            .filter(|block| !block.pruned)
            .map(|block| block.txs.to_vec()))
    }

    fn find_first_block_with_time_and_height(
        &self,
        min_time: i64,
        min_height: i32,
    ) -> Result<Option<FoundBlock>, ChainError> {
        let inner = self.ask()?;
        Ok(inner
            .active
            .iter()
            .filter_map(|hash| inner.blocks.get(hash))
            .find(|block| block.max_time >= min_time && block.height >= min_height)
            .map(|block| inner.found(block)))
    }

    fn find_ancestor_by_height(
        &self,
        block: &BlockHash,
        height: i32,
    ) -> Result<Option<FoundBlock>, ChainError> {
        let inner = self.ask()?;
        Ok(inner
            .ancestor(block, height)
            .map(|block| inner.found(block)))
    }

    fn find_ancestor_by_hash(
        &self,
        block: &BlockHash,
        ancestor: &BlockHash,
    ) -> Result<Option<FoundBlock>, ChainError> {
        let inner = self.ask()?;
        let Some(other) = inner.blocks.get(ancestor) else {
            return Ok(None);
        };
        Ok(inner
            .ancestor(block, other.height)
            .filter(|found| found.hash == *ancestor)
            .map(|block| inner.found(block)))
    }

    fn find_common_ancestor(
        &self,
        block1: &BlockHash,
        block2: &BlockHash,
    ) -> Result<CommonAncestor, ChainError> {
        let inner = self.ask()?;
        let (one, two) = (inner.blocks.get(block1), inner.blocks.get(block2));
        let ancestor = one.zip(two).and_then(|(one, two)| {
            (0..=one.height.min(two.height)).rev().find_map(|height| {
                let a = inner.ancestor(block1, height)?;
                let b = inner.ancestor(block2, height)?;
                (a.hash == b.hash).then(|| inner.found(a))
            })
        });
        Ok(CommonAncestor {
            ancestor,
            block1: one.map(|block| inner.found(block)),
            block2: two.map(|block| inner.found(block)),
        })
    }

    fn find_coins(&self, outputs: &[OutPoint]) -> Result<Vec<Option<Coin>>, ChainError> {
        let inner = self.ask()?;
        let in_chain = inner
            .active
            .iter()
            .flat_map(|hash| {
                let block = &inner.blocks[hash];
                block.txs.iter().map(move |tx| (tx, block.height))
            })
            .chain(inner.mempool.iter().map(|tx| (tx, i32::MAX)))
            .collect::<Vec<_>>();
        // What the mempool spends is still there.
        let spent: BTreeSet<OutPoint> = in_chain
            .iter()
            .filter(|(_, height)| *height != i32::MAX)
            .flat_map(|(tx, _)| &tx.inputs)
            .map(|input| input.prevout)
            .collect();
        Ok(outputs
            .iter()
            .map(|point| {
                if spent.contains(point) {
                    return None;
                }
                let (tx, height) = in_chain.iter().find(|(tx, _)| tx.txid() == point.txid)?;
                let out = tx.outputs.get(usize::try_from(point.index).ok()?)?;
                let out = inner.misreported.get(point).unwrap_or(out);
                Some(Coin {
                    out: out.clone(),
                    height: u32::try_from(*height).ok()?,
                    coinbase: tx.is_coin_base(),
                })
            })
            .collect())
    }

    fn find_transactions(&self, txids: &[Txid]) -> Result<Vec<Option<Transaction>>, ChainError> {
        let inner = self.ask()?;
        let known: BTreeMap<Txid, &Transaction> = inner
            .active
            .iter()
            .flat_map(|hash| inner.blocks[hash].txs.iter())
            .chain(&inner.mempool)
            .map(|tx| (tx.txid(), tx))
            .collect();
        Ok(txids
            .iter()
            .map(|txid| match inner.answers.get(txid) {
                Some(answer) => answer.clone(),
                None => known.get(txid).map(|tx| (*tx).clone()),
            })
            .collect())
    }

    fn guess_verification_progress(&self, block: &BlockHash) -> Result<f64, ChainError> {
        let inner = self.ask()?;
        Ok(inner
            .blocks
            .get(block)
            .map_or(0.0, |block| f64::from(block.height + 1)))
    }

    fn has_blocks(
        &self,
        block: &BlockHash,
        min_height: i32,
        max_height: Option<i32>,
    ) -> Result<bool, ChainError> {
        let inner = self.ask()?;
        let Some(block) = inner.blocks.get(block) else {
            return Ok(false);
        };
        let top = max_height.map_or(block.height, |max| max.min(block.height));
        Ok((min_height.max(0)..=top).all(|height| {
            inner
                .ancestor(&block.hash, height)
                .is_some_and(|block| !block.pruned)
        }))
    }

    fn is_rbf_opt_in(&self, tx: &Transaction) -> Result<RbfState, ChainError> {
        let inner = self.ask()?;
        Ok(
            if tx
                .inputs
                .iter()
                .any(|input| input.sequence < MAX_SEQUENCE_NONFINAL)
            {
                RbfState::ReplaceableBip125
            } else if inner.mempool.iter().any(|one| one.txid() == tx.txid()) {
                RbfState::Final
            } else {
                RbfState::Unknown
            },
        )
    }

    fn is_in_mempool(&self, txid: &Txid) -> Result<bool, ChainError> {
        Ok(self.ask()?.mempool.iter().any(|tx| tx.txid() == *txid))
    }

    fn has_descendants_in_mempool(&self, txid: &Txid) -> Result<bool, ChainError> {
        let inner = self.ask()?;
        Ok(inner
            .mempool
            .iter()
            .flat_map(|tx| &tx.inputs)
            .any(|input| input.prevout.txid == *txid))
    }

    fn broadcast_transaction(
        &self,
        tx: &Transaction,
        _max_tx_fee: i64,
        broadcast: TxBroadcast,
    ) -> Result<Result<(), String>, ChainError> {
        let mut inner = self.ask()?;
        if let Some(text) = inner.refuse.take() {
            return Ok(Err(text));
        }
        let txid = tx.txid();
        inner.broadcast.push((txid, broadcast));
        if !inner.mempool.iter().any(|one| one.txid() == txid) {
            inner.replace(tx);
            inner.mempool.push(tx.clone());
            inner.events.push_back(Event::Added(tx.clone()));
        }
        Ok(Ok(()))
    }

    fn transaction_ancestry(&self, txid: &Txid) -> Result<Ancestry, ChainError> {
        let inner = self.ask()?;
        let entries = inner.entries();
        if !entries.contains_key(txid) {
            return Ok(Ancestry::default());
        }
        let mut ancestors = BTreeSet::from([*txid]);
        let mut left = vec![*txid];
        while let Some(next) = left.pop() {
            for parent in &entries[&next].parents {
                if ancestors.insert(*parent) {
                    left.push(*parent);
                }
            }
        }
        let size: i64 = ancestors.iter().map(|one| entries[one].size).sum();
        let cluster = Inner::cluster(&entries, &BTreeSet::from([*txid]));
        Ok(Ancestry {
            ancestors: ancestors.len() as u64,
            cluster_count: cluster.len() as u64,
            ancestor_size: u64::try_from(size).unwrap(),
            ancestor_fees: ancestors.iter().map(|one| entries[one].modified_fee).sum(),
        })
    }

    fn individual_bump_fees(
        &self,
        outpoints: &[OutPoint],
        target: FeeRate,
    ) -> Result<BTreeMap<OutPoint, i64>, ChainError> {
        Ok(self.ask()?.mini_miner(outpoints).bump_fees(target))
    }

    fn combined_bump_fee(
        &self,
        outpoints: &[OutPoint],
        target: FeeRate,
    ) -> Result<Option<i64>, ChainError> {
        Ok(self.ask()?.mini_miner(outpoints).total_bump_fees(target))
    }

    fn package_limits(&self) -> Result<PackageLimits, ChainError> {
        Ok(self.ask()?.policy.limits)
    }

    fn check_chain_limits(&self, tx: &Transaction) -> Result<Result<(), String>, ChainError> {
        let inner = self.ask()?;
        let entries = inner.entries();
        let parents = tx.inputs.iter().map(|input| input.prevout.txid).collect();
        let cluster = Inner::cluster(&entries, &parents);
        let size: i64 = cluster.iter().map(|txid| entries[txid].size).sum();
        let policy = &inner.policy;
        Ok(
            if cluster.len() < policy.cluster_count
                && size + virtual_size_of(tx) <= policy.cluster_size
            {
                Ok(())
            } else {
                Err("too many unconfirmed transactions in cluster".to_owned())
            },
        )
    }

    fn fee_rate_estimate(
        &self,
        target: u32,
        conservative: bool,
    ) -> Result<Option<FeeRateEstimation>, ChainError> {
        let estimate = self.ask()?.policy.estimate;
        Ok(estimate
            .and_then(|estimate| estimate(target, conservative))
            .map(|fee_rate| FeeRateEstimation {
                fee_rate,
                returned_target: i32::try_from(target).unwrap(),
            }))
    }

    fn maximum_fee_estimation_target_blocks(&self) -> Result<u32, ChainError> {
        drop(self.ask()?);
        Ok(1008)
    }

    fn mempool_min_fee(&self) -> Result<i64, ChainError> {
        Ok(self.ask()?.policy.mempool_min_fee)
    }

    fn relay_incremental_fee(&self) -> Result<i64, ChainError> {
        Ok(self.ask()?.policy.incremental_fee)
    }

    fn relay_dust_fee(&self) -> Result<i64, ChainError> {
        Ok(self.ask()?.policy.dust_fee)
    }

    fn relay_min_fee(&self) -> Result<i64, ChainError> {
        drop(self.ask()?);
        Ok(self.relay_min_fee.load(Ordering::Relaxed))
    }

    fn have_pruned(&self) -> Result<bool, ChainError> {
        Ok(self.prune_height()?.is_some())
    }

    fn prune_height(&self) -> Result<Option<i32>, ChainError> {
        let inner = self.ask()?;
        Ok(inner
            .active
            .iter()
            .filter_map(|hash| inner.blocks.get(hash))
            .filter(|block| block.pruned)
            .map(|block| block.height)
            .max())
    }

    fn is_ready_to_broadcast(&self) -> Result<bool, ChainError> {
        drop(self.ask()?);
        Ok(true)
    }

    fn is_initial_block_download(&self) -> Result<bool, ChainError> {
        Ok(self.ask()?.policy.syncing)
    }

    fn shutdown_requested(&self) -> bool {
        self.shutdown.load(Ordering::Relaxed)
    }

    fn init_message(&self, message: &str) {
        self.lock().messages.push(message.to_owned());
    }

    fn handle_notifications(&self, wallet: &Arc<Wallet>) -> Result<(), ChainError> {
        self.ask()?.wallets.push(Arc::downgrade(wallet));
        Ok(())
    }

    fn stop_notifications(&self) {
        self.lock().wallets.clear();
    }

    fn wait_for_notifications_if_tip_changed(
        &self,
        _old_tip: &BlockHash,
    ) -> Result<(), ChainError> {
        drop(self.ask()?);
        self.deliver();
        Ok(())
    }

    fn request_mempool_transactions(
        &self,
        deliver: &mut dyn FnMut(&Transaction) -> bool,
    ) -> Result<(), ChainError> {
        let mempool = self.ask()?.mempool.clone();
        for tx in &mempool {
            deliver(tx);
        }
        Ok(())
    }
}

/// A call of `-walletnotify`.
pub(crate) type Notified = (Txid, Option<(BlockHash, i32)>);

/// A process whose clock stands, and whose random bytes are a counter's hashes.
pub(crate) struct PlayedHost {
    pub(crate) now: AtomicI64,
    pub(crate) steady: AtomicU64,
    /// How far the steady clock goes at each look.
    pub(crate) step: AtomicU64,
    counter: AtomicU64,
    notified: Mutex<Vec<Notified>>,
    /// The external signer.
    pub(crate) signer: OnceLock<Box<dyn Signer>>,
    /// Whether it may answer with any transaction.
    pub(crate) any_transaction: AtomicBool,
}

impl PlayedHost {
    pub(crate) fn new(now: i64) -> Arc<Self> {
        Arc::new(Self {
            now: AtomicI64::new(now),
            steady: AtomicU64::new(0),
            step: AtomicU64::new(0),
            counter: AtomicU64::new(0),
            notified: Mutex::new(Vec::new()),
            signer: OnceLock::new(),
            any_transaction: AtomicBool::new(false),
        })
    }

    /// What `-walletnotify` was called for.
    pub(crate) fn notified(&self) -> Vec<Notified> {
        self.notified.lock().unwrap().clone()
    }
}

impl Host for PlayedHost {
    fn time(&self) -> i64 {
        self.now.load(Ordering::Relaxed)
    }

    fn steady_millis(&self) -> u64 {
        self.steady
            .fetch_add(self.step.load(Ordering::Relaxed), Ordering::Relaxed)
    }

    fn random(&self, out: &mut [u8]) {
        for chunk in out.chunks_mut(32) {
            let n = self.counter.fetch_add(1, Ordering::Relaxed);
            chunk.copy_from_slice(&hash256(&n.to_le_bytes())[..chunk.len()]);
        }
    }

    fn wallet_notify(&self, txid: &Txid, block: Option<(BlockHash, i32)>) {
        self.notified.lock().unwrap().push((*txid, block));
    }

    fn signer(&self) -> Option<&dyn Signer> {
        self.signer.get().map(AsRef::as_ref)
    }

    fn signer_any_transaction(&self) -> bool {
        self.any_transaction.load(Ordering::Relaxed)
    }
}
