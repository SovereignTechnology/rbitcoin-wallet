//! A chain the tests play: blocks, reorganizations, a mempool, and the calls a wallet gets about them, in the order of
//! `spec/04a` CC-205. Calls wait in a queue until [`PlayedChain::deliver`], as Core's do.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use rbw_keys::hash::hash256;
use rbw_keys::transaction::{MAX_SEQUENCE_NONFINAL, OutPoint};
use rbw_keys::{Script, Transaction, TxIn, TxOut, Txid};
use rbw_walletdb::records::Locator;
use rbw_walletdb::wallet_tx::BlockHash;

use crate::chain::{
    Ancestry, BlockInfo, Chain, ChainError, Coin, CommonAncestor, FoundBlock, Host, RbfState,
    RemovalReason, TxBroadcast,
};
use crate::wallet::Wallet;

#[derive(Clone)]
struct Block {
    hash: BlockHash,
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
}

/// The chain.
#[derive(Default)]
pub(crate) struct PlayedChain {
    inner: Mutex<Inner>,
    pub(crate) shutdown: AtomicBool,
    /// The chain does not answer.
    pub(crate) away: AtomicBool,
    pub(crate) relay_min_fee: AtomicI64,
}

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
            return Err(ChainError("The node does not answer".to_owned()));
        }
        Ok(self.lock())
    }

    /// There are block filters.
    pub(crate) fn with_filters(&self) {
        let mut inner = self.lock();
        let map = inner
            .blocks
            .values()
            .map(|block| {
                let scripts = block
                    .txs
                    .iter()
                    .flat_map(|tx| &tx.outputs)
                    .map(|out| out.script_pub_key.as_bytes().to_vec())
                    .collect();
                (block.hash, scripts)
            })
            .collect();
        inner.filters = Some(map);
    }

    pub(crate) fn tip(&self) -> (BlockHash, i32) {
        let inner = self.lock();
        let hash = *inner.active.last().unwrap();
        (hash, i32::try_from(inner.active.len()).unwrap() - 1)
    }

    pub(crate) fn hash_at(&self, height: usize) -> BlockHash {
        self.lock().active[height]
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
        let hash = BlockHash(hash256(
            &[&prev.unwrap_or_default().0[..], &inner.made.to_le_bytes()].concat(),
        ));
        let block = Block {
            hash,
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
        loop {
            let (event, wallets) = {
                let mut inner = self.lock();
                let Some(event) = inner.events.pop_front() else {
                    return;
                };
                (event, inner.wallets.clone())
            };
            for wallet in wallets.iter().filter_map(Weak::upgrade) {
                match &event {
                    Event::Connected(hash) => {
                        let block = self.lock().blocks[hash].clone();
                        wallet.block_connected(&info(&block)).unwrap();
                    }
                    Event::Disconnected(hash) => {
                        let block = self.lock().blocks[hash].clone();
                        wallet.block_disconnected(&info(&block)).unwrap();
                    }
                    Event::Added(tx) => wallet.transaction_added_to_mempool(tx).unwrap(),
                    Event::Removed(tx, reason) => {
                        wallet
                            .transaction_removed_from_mempool(tx, *reason)
                            .unwrap();
                    }
                    Event::Tip => wallet.updated_block_tip(),
                }
            }
        }
    }
}

fn info(block: &Block) -> BlockInfo<'_> {
    BlockInfo {
        hash: block.hash,
        prev_hash: block.prev,
        height: block.height,
        transactions: &block.txs,
        chain_time_max: block.max_time,
    }
}

impl Inner {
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
        Ok(outputs
            .iter()
            .map(|point| {
                let (tx, height) = in_chain.iter().find(|(tx, _)| tx.txid() == point.txid)?;
                let out = tx.outputs.get(usize::try_from(point.index).ok()?)?;
                Some(Coin {
                    out: out.clone(),
                    height: u32::try_from(*height).ok()?,
                    coinbase: tx.is_coin_base(),
                })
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
            inner.mempool.push(tx.clone());
            inner.events.push_back(Event::Added(tx.clone()));
        }
        Ok(Ok(()))
    }

    fn transaction_ancestry(&self, txid: &Txid) -> Result<Ancestry, ChainError> {
        Ok(if self.is_in_mempool(txid)? {
            Ancestry {
                ancestors: 1,
                cluster_count: 1,
                ancestor_size: 100,
                ancestor_fees: 1000,
            }
        } else {
            Ancestry::default()
        })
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
        drop(self.ask()?);
        Ok(false)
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
}

impl PlayedHost {
    pub(crate) fn new(now: i64) -> Arc<Self> {
        Arc::new(Self {
            now: AtomicI64::new(now),
            steady: AtomicU64::new(0),
            step: AtomicU64::new(0),
            counter: AtomicU64::new(0),
            notified: Mutex::new(Vec::new()),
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
}
