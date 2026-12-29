//! What the engine asks of the chain, answered by `rbw-chain` (`spec/04a` section 1).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use rbw_chainlink::limit::Stop;
use rbw_chainlink::{
    self as link, BasicFilter, Broadcast, COINS_MAX, ENTRIES_MAX, FILTERS_MAX, QueryError,
    TRANSACTIONS_MAX, WalletChain,
};
use rbw_coinselect::FeeRate;
use rbw_keys::transaction::{MAX_SEQUENCE_NONFINAL, OutPoint};
use rbw_keys::{Script, Transaction, TxOut, Txid};
use rbw_wallet::Wallet;
use rbw_wallet::chain::{
    Ancestry, Chain, ChainError, Coin, CommonAncestor, FeeRateEstimation, FoundBlock,
    PackageLimits, RbfState, TxBroadcast,
};
use rbw_wallet::mini_miner::{Cluster, MAX_TRANSACTIONS, MempoolTx, MiniMiner};
use rbw_wallet::policy::{
    DEFAULT_ANCESTOR_LIMIT, DEFAULT_DESCENDANT_LIMIT, DUST_RELAY_TX_FEE, virtual_size_of,
};
use rbw_wallet::wallet::{Options, parse_money};
use rbw_walletdb::records::Locator;
use rbw_walletdb::wallet_tx::BlockHash;

use crate::convert;
use crate::follow::{FollowError, Follower, Listener};

/// `MEMPOOL_HEIGHT` (`core:src/txmempool.h`): the height of an output of the mempool.
const MEMPOOL_HEIGHT: u32 = 0x7fff_ffff;

/// Core's answer to a transaction whose outputs are in the chain (`core:src/common/messages.cpp:126`).
const ALREADY_IN_UTXO_SET: &str = "Transaction outputs already in utxo set";

/// Core's answer to a fee above `-maxtxfee` (`core:src/common/messages.cpp:132`).
const MAX_FEE_EXCEEDED: &str =
    "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)";

/// The furthest target of a fee estimate (`spec/03b` WT-503).
const ESTIMATE_TARGET_MAX: u32 = 1008;

/// What Core's wallet asks the node for and stock rbitcoin has no call for: the options of the node, which the process is
/// told of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeOptions {
    /// `-dustrelayfee`, in satoshis per 1000 virtual bytes (`spec/03b` WT-470).
    pub dust_relay_fee: i64,
    /// `-limitancestorcount` and `-limitdescendantcount`.
    pub limits: PackageLimits,
}

impl Default for NodeOptions {
    fn default() -> Self {
        Self {
            dust_relay_fee: DUST_RELAY_TX_FEE,
            limits: PackageLimits {
                ancestors: DEFAULT_ANCESTOR_LIMIT,
                descendants: DEFAULT_DESCENDANT_LIMIT,
            },
        }
    }
}

impl NodeOptions {
    /// Those of a process (`core:src/node/mempool_args.cpp:39-41`, `:85-91`). The launcher checked the amount.
    pub fn of(options: &Options<'_>) -> Self {
        let mut own = Self::default();
        let fee = options.get("-dustrelayfee");
        if let Some(fee) = fee.and_then(|text| parse_money(&text)) {
            own.dust_relay_fee = fee;
        }
        // The conversion of a C++ integer to `unsigned int`.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let limit = |name| options.get_int(name).map(|value| value as u32);
        if let Some(limit) = limit("-limitancestorcount") {
            own.limits.ancestors = limit;
        }
        if let Some(limit) = limit("-limitdescendantcount") {
            own.limits.descendants = limit;
        }
        own
    }
}

/// What the node asks of its process.
pub trait Process: Send + Sync {
    /// `initMessage`.
    fn init_message(&self, message: &str);
    /// The wallet in memory is not the wallet in the file, and the process has to end.
    fn fatal(&self, text: &str);
}

/// The chain of a wallet.
pub struct Node<C> {
    chain: Arc<C>,
    follower: Arc<Follower<C>>,
    process: Arc<dyn Process>,
    stopping: Stop,
    options: NodeOptions,
    /// Filters of the blocks that a rescan comes to next.
    filters: Mutex<HashMap<link::BlockHash, Option<BasicFilter>>>,
}

impl<C> fmt::Debug for Node<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Node(<redacted>)")
    }
}

/// How often [`Node::wait_until_serving`] asks again.
const NOT_SERVING_PAUSE: Duration = Duration::from_millis(100);

fn away(error: &QueryError) -> ChainError {
    ChainError::Away(error.to_string())
}

fn malformed() -> ChainError {
    ChainError::Away("the node sent something that is no transaction".to_owned())
}

/// An entry as the mini miner has it.
fn mempool_tx(entry: &link::MempoolEntry) -> MempoolTx {
    MempoolTx {
        size: i64::try_from(entry.size).unwrap_or(i64::MAX),
        modified_fee: entry.modified_fee,
        parents: entry.depends.iter().map(convert::txid).collect(),
    }
}

fn height_of(height: u32) -> Result<i32, ChainError> {
    i32::try_from(height).map_err(|_| ChainError::Away("the node has no such height".to_owned()))
}

impl<C: WalletChain + Send + Sync + 'static> Node<C> {
    /// The chain behind a link, with the follower of it.
    pub fn new(chain: Arc<C>, follower: Arc<Follower<C>>, process: Arc<dyn Process>) -> Self {
        Self {
            chain,
            follower,
            process,
            stopping: Stop::default(),
            options: NodeOptions::default(),
            filters: Mutex::default(),
        }
    }

    /// The same with the node's options.
    #[must_use]
    pub fn with_options(mut self, options: NodeOptions) -> Self {
        self.options = options;
        self
    }

    /// Calls that take long end: `shutdownRequested` is true from now on. So does the wallet's catching up.
    pub fn interrupt(&self) {
        self.stopping.set();
        self.follower.interrupt();
    }

    /// The word that [`Self::interrupt`] gives, for the questions of a call that takes long.
    pub fn stopping(&self) -> &Stop {
        &self.stopping
    }

    /// Waits until the node serves, or the process is told to stop. Core loads its wallets once its chain is loaded
    /// (`core:src/init.cpp:1885`, `:2003-2005`); a node that has not served since it started has no chain to attach a wallet
    /// to yet (`spec/04-chain-sync.md` section 8), and a restarted node serves within its own start. Any other answer ends
    /// the wait: the open that follows meets it.
    pub fn wait_until_serving(&self) {
        while !self.stopping.is_set() {
            match self.chain.state() {
                Err(QueryError::NotServing) => thread::sleep(NOT_SERVING_PAUSE),
                _ => return,
            }
        }
    }

    /// Whether the node serves now. Any answer but "not serving" counts: the call that follows meets it.
    pub fn serving(&self) -> bool {
        !matches!(self.chain.state(), Err(QueryError::NotServing))
    }

    /// [`Follower::follow`] for a call.
    pub fn follow(&self, complete: bool) -> Result<(), ChainError> {
        self.follower
            .follow(complete)
            .map_err(|error| self.failed(&error))
    }

    /// [`Follower::sent`].
    pub fn sent(&self, txids: &[Txid]) -> Result<(), ChainError> {
        self.follower
            .sent(txids)
            .map_err(|error| self.failed(&error))
    }

    /// What a pass that failed is to a call. One that leaves the wallet in memory other than in the file ends the process.
    pub fn failed(&self, error: &FollowError) -> ChainError {
        if let FollowError::Wallet(rbw_wallet::WalletError::Fatal(text)) = error {
            self.process.fatal(text);
        }
        if error.is_lasting() {
            ChainError::Lost(error.to_string())
        } else {
            ChainError::Away(error.to_string())
        }
    }

    fn header(&self, hash: &BlockHash) -> Result<Option<link::Header>, ChainError> {
        self.chain
            .header(&convert::to_link(hash))
            .map_err(|e| away(&e))
    }

    fn hash_at(&self, height: i32) -> Result<Option<BlockHash>, ChainError> {
        let Ok(height) = u32::try_from(height) else {
            return Ok(None);
        };
        let hash = self.chain.hash_at(height).map_err(|e| away(&e))?;
        Ok(hash.as_ref().map(convert::block_hash))
    }

    fn found(&self, header: &link::Header) -> Result<Option<FoundBlock>, ChainError> {
        let Some(height) = header.height else {
            return Ok(None);
        };
        let height = height_of(height)?;
        let max_time = self
            .chain
            .max_time(&header.hash)
            .map_err(|e| away(&e))?
            .unwrap_or_else(|| i64::from(header.time));
        let next = if header.is_active() && header.confirmations != 1 {
            self.hash_at(height.saturating_add(1))?
        } else {
            None
        };
        Ok(Some(FoundBlock {
            hash: convert::block_hash(&header.hash),
            height,
            time: i64::from(header.time),
            max_time,
            mtp_time: header.median_time,
            in_active_chain: header.is_active(),
            next,
        }))
    }

    /// The ancestor at a height: down the parents, and along the active chain as soon as it is reached.
    fn ancestor(&self, block: &BlockHash, height: i32) -> Result<Option<link::Header>, ChainError> {
        let Some(mut header) = self.header(block)? else {
            return Ok(None);
        };
        loop {
            let Some(at) = header.height.map(height_of).transpose()? else {
                return Ok(None);
            };
            if at < height || height < 0 {
                return Ok(None);
            }
            if at == height {
                return Ok(Some(header));
            }
            let below = if header.is_active() {
                self.hash_at(height)?
            } else {
                header.prev.as_ref().map(convert::block_hash)
            };
            let Some(below) = below else {
                return Ok(None);
            };
            match self.header(&below)? {
                Some(next) => header = next,
                None => return Ok(None),
            }
        }
    }

    fn entry(&self, txid: &Txid) -> Result<Option<link::MempoolEntry>, ChainError> {
        let entries = self
            .chain
            .mempool_entries(&[convert::txid_to_link(txid)])
            .map_err(|e| away(&e))?;
        Ok(entries.into_iter().next().flatten())
    }

    /// What the mempool says of each of these that it has.
    fn entries(&self, txids: &[Txid]) -> Result<BTreeMap<Txid, link::MempoolEntry>, ChainError> {
        let mut out = BTreeMap::new();
        for chunk in txids.chunks(ENTRIES_MAX) {
            let wanted: Vec<link::Txid> = chunk.iter().map(convert::txid_to_link).collect();
            let entries = self.chain.mempool_entries(&wanted).map_err(|e| away(&e))?;
            for (txid, entry) in chunk.iter().zip(entries) {
                if let Some(entry) = entry {
                    out.insert(*txid, entry);
                }
            }
        }
        Ok(out)
    }

    /// The transactions of the clusters of these, which are in the mempool. `None` when there are more than `most`.
    fn clusters(
        &self,
        txids: &BTreeSet<Txid>,
        most: usize,
    ) -> Result<Option<BTreeSet<Txid>>, ChainError> {
        let mut all = BTreeSet::new();
        for txid in txids {
            if all.contains(txid) {
                continue;
            }
            let cluster = self
                .chain
                .mempool_cluster(&convert::txid_to_link(txid))
                .map_err(|e| away(&e))?;
            all.extend(cluster.unwrap_or_default().iter().map(convert::txid));
            if all.len() > most {
                return Ok(None);
            }
        }
        Ok(Some(all))
    }

    /// Core's `MiniMiner` of the mempool (`spec/04a` CC-113). It is made of several answers of the node. A transaction that
    /// leaves the mempool between two of them needs no fee.
    fn mini_miner(&self, outpoints: &[OutPoint]) -> Result<MiniMiner, ChainError> {
        let txids: BTreeSet<Txid> = outpoints.iter().map(|outpoint| outpoint.txid).collect();
        let txids: Vec<Txid> = txids.into_iter().collect();
        let in_mempool: BTreeSet<Txid> = self.entries(&txids)?.into_keys().collect();
        let mut spenders = BTreeMap::new();
        let asked: Vec<OutPoint> = outpoints
            .iter()
            .filter(|outpoint| in_mempool.contains(&outpoint.txid))
            .copied()
            .collect();
        for chunk in asked.chunks(COINS_MAX) {
            let wanted: Vec<link::OutPoint> =
                chunk.iter().map(convert::out_point_to_link).collect();
            let answers = self.chain.spenders(&wanted).map_err(|e| away(&e))?;
            for (outpoint, spender) in chunk.iter().zip(answers) {
                if let Some(spender) = spender {
                    spenders.insert(*outpoint, convert::txid(&spender));
                }
            }
        }
        let cluster = match self.clusters(&in_mempool, MAX_TRANSACTIONS)? {
            Some(txids) => {
                let txids: Vec<Txid> = txids.into_iter().collect();
                let entries = self.entries(&txids)?.into_iter();
                let cluster: Cluster = entries
                    .map(|(txid, entry)| (txid, mempool_tx(&entry)))
                    .collect();
                Some(cluster)
            }
            None => None,
        };
        Ok(MiniMiner::new(
            outpoints,
            cluster.as_ref(),
            &in_mempool,
            &spenders,
        ))
    }

    fn transactions(&self, txids: &[Txid]) -> Result<Vec<Option<Transaction>>, ChainError> {
        let mut out = Vec::with_capacity(txids.len());
        for chunk in txids.chunks(TRANSACTIONS_MAX) {
            let wanted: Vec<link::Txid> = chunk.iter().map(convert::txid_to_link).collect();
            for raw in self.chain.transactions(&wanted).map_err(|e| away(&e))? {
                out.push(match raw {
                    Some(raw) => Some(convert::transaction(&raw).ok_or_else(malformed)?),
                    None => None,
                });
            }
        }
        Ok(out)
    }

    fn state(&self) -> Result<link::ChainState, ChainError> {
        self.chain.state().map_err(|e| away(&e))
    }

    /// An output of the chain. The node says how deep it is, at a tip it names: between the two the tip can have moved.
    fn coin(&self, coin: link::Coin) -> Result<Coin, ChainError> {
        let tip = self.chain.header(&coin.best_block).map_err(|e| away(&e))?;
        let tip = tip.and_then(|header| header.height).unwrap_or_default();
        Ok(Coin {
            out: TxOut {
                value: coin.value,
                script_pub_key: Script::from(coin.script),
            },
            height: tip.saturating_add(1).saturating_sub(coin.confirmations),
            coinbase: coin.coinbase,
        })
    }

    /// What the transaction pays, if each output it spends is known.
    fn fee(&self, tx: &Transaction) -> Result<Option<i64>, ChainError> {
        let spent: Vec<OutPoint> = tx.inputs.iter().map(|input| input.prevout).collect();
        let mut fee = 0i64;
        for coin in self.find_coins(&spent)? {
            let Some(coin) = coin else {
                return Ok(None);
            };
            fee = fee.saturating_add(coin.out.value);
        }
        for output in &tx.outputs {
            fee = fee.saturating_sub(output.value);
        }
        Ok(Some(fee))
    }
}

impl<C: WalletChain + Send + Sync + 'static> Chain for Node<C> {
    fn height(&self) -> Result<Option<i32>, ChainError> {
        let best = self.chain.best_hash().map_err(|e| away(&e))?;
        let header = self.chain.header(&best).map_err(|e| away(&e))?;
        header
            .and_then(|header| header.height)
            .map(height_of)
            .transpose()
    }

    fn block_hash(&self, height: i32) -> Result<Option<BlockHash>, ChainError> {
        self.hash_at(height)
    }

    fn have_block_on_disk(&self, height: i32) -> Result<bool, ChainError> {
        let state = self.state()?;
        Ok(!state.pruned || below(state.prune_height)? <= height)
    }

    fn find_locator_fork(&self, locator: &Locator) -> Result<Option<i32>, ChainError> {
        for hash in &locator.0 {
            if let Some(header) = self.header(hash)?
                && header.is_active()
                && let Some(height) = header.height
            {
                return Ok(Some(height_of(height)?));
            }
        }
        // `FindForkInGlobalIndex` (`core:src/validation.cpp`): the genesis block.
        Ok(self.hash_at(0)?.map(|_| 0))
    }

    /// As in Core it is enough that there is an index. A block that it has not got to is read (`spec/04` CS-042).
    fn has_block_filter_index(&self) -> Result<bool, ChainError> {
        self.chain.has_filters().map_err(|e| away(&e))
    }

    /// The filters come many at a time, and are tested one at a time with the scripts there are by then.
    fn block_filter_matches_any(
        &self,
        block: &BlockHash,
        scripts: &BTreeSet<Vec<u8>>,
    ) -> Result<Option<bool>, ChainError> {
        let block = convert::to_link(block);
        let mut known = self.filters.lock().unwrap_or_else(PoisonError::into_inner);
        if !known.contains_key(&block) {
            let filters = self.chain.filters(&block, FILTERS_MAX);
            *known = filters
                .map_err(|e| away(&e))?
                .into_iter()
                .map(|row| (row.block, row.filter))
                .collect();
        }
        let filter = known.remove(&block).flatten();
        Ok(filter.map(|filter| filter.match_any(scripts.iter().map(Vec::as_slice))))
    }

    fn find_block(&self, hash: &BlockHash) -> Result<Option<FoundBlock>, ChainError> {
        match self.header(hash)? {
            Some(header) => self.found(&header),
            None => Ok(None),
        }
    }

    fn locator(&self, hash: &BlockHash) -> Result<Option<Locator>, ChainError> {
        let Some(mut header) = self.header(hash)? else {
            return Ok(None);
        };
        let Some(height) = header.height else {
            return Ok(None);
        };
        let mut out = Vec::new();
        for at in Locator::heights(height) {
            let at = height_of(at)?;
            // Down the parents until the active chain is reached.
            if header.is_active() {
                match self.hash_at(at)? {
                    Some(hash) if !out.is_empty() => out.push(hash),
                    _ if out.is_empty() => out.push(*hash),
                    _ => return Ok(None),
                }
                continue;
            }
            let of = convert::block_hash(&header.hash);
            let Some(next) = self.ancestor(&of, at)? else {
                return Ok(None);
            };
            out.push(convert::block_hash(&next.hash));
            header = next;
        }
        Ok(Some(Locator(out)))
    }

    fn block(&self, hash: &BlockHash) -> Result<Option<Vec<Transaction>>, ChainError> {
        match self.chain.raw_block(&convert::to_link(hash)) {
            Ok(raw) => Ok(Some(convert::transactions(&raw).ok_or_else(|| {
                ChainError::Away("the node sent something that is no block".to_owned())
            })?)),
            Err(
                QueryError::BlockUnknown | QueryError::BlockPruned | QueryError::BlockUnavailable,
            ) => Ok(None),
            Err(error) => Err(away(&error)),
        }
    }

    fn find_first_block_with_time_and_height(
        &self,
        min_time: i64,
        min_height: i32,
    ) -> Result<Option<FoundBlock>, ChainError> {
        let min_height = u32::try_from(min_height).unwrap_or_default();
        let hash = self
            .chain
            .first_at_least(min_time, min_height)
            .map_err(|e| away(&e))?;
        match hash {
            Some(hash) => self.find_block(&convert::block_hash(&hash)),
            None => Ok(None),
        }
    }

    fn find_ancestor_by_height(
        &self,
        block: &BlockHash,
        height: i32,
    ) -> Result<Option<FoundBlock>, ChainError> {
        match self.ancestor(block, height)? {
            Some(header) => self.found(&header),
            None => Ok(None),
        }
    }

    fn find_ancestor_by_hash(
        &self,
        block: &BlockHash,
        ancestor: &BlockHash,
    ) -> Result<Option<FoundBlock>, ChainError> {
        let Some(header) = self.header(ancestor)? else {
            return Ok(None);
        };
        let Some(height) = header.height.map(height_of).transpose()? else {
            return Ok(None);
        };
        match self.ancestor(block, height)? {
            Some(at) if at.hash == header.hash => self.found(&header),
            _ => Ok(None),
        }
    }

    fn find_common_ancestor(
        &self,
        block1: &BlockHash,
        block2: &BlockHash,
    ) -> Result<CommonAncestor, ChainError> {
        let (first, second) = (self.header(block1)?, self.header(block2)?);
        let mut answer = CommonAncestor {
            ancestor: None,
            block1: match &first {
                Some(header) => self.found(header)?,
                None => None,
            },
            block2: match &second {
                Some(header) => self.found(header)?,
                None => None,
            },
        };
        let (Some(mut first), Some(mut second)) = (first, second) else {
            return Ok(answer);
        };
        while first.hash != second.hash {
            let (Some(a), Some(b)) = (first.height, second.height) else {
                return Ok(answer);
            };
            // Both on the active chain: the lower one.
            if first.is_active() && second.is_active() {
                let lower = if a < b { &first } else { &second };
                answer.ancestor = self.found(lower)?;
                return Ok(answer);
            }
            let step = if a >= b { &mut first } else { &mut second };
            let Some(prev) = step.prev.as_ref().map(convert::block_hash) else {
                return Ok(answer);
            };
            match self.header(&prev)? {
                Some(header) => *step = header,
                None => return Ok(answer),
            }
        }
        answer.ancestor = self.found(&first)?;
        Ok(answer)
    }

    /// CC-107. The node leaves out what the mempool spends, Core does not: the mempool's outputs are read from its transactions.
    fn find_coins(&self, outputs: &[OutPoint]) -> Result<Vec<Option<Coin>>, ChainError> {
        let mut out = vec![None; outputs.len()];
        let txids: Vec<Txid> = outputs
            .iter()
            .map(|output| output.txid)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut in_mempool: Vec<Txid> = Vec::new();
        for chunk in txids.chunks(link::ENTRIES_MAX) {
            let wanted: Vec<link::Txid> = chunk.iter().map(convert::txid_to_link).collect();
            let entries = self.chain.mempool_entries(&wanted).map_err(|e| away(&e))?;
            in_mempool.extend(
                chunk
                    .iter()
                    .zip(&entries)
                    .filter(|(_, entry)| entry.is_some())
                    .map(|(txid, _)| *txid),
            );
        }
        let parents: HashMap<Txid, Transaction> = in_mempool
            .iter()
            .zip(self.transactions(&in_mempool)?)
            .filter_map(|(txid, transaction)| Some((*txid, transaction?)))
            .collect();
        let mut of_chain: Vec<(usize, link::OutPoint)> = Vec::new();
        for (place, output) in outputs.iter().enumerate() {
            match parents.get(&output.txid) {
                Some(parent) => {
                    let coin = usize::try_from(output.index)
                        .ok()
                        .and_then(|index| parent.outputs.get(index))
                        .map(|output| Coin {
                            out: output.clone(),
                            height: MEMPOOL_HEIGHT,
                            coinbase: false,
                        });
                    if let Some(slot) = out.get_mut(place) {
                        *slot = coin;
                    }
                }
                None => of_chain.push((place, convert::out_point_to_link(output))),
            }
        }
        for chunk in of_chain.chunks(link::COINS_MAX) {
            let wanted: Vec<link::OutPoint> = chunk.iter().map(|(_, output)| *output).collect();
            let coins = self
                .chain
                .coins(&wanted, /* include_mempool */ false)
                .map_err(|e| away(&e))?;
            for ((place, _), coin) in chunk.iter().zip(coins) {
                if let (Some(slot), Some(coin)) = (out.get_mut(*place), coin) {
                    *slot = Some(self.coin(coin)?);
                }
            }
        }
        Ok(out)
    }

    /// `getrawtransaction`, in batches; the link checks the txid of each answer.
    fn find_transactions(&self, txids: &[Txid]) -> Result<Vec<Option<Transaction>>, ChainError> {
        self.transactions(txids)
    }

    fn guess_verification_progress(&self, block: &BlockHash) -> Result<f64, ChainError> {
        let height = self.header(block)?.and_then(|header| header.height);
        let state = self.state()?;
        let of = state.blocks.max(state.headers).max(1);
        Ok((f64::from(height.unwrap_or_default()) / f64::from(of)).min(1.0))
    }

    fn has_blocks(
        &self,
        _block: &BlockHash,
        min_height: i32,
        _max_height: Option<i32>,
    ) -> Result<bool, ChainError> {
        self.have_block_on_disk(min_height)
    }

    /// CC-109.
    fn is_rbf_opt_in(&self, tx: &Transaction) -> Result<RbfState, ChainError> {
        // `SignalsOptInRBF` (`core:src/util/rbf.cpp`).
        if tx
            .inputs
            .iter()
            .any(|input| input.sequence < MAX_SEQUENCE_NONFINAL)
        {
            return Ok(RbfState::ReplaceableBip125);
        }
        Ok(match self.entry(&tx.txid())? {
            None => RbfState::Unknown,
            Some(entry) if entry.replaceable => RbfState::ReplaceableBip125,
            Some(_) => RbfState::Final,
        })
    }

    fn is_in_mempool(&self, txid: &Txid) -> Result<bool, ChainError> {
        Ok(self.entry(txid)?.is_some())
    }

    fn has_descendants_in_mempool(&self, txid: &Txid) -> Result<bool, ChainError> {
        Ok(self
            .entry(txid)?
            .is_some_and(|entry| !entry.spent_by.is_empty()))
    }

    /// CC-111, WT-703. The node relays what it takes: it has no way to keep it to itself.
    fn broadcast_transaction(
        &self,
        tx: &Transaction,
        max_tx_fee: i64,
        _broadcast: TxBroadcast,
    ) -> Result<Result<(), String>, ChainError> {
        let Some(raw) = convert::to_raw(tx) else {
            return Err(malformed());
        };
        let fee = self.fee(tx)?;
        if max_tx_fee > 0 && fee.is_some_and(|fee| fee > max_tx_fee) {
            return Ok(Err(MAX_FEE_EXCEEDED.to_owned()));
        }
        let answer = self
            .chain
            .broadcast(&raw, /* any_fee */ fee.is_some())
            .map_err(|e| away(&e))?;
        Ok(match answer {
            Broadcast::Accepted => {
                // It may leave before the follower looks.
                self.follower.delivered(tx.txid(), Some(tx.clone()));
                Ok(())
            }
            // RPC_VERIFY_ALREADY_IN_UTXO_SET.
            Broadcast::Refused { code: -27, .. } => Err(ALREADY_IN_UTXO_SET.to_owned()),
            Broadcast::Refused { reason, .. } => Err(reason),
        })
    }

    fn transaction_ancestry(&self, txid: &Txid) -> Result<Ancestry, ChainError> {
        let Some(entry) = self.entry(txid)? else {
            return Ok(Ancestry::default());
        };
        let cluster = self
            .chain
            .mempool_cluster(&convert::txid_to_link(txid))
            .map_err(|e| away(&e))?;
        let Some(cluster) = cluster else {
            return Ok(Ancestry::default());
        };
        Ok(Ancestry {
            ancestors: entry.ancestor_count,
            cluster_count: u64::try_from(cluster.len()).unwrap_or(u64::MAX),
            ancestor_size: entry.ancestor_size,
            ancestor_fees: entry.ancestor_fees,
        })
    }

    fn individual_bump_fees(
        &self,
        outpoints: &[OutPoint],
        target: FeeRate,
    ) -> Result<BTreeMap<OutPoint, i64>, ChainError> {
        if outpoints.is_empty() {
            return Ok(BTreeMap::new());
        }
        Ok(self.mini_miner(outpoints)?.bump_fees(target))
    }

    fn combined_bump_fee(
        &self,
        outpoints: &[OutPoint],
        target: FeeRate,
    ) -> Result<Option<i64>, ChainError> {
        Ok(self.mini_miner(outpoints)?.total_bump_fees(target))
    }

    fn package_limits(&self) -> Result<PackageLimits, ChainError> {
        Ok(self.options.limits)
    }

    /// `CheckPolicyLimits` (`core:src/txmempool.cpp:848-857`). The node says sizes in virtual bytes where Core adds up weights,
    /// so a cluster within a few virtual bytes of the limit can be refused here and not there.
    fn check_chain_limits(&self, tx: &Transaction) -> Result<Result<(), String>, ChainError> {
        let parents: BTreeSet<Txid> = tx.inputs.iter().map(|input| input.prevout.txid).collect();
        let parents: Vec<Txid> = parents.into_iter().collect();
        let in_mempool: BTreeSet<Txid> = self.entries(&parents)?.into_keys().collect();
        let policy = self.chain.policy().map_err(|e| away(&e))?;
        let most = usize::try_from(policy.cluster_count).unwrap_or(usize::MAX);
        let fits = match self.clusters(&in_mempool, most)? {
            Some(cluster) if cluster.len() < most => {
                let cluster: Vec<Txid> = cluster.into_iter().collect();
                let own = u64::try_from(virtual_size_of(tx)).unwrap_or(u64::MAX);
                let size = self
                    .entries(&cluster)?
                    .values()
                    .fold(own, |sum, entry| sum.saturating_add(entry.size));
                size <= policy.cluster_size
            }
            _ => false,
        };
        Ok(if fits {
            Ok(())
        } else {
            Err("too many unconfirmed transactions in cluster".to_owned())
        })
    }

    /// Core's estimators know no other targets either, and say that there is no estimate (`spec/03b` WT-502, WT-503).
    fn fee_rate_estimate(
        &self,
        target: u32,
        conservative: bool,
    ) -> Result<Option<FeeRateEstimation>, ChainError> {
        if !(1..=ESTIMATE_TARGET_MAX).contains(&target) {
            return Ok(None);
        }
        let estimate = self
            .chain
            .fee_estimate(target, conservative)
            .map_err(|e| away(&e))?;
        Ok(estimate.rate.map(|fee_rate| FeeRateEstimation {
            fee_rate,
            returned_target: i32::try_from(estimate.blocks).unwrap_or(i32::MAX),
        }))
    }

    fn maximum_fee_estimation_target_blocks(&self) -> Result<u32, ChainError> {
        Ok(ESTIMATE_TARGET_MAX)
    }

    /// The node says the greater one of this and the relay fee. While that is the relay fee the mempool asks for nothing.
    fn mempool_min_fee(&self) -> Result<i64, ChainError> {
        let policy = self.chain.policy().map_err(|e| away(&e))?;
        Ok(if policy.mempool_min_fee > policy.min_relay_fee {
            policy.mempool_min_fee
        } else {
            0
        })
    }

    fn relay_min_fee(&self) -> Result<i64, ChainError> {
        let policy = self.chain.policy().map_err(|e| away(&e))?;
        Ok(policy.min_relay_fee)
    }

    fn relay_incremental_fee(&self) -> Result<i64, ChainError> {
        let policy = self.chain.policy().map_err(|e| away(&e))?;
        Ok(policy.incremental_relay_fee)
    }

    fn relay_dust_fee(&self) -> Result<i64, ChainError> {
        Ok(self.options.dust_relay_fee)
    }

    /// Core's too is true once something was dropped, not as soon as pruning is on (`m_have_pruned`).
    fn have_pruned(&self) -> Result<bool, ChainError> {
        Ok(self.state()?.prune_height.is_some())
    }

    /// Core's is the last block that is gone (`core:src/rpc/blockchain.cpp:923-946`), one below the first that is left.
    fn prune_height(&self) -> Result<Option<i32>, ChainError> {
        let first = self.state()?.prune_height.map(height_of).transpose()?;
        Ok(first.map(|first| first.saturating_sub(1)))
    }

    fn is_ready_to_broadcast(&self) -> Result<bool, ChainError> {
        match self.chain.state() {
            Ok(state) => Ok(!state.initial_download),
            Err(QueryError::NotServing) => Ok(false),
            Err(error) => Err(away(&error)),
        }
    }

    fn is_initial_block_download(&self) -> Result<bool, ChainError> {
        Ok(self.state()?.initial_download)
    }

    fn shutdown_requested(&self) -> bool {
        self.stopping.is_set()
    }

    fn init_message(&self, message: &str) {
        self.process.init_message(message);
    }

    fn handle_notifications(&self, wallet: &Arc<Wallet>) -> Result<(), ChainError> {
        let listener: Arc<dyn Listener> = Arc::<Wallet>::clone(wallet);
        self.follower.attach(&listener);
        Ok(())
    }

    fn stop_notifications(&self) {
        self.follower.detach();
    }

    fn wait_for_notifications_if_tip_changed(
        &self,
        _old_tip: &BlockHash,
    ) -> Result<(), ChainError> {
        // The mempool may have changed and the tip not.
        self.follow(/* complete */ false)
    }

    fn request_mempool_transactions(
        &self,
        deliver: &mut dyn FnMut(&Transaction) -> bool,
    ) -> Result<(), ChainError> {
        let _reading = self.follower.reading();
        let began = Instant::now();
        let Some(mempool) = self.chain.mempool().map_err(|e| away(&e))? else {
            return Ok(());
        };
        let took = began.elapsed();
        let txids: Vec<Txid> = mempool.txids.iter().map(convert::txid).collect();
        let transactions: Vec<Transaction> =
            self.transactions(&txids)?.into_iter().flatten().collect();
        for (txid, transaction) in convert::parents_first(transactions) {
            let touches = deliver(&transaction);
            self.follower
                .delivered(txid, touches.then_some(transaction));
        }
        self.follower.was_read(began, took, txids.len());
        Ok(())
    }
}

/// The lowest height with a full block.
fn below(prune_height: Option<u32>) -> Result<i32, ChainError> {
    prune_height.map_or(Ok(0), height_of)
}

#[cfg(test)]
#[path = "node_tests.rs"]
mod tests;
