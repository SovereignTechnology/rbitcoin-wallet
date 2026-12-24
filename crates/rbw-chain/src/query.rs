//! The typed queries.

use std::fmt;
use std::ops::Range;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rbw_chainlink::{
    BlockHash, Coin, HEADER_SIZE, Header, OutPoint, RawBlock, RawTransaction, Txid, sha256d,
    txid_of,
};
use rbw_coreutil::{is_hex, parse_fixed_point, try_parse_hex};
use rbw_json::{VType, Value};
use rbw_nodelink::{LinkError, NodeError, NodeLink, Params, Request, Urgency};

use crate::cache::BlockCache;
use crate::error::ChainError;
use crate::header::read_header;

/// Core's `MAX_MONEY` in satoshis (`core:src/consensus/amount.h:26`).
const MAX_MONEY: i64 = 2_100_000_000_000_000;

/// The node's code for an unknown block or transaction
/// (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:445`).
pub(crate) const INVALID_ADDRESS_OR_KEY: i32 = -5;
/// The node's code for a height past the tip (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:453`).
const INVALID_PARAMETER: i32 = -8;
/// The node's code for a block it cannot give (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:438`).
pub(crate) const MISC: i32 = -1;
/// The node's text for a pruned block (`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:1193`), Core's
/// own (`core:src/rpc/blockchain.cpp:716-717`).
const PRUNED: &[u8] = b"Block not available (pruned data)";
/// The node's text for a block it has the header of alone
/// (`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:1344`; `core:src/rpc/blockchain.cpp:722`). A pruned
/// block off the active chain gets this one too: only the active chain's blocks reach the other text.
const NOT_DOWNLOADED: &[u8] = b"Block not available (not fully downloaded)";

/// What the node says instead of a coin while a block is being connected or disconnected, or while the spends of
/// the last blocks are still being noted (`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:1556-1594`). It has
/// waited 5 s for the first by then (`rbitcoin:crates/rbitcoin-net/src/tx_relay.rs:1854-1856`).
const UNSETTLED: [&[u8]; 2] = [b"chain view moved", b"spend annotations pending"];
/// How long a coin is asked for again while the node says so (`spec/04a` CC-107).
const SETTLE_LIMIT: Duration = Duration::from_secs(60);

/// The longest wait the node grants a wait call
/// (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:20`).
const LONGEST_WAIT: Duration = Duration::from_secs(120);

/// The limit of the cache of raw blocks that [`Chain::new`] sets: 16 full blocks and more of the ones
/// that occur. The specification names no number.
pub const CACHE_LIMIT: usize = 64 * 1024 * 1024;

/// What `getblockchaininfo` says, as far as it is used. The node reads its members one after another with
/// no lock between them (`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:58-117`), so `blocks` and
/// `best` can be of two tips: for the tip use [`Chain::best_hash`] and [`Chain::header`]. Nothing of it is
/// kept (`spec/04` CS-003).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainInfo {
    /// The chain's name: `main`, `test`, `testnet4`, `signet` or `regtest`.
    pub chain: String,
    /// The height of the tip.
    pub blocks: u32,
    /// The height of the best header.
    pub headers: u32,
    /// The tip.
    pub best: BlockHash,
    /// The node's initial block download.
    pub initial_download: bool,
    /// Whether the node prunes.
    pub pruned: bool,
    /// The lowest height with a full block, when the node says one.
    pub prune_height: Option<u32>,
    /// The node's warnings.
    pub warnings: Vec<String>,
}

/// A tip as a wait call reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tip {
    /// Its hash.
    pub hash: BlockHash,
    /// Its height.
    pub height: u32,
}

/// The node's chain, read through a [`NodeLink`], and a cache of raw blocks. A clone is the same one.
///
/// Every answer is of the moment the node gave it. Two answers can be of two chains: what must fit
/// together is put together by hash ([`crate::Follower`]).
#[derive(Clone)]
pub struct Chain {
    link: NodeLink,
    blocks: Arc<Blocks>,
    settle_limit: Duration,
}

/// The cache of raw blocks, and the word that a block that was being read is there, or is not.
struct Blocks {
    cache: Mutex<BlockCache>,
    fetched: Condvar,
}

/// A block that is being read from the node. Whether or not it comes, the others that want it are told.
struct Fetching<'a> {
    blocks: &'a Blocks,
    hash: BlockHash,
}

impl Drop for Fetching<'_> {
    fn drop(&mut self) {
        let mut cache = self
            .blocks
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        cache.fetching.remove(&self.hash);
        drop(cache);
        self.blocks.fetched.notify_all();
    }
}

impl fmt::Debug for Chain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Chain")
            .field("link", &self.link)
            .finish_non_exhaustive()
    }
}

/// Reads a result as JSON.
pub(crate) fn value_of(method: &'static str, json: &[u8]) -> Result<Value, ChainError> {
    Value::read(json).map_err(|_| ChainError::Malformed(method))
}

/// A block hash that is the whole result.
fn hash_result(method: &'static str, json: &[u8]) -> Result<BlockHash, ChainError> {
    value_of(method, json)?
        .get_str()
        .ok()
        .and_then(BlockHash::from_hex)
        .ok_or(ChainError::Malformed(method))
}

/// The bytes of a result that is one string of hex digits. The string is taken from between its quotes:
/// hex digits need no escape, and one that came would not be hex.
fn hex_result(method: &'static str, json: &[u8]) -> Result<Vec<u8>, ChainError> {
    json.strip_prefix(b"\"")
        .and_then(|rest| rest.strip_suffix(b"\""))
        .and_then(|hex| std::str::from_utf8(hex).ok())
        .and_then(hex_text)
        .ok_or(ChainError::Malformed(method))
}

/// The bytes of a text that is nothing but hex digits, and not empty.
pub(crate) fn hex_text(hex: &str) -> Option<Vec<u8>> {
    Some(hex).filter(|hex| is_hex(hex)).and_then(try_parse_hex)
}

/// The absence a method reports with one of its errors.
pub(crate) fn absent<T>(error: ChainError, code: i32) -> Result<Option<T>, ChainError> {
    match error {
        ChainError::Link(LinkError::Node(error)) if error.code() == code => Ok(None),
        error => Err(error),
    }
}

/// What a failed `getblock` means.
fn block_error(error: ChainError) -> ChainError {
    let Some(node) = error.link().and_then(LinkError::node_error) else {
        return error;
    };
    match (node.code(), node.message()) {
        (INVALID_ADDRESS_OR_KEY, _) => ChainError::BlockUnknown,
        (MISC, PRUNED) => ChainError::BlockPruned,
        (MISC, NOT_DOWNLOADED) => ChainError::BlockUnavailable,
        _ => error,
    }
}

fn header_request(hash: &BlockHash) -> Request {
    Request::read(
        "getblockheader",
        Params::new().text(&hash.to_hex()).flag(true),
    )
}

/// A header, or that the node does not know the block (`spec/04` CS-024: never an error).
fn header_result(
    answer: Result<Vec<u8>, NodeError>,
    hash: &BlockHash,
) -> Result<Option<Header>, ChainError> {
    match answer {
        Ok(json) => read_header("getblockheader", &json, hash).map(Some),
        Err(error) => absent(LinkError::Node(error).into(), INVALID_ADDRESS_OR_KEY),
    }
}

/// A header as it is serialized: what is in the bytes, and nothing of its place.
pub(crate) struct RawHeader {
    pub(crate) hash: BlockHash,
    /// All zeros in a genesis block.
    pub(crate) prev: BlockHash,
    pub(crate) time: u32,
}

/// A raw header of a block (`getblockheader` without `verbose`); `None` when the node does not know the block.
fn raw_header_result(
    answer: Result<Vec<u8>, NodeError>,
    hash: &BlockHash,
) -> Result<Option<RawHeader>, ChainError> {
    const METHOD: &str = "getblockheader";
    let json = match answer {
        Ok(json) => json,
        Err(error) => return absent(LinkError::Node(error).into(), INVALID_ADDRESS_OR_KEY),
    };
    let bytes: [u8; HEADER_SIZE] = hex_result(METHOD, &json)?
        .try_into()
        .map_err(|_| ChainError::Malformed(METHOD))?;
    if sha256d(&[&bytes]) != *hash.as_bytes() {
        return Err(ChainError::WrongHash(METHOD));
    }
    let prev = bytes.get(4..36).and_then(|prev| prev.try_into().ok());
    let time = bytes.get(68..72).and_then(|time| time.try_into().ok());
    prev.zip(time)
        .map(|(prev, time)| {
            Some(RawHeader {
                hash: *hash,
                prev: BlockHash::from_bytes(prev),
                time: u32::from_le_bytes(time),
            })
        })
        .ok_or(ChainError::Malformed(METHOD))
}

pub(crate) fn transaction_request(txid: &Txid) -> Request {
    Request::read(
        "getrawtransaction",
        Params::new().text(&txid.to_hex()).int(0),
    )
}

/// A raw transaction, or that the node has none with this txid.
pub(crate) fn raw_transaction_result(
    answer: Result<Vec<u8>, ChainError>,
    txid: &Txid,
) -> Result<Option<RawTransaction>, ChainError> {
    const METHOD: &str = "getrawtransaction";
    let json = match answer {
        Ok(json) => json,
        Err(error) => return absent(error, INVALID_ADDRESS_OR_KEY),
    };
    let bytes = hex_result(METHOD, &json)?;
    match txid_of(&bytes) {
        None => Err(ChainError::Malformed(METHOD)),
        Some(_) => RawTransaction::checked(bytes, txid)
            .map(Some)
            .ok_or(ChainError::WrongHash(METHOD)),
    }
}

fn coin_request(output: &OutPoint, include_mempool: bool) -> Request {
    Request::read(
        "gettxout",
        Params::new()
            .text(&output.txid.to_hex())
            .int(i64::from(output.vout))
            .flag(include_mempool),
    )
}

/// Whether the node would not read a coin because its chain was moving.
fn is_unsettled(error: &ChainError) -> bool {
    error
        .link()
        .and_then(LinkError::node_error)
        .is_some_and(|error| error.code() == MISC && UNSETTLED.contains(&error.message()))
}

/// A coin, or that there is no such unspent output.
fn coin_result(json: &[u8]) -> Result<Option<Coin>, ChainError> {
    const METHOD: &str = "gettxout";
    let value = value_of(METHOD, json)?;
    if value.is_null() {
        return Ok(None);
    }
    coin_of(&value)
        .map(Some)
        .ok_or(ChainError::Malformed(METHOD))
}

fn hash_request(height: u32) -> Request {
    Request::read("getblockhash", Params::new().int(i64::from(height)))
}

/// A hash, or that the active chain has no such height.
fn height_result(answer: Result<Vec<u8>, NodeError>) -> Result<Option<BlockHash>, ChainError> {
    match answer {
        Ok(json) => hash_result("getblockhash", &json).map(Some),
        Err(error) => absent(LinkError::Node(error).into(), INVALID_PARAMETER),
    }
}

fn info_of(value: &Value) -> Option<ChainInfo> {
    let text = |key: &str| value.find_value(key).get_str().ok();
    let height = |key: &str| value.find_value(key).get_int::<u32>().ok();
    let flag = |key: &str| value.find_value(key).get_bool().ok();
    let warnings = value.find_value("warnings");
    if !warnings.is_array() {
        return None;
    }
    Some(ChainInfo {
        chain: text("chain")?.to_owned(),
        blocks: height("blocks")?,
        headers: height("headers")?,
        best: BlockHash::from_hex(text("bestblockhash")?)?,
        initial_download: flag("initialblockdownload")?,
        pruned: flag("pruned")?,
        // The node says the last height that it dropped
        // (`rbitcoin:crates/rbitcoin-query/src/lib.rs:1623-1663`), Core the first that is left.
        prune_height: if value.find_value("pruneheight").is_null() {
            None
        } else {
            Some(height("pruneheight")?.checked_add(1)?)
        },
        warnings: warnings
            .values()
            .iter()
            .map(|warning| warning.get_str().ok().map(str::to_owned))
            .collect::<Option<_>>()?,
    })
}

fn coin_of(value: &Value) -> Option<Coin> {
    let amount = value.find_value("value");
    if amount.vtype() != VType::Num {
        return None;
    }
    let value_text = amount.val_str()?.to_owned();
    let script = value.find_value("scriptPubKey").find_value("hex");
    let script = script.get_str().ok()?;
    Some(Coin {
        value: parse_fixed_point(&value_text, 8).filter(|value| (0..=MAX_MONEY).contains(value))?,
        value_text,
        script: if script.is_empty() {
            Vec::new()
        } else {
            Some(script)
                .filter(|hex| is_hex(hex))
                .and_then(try_parse_hex)?
        },
        coinbase: value.find_value("coinbase").get_bool().ok()?,
        confirmations: value.find_value("confirmations").get_int::<u32>().ok()?,
        best_block: BlockHash::from_hex(value.find_value("bestblock").get_str().ok()?)?,
    })
}

impl Chain {
    /// The chain behind `link`, with a cache of at most [`CACHE_LIMIT`] bytes of raw blocks.
    pub fn new(link: NodeLink) -> Self {
        Self::with_cache_limit(link, CACHE_LIMIT)
    }

    /// [`Chain::new`] with another limit for the cache; 0 keeps nothing.
    pub fn with_cache_limit(link: NodeLink, limit: usize) -> Self {
        Self {
            link,
            blocks: Arc::new(Blocks {
                cache: Mutex::new(BlockCache::new(limit)),
                fetched: Condvar::new(),
            }),
            settle_limit: SETTLE_LIMIT,
        }
    }

    /// The same chain with another limit for the wait for a chain that does not settle, for tests.
    #[doc(hidden)]
    pub fn with_settle_limit(mut self, limit: Duration) -> Self {
        self.settle_limit = limit;
        self
    }

    /// The link underneath.
    pub fn link(&self) -> &NodeLink {
        &self.link
    }

    fn cache(&self) -> MutexGuard<'_, BlockCache> {
        self.blocks
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// How many bytes the cache of raw blocks holds.
    pub fn cached_bytes(&self) -> usize {
        self.cache().used()
    }

    pub(crate) fn call(&self, request: &Request, urgency: Urgency) -> Result<Vec<u8>, ChainError> {
        Ok(self.link.call(request, urgency)?)
    }

    /// Asks again while the node says that its chain is moving, with the link's pauses, for [`SETTLE_LIMIT`] at most:
    /// Core's `FindCoins` waits for its lock there and never fails (`core:src/node/coin.cpp:12-26`). A deadline of the
    /// caller ends the call after it, and an interruption the pause.
    fn settled<T>(&self, ask: impl Fn() -> Result<T, ChainError>) -> Result<T, ChainError> {
        let started = Instant::now();
        let mut pause = self.link.limits().backoff_start;
        loop {
            match ask() {
                Err(error) if is_unsettled(&error) && started.elapsed() < self.settle_limit => {
                    if !self.link.pause(pause) {
                        return Err(LinkError::Interrupted.into());
                    }
                    pause = pause.saturating_mul(2).min(self.link.limits().backoff_max);
                }
                answer => return answer,
            }
        }
    }

    /// The hash of the tip (`getbestblockhash`), after the block the node is connecting
    /// (`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:23-34`).
    pub fn best_hash(&self, urgency: Urgency) -> Result<BlockHash, ChainError> {
        const METHOD: &str = "getbestblockhash";
        hash_result(
            METHOD,
            &self.call(&Request::read(METHOD, Params::new()), urgency)?,
        )
    }

    /// `getblockchaininfo`.
    pub fn info(&self, urgency: Urgency) -> Result<ChainInfo, ChainError> {
        const METHOD: &str = "getblockchaininfo";
        let json = self.call(&Request::read(METHOD, Params::new()), urgency)?;
        info_of(&value_of(METHOD, &json)?).ok_or(ChainError::Malformed(METHOD))
    }

    /// The header of a block (`getblockheader`), on the active chain or off it. `None` when the node does
    /// not know the block, which is no error (`spec/04` CS-024).
    pub fn header(&self, hash: &BlockHash, urgency: Urgency) -> Result<Option<Header>, ChainError> {
        match self.link.call(&header_request(hash), urgency) {
            Ok(json) => header_result(Ok(json), hash),
            Err(LinkError::Node(error)) => header_result(Err(error), hash),
            Err(error) => Err(error.into()),
        }
    }

    /// Many headers in one request. An entry is what [`Chain::header`] would give, at most
    /// [`rbw_nodelink::Limits::batch_max`] of them.
    pub fn headers(
        &self,
        hashes: &[BlockHash],
        urgency: Urgency,
    ) -> Result<Vec<Result<Option<Header>, ChainError>>, ChainError> {
        let requests: Vec<Request> = hashes.iter().map(header_request).collect();
        let answers = self.link.batch(&requests, urgency)?;
        Ok(answers
            .into_iter()
            .zip(hashes)
            .map(|(answer, hash)| header_result(answer, hash))
            .collect())
    }

    /// Many raw headers in one request, at most [`rbw_nodelink::Limits::batch_max`] of them, each in its place.
    pub(crate) fn raw_headers(
        &self,
        hashes: &[BlockHash],
        urgency: Urgency,
    ) -> Result<Vec<Option<RawHeader>>, ChainError> {
        let requests: Vec<Request> = hashes
            .iter()
            .map(|hash| {
                Request::read(
                    "getblockheader",
                    Params::new().text(&hash.to_hex()).flag(false),
                )
            })
            .collect();
        self.link
            .batch(&requests, urgency)?
            .into_iter()
            .zip(hashes)
            .map(|(answer, hash)| raw_header_result(answer, hash))
            .collect()
    }

    /// The hash of the active chain's block at a height (`getblockhash`); `None` past the tip.
    pub fn hash_at(&self, height: u32, urgency: Urgency) -> Result<Option<BlockHash>, ChainError> {
        match self.link.call(&hash_request(height), urgency) {
            Ok(json) => height_result(Ok(json)),
            Err(LinkError::Node(error)) => height_result(Err(error)),
            Err(error) => Err(error.into()),
        }
    }

    /// Many of them in one request, at most [`rbw_nodelink::Limits::batch_max`]. During a reorg some can
    /// be of one branch and some of the other.
    pub fn hashes_at(
        &self,
        heights: Range<u32>,
        urgency: Urgency,
    ) -> Result<Vec<Option<BlockHash>>, ChainError> {
        // Before any of it is built: a range can name every height there is.
        if heights.len() > self.link.limits().batch_max {
            return Err(LinkError::BatchTooLarge.into());
        }
        let requests: Vec<Request> = heights.map(hash_request).collect();
        self.link
            .batch(&requests, urgency)?
            .into_iter()
            .map(height_result)
            .collect()
    }

    /// A whole block (`getblock` with verbosity 0), from the cache or from the node. Its header hashes to
    /// `hash`; whether it follows another block is the caller's to check ([`RawBlock::prev`], CS-021).
    ///
    /// A block is read once, whoever asks for it while it is being read: they wait for it, and if it does not come,
    /// one of them reads it (`spec/04` CS-008).
    pub fn raw_block(&self, hash: &BlockHash, urgency: Urgency) -> Result<RawBlock, ChainError> {
        const METHOD: &str = "getblock";
        let mut cache = self.cache();
        loop {
            if let Some(block) = cache.get(hash) {
                return Ok(block);
            }
            if !cache.fetching.contains(hash) {
                break;
            }
            cache = self
                .blocks
                .fetched
                .wait(cache)
                .unwrap_or_else(PoisonError::into_inner);
        }
        cache.fetching.insert(*hash);
        drop(cache);
        let fetching = Fetching {
            blocks: &self.blocks,
            hash: *hash,
        };
        let request = Request::read(METHOD, Params::new().text(&hash.to_hex()).int(0));
        let json = self.call(&request, urgency).map_err(block_error)?;
        let block = RawBlock::checked(hex_result(METHOD, &json)?, hash)
            .ok_or(ChainError::WrongHash(METHOD))?;
        self.cache().insert(&block);
        drop(fetching);
        Ok(block)
    }

    /// An unspent output (`gettxout`), of the chain or, with `include_mempool`, of the mempool as well;
    /// with it an output the mempool spends is not there. `None` when there is no such unspent output.
    pub fn coin(
        &self,
        output: &OutPoint,
        include_mempool: bool,
        urgency: Urgency,
    ) -> Result<Option<Coin>, ChainError> {
        let request = coin_request(output, include_mempool);
        coin_result(&self.settled(|| self.call(&request, urgency))?)
    }

    /// Many of them in one request, at most [`rbw_nodelink::Limits::batch_max`].
    pub fn coins(
        &self,
        outputs: &[OutPoint],
        include_mempool: bool,
        urgency: Urgency,
    ) -> Result<Vec<Option<Coin>>, ChainError> {
        if outputs.is_empty() {
            return Ok(Vec::new());
        }
        let requests: Vec<Request> = outputs
            .iter()
            .map(|output| coin_request(output, include_mempool))
            .collect();
        self.settled(|| {
            self.link
                .batch(&requests, urgency)?
                .into_iter()
                .map(|answer| match answer {
                    Ok(json) => coin_result(&json),
                    Err(error) => Err(LinkError::Node(error).into()),
                })
                .collect()
        })
    }

    /// A transaction of the mempool or the chain (`getrawtransaction` with verbosity 0). `None` when the
    /// node has none with this txid: unknown, pruned, or the coinbase of the genesis block
    /// (`rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:277-282`, `:625-644`). The txid of the bytes is
    /// the one that was asked for.
    pub fn raw_transaction(
        &self,
        txid: &Txid,
        urgency: Urgency,
    ) -> Result<Option<RawTransaction>, ChainError> {
        raw_transaction_result(self.call(&transaction_request(txid), urgency), txid)
    }

    /// The block of the active chain that holds a transaction (`getrawtransaction` with verbosity 1). `None` when
    /// the node has no such transaction or has it in the mempool alone.
    pub fn transaction_block(
        &self,
        txid: &Txid,
        urgency: Urgency,
    ) -> Result<Option<BlockHash>, ChainError> {
        const METHOD: &str = "getrawtransaction";
        let request = Request::read(METHOD, Params::new().text(&txid.to_hex()).int(1));
        let json = match self.call(&request, urgency) {
            Ok(json) => json,
            Err(error) => return absent(error, INVALID_ADDRESS_OR_KEY),
        };
        let value = value_of(METHOD, &json)?;
        let malformed = ChainError::Malformed(METHOD);
        if value.find_value("txid").get_str().ok() != Some(txid.to_hex().as_str()) {
            return Err(ChainError::WrongHash(METHOD));
        }
        let block = value.find_value("blockhash");
        if block.is_null() {
            return Ok(None);
        }
        block
            .get_str()
            .ok()
            .and_then(BlockHash::from_hex)
            .map(Some)
            .ok_or(malformed)
    }

    /// Waits until the tip is at `height` or above, for `wait` at most, and gives the tip there is then
    /// (`waitforblockheight`). It sees no reorg to a tip that is no higher, and its tip can be one that
    /// [`Chain::best_hash`] has not got to yet or has left again: the tip is what `best_hash` says
    /// (`spec/04` section 4.1).
    ///
    /// The node takes a wait of 0 for "do not wait", where Core takes it for "without limit", and grants
    /// 120 s at most (`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:1698-1701`;
    /// `core:src/rpc/blockchain.cpp:460`, `:492-499`): the wait is kept between 1 ms and that.
    pub fn wait_for_height(&self, height: u32, wait: Duration) -> Result<Tip, ChainError> {
        const METHOD: &str = "waitforblockheight";
        let wait = wait.clamp(Duration::from_millis(1), LONGEST_WAIT);
        let millis = i64::try_from(wait.as_millis()).unwrap_or(i64::MAX);
        // The node reads an `i32` (`chain.rs:1516-1523`); no chain is that high.
        let height = i64::from(height).min(i64::from(i32::MAX));
        let request = Request::read(METHOD, Params::new().int(height).int(millis));
        let value = value_of(METHOD, &self.link.long_poll(&request, wait)?)?;
        let hash = value
            .find_value("hash")
            .get_str()
            .ok()
            .and_then(BlockHash::from_hex);
        let height = value.find_value("height").get_int::<u32>().ok();
        hash.zip(height)
            .map(|(hash, height)| Tip { hash, height })
            .ok_or(ChainError::Malformed(METHOD))
    }
}
