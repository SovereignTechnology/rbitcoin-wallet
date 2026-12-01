//! A chain of real headers behind a fake node, answering as `rbitcoin:crates/rbitcoin-rpc/src/methods/` does
//! at the pin, as far as this crate asks. No proof of work, no scripts.

#![allow(dead_code)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin_hashes::{HashEngine, sha256d};
use rbw_chain::{BlockHash, Chain};
use rbw_coreutil::{hex_str, try_parse_hex};
use rbw_json::Value;
use rbw_nodelink::{Limits, NodeLink, Target, Urgency};
use rbw_testkit::{Answer, Call, FakeNode, TempDir};

/// Long enough that a loaded machine does not trip it, short enough that a hang fails the test.
pub const PATIENCE: Duration = Duration::from_secs(60);

/// The regtest genesis block (`core:src/kernel/chainparams.cpp`, `CRegTestParams`).
pub const GENESIS: &str = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";

/// The coinbase of block 0 (`core:src/kernel/chainparams.cpp:37-68`).
pub const GENESIS_COINBASE: &str = concat!(
    "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d",
    "04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e20",
    "6272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a0100",
    "0000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4",
    "f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000"
);

/// The header's time.
fn set_time(raw: &mut [u8], time: u32) {
    raw[68..72].copy_from_slice(&time.to_le_bytes());
}

pub fn sha256d(bytes: &[u8]) -> [u8; 32] {
    let mut engine = sha256d::HashEngine::new();
    engine.input(bytes);
    engine.finalize().to_byte_array()
}

/// Hex in the order hashes are shown.
pub fn shown(hash: &[u8; 32]) -> String {
    let mut reversed = *hash;
    reversed.reverse();
    hex_str(&reversed)
}

#[derive(Clone)]
pub struct Block {
    pub hash: String,
    /// All zeros in the genesis block.
    pub prev: String,
    pub height: u32,
    pub time: u32,
    pub nonce: u32,
    pub merkle_root: String,
    /// Header and coinbase.
    pub raw: Vec<u8>,
}

impl Block {
    /// `getblockheader`'s members, with this many confirmations. The chain's work is 2 for each block, as
    /// on regtest.
    pub fn verbose_header(&self, confirmations: i64) -> String {
        let previous = if self.height == 0 {
            String::new()
        } else {
            format!(",\"previousblockhash\":\"{}\"", self.prev)
        };
        format!(
            "{{\"bits\":\"207fffff\",\"chainwork\":\"{:064x}\",\"confirmations\":{confirmations},\
             \"difficulty\":4.656542373906925e-10,\"hash\":\"{}\",\"height\":{},\"mediantime\":{},\
             \"merkleroot\":\"{}\",\"nTx\":1,\"nonce\":{}{previous},\"time\":{},\"version\":1,\
             \"versionHex\":\"00000001\"}}",
            (self.height + 1) * 2,
            self.hash,
            self.height,
            self.time,
            self.merkle_root,
            self.nonce,
            self.time,
        )
    }
}

type Hook = Box<dyn FnOnce(&FakeChain) + Send>;

pub struct State {
    pub blocks: HashMap<String, Block>,
    /// The active chain, genesis first.
    pub active: Vec<String>,
    pub initial_download: bool,
    pub warnings: Vec<String>,
    /// Blocks whose `getblock` fails, with the node's code and text.
    pub refused: HashMap<String, (i64, &'static str)>,
    /// Headers the node has forgotten.
    pub forgotten: Vec<String>,
    /// Raw transactions by txid, in hex.
    pub transactions: HashMap<String, String>,
    /// The blocks of the transactions that are in one.
    pub blocks_of: HashMap<String, String>,
    /// Unspent outputs, with their values as the node writes them.
    pub coins: HashMap<(String, u32), String>,
    /// The test is over: no more waiting.
    closing: bool,
    /// Run once before the n-th call of a method is answered.
    hooks: Vec<(&'static str, u64, Hook)>,
}

/// A chain the test builds and moves, and the fake node that answers from it.
#[derive(Clone)]
pub struct FakeChain {
    state: Arc<Mutex<State>>,
}

fn header(prev: &[u8; 32], merkle_root: &[u8; 32], time: u32, nonce: u32) -> Vec<u8> {
    [
        &1i32.to_le_bytes()[..],
        prev,
        merkle_root,
        &time.to_le_bytes(),
        &0x207f_ffffu32.to_le_bytes(),
        &nonce.to_le_bytes(),
    ]
    .concat()
}

fn bytes_of(hash: &str) -> [u8; 32] {
    let mut bytes: [u8; 32] = try_parse_hex(hash).unwrap().try_into().unwrap();
    bytes.reverse();
    bytes
}

fn genesis() -> Block {
    let coinbase = try_parse_hex(GENESIS_COINBASE).unwrap();
    let merkle_root = sha256d(&coinbase);
    let mut raw = header(&[0; 32], &merkle_root, 1_296_688_602, 2);
    let hash = shown(&sha256d(&raw));
    raw.push(1);
    raw.extend_from_slice(&coinbase);
    assert_eq!(hash, GENESIS);
    Block {
        hash,
        prev: "0".repeat(64),
        height: 0,
        time: 1_296_688_602,
        nonce: 2,
        merkle_root: shown(&merkle_root),
        raw,
    }
}

/// A block on `parent`; `branch` makes it differ from the others there.
fn child(parent: &Block, branch: u8) -> Block {
    let height = parent.height + 1;
    let mut coinbase = try_parse_hex(concat!(
        "0100000001",
        "0000000000000000000000000000000000000000000000000000000000000000ffffffff",
        "05"
    ))
    .unwrap();
    coinbase.extend_from_slice(&height.to_le_bytes());
    coinbase.push(branch);
    coinbase.extend_from_slice(&try_parse_hex("ffffffff0100f2052a01000000015100000000").unwrap());
    let merkle_root = sha256d(&coinbase);
    let time = parent.time + 1;
    let mut raw = header(
        &bytes_of(&parent.hash),
        &merkle_root,
        time,
        u32::from(branch),
    );
    let hash = shown(&sha256d(&raw));
    raw.push(1);
    raw.extend_from_slice(&coinbase);
    Block {
        hash,
        prev: parent.hash.clone(),
        height,
        time,
        nonce: u32::from(branch),
        merkle_root: shown(&merkle_root),
        raw,
    }
}

impl FakeChain {
    pub fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The active chain's block at a height.
    pub fn at(&self, height: usize) -> String {
        self.lock().active[height].clone()
    }

    pub fn tip(&self) -> String {
        self.lock().active.last().unwrap().clone()
    }

    pub fn block(&self, hash: &str) -> Block {
        self.lock().blocks[hash].clone()
    }

    /// Makes `n` blocks on `parent` and leaves the active chain as it is.
    pub fn branch(&self, parent: &str, n: usize, branch: u8) -> Vec<String> {
        let mut state = self.lock();
        let mut last = state.blocks[parent].clone();
        let mut made = Vec::new();
        for _ in 0..n {
            last = child(&last, branch);
            made.push(last.hash.clone());
            state.blocks.insert(last.hash.clone(), last.clone());
        }
        made
    }

    /// Makes the chain that ends with `tip` the active one.
    pub fn activate(&self, tip: &str) {
        let mut state = self.lock();
        let mut chain = vec![tip.to_owned()];
        loop {
            let block = &state.blocks[chain.last().unwrap()];
            if block.height == 0 {
                break;
            }
            let prev = block.prev.clone();
            chain.push(prev);
        }
        chain.reverse();
        state.active = chain;
    }

    /// A block on the tip with this time, which need not be later than its parent's.
    pub fn mine_at(&self, time: u32) -> String {
        let mut block = child(&self.block(&self.tip()), 1);
        block.time = time;
        set_time(&mut block.raw, time);
        block.hash = shown(&sha256d(&block.raw[..80]));
        let hash = block.hash.clone();
        self.lock().blocks.insert(hash.clone(), block);
        self.activate(&hash);
        hash
    }

    /// `n` blocks on the tip.
    pub fn mine(&self, n: usize) -> Vec<String> {
        let made = self.branch(&self.tip(), n, 1);
        self.activate(made.last().unwrap());
        made
    }

    /// Runs `hook` once, before the `nth` call of `method` from now on is answered.
    pub fn before(
        &self,
        method: &'static str,
        nth: u64,
        hook: impl FnOnce(&FakeChain) + Send + 'static,
    ) {
        self.lock().hooks.push((method, nth, Box::new(hook)));
    }

    fn run_hooks(&self, method: &str) {
        let mut due = Vec::new();
        {
            let mut state = self.lock();
            let mut rest = Vec::new();
            for (of, mut left, hook) in std::mem::take(&mut state.hooks) {
                if of == method {
                    left -= 1;
                }
                if left == 0 {
                    due.push(hook);
                } else {
                    rest.push((of, left, hook));
                }
            }
            state.hooks = rest;
        }
        // The lock is released: a hook changes the chain.
        for hook in due {
            hook(self);
        }
    }

    fn header(&self, params: &Value) -> Answer {
        let hash = params.at(0).get_str().unwrap();
        let verbose = params.at(1).is_true();
        let state = self.lock();
        match state.blocks.get(hash) {
            Some(block) if !state.forgotten.contains(&block.hash) => {
                let active = state.active.get(block.height as usize) == Some(&block.hash);
                let confirmations = if active {
                    state.active.len() as i64 - i64::from(block.height)
                } else {
                    -1
                };
                if verbose {
                    Answer::result(block.verbose_header(confirmations))
                } else {
                    Answer::result(format!("\"{}\"", hex_str(&block.raw[..80])))
                }
            }
            _ => Answer::error(-5, "Block not found"),
        }
    }

    fn raw_block(&self, params: &Value) -> Answer {
        let hash = params.at(0).get_str().unwrap();
        assert_eq!(params.at(1).get_int::<i64>().unwrap(), 0);
        let state = self.lock();
        if let Some((code, text)) = state.refused.get(hash) {
            return Answer::error(*code, text);
        }
        match state.blocks.get(hash) {
            Some(block) => Answer::result(format!("\"{}\"", hex_str(&block.raw))),
            None => Answer::error(-5, "Block not found"),
        }
    }

    fn info(&self) -> Answer {
        let state = self.lock();
        let warnings: Vec<String> = state
            .warnings
            .iter()
            .map(|text| String::from_utf8(Value::str(text.as_str()).write()).unwrap())
            .collect();
        Answer::result(format!(
            "{{\"bestblockhash\":\"{}\",\"blocks\":{},\"chain\":\"regtest\",\"headers\":{},\
             \"initialblockdownload\":{},\"pruned\":false,\"warnings\":[{}]}}",
            state.active.last().unwrap(),
            state.active.len() - 1,
            state.active.len() - 1,
            state.initial_download,
            warnings.join(",")
        ))
    }

    /// Waits as the node does: until the height is reached, or for the time.
    fn wait(&self, params: &Value) -> Answer {
        let wanted = params.at(0).get_int::<u32>().unwrap() as usize;
        let wait = Duration::from_millis(params.at(1).get_int::<u64>().unwrap());
        let started = Instant::now();
        loop {
            let (hash, height, closing) = {
                let state = self.lock();
                (
                    state.active.last().unwrap().clone(),
                    state.active.len() - 1,
                    state.closing,
                )
            };
            if height >= wanted || closing || started.elapsed() >= wait {
                return Answer::result(format!("{{\"hash\":\"{hash}\",\"height\":{height}}}"));
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// The unspent outputs the test named.
    fn coin(&self, params: &Value) -> Answer {
        let txid = params.at(0).get_str().unwrap().to_owned();
        let vout = params.at(1).get_int::<u32>().unwrap();
        let state = self.lock();
        match state.coins.get(&(txid, vout)) {
            Some(value) => Answer::result(format!(
                "{{\"bestblock\":\"{}\",\"coinbase\":false,\"confirmations\":1,\
                 \"scriptPubKey\":{{\"hex\":\"51\"}},\"value\":{value}}}",
                state.active.last().unwrap()
            )),
            None => Answer::result("null"),
        }
    }

    fn answer(&self, call: &Call<'_>) -> Answer {
        self.run_hooks(call.method);
        let params = Value::read(call.params).unwrap();
        match call.method {
            "getbestblockhash" => Answer::result(format!("\"{}\"", self.tip())),
            "getblockhash" => {
                let height = params.at(0).get_int::<u32>().unwrap() as usize;
                match self.lock().active.get(height) {
                    Some(hash) => Answer::result(format!("\"{hash}\"")),
                    None => Answer::error(-8, "Block height out of range"),
                }
            }
            "getblockheader" => self.header(&params),
            "getblock" => self.raw_block(&params),
            "getblockchaininfo" => self.info(),
            "waitforblockheight" => self.wait(&params),
            "gettxout" => self.coin(&params),
            "getrawtransaction" => {
                let txid = params.at(0).get_str().unwrap();
                let verbose = params.at(1).get_int::<i64>().unwrap() == 1;
                let state = self.lock();
                match state.transactions.get(txid) {
                    Some(_) if verbose => {
                        let block = match state.blocks_of.get(txid) {
                            Some(hash) => format!(",\"blockhash\":\"{hash}\""),
                            None => String::new(),
                        };
                        Answer::result(format!("{{\"txid\":\"{txid}\"{block}}}"))
                    }
                    Some(raw) => Answer::result(format!("\"{raw}\"")),
                    None => Answer::error(
                        -5,
                        "No such mempool or blockchain transaction. Use gettransaction for wallet transactions.",
                    ),
                }
            }
            _ => Answer::error(-32601, "Method not found"),
        }
    }
}

/// A fake node on a unix socket of its own, with a chain.
pub struct Node {
    pub fake: FakeNode,
    pub chain: FakeChain,
    dir: TempDir,
}

/// Limits with short pauses, and time limits that only a hang meets.
pub fn limits() -> Limits {
    Limits {
        io_timeout: PATIENCE,
        reply_timeout: PATIENCE,
        backoff_start: Duration::from_millis(2),
        backoff_max: Duration::from_millis(8),
        ..Limits::default()
    }
}

impl Node {
    /// A node at the regtest genesis block, with `n` blocks on it.
    pub fn with_blocks(n: usize) -> Self {
        let dir = TempDir::short().unwrap();
        let fake = FakeNode::unix(dir.join("rpc.sock")).unwrap();
        let genesis = genesis();
        let chain = FakeChain {
            state: Arc::new(Mutex::new(State {
                active: vec![genesis.hash.clone()],
                blocks: HashMap::from([(genesis.hash.clone(), genesis)]),
                initial_download: false,
                warnings: Vec::new(),
                refused: HashMap::new(),
                forgotten: Vec::new(),
                transactions: HashMap::new(),
                blocks_of: HashMap::new(),
                coins: HashMap::new(),
                closing: false,
                hooks: Vec::new(),
            })),
        };
        let for_calls = chain.clone();
        fake.on_unknown(move |call| for_calls.answer(call));
        if n > 0 {
            chain.mine(n);
        }
        Self { fake, chain, dir }
    }

    /// The chain of this node, through a link of its own.
    pub fn connect(&self) -> Chain {
        Chain::new(self.link())
    }

    pub fn socket(&self) -> PathBuf {
        self.dir.join("rpc.sock")
    }

    pub fn link(&self) -> NodeLink {
        NodeLink::new(Target::Unix(self.socket()), limits())
    }

    /// The methods of the requests since the last look; `batch` for an array.
    pub fn taken(&self) -> Vec<String> {
        self.fake
            .take_requests()
            .into_iter()
            .map(|request| request.method.unwrap_or_else(|| "batch".into()))
            .collect()
    }

    /// How many requests of a method came since the last [`Node::taken`].
    pub fn asked(&self, method: &str) -> usize {
        self.fake
            .requests()
            .iter()
            .filter(|request| request.method.as_deref() == Some(method))
            .count()
    }

    /// The node goes away: refused, and what was open is closed.
    pub fn go_away(&self) {
        self.fake.close_listener();
        self.fake.close_connections();
    }

    pub fn come_back(&self) {
        self.fake.reopen_listener().unwrap();
    }
}

impl Drop for Node {
    /// The fake waits for its calls when it stops.
    fn drop(&mut self) {
        self.chain.lock().closing = true;
    }
}

pub fn bulk() -> Urgency {
    Urgency::bulk()
}

/// A block hash from its hex.
pub fn hash(hex: &str) -> BlockHash {
    BlockHash::from_hex(hex).unwrap()
}

/// The hashes of a list of blocks, as hex.
pub fn hashes<'a>(blocks: impl IntoIterator<Item = &'a rbw_chain::BlockRef>) -> Vec<String> {
    blocks
        .into_iter()
        .map(|block| block.hash.to_hex())
        .collect()
}
