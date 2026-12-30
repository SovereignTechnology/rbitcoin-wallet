//! The follower: what the chain and the mempool did since the wallet looked last, told to the wallet in the order of
//! `spec/04a` CC-205. Nothing is pushed to a wallet process (`spec/04` CS-006): the follower asks.
//!
//! # Who runs it
//!
//! One thread, when the tip moves and at least every [`INTERVAL`]; and each call that has to see the node's present state
//! ([`Follower::follow`], the barrier of `spec/04` section 7), on its own thread. One pass runs at a time, and a call takes
//! a pass that began after it came for its own.
//!
//! # A pass
//!
//! Where the wallet stands is what the wallet says, its last block processed, and nothing else: a rescan, a pass that failed and
//! one that a stop cut short leave nothing to repair. A pass compares it with the node's best block, reads the blocks
//! between, the mempool's list and what is new in it, and only then tells the wallet. What it read is of one tip: the best
//! block is asked for again after the list (CS-060 step 4).
//!
//! The way to the best block is asked of `rbw-chain` as the best block's ancestors from the wallet's last block on, which it
//! answers for every wallet from the chain it has walked (`spec/04` CS-005, CS-008). An answer of that kind is of the block
//! asked about and never changes. When the wallet's last block is not among them, or `rbw-chain` cannot say, the way is
//! found by headers, back from the best block to a block the wallet has.
//!
//! Blocks from before the wallet's birth are not read (`spec/04` CS-033): the wallet is told the last one of a run of
//! them. In a node's first download these are most blocks or all, for every wallet, and a node that prunes may not have
//! them any more.
//!
//! # The mempool
//!
//! The txids of the last list are kept. Of the transactions themselves those are kept which the wallet has something to do
//! with: a removal is told with its transaction, and of the others the wallet needs to hear nothing.
//!
//! A list of up to [`EXACT_MAX`] is read by every call. A longer one is read by the thread alone, and a call asks by name
//! ([`Follower::ask`]): for the spenders of the wallet's coins, for the transactions the wallet has, and for those that a
//! client sent through the front (`spec/04` CS-050, CS-051, CS-053). What a call can miss then is a payment to the wallet
//! that somebody else sent since the last list. No call waits for the thread's reading ([`Follower::read_through`]): what
//! it finds for the wallet is asked for by name too, and told in a pass.
//!
//! # Who waits for how long
//!
//! The thread takes as long as it takes: a wallet that is far behind is told of all that it lacks in one pass. A call waits
//! [`PATIENCE`] at most, for its turn and for its own pass together, and is then answered how far the wallet is
//! (`spec/04` CS-064). It has seen enough at the best block of the moment it came, when the node is in its first download
//! and goes on faster than the wallet. The thread's questions have no limit, but for those that the wallet asks when it
//! is told something, with its lock held ([`limit::usual`]). A stop ends every one of them.
//!
//! # Locks
//!
//! `reads` is taken first, the turn under it, `told` under that, and the wallet's lock under any of them. Nobody asks the
//! chain with `told` alone: who holds it without the turn lets go of it soon. What the wallet calls with its own lock
//! held ([`Follower::attach`], [`Follower::reading`], [`Follower::delivered`], [`Follower::was_read`]) takes none of them.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::thread;
use std::time::{Duration, Instant};

use rbw_chainlink::limit::{self, Stop};
use rbw_chainlink::{
    self as link, ANCESTORS_MAX, COINS_MAX, ENTRIES_MAX, QueryError, TRANSACTIONS_MAX, WalletChain,
};
use rbw_keys::transaction::OutPoint;
use rbw_keys::{Transaction, Txid};
use rbw_wallet::chain::{BlockInfo, ChainError, OldBlocks, RemovalReason};
use rbw_wallet::wallet::Watched;
use rbw_wallet::{Wallet, WalletError};
use rbw_walletdb::wallet_tx::BlockHash;

use crate::convert;

/// How long a change of the mempool, or a reorganization to a tip that is not higher, can go unseen when nobody asks.
pub const INTERVAL: Duration = Duration::from_secs(2);

/// How long the thread waits after something went wrong, and after something that only the user can put right.
const AFTER_ERROR: Duration = Duration::from_secs(1);
const AFTER_LOSS: Duration = Duration::from_secs(30);

/// How long a call waits for the wallet to be told everything up to now.
const PATIENCE: Duration = Duration::from_secs(30);

/// How long it waits for its turn when the pass before it has gone on for [`PATIENCE`] already: the wallet is catching up,
/// which takes as long as it takes.
const WHILE_CATCHING_UP: Duration = Duration::from_secs(1);

/// How long the node has to say how far it is, for the answer to a call that has waited long enough.
const FOR_THE_HEIGHTS: Duration = Duration::from_secs(1);

/// How many blocks are in memory at once.
const BLOCKS_AT_ONCE: u32 = 6;

/// How far back the walk to the common block goes before the wallet gives up and says it needs a rescan.
/// `RECENT` of `spec/04` section 3: how many blocks of the chain the wallet keeps for a reorganization.
const RECENT: u32 = 2016;

/// How often a pass begins again because the chain moved, and how long it waits before.
const FRUITLESS_MAX: u32 = 200;
const BEFORE_AGAIN: Duration = Duration::from_millis(25);

/// The thread waits this long at least, also when the list is due and cannot be read yet: the wallet reads it itself.
const PAUSE_MIN: Duration = Duration::from_millis(100);

/// How many blocks' transactions are remembered, so that one which is still on the mempool's list is not taken for a new one.
const CONFIRMED_BLOCKS: usize = 10;

/// A list that is longer is not asked for by every call (`spec/04` CS-053).
const EXACT_MAX: usize = 5_000;

/// How often a pass asks by name because what it found can have children of its own. A chain of unconfirmed transactions
/// has at most 64 (`rbitcoin`'s and Core's cluster limit): one that is longer than this grew while it was followed.
const ASKED_MAX: u32 = 70;

const NO_WORK: &str = "a block does not satisfy its header's nBits";

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Who is told: the wallet.
pub trait Listener: Send + Sync {
    /// The last block processed; `None` before there is one.
    fn last_block(&self) -> Option<(BlockHash, i32)>;
    /// Whether a block is from before the wallet's birth, by the greatest time among it and its ancestors.
    fn passes_over(&self, chain_time_max: i64) -> bool;
    /// `blockConnected` for blocks of that kind, which nobody read. `false`, and nothing happened, when the birth moved
    /// back since and they are to be read after all.
    fn passed_over(&self, old: &OldBlocks) -> bool;
    /// `blockConnected`.
    fn block_connected(&self, block: &BlockInfo<'_>) -> Result<(), WalletError>;
    /// `blockDisconnected`.
    fn block_disconnected(&self, block: &BlockInfo<'_>) -> Result<(), WalletError>;
    /// `transactionAddedToMempool`.
    fn added(&self, transaction: &Transaction) -> Result<(), WalletError>;
    /// `transactionRemovedFromMempool`.
    fn removed(&self, transaction: &Transaction, reason: RemovalReason) -> Result<(), WalletError>;
    /// Whether it has something to do with a transaction of the mempool, so that it is told of its removal.
    fn touches(&self, transaction: &Transaction) -> bool;
    /// What of the mempool is its own affair.
    fn watched(&self) -> Watched;
    /// Those of these transactions which it does something with when they are told as added.
    fn concerned(&self, transactions: &[(Txid, Transaction)]) -> Vec<Txid>;
    /// `updatedBlockTip`.
    fn updated_block_tip(&self);
}

impl Listener for Wallet {
    fn last_block(&self) -> Option<(BlockHash, i32)> {
        let locked = self.lock();
        let height = locked.state.last_block_height();
        (height >= 0).then(|| (locked.state.last_block_hash(), height))
    }

    fn passes_over(&self, chain_time_max: i64) -> bool {
        self.shared().passes_over(chain_time_max)
    }

    // What it asks the chain in the following it asks with its lock held, and `walletlock` waits for that.

    fn passed_over(&self, old: &OldBlocks) -> bool {
        limit::usual(|| self.blocks_passed_over(old))
    }

    fn block_connected(&self, block: &BlockInfo<'_>) -> Result<(), WalletError> {
        limit::usual(|| self.block_connected(block))
    }

    fn block_disconnected(&self, block: &BlockInfo<'_>) -> Result<(), WalletError> {
        limit::usual(|| self.block_disconnected(block))
    }

    fn added(&self, transaction: &Transaction) -> Result<(), WalletError> {
        limit::usual(|| self.transaction_added_to_mempool(transaction))
    }

    fn removed(&self, transaction: &Transaction, reason: RemovalReason) -> Result<(), WalletError> {
        limit::usual(|| self.transaction_removed_from_mempool(transaction, reason))
    }

    fn touches(&self, transaction: &Transaction) -> bool {
        self.touches(transaction)
    }

    fn watched(&self) -> Watched {
        self.watched()
    }

    fn concerned(&self, transactions: &[(Txid, Transaction)]) -> Vec<Txid> {
        self.concerned(transactions)
    }

    fn updated_block_tip(&self) {
        self.shared().updated_block_tip();
    }
}

/// Why a pass did not come to its end. The wallet stands where it was told last, and the next pass goes on from there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FollowError {
    /// The chain did not answer.
    Chain(QueryError),
    /// The wallet failed.
    Wallet(WalletError),
    /// What the chain answered is no block, or not of its chain.
    Malformed(&'static str),
    /// The chain moved all the time.
    Moving,
    /// No common block within `RECENT`; the wallet needs a rescan.
    Unsettled,
    /// The node has pruned the block at this height, which the wallet has to read next.
    Overtaken(i32),
    /// The wallet was not told of everything within a call's patience. Where it stands, and where the node does.
    Late {
        /// The height of the wallet's last block.
        at: Option<i32>,
        /// The height of the node's.
        of: Option<i32>,
    },
    /// [`Follower::detach`], [`Follower::interrupt`].
    Stopped,
}

impl FollowError {
    /// The next pass meets the same, and every later one, until the user does something about it.
    pub fn is_lasting(&self) -> bool {
        matches!(self, Self::Unsettled | Self::Overtaken(_))
    }
}

impl From<QueryError> for FollowError {
    fn from(error: QueryError) -> Self {
        Self::Chain(error)
    }
}

impl From<WalletError> for FollowError {
    fn from(error: WalletError) -> Self {
        Self::Wallet(error)
    }
}

impl fmt::Display for FollowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Chain(error) => error.fmt(f),
            Self::Wallet(error) => error.fmt(f),
            Self::Malformed(text) => f.write_str(text),
            Self::Moving => f.write_str("the chain does not stand still"),
            Self::Unsettled => f.write_str(
                "the wallet shares no block with the node within 2016 blocks; a rescan is required",
            ),
            Self::Overtaken(height) => write!(
                f,
                "the node has pruned block {height}, which this wallet has not read yet; \
                 the wallet can only go on with a node that does not prune"
            ),
            Self::Late {
                at: Some(at),
                of: Some(of),
            } if at < of => write!(
                f,
                "The wallet is catching up with the node: it is at block {at} of {of}"
            ),
            Self::Late { .. } => QueryError::Late.fmt(f),
            Self::Stopped => f.write_str("the wallet is being closed"),
        }
    }
}

impl std::error::Error for FollowError {}

/// What was told, for the passes.
#[derive(Default)]
struct Told {
    /// The last pass that looked at the mempool too began after the calls with numbers up to this one came.
    covers: u64,
    /// The same of the last pass that read the mempool's whole list.
    covers_list: u64,
    /// The mempool's txids as they were told or need not be.
    known: HashSet<Txid>,
    /// Those of them the wallet has something to do with.
    kept: HashMap<Txid, Transaction>,
    /// Those that are told again, because the wallet was given them by somebody else since.
    again: HashSet<Txid>,
    /// Those that a client sent, and that were not looked for yet.
    sent: BTreeSet<Txid>,
    /// The transactions of the last blocks.
    confirmed: VecDeque<(BlockHash, HashSet<Txid>)>,
    /// Blocks left the chain since the mempool's list was read: what was in them may be in the mempool again (CS-057).
    went_back: bool,
    /// When the mempool's list was read last, how long it took, how long it was. `None` too when the node showed none, or
    /// was away since: what it says by name then can be of a mempool that is not cleaned of what its blocks have.
    list: Option<(Instant, Duration, usize)>,
}

impl Told {
    /// The mempool's list belongs to this pass: of a call, or of the thread, when the chain `moves` or stands.
    fn due(&self, call: bool, moves: bool) -> bool {
        match self.list {
            None => call,
            Some((when, took, len)) => {
                len <= EXACT_MAX && (call || moves || when.elapsed() >= interval(took))
            }
        }
    }

    /// The mempool is asked by name.
    fn by_name(&self) -> bool {
        self.list.is_some_and(|(_, _, len)| len > EXACT_MAX)
    }

    fn in_a_block(&self, txid: &Txid) -> bool {
        self.confirmed.iter().any(|(_, txids)| txids.contains(txid))
    }
}

/// The node, or the way to it, was away. Then its mempool can be another, and the list is to be read again.
fn was_away<T>(result: &Result<T, FollowError>) -> bool {
    matches!(
        result,
        Err(FollowError::Chain(
            QueryError::NotServing | QueryError::Failed(_)
        ))
    )
}

/// Reading the list costs no more than a twentieth of the time. What is new on it is fetched once and does not count.
fn interval(took: Duration) -> Duration {
    took.saturating_mul(20).max(INTERVAL)
}

/// A block of the wallet's chain that is not of the node's.
struct Gone {
    hash: BlockHash,
    prev: BlockHash,
    height: i32,
}

/// A block that is told.
struct Block {
    hash: BlockHash,
    prev: BlockHash,
    height: i32,
    time: i64,
    max_time: i64,
    transactions: Vec<(Txid, Transaction)>,
}

/// Blocks to read, oldest first, each with its greatest time when that is known.
type Path = Vec<(BlockHash, Option<i64>)>;

/// The way from the wallet's last block to the node's best.
struct Step {
    /// Newest first.
    gone: Vec<Gone>,
    /// The block below what follows, and its height.
    fork: BlockHash,
    fork_height: i32,
    /// Not all of them, if they are many.
    path: Path,
    /// The end of the path is the best block.
    reaches: bool,
}

/// What is new of the mempool.
struct Look {
    /// Parents first.
    new: Vec<(Txid, Transaction)>,
    left: Left,
}

/// What is not in the mempool any more.
enum Left {
    /// Whatever is not on its list.
    NotOn(HashSet<Txid>),
    These(Vec<Txid>),
}

/// How a pass looked at the mempool.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Looked {
    Not,
    ByName,
    AtTheList,
}

/// What others tell of the mempool, for the next pass.
#[derive(Default)]
struct Given {
    /// What the wallet took in from somebody else: the txid, and the transaction if the wallet has something to do with it.
    taken: Vec<(Txid, Option<Transaction>)>,
    /// What a client sent through the front.
    sent: Vec<Txid>,
    /// The list the wallet read of itself: [`Told::list`].
    list: Option<(Instant, Duration, usize)>,
}

/// One pass at a time. The standard library has no lock that is waited for with a limit.
#[derive(Default)]
struct Turn {
    /// Since when somebody has it.
    since: Mutex<Option<Instant>>,
    free: Condvar,
}

struct Taken<'a>(&'a Turn);

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        *lock(&self.0.since) = None;
        self.0.free.notify_all();
    }
}

impl Turn {
    /// Waits for the turn: until `deadline`, or less long behind somebody who has had it for `patience`.
    fn take(&self, deadline: Option<Instant>, patience: Duration) -> Option<Taken<'_>> {
        let mut since = lock(&self.since);
        let catches_up = since.is_some_and(|since| since.elapsed() >= patience);
        let brief = Instant::now().checked_add(WHILE_CATCHING_UP);
        let deadline = match (deadline, brief) {
            (Some(deadline), Some(brief)) if catches_up => Some(deadline.min(brief)),
            (deadline, _) => deadline,
        };
        while since.is_some() {
            since = match deadline {
                None => self
                    .free
                    .wait(since)
                    .unwrap_or_else(PoisonError::into_inner),
                Some(deadline) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return None;
                    }
                    let waited = self.free.wait_timeout(since, left);
                    waited.unwrap_or_else(PoisonError::into_inner).0
                }
            };
        }
        *since = Some(Instant::now());
        Some(Taken(self))
    }
}

/// Who wants the wallet to be told, and until when.
#[derive(Clone, Copy)]
struct Wish {
    /// The number of the call.
    call: u64,
    /// Not the thread's own round: the mempool is looked at in any case.
    is_call: bool,
    /// The mempool's whole list, however long it is.
    complete: bool,
    deadline: Option<Instant>,
}

/// The best block of the moment a call came.
struct Goal {
    block: link::BlockHash,
    /// Asked for when it is needed.
    height: Option<u32>,
}

/// The follower.
pub struct Follower<C> {
    chain: Arc<C>,
    /// The floor for the compact `nBits` of a header, or none to only check the hash against its own target.
    pow_floor: Option<u32>,
    /// How long a call waits.
    patience: Duration,
    /// Whose pass runs.
    turn: Turn,
    /// Where the wallet stands, for whoever does not wait for the pass; -1 before the first one.
    stands: AtomicI32,
    told: Mutex<Told>,
    /// How many calls came.
    arrivals: AtomicU64,
    listener: Mutex<Option<Weak<dyn Listener>>>,
    attached: Condvar,
    attached_at: Mutex<Option<Instant>>,
    /// The thread reads a list without a pass.
    reads: Mutex<()>,
    /// How many readings of the wallet's own are under way.
    reading: AtomicUsize,
    given: Mutex<Given>,
    /// The best block seen last.
    tip: Mutex<Option<link::BlockHash>>,
    stopping: Stop,
}

/// See [`Follower::reading`].
#[derive(Debug)]
#[must_use]
pub struct Reading<'a>(&'a AtomicUsize);

impl Drop for Reading<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl<C> fmt::Debug for Follower<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Follower(<redacted>)")
    }
}

impl<C: WalletChain + Send + Sync + 'static> Follower<C> {
    /// A follower of nobody yet.
    /// `pow_floor`: the genesis `nBits` of the chain (mainnet, testnet3, testnet4, signet), or `None` (regtest, or a
    /// chain whose floor is unknown): every header must still satisfy its own `nBits`.
    pub fn new(chain: Arc<C>, pow_floor: Option<u32>) -> Self {
        Self {
            chain,
            pow_floor,
            patience: PATIENCE,
            turn: Turn::default(),
            stands: AtomicI32::new(-1),
            told: Mutex::default(),
            arrivals: AtomicU64::new(0),
            listener: Mutex::new(None),
            attached: Condvar::new(),
            attached_at: Mutex::default(),
            reads: Mutex::default(),
            reading: AtomicUsize::new(0),
            given: Mutex::default(),
            tip: Mutex::default(),
            stopping: Stop::default(),
        }
    }

    /// From now on the wallet is told. With the wallet's lock held or not.
    pub fn attach(&self, listener: &Arc<dyn Listener>) {
        *lock(&self.attached_at) = Some(Instant::now());
        *lock(&self.listener) = Some(Arc::downgrade(listener));
        self.attached.notify_all();
    }

    /// Nobody is told any more: when it returns, no call of the listener runs and none comes. Without the wallet's lock.
    pub fn detach(&self) {
        self.stopping.set();
        let _reads = lock(&self.reads);
        let _turn = self.turn.take(/* deadline */ None, self.patience);
        let mut told = lock(&self.told);
        *lock(&self.listener) = None;
        *told = Told::default();
        *lock(&self.given) = Given::default();
        self.stands.store(-1, Ordering::SeqCst);
        self.stopping.unset();
    }

    /// The process is ending: the pass that runs ends soon, and none comes to anything any more.
    pub fn interrupt(&self) {
        self.stopping.set();
    }

    /// The wallet took in a transaction of the mempool from somebody else than the follower: `touches`, if it has something to
    /// do with it. The next pass tells it again, or its removal. With the wallet's lock held or not.
    pub fn delivered(&self, txid: Txid, touches: Option<Transaction>) {
        lock(&self.given).taken.push((txid, touches));
    }

    /// The wallet reads the whole mempool itself, until the value is dropped: the thread does not begin to do the same.
    pub fn reading(&self) -> Reading<'_> {
        self.reading.fetch_add(1, Ordering::SeqCst);
        Reading(&self.reading)
    }

    /// The wallet read a list of so many, which began then and took so long, and all that is on it was [`Self::delivered`].
    pub fn was_read(&self, began: Instant, took: Duration, len: usize) {
        lock(&self.given).list = Some((began, took, len));
    }

    /// A client sent transactions, and the node took them: tells the wallet everything up to now, them too. Not with the
    /// wallet's lock.
    pub fn sent(&self, txids: &[Txid]) -> Result<(), FollowError> {
        // Before the call has its number: the pass that is this call's own finds them.
        lock(&self.given).sent.extend_from_slice(txids);
        self.follow(/* complete */ false)
    }

    /// The number of who comes now.
    fn arrive(&self) -> u64 {
        self.arrivals
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1)
    }

    /// Tells the wallet everything up to the node's state of now. `complete` asks for the mempool however long its list is.
    /// Not with the wallet's lock.
    pub fn follow(&self, complete: bool) -> Result<(), FollowError> {
        let wish = Wish {
            call: self.arrive(),
            is_call: true,
            complete,
            deadline: Instant::now().checked_add(self.patience),
        };
        let pass = || self.pass_for(wish);
        let passed = limit::called_off_by(&self.stopping, || match wish.deadline {
            Some(deadline) => limit::by(deadline, pass),
            None => pass(),
        });
        passed.map_err(|error| {
            if self.is_late(&error, wish.deadline) {
                self.late()
            } else {
                error
            }
        })
    }

    /// Whether a call's pass failed because its time was up.
    fn is_late(&self, error: &FollowError, deadline: Option<Instant>) -> bool {
        match error {
            FollowError::Late { .. } => true,
            // Whatever a question comes to past the deadline, it is the deadline.
            FollowError::Chain(_)
            | FollowError::Moving
            | FollowError::Wallet(WalletError::Chain(ChainError::Away(_))) => {
                !self.stopping.is_set()
                    && deadline.is_some_and(|deadline| Instant::now() >= deadline)
            }
            _ => false,
        }
    }

    /// The answer to a call that has waited long enough: how far the wallet is, and the node, if it says so at once.
    fn late(&self) -> FollowError {
        let at = self.stands.load(Ordering::SeqCst);
        let state = match Instant::now().checked_add(FOR_THE_HEIGHTS) {
            Some(deadline) => limit::by(deadline, || self.chain.state()).ok(),
            None => None,
        };
        FollowError::Late {
            at: (at >= 0).then_some(at),
            of: state.and_then(|state| i32::try_from(state.blocks).ok()),
        }
    }

    /// The thread. It does not end: the process does.
    pub fn run(&self, complain: impl Fn(&FollowError)) {
        let mut last: Option<FollowError> = None;
        loop {
            self.wait_until_attached();
            let wait = self.pause();
            let tip = lock(&self.tip).unwrap_or(link::BlockHash::from_bytes([0; 32]));
            // Nobody waits for this one, a stop neither.
            let waited = limit::at_length(|| self.chain.wait_for_tip(&tip, wait));
            let round = || self.round();
            let passed = waited
                .map_err(FollowError::from)
                .and_then(|()| limit::called_off_by(&self.stopping, || limit::at_length(round)));
            match passed {
                Ok(()) => last = None,
                // Whatever it was on the way: the wallet is being closed, or the process ends.
                Err(_) if self.stopping.is_set() => thread::sleep(PAUSE_MIN),
                Err(FollowError::Stopped | FollowError::Chain(QueryError::Interrupted)) => {
                    thread::sleep(PAUSE_MIN);
                }
                Err(error) => {
                    if last.as_ref() != Some(&error) {
                        complain(&error);
                    }
                    let wait = if error.is_lasting() {
                        AFTER_LOSS
                    } else {
                        AFTER_ERROR
                    };
                    last = Some(error);
                    thread::sleep(wait);
                }
            }
        }
    }

    /// What the thread does each time.
    fn round(&self) -> Result<(), FollowError> {
        self.pass_for(Wish {
            call: self.arrive(),
            is_call: false,
            complete: false,
            deadline: None,
        })?;
        if self.is_to_read() {
            self.read_through()?;
        }
        Ok(())
    }

    /// How long the thread waits for the tip to move: until the list is due. A list that somebody read a moment ago is not
    /// due for a whole interval, one that was read long ago is at once.
    fn pause(&self) -> Duration {
        let left = match lock(&self.told).list {
            None => INTERVAL,
            Some((when, took, _)) => interval(took).saturating_sub(when.elapsed()),
        };
        left.max(PAUSE_MIN)
    }

    fn wait_until_attached(&self) {
        let mut listener = lock(&self.listener);
        while listener.is_none() {
            listener = self
                .attached
                .wait(listener)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// The thread has to read the list, because no pass does.
    fn is_to_read(&self) -> bool {
        // A wallet that was attached a moment ago is about to read the mempool itself.
        let new = lock(&self.attached_at).is_none_or(|at| at.elapsed() < INTERVAL);
        if new || self.reading.load(Ordering::SeqCst) > 0 {
            return false;
        }
        match lock(&self.told).list {
            None => true,
            Some((when, took, len)) => len > EXACT_MAX && when.elapsed() >= interval(took),
        }
    }

    /// Reads the mempool's list and what is new on it while passes go on, and has a pass tell what concerns the wallet.
    fn read_through(&self) -> Result<(), FollowError> {
        let reads = lock(&self.reads);
        let ours = self.new_of_ours();
        drop(reads);
        if was_away(&ours) {
            lock(&self.told).list = None;
        }
        let ours = ours?;
        if ours.is_empty() {
            return Ok(());
        }
        // As a client's are, but nobody waits.
        lock(&self.given).sent.extend(ours);
        self.pass_for(Wish {
            call: self.arrive(),
            is_call: true,
            complete: false,
            deadline: None,
        })
    }

    /// The transactions on the list that the wallet was not asked about yet and that concern it.
    fn new_of_ours(&self) -> Result<Vec<Txid>, FollowError> {
        // Dropped before `reads` is, as in a pass.
        let listener = lock(&self.listener).as_ref().and_then(Weak::upgrade);
        let Some(listener) = listener else {
            return Ok(Vec::new());
        };
        self.go_on()?;
        let began = Instant::now();
        let Some(mempool) = self.chain.mempool()? else {
            lock(&self.told).list = None;
            return Ok(Vec::new());
        };
        let took = began.elapsed();
        let mut list: HashSet<Txid> = mempool.txids.iter().map(convert::txid).collect();
        let len = list.len();
        let new: Vec<Txid> = {
            let mut told = lock(&self.told);
            self.take_given(&mut told);
            list.iter()
                .filter(|txid| !told.known.contains(txid) && !told.in_a_block(txid))
                .copied()
                .collect()
        };
        let mut ours = Vec::new();
        for chunk in new.chunks(TRANSACTIONS_MAX) {
            let (transactions, missing) = self.fetch(chunk)?;
            ours.extend(listener.concerned(&transactions));
            // Nobody looked at them: if they come back, they are new.
            for txid in missing {
                list.remove(&txid);
            }
        }
        // Known once the wallet is told: until then every look at the mempool finds them.
        for txid in &ours {
            list.remove(txid);
        }
        let mut told = lock(&self.told);
        // What a pass was told by name since is not on the list.
        list.extend(told.kept.keys());
        told.known = list;
        told.list = Some((began, took, len));
        Ok(ours)
    }

    fn pass_for(&self, wish: Wish) -> Result<(), FollowError> {
        let Some(_turn) = self.turn.take(wish.deadline, self.patience) else {
            // Where the wallet and the node are is for who asked to add.
            return Err(FollowError::Late { at: None, of: None });
        };
        let mut told = lock(&self.told);
        let covers = if wish.complete {
            told.covers_list
        } else {
            told.covers
        };
        if covers >= wish.call {
            return Ok(());
        }
        // Dropped before `told` is: whoever waits for the wallet to be nobody's any more takes `told`.
        let listener = lock(&self.listener).as_ref().and_then(Weak::upgrade);
        let Some(listener) = listener else {
            return Ok(());
        };
        let covers = self.arrivals.load(Ordering::SeqCst);
        self.take_given(&mut told);
        let looked = self.pass(&mut told, listener.as_ref(), wish);
        if was_away(&looked) {
            told.list = None;
        }
        let looked = looked?;
        if looked != Looked::Not {
            told.covers = covers;
        }
        if looked == Looked::AtTheList {
            told.covers_list = covers;
        }
        Ok(())
    }

    fn go_on(&self) -> Result<(), FollowError> {
        if self.stopping.is_set() {
            return Err(FollowError::Stopped);
        }
        Ok(())
    }

    /// Whether a wallet at this height has seen what a call wants it to see although the best block is another by now.
    ///
    /// A node in its first download goes on for as long as that lasts, and can do so faster than the wallet. It takes no
    /// transactions meanwhile, so with the blocks up to the one that was the best when the call came there is nothing
    /// that the wallet does not know. At any other time the mempool belongs to it, and is looked at when the best block
    /// stands still for a moment.
    fn is_enough(&self, goal: &mut Goal, height: i32) -> Result<bool, FollowError> {
        if goal.height.is_none() {
            let header = self.chain.header(&goal.block)?;
            goal.height = header.and_then(|header| header.height);
        }
        let reached = match (goal.height, u32::try_from(height)) {
            (Some(goal), Ok(height)) => height >= goal,
            _ => false,
        };
        Ok(reached && self.chain.state()?.initial_download)
    }

    fn pass(
        &self,
        told: &mut Told,
        listener: &dyn Listener,
        wish: Wish,
    ) -> Result<Looked, FollowError> {
        let mut asked = 0;
        let mut goal: Option<Goal> = None;
        for _ in 0..FRUITLESS_MAX {
            loop {
                self.go_on()?;
                let best = self.chain.best_hash()?;
                let Some((last, height)) = listener.last_block() else {
                    return Ok(Looked::Not);
                };
                self.stands.store(height, Ordering::SeqCst);
                let goal = goal.get_or_insert(Goal {
                    block: best,
                    height: None,
                });
                if wish.is_call && goal.block != best && self.is_enough(goal, height)? {
                    return Ok(Looked::Not);
                }
                let Some(mut step) = self.step(&best, last, height)? else {
                    break;
                };
                if self.pass_over(listener, &best, &step)? {
                    continue;
                }
                let blocks = match self.blocks(&mut step) {
                    Err(FollowError::Overtaken(_)) if self.pass_over_next(listener, &step)? => {
                        continue;
                    }
                    blocks => blocks?,
                };
                let Some(blocks) = blocks else {
                    break;
                };
                let went_back = told.went_back || !step.gone.is_empty();
                let moves = !step.gone.is_empty() || !blocks.is_empty();
                let wanted =
                    step.reaches && (wish.complete || went_back || told.due(wish.is_call, moves));
                let list = told.list;
                let look = if wanted {
                    match self.look(told, &best, &step, &blocks)? {
                        Some(look) => look,
                        None => break,
                    }
                } else {
                    None
                };
                let looked = look.is_some();
                if let Err(error) = self.tell(told, listener, &step, blocks, look) {
                    // What was on the list and not told is looked for again as if it had not been read.
                    told.list = list;
                    return Err(error);
                }
                if looked {
                    told.sent.clear();
                }
                if !step.reaches {
                    continue;
                }
                *lock(&self.tip) = Some(best);
                if looked {
                    told.went_back = false;
                    return Ok(Looked::AtTheList);
                }
                if wanted {
                    // The node shows no mempool.
                    told.list = None;
                    return Ok(Looked::Not);
                }
                if !told.by_name() {
                    return Ok(Looked::Not);
                }
                let Some(more) = self.ask(told, listener, &best)? else {
                    break;
                };
                asked += 1;
                if !more || asked == ASKED_MAX {
                    return Ok(Looked::ByName);
                }
            }
            thread::sleep(BEFORE_AGAIN);
        }
        Err(FollowError::Moving)
    }

    /// `None`: the chain moved while it was looked at.
    fn step(
        &self,
        best: &link::BlockHash,
        last: BlockHash,
        height: i32,
    ) -> Result<Option<Step>, FollowError> {
        let best_hash = convert::block_hash(best);
        let straight = |path: Path, reaches: bool| Step {
            gone: Vec::new(),
            fork: last,
            fork_height: height,
            path,
            reaches,
        };
        if best_hash == last {
            return Ok(Some(straight(Vec::new(), true)));
        }
        if let Some((path, reaches)) = self.ahead(best, last, height, BLOCKS_AT_ONCE)? {
            return Ok(Some(straight(path, reaches)));
        }
        let Some(tip) = self.chain.header(best)? else {
            return Ok(None);
        };
        if !tip.pow_ok(self.pow_floor) {
            return Err(FollowError::Malformed(
                "the node's best block does not satisfy its nBits",
            ));
        }
        if tip.prev.as_ref().map(convert::block_hash) == Some(last) {
            return Ok(Some(straight(vec![(best_hash, None)], true)));
        }
        let (Some(tip_height), Ok(from)) = (tip.height, u32::try_from(height)) else {
            return Ok(None);
        };
        if tip_height > from
            && self.chain.hash_at(from)?.as_ref().map(convert::block_hash) == Some(last)
        {
            // The wallet is behind. Whether they are one chain is seen when they are read.
            let end = from.saturating_add(BLOCKS_AT_ONCE).min(tip_height);
            let mut path = Vec::new();
            for at in from.saturating_add(1)..=end {
                let Some(hash) = self.chain.hash_at(at)? else {
                    return Ok(None);
                };
                path.push((convert::block_hash(&hash), None));
            }
            let reaches = end == tip_height;
            if reaches && path.last().map(|(hash, _)| hash) != Some(&best_hash) {
                return Ok(None);
            }
            return Ok(Some(straight(path, reaches)));
        }
        self.reorganized(&tip, tip_height, last, height)
    }

    /// The way when the wallet's last block is an ancestor of the best one, as `rbw-chain` has walked the chain: the next
    /// blocks of the best one's chain, at most `count`, and whether the best one is among them. `None` when it is not
    /// so, or `rbw-chain` cannot say.
    ///
    /// The answer is of `best` and holds whatever the chain does meanwhile. A reorganization since `best` was read is
    /// the next pass's: this one reads blocks that the node has had on its chain, each the child of the one before
    /// (CS-021 in [`Follower::blocks`]), and comes to its end only at a best block that the node named.
    fn ahead(
        &self,
        best: &link::BlockHash,
        last: BlockHash,
        height: i32,
        count: u32,
    ) -> Result<Option<(Path, bool)>, FollowError> {
        let Ok(from) = u32::try_from(height) else {
            return Ok(None);
        };
        let count = count.saturating_add(1).min(ANCESTORS_MAX);
        let Some(ancestors) = self.chain.ancestors(best, from, count)? else {
            return Ok(None);
        };
        let mut ancestors = ancestors.into_iter();
        if ancestors
            .next()
            .map(|first| convert::block_hash(&first.hash))
            != Some(last)
        {
            return Ok(None);
        }
        let path: Path = ancestors
            .map(|ancestor| (convert::block_hash(&ancestor.hash), Some(ancestor.max_time)))
            .collect();
        // The best block is above the wallet's last one, so the way is not empty; an answer that says otherwise is not
        // taken.
        let Some((end, _)) = path.last() else {
            return Ok(None);
        };
        let reaches = *end == convert::block_hash(best);
        Ok(Some((path, reaches)))
    }

    /// The way over the last common block.
    fn reorganized(
        &self,
        tip: &link::Header,
        tip_height: u32,
        last: BlockHash,
        height: i32,
    ) -> Result<Option<Step>, FollowError> {
        let Ok(tip_height) = i32::try_from(tip_height) else {
            return Ok(None);
        };
        let (mut gone, mut path) = (Vec::new(), VecDeque::new());
        let (mut theirs, mut their_height) = (convert::block_hash(&tip.hash), tip_height);
        // A tip more than `BLOCKS_AT_ONCE` above the wallet's block, which this step does not reach in any case: the
        // walk starts at the node's block at the wallet's height, so that its bound counts from the wallet's height and
        // not from the tip. Otherwise a wallet more than `RECENT` blocks behind on a block that left the chain could
        // never reach the common block, and would never settle. The blocks above are read on the way up afterwards.
        // A tip nearer is walked from, so that the step reaches it and the wallet hears the reorganization in Core's
        // order (`04a` CC-205).
        let far_below = i64::from(tip_height) - i64::from(height) > i64::from(BLOCKS_AT_ONCE);
        if far_below {
            let Ok(from) = u32::try_from(height) else {
                return Ok(None);
            };
            let Some(hash) = self.chain.hash_at(from)? else {
                return Ok(None);
            };
            (theirs, their_height) = (convert::block_hash(&hash), height);
        }
        let (mut ours, mut our_height) = (last, height);
        let mut reaches = true;
        // The wallet remembers the last `RECENT` blocks back; deeper than that it cannot follow, and a node
        // that reports a height far above the wallet's must not turn the walk into an unbounded number of calls.
        let mut walked = 0u32;
        while theirs != ours {
            self.go_on()?;
            walked += 1;
            if walked > RECENT + BLOCKS_AT_ONCE {
                return Err(FollowError::Unsettled);
            }
            let (of, at) = if their_height >= our_height {
                (theirs, their_height)
            } else {
                (ours, our_height)
            };
            let Some(header) = self.chain.header(&convert::to_link(&of))? else {
                if of == ours {
                    return Err(FollowError::Malformed(
                        "the node does not know the wallet's last block",
                    ));
                }
                return Ok(None);
            };
            if !header.pow_ok(self.pow_floor) {
                return Err(FollowError::Malformed(
                    "a header of the walk does not satisfy its nBits",
                ));
            }
            let below = at.saturating_sub(1);
            let Some(prev) = header.prev.as_ref().map(convert::block_hash) else {
                return Err(FollowError::Malformed(
                    "the node's chain and the wallet's have nothing in common",
                ));
            };
            if their_height >= our_height {
                path.push_front(theirs);
                if path.len() > usize::try_from(BLOCKS_AT_ONCE).unwrap_or(usize::MAX) {
                    path.pop_back();
                    reaches = false;
                }
                (theirs, their_height) = (prev, below);
            } else {
                gone.push(Gone {
                    hash: ours,
                    prev,
                    height: our_height,
                });
                (ours, our_height) = (prev, below);
            }
        }
        Ok(Some(Step {
            gone,
            fork: theirs,
            fork_height: their_height,
            path: path.into_iter().map(|hash| (hash, None)).collect(),
            reaches: reaches && !far_below,
        }))
    }

    /// Tells the wallet of the next blocks without reading them, as many as are from before its birth (CS-033).
    /// `false`: the next one is not, or it is read all the same.
    ///
    /// The last blocks up to the best one are read whatever their age, since what is in them can still be on the
    /// mempool's list. A node in its initial download takes no transactions, and its last blocks are passed over like
    /// the others.
    fn pass_over(
        &self,
        listener: &dyn Listener,
        best: &link::BlockHash,
        step: &Step,
    ) -> Result<bool, FollowError> {
        let is_old = |time: &Option<i64>| time.is_some_and(|time| listener.passes_over(time));
        if !step.gone.is_empty() || !step.path.first().is_some_and(|(_, time)| is_old(time)) {
            return Ok(false);
        }
        let read = if self.chain.state()?.initial_download {
            0
        } else {
            usize::try_from(BLOCKS_AT_ONCE).unwrap_or(usize::MAX)
        };
        if step.reaches && read > 0 {
            return Ok(false);
        }
        let ahead = self.ahead(best, step.fork, step.fork_height, ANCESTORS_MAX)?;
        let Some((mut path, _)) = ahead else {
            return Ok(false);
        };
        // An answer that is full can end among the last blocks, so it is shortened whether it reaches the best one or
        // not.
        path.truncate(path.len().saturating_sub(read));
        // The greatest time of a chain never falls from one block to the next: they are the first ones of the path.
        path.truncate(path.partition_point(|(_, time)| is_old(time)));
        self.tell_old(listener, step, &path)
    }

    /// The same for the next block alone, whose body the node has pruned. It is not needed when the block is old.
    fn pass_over_next(&self, listener: &dyn Listener, step: &Step) -> Result<bool, FollowError> {
        let Some((hash, time)) = step.path.first() else {
            return Ok(false);
        };
        let time = match time {
            Some(time) => Some(*time),
            None => self.chain.max_time(&convert::to_link(hash))?,
        };
        if !time.is_some_and(|time| listener.passes_over(time)) {
            return Ok(false);
        }
        self.tell_old(listener, step, &[(*hash, time)])
    }

    /// Tells the wallet, which stands at the step's fork, of the blocks after it that nobody read. Gives whether it
    /// stands at the last of them now. The work of that one is checked, as that of every block where the wallet comes
    /// to stand (CS-028).
    fn tell_old(
        &self,
        listener: &dyn Listener,
        step: &Step,
        old: &[(BlockHash, Option<i64>)],
    ) -> Result<bool, FollowError> {
        let Some((last, Some(chain_time_max))) = old.last() else {
            return Ok(false);
        };
        let height = i32::try_from(old.len())
            .ok()
            .and_then(|count| step.fork_height.checked_add(count));
        let (Some(height), Ok(count)) = (height, u64::try_from(old.len())) else {
            return Ok(false);
        };
        let Some(header) = self.chain.header(&convert::to_link(last))? else {
            return Ok(false);
        };
        if !header.pow_ok(self.pow_floor) {
            return Err(FollowError::Malformed(NO_WORK));
        }
        self.go_on()?;
        let passed = listener.passed_over(&OldBlocks {
            last: *last,
            height,
            count,
            chain_time_max: *chain_time_max,
        });
        if passed {
            self.stands.store(height, Ordering::SeqCst);
            listener.updated_block_tip();
        }
        Ok(passed)
    }

    /// The blocks of the path; `None` when they are not one chain. At a block whose body the node has pruned the step
    /// ends, if there is something to tell before it.
    fn blocks(&self, step: &mut Step) -> Result<Option<Vec<Block>>, FollowError> {
        let mut blocks = Vec::with_capacity(step.path.len());
        let (mut prev, mut height) = (step.fork, step.fork_height);
        for (hash, max_time) in &step.path {
            self.go_on()?;
            let raw = match self.chain.raw_block(&convert::to_link(hash)) {
                Err(QueryError::BlockUnknown) => return Ok(None),
                Err(QueryError::BlockPruned) if blocks.is_empty() && step.gone.is_empty() => {
                    // CS-021 for a block that nobody can read: its header names its parent too.
                    let header = self.chain.header(&convert::to_link(hash))?;
                    let parent = header.and_then(|header| header.prev);
                    if parent.as_ref().map(convert::block_hash) != Some(prev) {
                        return Ok(None);
                    }
                    return Err(FollowError::Overtaken(height.saturating_add(1)));
                }
                Err(QueryError::BlockPruned) => {
                    step.reaches = false;
                    break;
                }
                raw => raw?,
            };
            if !link::pow_ok(raw.header(), self.pow_floor) {
                return Err(FollowError::Malformed(NO_WORK));
            }
            // CS-021.
            if convert::block_hash(&raw.prev()) != prev {
                return Ok(None);
            }
            let max_time = match max_time {
                Some(max_time) => *max_time,
                None => match self.chain.max_time(&convert::to_link(hash))? {
                    Some(max_time) => max_time,
                    None => return Ok(None),
                },
            };
            height = height.saturating_add(1);
            blocks.push(Block {
                hash: *hash,
                prev,
                height,
                time: i64::from(raw.time()),
                max_time,
                transactions: transactions_of(&raw)?,
            });
            prev = *hash;
        }
        Ok(Some(blocks))
    }

    /// What the mempool holds when `best` is the best block. `None`: it is not any more. `Some(None)`: the node shows no mempool yet.
    #[allow(clippy::option_option)]
    fn look(
        &self,
        told: &mut Told,
        best: &link::BlockHash,
        step: &Step,
        blocks: &[Block],
    ) -> Result<Option<Option<Look>>, FollowError> {
        let began = Instant::now();
        self.take_given(told);
        let Some(mempool) = self.chain.mempool()? else {
            return Ok(Some(None));
        };
        let took = began.elapsed();
        if self.chain.best_hash()? != *best {
            return Ok(None);
        }
        let gone: BTreeSet<BlockHash> = step.gone.iter().map(|block| block.hash).collect();
        let in_a_block = |txid: &Txid| {
            blocks
                .iter()
                .any(|block| block.transactions.iter().any(|(other, _)| other == txid))
                || told
                    .confirmed
                    .iter()
                    .any(|(hash, txids)| !gone.contains(hash) && txids.contains(txid))
        };
        let all: Vec<Txid> = mempool.txids.iter().map(convert::txid).collect();
        // Nearly all of a long list is known.
        let new: Vec<Txid> = all
            .iter()
            .filter(|txid| !told.known.contains(txid) || told.again.contains(txid))
            .filter(|txid| !in_a_block(txid))
            .copied()
            .collect();
        let (new, missing) = self.fetch(&new)?;
        let list: HashSet<Txid> = all
            .into_iter()
            .filter(|txid| !missing.contains(txid))
            .collect();
        told.list = Some((began, took, list.len()));
        Ok(Some(Some(Look {
            new,
            left: Left::NotOn(list),
        })))
    }

    /// What others said since the last look.
    fn take_given(&self, told: &mut Told) {
        let given = std::mem::take(&mut *lock(&self.given));
        for (txid, transaction) in given.taken {
            // Known as it was given, until the mempool says otherwise.
            if let Some(transaction) = transaction {
                told.kept.insert(txid, transaction);
                told.again.insert(txid);
            }
            told.known.insert(txid);
        }
        told.sent.extend(given.sent);
        if given.list.is_some() {
            told.list = given.list;
        }
    }

    /// Transactions of the mempool, parents first, and those of the txids that left it since.
    #[allow(clippy::type_complexity)]
    fn fetch(
        &self,
        txids: &[Txid],
    ) -> Result<(Vec<(Txid, Transaction)>, HashSet<Txid>), FollowError> {
        let mut transactions = Vec::new();
        let mut missing = HashSet::new();
        for chunk in txids.chunks(TRANSACTIONS_MAX) {
            self.go_on()?;
            let wanted: Vec<link::Txid> = chunk.iter().map(convert::txid_to_link).collect();
            let answers = self.chain.transactions(&wanted)?;
            for (txid, raw) in chunk.iter().zip(&answers) {
                match raw {
                    Some(raw) => transactions.push(convert::transaction(raw).ok_or(
                        FollowError::Malformed("the node sent something that is no transaction"),
                    )?),
                    None => {
                        missing.insert(*txid);
                    }
                }
            }
        }
        Ok((convert::parents_first(transactions), missing))
    }

    /// Asks the mempool by name, tells the wallet, which stands at `best`, what is new, and gives whether that can have
    /// brought more to ask for: a payment to the wallet can be spent already. `None`: the best block is another by now.
    fn ask(
        &self,
        told: &mut Told,
        listener: &dyn Listener,
        best: &link::BlockHash,
    ) -> Result<Option<bool>, FollowError> {
        self.take_given(told);
        let watched = listener.watched();
        let mut asked = watched.unconfirmed;
        asked.extend(told.kept.keys().chain(&told.sent));
        let asked: Vec<Txid> = asked.into_iter().collect();
        let (mut here, mut left) = (BTreeSet::new(), Vec::new());
        for chunk in asked.chunks(ENTRIES_MAX) {
            self.go_on()?;
            let wanted: Vec<link::Txid> = chunk.iter().map(convert::txid_to_link).collect();
            for (txid, entry) in chunk.iter().zip(self.chain.mempool_entries(&wanted)?) {
                if entry.is_some() {
                    here.insert(*txid);
                } else if told.kept.contains_key(txid) {
                    left.push(*txid);
                }
            }
        }
        let outputs: Vec<link::OutPoint> = watched
            .outputs
            .iter()
            .map(convert::out_point_to_link)
            .collect();
        for chunk in outputs.chunks(COINS_MAX) {
            self.go_on()?;
            let spenders = self.chain.spenders(chunk)?;
            here.extend(spenders.iter().flatten().map(convert::txid));
        }
        let new: Vec<Txid> = here
            .into_iter()
            .filter(|txid| !told.kept.contains_key(txid) || told.again.contains(txid))
            .filter(|txid| !told.in_a_block(txid))
            .collect();
        let (new, _) = self.fetch(&new)?;
        // What is not in the mempool any more can be in a block that the wallet was not told of.
        if self.chain.best_hash()? != *best {
            return Ok(None);
        }
        let look = Look {
            new,
            left: Left::These(left),
        };
        let touched = self.tell_mempool(told, listener, &[], look)?;
        // Not before the wallet has them: a pass that ends on the way leaves them to the next one.
        told.sent.clear();
        Ok(Some(touched))
    }

    fn tell(
        &self,
        told: &mut Told,
        listener: &dyn Listener,
        step: &Step,
        blocks: Vec<Block>,
        look: Option<Look>,
    ) -> Result<(), FollowError> {
        for block in &step.gone {
            self.go_on()?;
            // CS-023: the disconnect needs no block body, so a pruned node can serve it. The wallet
            // finds the transactions to inactivate in its own records; `transactions` is empty here.
            listener.block_disconnected(&BlockInfo {
                hash: block.hash,
                prev_hash: Some(block.prev),
                height: block.height,
                transactions: &[],
                time: 0,
                chain_time_max: 0,
            })?;
            self.stands
                .store(block.height.saturating_sub(1), Ordering::SeqCst);
            told.confirmed.retain(|(hash, _)| *hash != block.hash);
            told.went_back = true;
        }
        for txid in conflicts(told, &blocks) {
            self.go_on()?;
            if let Some(transaction) = told.kept.get(&txid) {
                listener.removed(transaction, RemovalReason::Conflict)?;
            }
            told.forget(&txid);
        }
        if let Some(look) = look {
            self.tell_mempool(told, listener, &blocks, look)?;
        }
        let moved = !step.gone.is_empty() || !blocks.is_empty();
        for block in blocks {
            self.go_on()?;
            let (txids, transactions): (Vec<Txid>, Vec<Transaction>) =
                block.transactions.into_iter().unzip();
            listener.block_connected(&BlockInfo {
                hash: block.hash,
                prev_hash: Some(block.prev),
                height: block.height,
                transactions: &transactions,
                time: block.time,
                chain_time_max: block.max_time,
            })?;
            self.stands.store(block.height, Ordering::SeqCst);
            for txid in &txids {
                told.forget(txid);
            }
            told.confirmed
                .push_back((block.hash, txids.into_iter().collect()));
            while told.confirmed.len() > CONFIRMED_BLOCKS {
                told.confirmed.pop_front();
            }
        }
        if moved {
            listener.updated_block_tip();
        }
        Ok(())
    }

    /// Gives whether the wallet has to do with something of what is new.
    fn tell_mempool(
        &self,
        told: &mut Told,
        listener: &dyn Listener,
        blocks: &[Block],
        look: Look,
    ) -> Result<bool, FollowError> {
        let mut touched = false;
        for (txid, transaction) in look.new {
            self.go_on()?;
            listener.added(&transaction)?;
            told.again.remove(&txid);
            told.known.insert(txid);
            if listener.touches(&transaction) {
                touched = true;
                told.kept.insert(txid, transaction);
            } else {
                told.kept.remove(&txid);
            }
        }
        // `blockConnected` tells the wallet of those in the blocks.
        let connected: HashSet<&Txid> = blocks
            .iter()
            .flat_map(|block| block.transactions.iter().map(|(txid, _)| txid))
            .collect();
        let mut left: Vec<Txid> = match look.left {
            Left::NotOn(list) => told
                .known
                .iter()
                .filter(|txid| !list.contains(txid) && !connected.contains(txid))
                .copied()
                .collect(),
            Left::These(txids) => txids,
        };
        left.sort_unstable();
        for txid in left {
            self.go_on()?;
            if let Some(transaction) = told.kept.get(&txid) {
                // Which of the reasons that are left is the same to the wallet (CC-206).
                listener.removed(transaction, RemovalReason::Expiry)?;
            }
            told.forget(&txid);
        }
        Ok(touched)
    }
}

impl Told {
    fn forget(&mut self, txid: &Txid) {
        self.known.remove(txid);
        self.kept.remove(txid);
        self.again.remove(txid);
    }
}

fn transactions_of(raw: &link::RawBlock) -> Result<Vec<(Txid, Transaction)>, FollowError> {
    let transactions = convert::transactions(raw).ok_or(FollowError::Malformed(
        "the node sent something that is no block",
    ))?;
    Ok(transactions
        .into_iter()
        .map(|transaction| (transaction.txid(), transaction))
        .collect())
}

/// The transactions that cannot be in the mempool any more because the blocks spend what they spend, and those that spend
/// their outputs (`removeForBlock`, `core:src/txmempool.cpp:388-419`), of those that are kept; in the order of the txids.
fn conflicts(told: &Told, blocks: &[Block]) -> BTreeSet<Txid> {
    let mut out = BTreeSet::new();
    if told.kept.is_empty() || blocks.is_empty() {
        return out;
    }
    let mut connected: HashSet<Txid> = HashSet::new();
    let mut spent: HashSet<OutPoint> = HashSet::new();
    for block in blocks {
        for (txid, transaction) in &block.transactions {
            connected.insert(*txid);
            spent.extend(transaction.inputs.iter().map(|input| input.prevout));
        }
    }
    loop {
        let more: Vec<Txid> = told
            .kept
            .iter()
            .filter(|(txid, _)| !connected.contains(txid) && !out.contains(*txid))
            .filter(|(_, transaction)| {
                transaction.inputs.iter().any(|input| {
                    spent.contains(&input.prevout) || out.contains(&input.prevout.txid)
                })
            })
            .map(|(txid, _)| *txid)
            .collect();
        if more.is_empty() {
            return out;
        }
        out.extend(more);
    }
}

#[cfg(test)]
#[path = "follow_tests.rs"]
mod tests;
