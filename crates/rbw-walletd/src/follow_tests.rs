use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::mpsc::channel;

use rbw_chainlink::{ChainClient, serve_wallet_queries};

use super::*;
use crate::played::{PlayedNode, elsewhere, out, spend};

/// What the wallet was told.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    /// So many up to this height, which nobody read.
    PassedOver(u64, i32),
    Connected(i32),
    Disconnected(i32),
    Added(&'static str),
    Removed(&'static str, RemovalReason),
    Tip,
}

use Event::{Added, Connected, Disconnected, PassedOver, Removed, Tip};

#[derive(Default)]
struct Inner {
    last: Option<(BlockHash, i32)>,
    events: Vec<Event>,
    names: BTreeMap<Txid, &'static str>,
    strange: HashSet<Txid>,
    /// The wallet's coins, and its transactions that are in no block.
    watched: Watched,
    fail_at: Option<i32>,
    /// Blocks whose greatest time is less are passed over; without it none is.
    born: Option<i64>,
    blocks: Vec<BlockHash>,
    times: Vec<i64>,
    max_times: Vec<i64>,
}

#[derive(Default)]
struct Ear {
    inner: Mutex<Inner>,
    /// The wallet's lock is not free until it is told to be.
    hold: Mutex<()>,
}

impl Ear {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        super::lock(&self.inner)
    }

    fn events(&self) -> Vec<Event> {
        std::mem::take(&mut self.lock().events)
    }

    /// A transaction has a name; the wallet has to do with it.
    fn name(&self, transaction: &Transaction, name: &'static str) {
        self.lock().names.insert(transaction.txid(), name);
    }

    /// A transaction has a name; the wallet has nothing to do with it.
    fn strange(&self, transaction: &Transaction, name: &'static str) {
        self.name(transaction, name);
        self.lock().strange.insert(transaction.txid());
    }

    fn named(&self, transaction: &Transaction) -> &'static str {
        self.lock()
            .names
            .get(&transaction.txid())
            .copied()
            .unwrap_or("?")
    }
}

impl Listener for Ear {
    fn last_block(&self) -> Option<(BlockHash, i32)> {
        self.lock().last
    }

    fn passes_over(&self, chain_time_max: i64) -> bool {
        self.lock().born.is_some_and(|born| chain_time_max < born)
    }

    fn passed_over(&self, old: &OldBlocks) -> bool {
        if !self.passes_over(old.chain_time_max) {
            return false;
        }
        let mut inner = self.lock();
        let (_, height) = inner.last.unwrap();
        assert_eq!(old.height, height + i32::try_from(old.count).unwrap());
        inner.last = Some((old.last, old.height));
        inner.events.push(PassedOver(old.count, old.height));
        true
    }

    fn block_connected(&self, block: &BlockInfo<'_>) -> Result<(), WalletError> {
        let _free = super::lock(&self.hold);
        let mut inner = self.lock();
        if inner.fail_at == Some(block.height) {
            return Err(WalletError::Internal("as the test wants"));
        }
        let (last, height) = inner.last.unwrap();
        assert_eq!(block.prev_hash, Some(last));
        assert_eq!(block.height, height + 1);
        assert!(block.transactions[0].is_coin_base());
        inner.last = Some((block.hash, block.height));
        for transaction in block.transactions {
            inner.watched.unconfirmed.remove(&transaction.txid());
        }
        inner.blocks.push(block.hash);
        inner.times.push(block.time);
        inner.max_times.push(block.chain_time_max);
        inner.events.push(Connected(block.height));
        Ok(())
    }

    fn block_disconnected(&self, block: &BlockInfo<'_>) -> Result<(), WalletError> {
        let mut inner = self.lock();
        assert_eq!(inner.last, Some((block.hash, block.height)));
        // A disconnect needs no block body (CS-023): the wallet finds the confirmed transactions of the
        // block in its own records, so the follower carries none.
        assert!(block.transactions.is_empty());
        inner.last = Some((block.prev_hash.unwrap(), block.height - 1));
        inner.events.push(Disconnected(block.height));
        Ok(())
    }

    fn added(&self, transaction: &Transaction) -> Result<(), WalletError> {
        let name = self.named(transaction);
        let mut inner = self.lock();
        inner.events.push(Added(name));
        if !inner.strange.contains(&transaction.txid()) {
            inner.watched.unconfirmed.insert(transaction.txid());
            let outputs = (0u32..).zip(&transaction.outputs);
            inner
                .watched
                .outputs
                .extend(outputs.map(|(index, _)| out(transaction, index)));
        }
        Ok(())
    }

    fn removed(&self, transaction: &Transaction, reason: RemovalReason) -> Result<(), WalletError> {
        let name = self.named(transaction);
        self.lock().events.push(Removed(name, reason));
        Ok(())
    }

    fn touches(&self, transaction: &Transaction) -> bool {
        !self.lock().strange.contains(&transaction.txid())
    }

    fn watched(&self) -> Watched {
        self.lock().watched.clone()
    }

    fn concerned(&self, transactions: &[(Txid, Transaction)]) -> Vec<Txid> {
        let inner = self.lock();
        let txids = transactions.iter().map(|(txid, _)| *txid);
        txids.filter(|txid| !inner.strange.contains(txid)).collect()
    }

    fn updated_block_tip(&self) {
        self.lock().events.push(Tip);
    }
}

struct Stage {
    node: Arc<PlayedNode>,
    ear: Arc<Ear>,
    follower: Arc<Follower<PlayedNode>>,
}

impl Stage {
    /// A wallet at the tip of a chain of this height.
    fn new(blocks: usize) -> Self {
        let node = PlayedNode::new(blocks);
        let ear = Arc::new(Ear::default());
        ear.lock().last = Some((
            convert::block_hash(&node.tip()),
            i32::try_from(blocks).unwrap(),
        ));
        let follower = Arc::new(Follower::new(Arc::clone(&node), None));
        let listener: Arc<dyn Listener> = Arc::<Ear>::clone(&ear);
        follower.attach(&listener);
        Self {
            node,
            ear,
            follower,
        }
    }

    /// A wallet at the tip, and a mempool that is too large for its list to be read by every call. The wallet has nothing
    /// to do with what is in it.
    fn crowded(blocks: usize) -> Self {
        let stage = Self::new(blocks);
        let many: Vec<Transaction> = (0..=u32::try_from(EXACT_MAX).unwrap())
            .map(|n| spend(&[elsewhere(1)], 0, n))
            .collect();
        for transaction in &many {
            stage.ear.strange(transaction, "crowd");
        }
        stage.node.fill_mempool(many);
        assert_eq!(stage.follow().len(), EXACT_MAX + 1);
        assert_eq!(stage.lists(), 1);
        stage
    }

    /// How often the mempool's list was read.
    fn lists(&self) -> usize {
        self.node.asked("mempool")
    }

    fn follow(&self) -> Vec<Event> {
        self.follower.follow(false).unwrap();
        assert_eq!(
            self.ear.lock().last.map(|(hash, _)| hash),
            Some(convert::block_hash(&self.node.tip()))
        );
        self.ear.events()
    }
}

#[test]
fn nothing_happens_and_nothing_is_told() {
    let stage = Stage::new(3);
    assert_eq!(stage.follow(), []);
    assert_eq!(stage.follow(), []);
    assert_eq!(stage.node.asked("raw_block"), 0);
    assert_eq!(stage.node.asked("header"), 0);
    // The best block, before the list and after it.
    assert_eq!(stage.node.asked("best_hash"), 4);
    assert_eq!(stage.node.asked("mempool"), 2);
}

#[test]
fn a_block_is_told_and_then_the_tip() {
    let stage = Stage::new(3);
    let tip = stage.node.mine(&[]);
    assert_eq!(stage.follow(), [Connected(4), Tip]);
    let inner = stage.ear.lock();
    assert_eq!(inner.blocks, [convert::block_hash(&tip)]);
    let header = rbw_chainlink::ChainSource::header(stage.node.as_ref(), &tip)
        .unwrap()
        .unwrap();
    assert_eq!(inner.times, [i64::from(header.time)]);
    assert_eq!(
        inner.max_times,
        [stage.node.max_time(&tip).unwrap().unwrap()]
    );
    drop(inner);
    assert_eq!(stage.follow(), []);
}

#[test]
fn a_wallet_far_behind_is_told_every_block_once() {
    let stage = Stage::new(3);
    for _ in 0..20 {
        stage.node.mine(&[]);
    }
    let events = stage.follow();
    let connected: Vec<Event> = events.iter().filter(|e| **e != Tip).cloned().collect();
    assert_eq!(connected, (4..24).map(Connected).collect::<Vec<_>>());
    assert_eq!(events.last(), Some(&Tip));
    assert_eq!(stage.node.asked("raw_block"), 20);
    // The way is asked of `rbw-chain` as the best block's ancestors, six blocks at a time, with their times: it answers
    // that from the chain it has walked, for every wallet (CS-005, CS-008).
    assert_eq!(stage.node.asked("ancestors"), 4);
    for question in ["hash_at", "header", "max_time"] {
        assert_eq!(stage.node.asked(question), 0, "{question}");
    }
}

impl Stage {
    /// So many blocks more.
    fn mine(&self, blocks: usize) {
        for _ in 0..blocks {
            self.node.mine(&[]);
        }
    }

    /// The wallet is born with the block at this height: those below it are old.
    fn born_at(&self, height: usize) {
        let time = self.node.max_time(&self.node.at(height)).unwrap().unwrap();
        self.ear.lock().born = Some(time);
    }
}

/// CS-033: a wallet that is made while the node is far behind has nothing to read before its birth.
#[test]
fn blocks_from_before_the_birth_are_not_read() {
    let stage = Stage::new(3);
    stage.mine(1520);
    stage.born_at(1504);
    let events = stage.follow();
    // The most that is asked for at once, with the wallet's own block and without the last six, and then as many as are
    // old.
    assert_eq!(
        events[..4],
        [PassedOver(993, 996), Tip, PassedOver(507, 1503), Tip]
    );
    let connected: Vec<Event> = events[4..].iter().filter(|e| **e != Tip).cloned().collect();
    assert_eq!(connected, (1504..=1523).map(Connected).collect::<Vec<_>>());
    assert_eq!(stage.node.asked("raw_block"), 20);
    // Once for each run: the work of the block where the wallet comes to stand.
    assert_eq!(stage.node.asked("header"), 2);
    assert_eq!(stage.follow(), []);
}

/// At the tip old blocks are read too, as what is in them can still be on the mempool's list. Not in the initial
/// download.
#[test]
fn old_blocks_at_the_tip() {
    let stage = Stage::new(3);
    stage.ear.lock().born = Some(i64::MAX);
    stage.mine(3);
    assert_eq!(
        stage.follow(),
        [Connected(4), Connected(5), Connected(6), Tip]
    );
    stage.mine(20);
    let mut expected = vec![PassedOver(14, 20), Tip];
    expected.extend((21..=26).map(Connected));
    expected.push(Tip);
    assert_eq!(stage.follow(), expected);
    assert_eq!(stage.node.asked("raw_block"), 3 + 6);

    stage.node.lock().initial_download = true;
    stage.mine(3);
    assert_eq!(stage.follow(), [PassedOver(3, 29), Tip]);
    stage.mine(20);
    assert_eq!(stage.follow(), [PassedOver(20, 49), Tip]);
    assert_eq!(stage.node.asked("raw_block"), 3 + 6);
}

/// One answer names 999 blocks after the wallet's own. Where it ends shortly before the tip, the last blocks up to the
/// tip are read all the same.
#[test]
fn old_blocks_when_an_answer_ends_shortly_before_the_tip() {
    for over in [0, 1, 5, 6, 7] {
        let stage = Stage::new(3);
        stage.ear.lock().born = Some(i64::MAX);
        stage.mine(999 + over);
        let events = stage.follow();
        let connected: Vec<Event> = events
            .into_iter()
            .filter(|e| matches!(e, Connected(_)))
            .collect();
        let tip = i32::try_from(3 + 999 + over).unwrap();
        let last: Vec<Event> = (tip - 5..=tip).map(Connected).collect();
        assert_eq!(connected, last, "{over} blocks more than one answer has");
    }
}

/// An older key comes into the wallet after the follower asked how old the blocks are: they are read.
#[test]
fn a_birth_that_moves_back_meanwhile() {
    let stage = Stage::new(3);
    stage.mine(10);
    stage.born_at(8);
    let ear = Arc::clone(&stage.ear);
    stage
        .node
        .once("header", 1, move |_| ear.lock().born = None);
    let events: Vec<Event> = stage.follow().into_iter().filter(|e| *e != Tip).collect();
    assert_eq!(events, (4..=13).map(Connected).collect::<Vec<_>>());
}

/// CS-028 holds for the last of the blocks that nobody reads, where the wallet comes to stand.
#[test]
fn old_blocks_without_work() {
    let stage = Stage::new(3);
    stage.mine(10);
    stage.born_at(12);
    // The played node's blocks have the work of regtest alone.
    let follower = Follower::new(Arc::clone(&stage.node), Some(0x1d00_ffff));
    let listener: Arc<dyn Listener> = Arc::<Ear>::clone(&stage.ear);
    follower.attach(&listener);
    assert_eq!(follower.follow(false), Err(FollowError::Malformed(NO_WORK)));
    assert_eq!(stage.ear.events(), []);
}

/// CS-031: the node drops a block that the wallet has to read. The wallet stays where it is, and says so each time.
#[test]
fn a_wallet_that_pruning_overtook() {
    let stage = Stage::new(3);
    stage.mine(20);
    stage.node.lock().pruned = Some(5);
    let overtaken = Err(FollowError::Overtaken(4));
    assert_eq!(stage.follower.follow(false), overtaken);
    assert_eq!(stage.follower.follow(false), overtaken);
    assert_eq!(stage.ear.events(), []);
    // The first block that is left is the next one.
    stage.node.lock().pruned = Some(4);
    let events: Vec<Event> = stage.follow().into_iter().filter(|e| *e != Tip).collect();
    assert_eq!(events, (4..=23).map(Connected).collect::<Vec<_>>());
}

/// What the node has pruned is no loss when it is from before the wallet's birth, at the tip either.
#[test]
fn an_old_block_that_is_pruned() {
    let stage = Stage::new(3);
    stage.mine(3);
    stage.born_at(6);
    stage.node.lock().pruned = Some(6);
    assert_eq!(
        stage.follow(),
        [
            PassedOver(1, 4),
            Tip,
            PassedOver(1, 5),
            Tip,
            Connected(6),
            Tip
        ]
    );
}

/// The wallet's last block left the chain, and the node has pruned what took its place: the wallet hears of the first,
/// and is overtaken only where it has to read.
#[test]
fn a_reorganization_below_what_is_pruned() {
    let empty: [&[Transaction]; 20] = [&[]; 20];
    let stage = Stage::new(5);
    stage.node.reorganize(5, &empty);
    stage.node.lock().pruned = Some(10);
    assert_eq!(stage.follower.follow(false), Err(FollowError::Overtaken(5)));
    assert_eq!(stage.ear.events(), [Disconnected(5), Tip]);

    let stage = Stage::new(5);
    stage.node.reorganize(5, &empty);
    stage.node.lock().pruned = Some(10);
    stage.born_at(12);
    let events = stage.follow();
    assert_eq!(events[..4], [Disconnected(5), Tip, PassedOver(7, 11), Tip]);
    assert_eq!(events[4..].iter().filter(|e| **e != Tip).count(), 13);
}

/// `rbw-chain` cannot name the way, and between the questions for the wallet's block and for the next one by their
/// heights the chain changes below both. The next one is pruned and old, but it is no child of the wallet's block: the
/// wallet hears of the reorganization first.
#[test]
fn an_old_block_that_is_pruned_and_on_another_chain() {
    let stage = Stage::new(5);
    stage.ear.lock().born = Some(i64::MAX);
    stage.mine(8);
    stage.node.lock().pruned = Some(15);
    let empty: [&[Transaction]; 20] = [&[]; 20];
    stage
        .node
        .hook(move |node, name| match (name, node.asked(name)) {
            // The best block leaves the chain, and with it the answer about its ancestors.
            ("ancestors", 1) => node.reorganize(9, &empty[..6]),
            ("hash_at", 2) => node.reorganize(5, &empty),
            _ => {}
        });
    let events: Vec<Event> = stage.follow().into_iter().filter(|e| *e != Tip).collect();
    assert!(stage.node.asked("hash_at") > 2);
    let mut expected = vec![Disconnected(5), PassedOver(14, 18)];
    expected.extend((19..=24).map(Connected));
    assert_eq!(events, expected);
}

/// A reorganization after the way was asked for and before the blocks are read: the wallet is told the blocks the node had
/// on its chain when it was asked, then the reorganization, as it would be if the node had moved a moment later.
#[test]
fn a_reorganization_after_the_way_was_asked_for() {
    let stage = Stage::new(3);
    for _ in 0..8 {
        stage.node.mine(&[]);
    }
    stage.node.once("raw_block", 1, |node| {
        node.reorganize(6, &[&[] as &[Transaction]; 8]);
    });
    let events: Vec<Event> = stage.follow().into_iter().filter(|e| *e != Tip).collect();
    let expected: Vec<Event> = (4..=9)
        .map(Connected)
        .chain((6..=9).rev().map(Disconnected))
        .chain((6..=13).map(Connected))
        .collect();
    assert_eq!(events, expected);
}

/// A reorganization between the best block and the question about its way: `rbw-chain` has no answer for a block that left
/// the chain, and the way is found by headers.
#[test]
fn a_reorganization_before_the_way_is_asked_for() {
    let stage = Stage::new(3);
    for _ in 0..8 {
        stage.node.mine(&[]);
    }
    stage.node.once("ancestors", 1, |node| {
        node.reorganize(6, &[&[] as &[Transaction]; 8]);
    });
    let events: Vec<Event> = stage.follow().into_iter().filter(|e| *e != Tip).collect();
    assert_eq!(events, (4..=13).map(Connected).collect::<Vec<_>>());
    assert!(stage.node.asked("header") > 0);
}

/// Ancestors that do not lead from the wallet's block are not the way: it is found by headers.
#[test]
fn ancestors_of_another_chain_are_not_the_way() {
    let stage = Stage::new(3);
    stage.node.reorganize(3, &[&[], &[]]);
    // The wallet's block left the chain: the wallet goes back to the fork, then on.
    assert_eq!(
        stage.follow(),
        [Disconnected(3), Connected(3), Connected(4), Tip]
    );
    assert_eq!(stage.node.asked("ancestors"), 1);
    assert!(stage.node.asked("header") > 0);
}

#[test]
fn a_wallet_without_a_block_is_not_told() {
    let stage = Stage::new(3);
    stage.ear.lock().last = None;
    stage.node.mine(&[]);
    stage.follower.follow(false).unwrap();
    assert_eq!(stage.ear.events(), []);
}

#[test]
fn a_reorganization_in_cores_order() {
    let stage = Stage::new(3);
    let spent = elsewhere(1);
    // Ours, and a child of it, which another transaction contradicts on the other chain.
    let ours = spend(&[spent], 2, 1);
    let child = spend(&[out(&ours, 0)], 1, 2);
    let theirs = spend(&[spent], 1, 3);
    // Was in a block that goes, and comes back.
    let back = spend(&[elsewhere(2)], 1, 4);
    stage.ear.name(&ours, "ours");
    stage.ear.name(&child, "child");
    stage.ear.name(&theirs, "theirs");
    stage.ear.name(&back, "back");
    stage.node.submit(&child);
    stage.node.submit(&ours);
    stage.node.mine(std::slice::from_ref(&back));
    stage.node.mine(&[]);
    assert_eq!(
        stage.follow(),
        [
            Added("ours"),
            Added("child"),
            Connected(4),
            Connected(5),
            Tip
        ]
    );
    stage
        .node
        .reorganize(4, &[&[], std::slice::from_ref(&theirs), &[]]);
    let events = stage.follow();
    let conflicts = &events[2..4];
    assert!(conflicts.contains(&Removed("ours", RemovalReason::Conflict)));
    assert!(conflicts.contains(&Removed("child", RemovalReason::Conflict)));
    assert_eq!(events[..2], [Disconnected(5), Disconnected(4)]);
    assert_eq!(
        events[4..],
        [Added("back"), Connected(4), Connected(5), Connected(6), Tip]
    );
    assert_eq!(stage.follow(), []);
}

#[test]
fn a_tip_that_goes_down() {
    let stage = Stage::new(5);
    stage.node.reorganize(4, &[]);
    assert_eq!(stage.follow(), [Disconnected(5), Disconnected(4), Tip]);
    stage.node.mine(&[]);
    assert_eq!(stage.follow(), [Connected(4), Tip]);
}

#[test]
fn a_long_reorganization() {
    let stage = Stage::new(30);
    let empty: Vec<&[Transaction]> = vec![&[]; 40];
    stage.node.reorganize(1, &empty);
    let events: Vec<Event> = stage.follow().into_iter().filter(|e| *e != Tip).collect();
    let expected: Vec<Event> = (1..=30)
        .rev()
        .map(Disconnected)
        .chain((1..=40).map(Connected))
        .collect();
    assert_eq!(events, expected);
}

/// A wallet more than `RECENT` blocks behind, whose last block left the chain: the walk to the common block counts from
/// the wallet's height, not from the tip, and the wallet reaches the tip. Counted from the tip, the walk gave up after
/// `RECENT` blocks and the wallet stayed where it was, asking again every pass.
#[test]
fn a_wallet_far_behind_on_a_block_that_left_the_chain() {
    let stage = Stage::new(5);
    let length = usize::try_from(RECENT + 100).unwrap();
    let empty: Vec<&[Transaction]> = vec![&[]; length];
    stage.node.reorganize(5, &empty);
    let events: Vec<Event> = stage.follow().into_iter().filter(|e| *e != Tip).collect();
    let tip = 4 + i32::try_from(length).unwrap();
    let expected: Vec<Event> = std::iter::once(Disconnected(5))
        .chain((5..=tip).map(Connected))
        .collect();
    assert_eq!(events, expected);
    // The tip's header and the walk's one header below the wallet's height, not the blocks between them.
    assert!(stage.node.asked("header") < 10);
}

#[test]
fn a_block_the_node_lost_is_no_silent_hole() {
    let stage = Stage::new(5);
    let lost = stage.node.tip();
    stage.node.reorganize(5, &[&[], &[]]);
    stage.node.forget(lost);
    assert_eq!(
        stage.follower.follow(false),
        Err(FollowError::Malformed(
            "the node does not know the wallet's last block"
        ))
    );
    assert_eq!(stage.ear.events(), []);
}

#[test]
fn the_mempool_parents_first_and_each_once() {
    let stage = Stage::new(1);
    let parent = spend(&[elsewhere(1)], 1, 1);
    let child = spend(&[out(&parent, 0)], 1, 2);
    let other = spend(&[elsewhere(2)], 1, 3);
    stage.ear.name(&parent, "parent");
    stage.ear.name(&child, "child");
    stage.ear.strange(&other, "other");
    stage.node.submit(&child);
    stage.node.submit(&parent);
    stage.node.submit(&other);
    assert_eq!(
        stage.follow(),
        [Added("parent"), Added("child"), Added("other")]
    );
    assert_eq!(stage.follow(), []);
    // The wallet hears nothing of one it has nothing to do with.
    stage.node.evict(&other);
    stage.node.evict(&child);
    assert_eq!(stage.follow(), [Removed("child", RemovalReason::Expiry)]);
    stage.node.submit(&other);
    stage.node.submit(&child);
    assert_eq!(stage.follow(), [Added("other"), Added("child")]);
}

#[test]
fn a_transaction_that_is_mined_is_not_removed() {
    let stage = Stage::new(1);
    let mined = spend(&[elsewhere(1)], 1, 1);
    stage.ear.name(&mined, "mined");
    stage.node.submit(&mined);
    assert_eq!(stage.follow(), [Added("mined")]);
    stage.node.mine(std::slice::from_ref(&mined));
    assert_eq!(stage.follow(), [Connected(2), Tip]);
    // The node's list is behind its tip: it is in a block all the same.
    stage.node.submit(&mined);
    assert_eq!(stage.follow(), []);
    stage.node.evict(&mined);
    assert_eq!(stage.follow(), []);
    // On another chain it is in the mempool again.
    stage.node.reorganize(2, &[&[]]);
    assert_eq!(
        stage.follow(),
        [Disconnected(2), Added("mined"), Connected(2), Tip]
    );
}

#[test]
fn a_list_that_still_has_what_the_new_block_has() {
    let stage = Stage::new(1);
    let mined = spend(&[elsewhere(1)], 1, 1);
    stage.ear.name(&mined, "mined");
    stage.node.mine(std::slice::from_ref(&mined));
    stage.node.submit(&mined);
    assert_eq!(stage.follow(), [Connected(2), Tip]);
    assert_eq!(stage.follow(), []);
}

#[test]
fn conflicts_are_told_before_the_block_also_on_the_way() {
    let stage = Stage::new(1);
    let ours = spend(&[elsewhere(1)], 1, 1);
    let theirs = spend(&[elsewhere(1)], 1, 2);
    stage.ear.name(&ours, "ours");
    stage.node.submit(&ours);
    assert_eq!(stage.follow(), [Added("ours")]);
    // Eight blocks: the first of them contradicts it, and is not in the last part of the way.
    stage.node.mine(std::slice::from_ref(&theirs));
    for _ in 0..7 {
        stage.node.mine(&[]);
    }
    let events = stage.follow();
    assert_eq!(events[0], Removed("ours", RemovalReason::Conflict));
    assert_eq!(events[1], Connected(2));
    let connected = events.iter().filter(|e| matches!(e, Connected(_))).count();
    assert_eq!(connected, 8);
    assert_eq!(
        events.iter().filter(|e| matches!(e, Removed(..))).count(),
        1
    );
}

#[test]
fn a_tip_that_moves_after_the_list_is_read() {
    let stage = Stage::new(1);
    let mined = spend(&[elsewhere(1)], 1, 1);
    stage.ear.name(&mined, "mined");
    stage.node.submit(&mined);
    assert_eq!(stage.follow(), [Added("mined")]);
    // It leaves the mempool for a block between the best block and the list.
    let block = mined.clone();
    stage.node.once("mempool", 1, move |node| {
        node.mine(std::slice::from_ref(&block));
    });
    assert_eq!(stage.follow(), [Connected(2), Tip]);
    stage.node.unhook();
    assert_eq!(stage.follow(), []);
}

#[test]
fn a_reorganization_while_the_blocks_are_read() {
    let stage = Stage::new(2);
    for _ in 0..4 {
        stage.node.mine(&[]);
    }
    stage.node.once("raw_block", 3, |node| {
        node.reorganize(3, &[&[], &[], &[], &[], &[]])
    });
    let events: Vec<Event> = stage.follow().into_iter().filter(|e| *e != Tip).collect();
    assert_eq!(events, (3..8).map(Connected).collect::<Vec<_>>());
}

#[test]
fn a_transaction_that_leaves_while_it_is_read() {
    let stage = Stage::new(1);
    let fleeting = spend(&[elsewhere(1)], 1, 1);
    stage.ear.name(&fleeting, "fleeting");
    stage.node.submit(&fleeting);
    let leaves = fleeting.clone();
    stage
        .node
        .once("transactions", 1, move |node| node.evict(&leaves));
    assert_eq!(stage.follow(), []);
    stage.node.unhook();
    stage.node.submit(&fleeting);
    assert_eq!(stage.follow(), [Added("fleeting")]);
}

#[test]
fn what_others_gave_the_wallet_is_told_again_or_removed() {
    let stage = Stage::new(1);
    let stays = spend(&[elsewhere(1)], 1, 1);
    let left = spend(&[elsewhere(2)], 1, 2);
    let strange = spend(&[elsewhere(3)], 1, 3);
    stage.ear.name(&stays, "stays");
    stage.ear.name(&left, "left");
    stage.ear.strange(&strange, "strange");
    for tx in [&stays, &strange] {
        stage.node.submit(tx);
    }
    stage.follower.delivered(stays.txid(), Some(stays.clone()));
    stage.follower.delivered(left.txid(), Some(left.clone()));
    stage.follower.delivered(strange.txid(), None);
    assert_eq!(
        stage.follow(),
        [Added("stays"), Removed("left", RemovalReason::Expiry)]
    );
    assert_eq!(stage.follow(), []);
    stage.node.evict(&stays);
    stage.node.evict(&strange);
    assert_eq!(stage.follow(), [Removed("stays", RemovalReason::Expiry)]);
}

#[test]
fn what_was_sent_and_mined_at_once() {
    let stage = Stage::new(1);
    let sent = spend(&[elsewhere(1)], 1, 1);
    stage.ear.name(&sent, "sent");
    stage.follower.delivered(sent.txid(), Some(sent.clone()));
    stage.node.mine(std::slice::from_ref(&sent));
    assert_eq!(stage.follow(), [Connected(2), Tip]);
    assert_eq!(stage.follow(), []);
}

#[test]
fn a_wallet_that_fails_is_told_from_where_it_stands() {
    let stage = Stage::new(1);
    for _ in 0..3 {
        stage.node.mine(&[]);
    }
    stage.ear.lock().fail_at = Some(3);
    assert_eq!(
        stage.follower.follow(false),
        Err(FollowError::Wallet(WalletError::Internal(
            "as the test wants"
        )))
    );
    assert_eq!(stage.ear.events(), [Connected(2)]);
    stage.ear.lock().fail_at = None;
    assert_eq!(stage.follow(), [Connected(3), Connected(4), Tip]);
}

#[test]
fn a_node_that_is_away_and_one_without_a_mempool() {
    let stage = Stage::new(1);
    stage.node.lock().away = true;
    stage.node.mine(&[]);
    assert_eq!(
        stage.follower.follow(false),
        Err(FollowError::Chain(QueryError::NotServing))
    );
    stage.node.lock().away = false;
    stage.node.show_mempool(false);
    assert_eq!(stage.follow(), [Connected(2), Tip]);
    stage.node.show_mempool(true);
    let new = spend(&[elsewhere(1)], 1, 1);
    stage.ear.name(&new, "new");
    stage.node.submit(&new);
    assert_eq!(stage.follow(), [Added("new")]);
}

#[test]
fn a_chain_that_never_stands_still() {
    let stage = Stage::new(1);
    stage.node.hook(|node, name| {
        if name == "mempool" {
            node.mine(&[]);
        }
    });
    // Every list is of a tip that is gone. No pass is without an end, and blocks that are certain are told.
    assert_eq!(stage.follower.follow(false), Err(FollowError::Moving));
    let events = stage.ear.events();
    assert!(events.len() > 100);
    assert!(events.iter().all(|e| matches!(e, Connected(_) | Tip)));
}

#[test]
fn a_long_list_is_not_asked_for_by_every_call() {
    let stage = Stage::crowded(3);
    assert_eq!(stage.follow(), []);
    // Nor when the tip moves.
    stage.node.mine(&[]);
    assert_eq!(stage.follow(), [Connected(4), Tip]);
    assert_eq!(stage.lists(), 1);
    // But by one that has to be exact.
    stage.follower.follow(true).unwrap();
    assert_eq!(stage.lists(), 2);
    // When blocks left the chain, because what was in them can be anywhere (CS-057); once.
    stage.node.reorganize(4, &[&[], &[]]);
    assert_eq!(
        stage.follow(),
        [Disconnected(4), Connected(4), Connected(5), Tip]
    );
    assert_eq!(stage.lists(), 3);
    assert_eq!(stage.follow(), []);
    assert_eq!(stage.lists(), 3);
    // And after the node was away: its mempool can be another.
    stage.node.lock().away = true;
    assert!(stage.follower.follow(false).is_err());
    stage.node.lock().away = false;
    assert_eq!(stage.follow(), []);
    assert_eq!(stage.lists(), 4);
    assert_eq!(stage.follow(), []);
    assert_eq!(stage.lists(), 4);
}

/// CS-051: what spends the wallet's coins, whoever sent it, is found without the list, and so are its children, and that it
/// is gone.
#[test]
fn a_spend_of_the_wallets_coin_in_a_large_mempool() {
    let stage = Stage::crowded(1);
    let coin = elsewhere(7);
    let theirs = spend(&[coin], 2, 1);
    let child = spend(&[out(&theirs, 1)], 1, 2);
    let last = spend(&[out(&child, 0)], 1, 3);
    for (transaction, name) in [(&theirs, "theirs"), (&child, "child"), (&last, "last")] {
        stage.ear.name(transaction, name);
        stage.node.submit(transaction);
    }
    // Nobody's: it is on the list alone.
    assert_eq!(stage.follow(), []);
    stage.ear.lock().watched.outputs.insert(coin);
    assert_eq!(
        stage.follow(),
        [Added("theirs"), Added("child"), Added("last")]
    );
    assert_eq!(stage.follow(), []);
    stage.node.evict(&last);
    assert_eq!(stage.follow(), [Removed("last", RemovalReason::Expiry)]);
    // It comes back, and all of it is told again when the wallet has it from its own: as from the list.
    stage.node.submit(&last);
    assert_eq!(stage.follow(), [Added("last")]);
    stage.follower.delivered(child.txid(), Some(child.clone()));
    assert_eq!(stage.follow(), [Added("child")]);
    // One of them in a block, and its child still in the mempool.
    stage.node.mine(std::slice::from_ref(&theirs));
    assert_eq!(stage.follow(), [Connected(2), Tip]);
    assert_eq!(stage.follow(), []);
    // A block with something else that spends the coin of the child.
    let other = spend(&[out(&theirs, 1)], 1, 4);
    stage.node.mine(&[other]);
    let events = stage.follow();
    assert_eq!(events.len(), 4);
    assert!(events.contains(&Removed("child", RemovalReason::Conflict)));
    assert!(events.contains(&Removed("last", RemovalReason::Conflict)));
    assert_eq!(events[2..], [Connected(3), Tip]);
    assert_eq!(stage.lists(), 1);
}

/// CS-050: what a client sent is told to the wallet when the client has its answer, and nothing is read for it but the
/// transaction.
#[test]
fn a_payment_that_a_client_sent_into_a_large_mempool() {
    let stage = Stage::crowded(1);
    let payment = spend(&[elsewhere(8)], 1, 1);
    let child = spend(&[out(&payment, 0)], 1, 2);
    let nobodys = spend(&[elsewhere(9)], 1, 3);
    stage.ear.name(&payment, "payment");
    stage.ear.name(&child, "child");
    stage.ear.strange(&nobodys, "nobody's");
    stage.node.submit(&payment);
    stage.node.submit(&child);
    stage.node.submit(&nobodys);
    assert_eq!(stage.follow(), []);
    let fetched = stage.node.asked("transactions");
    let sent = |transactions: &[&Transaction]| {
        let txids: Vec<Txid> = transactions.iter().map(|tx| tx.txid()).collect();
        stage.follower.sent(&txids).unwrap();
        stage.ear.events()
    };
    assert_eq!(sent(&[&payment]), [Added("payment"), Added("child")]);
    assert_eq!(stage.node.asked("transactions"), fetched + 2);
    assert_eq!(sent(&[&payment]), []);
    // It is looked at once.
    assert_eq!(sent(&[&nobodys]), [Added("nobody's")]);
    assert_eq!(stage.follow(), []);
    // The node took it, and it left at once.
    let gone = spend(&[elsewhere(10)], 1, 4);
    assert_eq!(sent(&[&gone]), []);
    stage.node.submit(&gone);
    assert_eq!(stage.follow(), []);
    assert_eq!(stage.lists(), 1);

    // A short list has it anyway.
    let stage = Stage::new(1);
    stage.ear.name(&payment, "payment");
    stage.node.submit(&payment);
    stage.follower.sent(&[payment.txid()]).unwrap();
    assert_eq!(stage.ear.events(), [Added("payment")]);
    assert_eq!(stage.lists(), 1);
}

/// CS-053: what somebody else sent is found when the list is read the next time, and what is not the wallet's is not told
/// at all, nor looked at again.
#[test]
fn a_payment_of_somebody_elses_in_a_large_mempool() {
    let stage = Stage::crowded(1);
    let payment = spend(&[elsewhere(8)], 1, 1);
    let child = spend(&[out(&payment, 0)], 1, 2);
    let nobodys = spend(&[elsewhere(9)], 1, 3);
    stage.ear.name(&payment, "payment");
    stage.ear.name(&child, "child");
    stage.ear.strange(&nobodys, "nobody's");
    for transaction in [&child, &payment, &nobodys] {
        stage.node.submit(transaction);
    }
    assert_eq!(stage.follow(), []);
    stage.follower.read_through().unwrap();
    assert_eq!(stage.ear.events(), [Added("payment"), Added("child")]);
    assert_eq!(stage.lists(), 2);
    let fetched = stage.node.asked("transactions");
    stage.follower.read_through().unwrap();
    assert_eq!(stage.ear.events(), []);
    assert_eq!(stage.lists(), 3);
    assert_eq!(stage.node.asked("transactions"), fetched);

    // One that left before it could be looked at is new when it is back.
    let late = spend(&[elsewhere(10)], 1, 4);
    stage.ear.name(&late, "late");
    stage.node.submit(&late);
    let gone = late.clone();
    stage
        .node
        .once("transactions", 1, move |node| node.evict(&gone));
    stage.follower.read_through().unwrap();
    assert_eq!(stage.ear.events(), []);
    stage.node.submit(&late);
    stage.follower.read_through().unwrap();
    assert_eq!(stage.ear.events(), [Added("late")]);
    // It was found by name and is on no list yet: that does not make it gone, nor new.
    let theirs = spend(&[out(&late, 0)], 1, 5);
    stage.ear.name(&theirs, "theirs");
    let other = theirs.clone();
    let follower = Arc::clone(&stage.follower);
    stage.node.once("transactions", 1, move |node| {
        // The list was read before it came, and a call comes meanwhile.
        node.unhook();
        node.submit(&other);
        follower.follow(false).unwrap();
    });
    stage.node.submit(&spend(&[elsewhere(11)], 1, 6));
    stage.follower.read_through().unwrap();
    assert!(stage.ear.events().contains(&Added("theirs")));
    assert_eq!(stage.follow(), []);
}

/// The thread reads a short list too when nobody has read one, or not since the node was away.
#[test]
fn a_payment_on_a_short_list_that_the_thread_read() {
    let stage = Stage::new(1);
    let payment = spend(&[elsewhere(1)], 1, 1);
    stage.ear.name(&payment, "payment");
    stage.node.submit(&payment);
    stage.follower.read_through().unwrap();
    assert_eq!(stage.ear.events(), [Added("payment")]);
    assert_eq!(stage.follow(), []);
    stage.follower.read_through().unwrap();
    assert_eq!(stage.ear.events(), []);
}

/// What the thread found is not lost when the pass that tells it fails.
#[test]
fn a_payment_that_could_not_be_told_at_once() {
    for stage in [Stage::new(1), Stage::crowded(1)] {
        let payment = spend(&[elsewhere(8)], 1, 1);
        stage.ear.name(&payment, "payment");
        stage.node.submit(&payment);
        // The list is read, and what is new on it; the pass after that begins with the best block.
        stage.node.once("best_hash", 1, |node| {
            node.unhook();
            node.lock().away = true;
        });
        assert_eq!(
            stage.follower.read_through(),
            Err(FollowError::Chain(QueryError::NotServing))
        );
        assert_eq!(stage.ear.events(), []);
        stage.node.lock().away = false;
        assert_eq!(stage.follow(), [Added("payment")]);
    }
}

#[test]
fn no_call_waits_while_a_long_list_is_read() {
    let stage = Stage::crowded(1);
    let (entered, is_in) = channel();
    let (go, gate) = channel::<()>();
    let gate = Mutex::new(gate);
    stage.node.hook(move |_, name| {
        if name == "mempool" {
            entered.send(()).unwrap();
            super::lock(&gate).recv().unwrap();
        }
    });
    thread::scope(|scope| {
        let reading = scope.spawn(|| stage.follower.read_through());
        is_in.recv().unwrap();
        stage.node.mine(&[]);
        assert_eq!(stage.follow(), [Connected(2), Tip]);
        // The wallet is let go only when the reading has ended.
        let detached = scope.spawn(|| stage.follower.detach());
        while !stage.follower.stopping.is_set() {
            thread::yield_now();
        }
        assert!(!detached.is_finished());
        go.send(()).unwrap();
        detached.join().unwrap();
        assert_eq!(Arc::strong_count(&stage.ear), 1);
        let _ = reading.join().unwrap();
    });
    assert_eq!(stage.ear.events(), []);
}

/// A wallet that is loaded reads the whole mempool itself: no call and no thread does it once more.
#[test]
fn what_the_wallet_read_itself() {
    let stage = Stage::new(1);
    let ours = spend(&[elsewhere(3)], 1, 1);
    let nobodys = spend(&[elsewhere(4)], 1, 2);
    stage.ear.name(&ours, "ours");
    stage.ear.strange(&nobodys, "nobody's");
    stage.node.submit(&ours);
    stage.node.submit(&nobodys);
    stage.follower.delivered(ours.txid(), Some(ours.clone()));
    stage.follower.delivered(nobodys.txid(), None);
    let now = Instant::now();
    stage.follower.was_read(now, Duration::ZERO, EXACT_MAX + 1);
    assert_eq!(stage.follow(), [Added("ours")]);
    assert_eq!(stage.follow(), []);
    assert_eq!(stage.lists(), 0);
    // The thread begins once the wallet had the time to begin itself, and not while it reads.
    let long_ago = now.checked_sub(2 * INTERVAL).unwrap();
    super::lock(&stage.follower.told).list = Some((long_ago, Duration::ZERO, EXACT_MAX + 1));
    *super::lock(&stage.follower.attached_at) = Some(Instant::now());
    assert!(!stage.follower.is_to_read());
    *super::lock(&stage.follower.attached_at) = Some(long_ago);
    let reading = stage.follower.reading();
    assert!(!stage.follower.is_to_read());
    drop(reading);
    assert!(stage.follower.is_to_read());
    // A short list is a pass's.
    super::lock(&stage.follower.told).list = Some((long_ago, Duration::ZERO, EXACT_MAX));
    assert!(!stage.follower.is_to_read());
    super::lock(&stage.follower.told).list = None;
    assert!(stage.follower.is_to_read());
}

/// The thread waits for what is left of the interval, not for a whole one: a payment is found one interval late at most.
#[test]
fn the_thread_waits_until_the_list_is_due() {
    let stage = Stage::new(1);
    let second = Duration::from_secs(1);
    let read = |ago: Duration, took: Duration| {
        let when = Instant::now().checked_sub(ago).unwrap();
        super::lock(&stage.follower.told).list = Some((when, took, EXACT_MAX + 1));
        stage.follower.pause()
    };
    assert!(read(second, Duration::ZERO) <= INTERVAL - second);
    assert!(read(5 * second, second) <= 15 * second);
    assert!(read(Duration::ZERO, 60 * second) > 1100 * second);
    assert_eq!(read(30 * second, second), PAUSE_MIN);
    super::lock(&stage.follower.told).list = None;
    assert_eq!(stage.follower.pause(), INTERVAL);
}

/// What is not in the mempool any more can be in a block that came while it was asked for.
#[test]
fn a_block_while_a_large_mempool_is_asked() {
    let stage = Stage::crowded(1);
    let coin = elsewhere(7);
    let theirs = spend(&[coin], 1, 1);
    stage.ear.name(&theirs, "theirs");
    stage.ear.lock().watched.outputs.insert(coin);
    stage.node.submit(&theirs);
    assert_eq!(stage.follow(), [Added("theirs")]);
    let mined = theirs.clone();
    stage.node.once("mempool_entries", 1, move |node| {
        node.mine(std::slice::from_ref(&mined));
    });
    assert_eq!(stage.follow(), [Connected(2), Tip]);
    assert_eq!(stage.lists(), 1);
}

#[test]
fn calls_that_wait_share_the_next_pass() {
    let stage = Stage::new(1);
    let (entered, first_is_in) = channel();
    let (go, gate) = channel::<()>();
    let gate = Mutex::new(gate);
    let passes = AtomicUsize::new(0);
    stage.node.hook(move |_, name| {
        if name == "mempool" && passes.fetch_add(1, Ordering::SeqCst) == 0 {
            entered.send(()).unwrap();
            super::lock(&gate).recv().unwrap();
        }
    });
    thread::scope(|scope| {
        scope.spawn(|| stage.follower.follow(false).unwrap());
        first_is_in.recv().unwrap();
        // They come while the first one looks: its pass is not theirs.
        for _ in 0..8 {
            scope.spawn(|| stage.follower.follow(false).unwrap());
        }
        while stage.follower.arrivals.load(Ordering::SeqCst) < 9 {
            thread::yield_now();
        }
        stage.node.mine(&[]);
        go.send(()).unwrap();
    });
    assert_eq!(stage.ear.events(), [Connected(2), Tip]);
    // The first pass began again because the tip moved; then one for the eight.
    assert!(
        stage.node.asked("mempool") <= 3,
        "{}",
        stage.node.asked("mempool")
    );
}

#[test]
fn after_detach_nothing_is_told() {
    let stage = Stage::new(1);
    stage.node.mine(&[]);
    let held = super::lock(&stage.ear.hold);
    thread::scope(|scope| {
        let (entered, is_in) = channel();
        stage.node.hook(move |_, name| {
            if name == "raw_block" {
                entered.send(()).unwrap();
            }
        });
        let pass = scope.spawn(|| stage.follower.follow(false));
        is_in.recv().unwrap();
        let detached = scope.spawn(|| stage.follower.detach());
        while !stage.follower.stopping.is_set() && !detached.is_finished() {
            thread::yield_now();
        }
        drop(held);
        detached.join().unwrap();
        let told = stage.ear.events();
        assert!(told.len() <= 2);
        // Either it was told before the stop, or not at all.
        assert_eq!(pass.join().unwrap().is_ok(), !told.is_empty());
    });
    stage.node.unhook();
    stage.node.mine(&[]);
    stage.follower.follow(false).unwrap();
    assert_eq!(stage.ear.events(), []);
}

#[test]
fn the_wallet_is_not_kept() {
    let stage = Stage::new(1);
    stage.follower.follow(false).unwrap();
    assert_eq!(Arc::strong_count(&stage.ear), 1);
    let Stage {
        node,
        ear,
        follower,
    } = stage;
    drop(ear);
    node.mine(&[]);
    follower.follow(false).unwrap();
}

#[test]
fn the_thread_tells_without_being_asked() {
    let stage = Stage::new(1);
    let follower = Arc::clone(&stage.follower);
    let (complained, complaints) = channel();
    thread::spawn(move || {
        follower.run(|error| {
            let _ = complained.send(error.clone());
        });
    });
    let until = |wanted: &[Event]| {
        let mut seen = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(60);
        while seen != wanted {
            assert!(Instant::now() < deadline, "{seen:?}");
            thread::sleep(Duration::from_millis(5));
            seen.extend(stage.ear.events());
        }
    };
    stage.node.mine(&[]);
    until(&[Connected(2), Tip]);
    let new = spend(&[elsewhere(1)], 1, 1);
    stage.ear.name(&new, "new");
    stage.node.submit(&new);
    until(&[Added("new")]);
    // One complaint, however long the node is away.
    stage.node.lock().away = true;
    assert_eq!(
        complaints.recv_timeout(Duration::from_secs(60)),
        Ok(FollowError::Chain(QueryError::NotServing))
    );
    stage.node.mine(&[]);
    stage.node.lock().away = false;
    until(&[Connected(3), Tip]);
    assert!(complaints.try_recv().is_err());
}

/// A wallet whose questions go over the connection that a wallet process has: it is there that a limit ends them.
struct Linked {
    stage: Stage,
    follower: Follower<ChainClient>,
}

impl Linked {
    fn new(stage: Stage, patience: Duration) -> Self {
        let (client, server) = UnixStream::pair().unwrap();
        let node = Arc::clone(&stage.node);
        thread::spawn(move || serve_wallet_queries(&server, NonZeroUsize::new(4).unwrap(), &*node));
        let mut follower = Follower::new(Arc::new(ChainClient::new(client).unwrap()), None);
        follower.patience = patience;
        // What the stage was told already.
        *super::lock(&follower.told) = std::mem::take(&mut *super::lock(&stage.follower.told));
        let listener: Arc<dyn Listener> = Arc::<Ear>::clone(&stage.ear);
        follower.attach(&listener);
        Self { stage, follower }
    }

    /// The node answers none of these questions until it is told otherwise.
    fn hold(&self, questions: &'static [&'static str]) -> Arc<AtomicBool> {
        let held = Arc::new(AtomicBool::new(true));
        let is_held = Arc::clone(&held);
        self.stage.node.hook(move |_, name| {
            while questions.contains(&name) && is_held.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(2));
            }
        });
        held
    }

    fn until_asked(&self, question: &'static str) {
        while self.stage.node.asked(question) == 0 {
            thread::yield_now();
        }
    }
}

/// CS-064: a call waits so long for the wallet and no longer, and is told how far it is.
#[test]
fn a_call_does_not_wait_without_end() {
    let linked = Linked::new(Stage::new(3), Duration::from_millis(400));
    linked.stage.mine(5);
    let held = linked.hold(&["raw_block"]);
    let began = Instant::now();
    let late = linked.follower.follow(false).unwrap_err();
    assert!(began.elapsed() < PATIENCE);
    assert_eq!(
        late,
        FollowError::Late {
            at: Some(3),
            of: Some(8)
        }
    );
    assert_eq!(
        late.to_string(),
        "The wallet is catching up with the node: it is at block 3 of 8"
    );
    assert!(!late.is_lasting());
    assert_eq!(linked.stage.ear.events(), []);
    // The next one goes on from there.
    held.store(false, Ordering::SeqCst);
    linked.stage.node.unhook();
    let mut linked = linked;
    linked.follower.patience = PATIENCE;
    linked.follower.follow(false).unwrap();
    let mut told: Vec<Event> = (4..=8).map(Connected).collect();
    told.push(Tip);
    assert_eq!(linked.stage.ear.events(), told);

    // A node that says nothing at all does not say how far it is either.
    linked.follower.patience = Duration::from_millis(100);
    let held = linked.hold(&["best_hash", "state"]);
    let late = linked.follower.follow(false).unwrap_err();
    assert_eq!(
        late,
        FollowError::Late {
            at: Some(8),
            of: None
        }
    );
    assert_eq!(late.to_string(), QueryError::Late.to_string());
    held.store(false, Ordering::SeqCst);
}

/// The thread takes as long as it takes. Whoever calls meanwhile is not held by it, and does not stop it.
#[test]
fn a_call_behind_a_long_pass() {
    let linked = Linked::new(Stage::new(3), Duration::from_millis(300));
    linked.stage.mine(1);
    let held = linked.hold(&["raw_block"]);
    thread::scope(|scope| {
        let round = scope.spawn(|| limit::at_length(|| linked.follower.round()));
        linked.until_asked("raw_block");
        for _ in 0..2 {
            assert_eq!(
                linked.follower.follow(false),
                Err(FollowError::Late {
                    at: Some(3),
                    of: Some(4)
                })
            );
        }
        assert!(!round.is_finished());
        held.store(false, Ordering::SeqCst);
        round.join().unwrap().unwrap();
    });
    assert_eq!(linked.stage.ear.events(), [Connected(4), Tip]);
    assert_eq!(linked.stage.node.asked("raw_block"), 1);
}

#[test]
fn who_waits_for_a_turn() {
    let minute = Duration::from_secs(60);
    let within = |time: Duration| Instant::now().checked_add(time);
    let turn = Turn::default();
    drop(turn.take(within(Duration::ZERO), minute).unwrap());
    let taken = turn.take(None, minute).unwrap();
    assert!(
        turn.take(within(Duration::from_millis(50)), minute)
            .is_none()
    );
    // Behind one that has had it for long nobody waits for long.
    let began = Instant::now();
    *super::lock(&turn.since) = began.checked_sub(Duration::from_secs(2));
    assert!(turn.take(within(minute), Duration::from_secs(1)).is_none());
    assert!(began.elapsed() < minute / 2);
    thread::scope(|scope| {
        let next = scope.spawn(|| turn.take(within(minute), minute).is_some());
        drop(taken);
        assert!(next.join().unwrap());
    });
    assert!(turn.take(None, minute).is_some());
}

/// A question that the node does not answer holds neither the closing of the wallet nor the end of the process.
#[test]
fn a_question_without_an_answer_does_not_hold_a_stop() {
    for process_ends in [false, true] {
        let linked = Linked::new(Stage::new(3), PATIENCE);
        let held = linked.hold(&["best_hash"]);
        let began = Instant::now();
        thread::scope(|scope| {
            let call = scope.spawn(|| linked.follower.follow(false));
            linked.until_asked("best_hash");
            if process_ends {
                linked.follower.interrupt();
            } else {
                linked.follower.detach();
                assert_eq!(Arc::strong_count(&linked.stage.ear), 1);
            }
            let ended = call.join().unwrap();
            assert_eq!(ended, Err(FollowError::Chain(QueryError::Interrupted)));
        });
        assert!(began.elapsed() < PATIENCE / 2);
        held.store(false, Ordering::SeqCst);
        // Another wallet can come after a detach, and nothing after an interruption.
        let after = linked.follower.follow(false);
        let stopped = process_ends.then_some(FollowError::Stopped);
        assert_eq!(after.err(), stopped);
    }
}

/// A node in its first download goes on for hours, and can be faster than the wallet. A call has seen enough at the block
/// that was the best one when it came.
#[test]
fn a_node_that_goes_on_all_the_time() {
    let stage = Stage::new(3);
    stage.mine(10);
    stage.node.lock().initial_download = true;
    // Two more for every one that the wallet reads.
    stage.node.hook(|node, name| {
        if name == "raw_block" {
            node.mine(&[]);
            node.mine(&[]);
        }
    });
    stage.follower.follow(false).unwrap();
    assert_eq!(stage.ear.lock().last.map(|(_, height)| height), Some(15));
    stage.node.unhook();
    // With a mempool the call goes on until it has seen it.
    stage.node.lock().initial_download = false;
    let end = stage.node.asked("raw_block") + 20;
    stage.node.hook(move |node, name| {
        if name == "raw_block" && node.asked("raw_block") < end {
            node.mine(&[]);
        }
    });
    let lists = stage.lists();
    assert_eq!(stage.follow().last(), Some(&Tip));
    assert!(stage.lists() > lists);
}

/// What a client sent is asked for by name when the list is long. A pass that ends on the way leaves it to the next one.
#[test]
fn a_payment_whose_pass_ends_on_the_way() {
    let paid = spend(&[elsewhere(3)], 1, 1);
    for question in ["mempool_entries", "transactions"] {
        let stage = Stage::crowded(1);
        stage.ear.name(&paid, "paid");
        stage.node.submit(&paid);
        let stop = stage.follower.stopping.clone();
        stage.node.once(question, 1, move |_| stop.set());
        // The answer is the last thing that it hears: it ends before the wallet is told.
        assert_eq!(
            stage.follower.sent(&[paid.txid()]),
            Err(FollowError::Stopped),
            "{question}"
        );
        assert_eq!(stage.ear.events(), [], "{question}");
        stage.follower.stopping.unset();
        assert_eq!(stage.follow(), [Added("paid")], "{question}");
        assert_eq!(stage.lists(), 1, "{question}");
    }
}

/// A list of which the wallet was not told is as good as not read.
#[test]
fn a_list_whose_pass_ends_on_the_way() {
    let stage = Stage::crowded(1);
    let new = spend(&[elsewhere(3)], 1, 1);
    stage.ear.name(&new, "new");
    stage.node.submit(&new);
    let before = super::lock(&stage.follower.told).list;
    let stop = stage.follower.stopping.clone();
    stage.node.once("transactions", 1, move |_| stop.set());
    assert_eq!(stage.follower.follow(true), Err(FollowError::Stopped));
    assert_eq!(stage.ear.events(), []);
    assert_eq!(super::lock(&stage.follower.told).list, before);
    stage.follower.stopping.unset();
    stage.follower.follow(true).unwrap();
    assert_eq!(stage.ear.events(), [Added("new")]);
}
