//! The walk: new blocks, reorgs, and a chain that changes between two calls of it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rbw_chain::{ChainError, Follower, RECENT, TipChange};
use rbw_nodelink::LinkError;
use rbw_testkit::Answer;

use common::{FakeChain, GENESIS, Node, bulk, hash, hashes};

/// A follower that has taken its first look.
fn attached(node: &Node) -> Follower {
    let mut follower = Follower::new(node.connect(), RECENT);
    let first = follower.sync(bulk()).unwrap().unwrap();
    assert!(first.reset);
    node.taken();
    follower
}

/// The recent chain is a chain, ends at the node's tip, and is the node's.
#[track_caller]
fn check(follower: &Follower, chain: &FakeChain) {
    let blocks: Vec<_> = follower.recent().collect();
    for pair in blocks.windows(2) {
        assert_eq!(pair[1].prev, Some(pair[0].hash));
        assert_eq!(pair[1].height, pair[0].height + 1);
    }
    for block in &blocks {
        assert_eq!(block.hash.to_hex(), chain.at(block.height as usize));
        assert_eq!(follower.at(block.height), Some(*block));
    }
    assert_eq!(follower.tip().unwrap().hash.to_hex(), chain.tip());
}

/// The parts of a change fit together.
#[track_caller]
fn check_change(change: &TipChange) {
    for pair in change.connected.windows(2) {
        assert_eq!(pair[1].prev, Some(pair[0].hash));
    }
    for pair in change.disconnected.windows(2) {
        assert_eq!(pair[0].prev, Some(pair[1].hash));
    }
    if let (Some(first), Some(last)) = (change.connected.first(), change.disconnected.last()) {
        assert_eq!(first.prev, last.prev, "both branches join at the fork");
    }
}

#[test]
fn the_first_look() {
    let node = Node::with_blocks(5);
    let mut follower = Follower::new(node.connect(), RECENT);
    assert_eq!(follower.tip(), None);
    let change = follower.sync(bulk()).unwrap().unwrap();
    assert!(change.reset);
    assert_eq!(change.old_tip, None);
    assert!(change.disconnected.is_empty());
    assert_eq!(change.connected.len(), 6);
    assert_eq!(change.connected[0].hash.to_hex(), GENESIS);
    check_change(&change);
    check(&follower, &node.chain);
    assert_eq!(follower.sync(bulk()).unwrap(), None);
    // A look at a tip that has not moved is one call.
    node.taken();
    assert_eq!(follower.sync(bulk()).unwrap(), None);
    assert_eq!(node.taken(), ["getbestblockhash"]);

    // At the genesis block itself.
    let node = Node::with_blocks(0);
    let mut follower = Follower::new(node.connect(), RECENT);
    assert_eq!(follower.sync(bulk()).unwrap().unwrap().connected.len(), 1);
    check(&follower, &node.chain);
}

#[test]
fn a_long_chain_is_read_in_batches() {
    let node = Node::with_blocks(2500);
    let mut follower = Follower::new(node.connect(), RECENT);
    let change = follower.sync(bulk()).unwrap().unwrap();
    assert!(change.reset);
    assert_eq!(change.connected.len(), RECENT);
    assert_eq!(change.connected[0].height, 2501 - 2016);
    check_change(&change);
    check(&follower, &node.chain);
    let requests = node.taken();
    assert!(requests.len() < 30, "{}", requests.len());
    assert!(requests.iter().filter(|method| *method == "batch").count() >= 16);

    // Catching up by a few hundred, and no header twice that is known.
    node.chain.mine(300);
    let change = follower.sync(bulk()).unwrap().unwrap();
    assert!(!change.reset);
    assert_eq!(change.connected.len(), 300);
    check(&follower, &node.chain);
    assert!(node.taken().len() < 10);
    assert_eq!(follower.recent().count(), RECENT);
}

#[test]
fn new_blocks() {
    let node = Node::with_blocks(3);
    let mut follower = attached(&node);
    let mined = node.chain.mine(1);
    let change = follower.sync(bulk()).unwrap().unwrap();
    assert!(!change.reset);
    assert_eq!(hashes(&change.connected), mined);
    assert!(change.disconnected.is_empty());
    assert_eq!(change.old_tip.unwrap().height, 3);
    assert_eq!(node.taken(), ["getbestblockhash", "getblockheader"]);

    let mined = node.chain.mine(5);
    let change = follower.sync(bulk()).unwrap().unwrap();
    assert_eq!(hashes(&change.connected), mined);
    check_change(&change);
    check(&follower, &node.chain);
}

#[test]
fn reorgs() {
    // (how many leave, how many join): longer, as long, shorter, and one block for another.
    for (leave, join) in [(2, 3), (3, 3), (4, 1), (1, 1), (9, 20)] {
        let node = Node::with_blocks(10);
        let mut follower = attached(&node);
        let fork = node.chain.at(10 - leave);
        let old: Vec<String> = (11 - leave..=10)
            .rev()
            .map(|height| node.chain.at(height))
            .collect();
        let new = node.chain.branch(&fork, join, 2);
        node.chain.activate(new.last().unwrap());
        let change = follower.sync(bulk()).unwrap().unwrap();
        assert!(!change.reset);
        assert_eq!(hashes(&change.disconnected), old, "newest first");
        assert_eq!(hashes(&change.connected), new, "oldest first");
        check_change(&change);
        check(&follower, &node.chain);
        assert_eq!(follower.sync(bulk()).unwrap(), None);
    }
}

/// `invalidateblock`: the chain is cut and nothing joins.
#[test]
fn a_chain_that_is_cut() {
    let node = Node::with_blocks(6);
    let mut follower = attached(&node);
    let gone = [node.chain.at(6), node.chain.at(5)];
    node.chain.activate(&node.chain.at(4));
    let change = follower.sync(bulk()).unwrap().unwrap();
    assert_eq!(hashes(&change.disconnected), gone);
    assert!(change.connected.is_empty());
    assert_eq!(node.taken(), ["getbestblockhash"], "nothing is asked about");
    check(&follower, &node.chain);
    // And back (`reconsiderblock`).
    node.chain.activate(&gone[0]);
    let change = follower.sync(bulk()).unwrap().unwrap();
    assert_eq!(
        hashes(&change.connected),
        [gone[1].clone(), gone[0].clone()]
    );
}

/// A reorg between any two calls of one walk: the result is of one chain, the one the node ends on.
#[test]
fn a_reorg_between_two_calls() {
    for nth in 1..=4 {
        let node = Node::with_blocks(4);
        let mut follower = attached(&node);
        let fork = node.chain.at(3);
        let mined = node.chain.mine(4);
        let other = node.chain.branch(&fork, 7, 2);
        let tip = other.last().unwrap().clone();
        // Before the first, second, ... header of the walk over the mined blocks is answered.
        node.chain
            .before("getblockheader", nth, move |chain| chain.activate(&tip));
        let change = follower.sync(bulk()).unwrap().unwrap();
        check_change(&change);
        check_one_branch(&change, &mined, &other);
        // The walk may have ended on the branch it began with; the next look is on the other.
        if let Some(next) = follower.sync(bulk()).unwrap() {
            check_change(&next);
            check_one_branch(&next, &mined, &other);
        }
        check(&follower, &node.chain);
        assert_eq!(follower.sync(bulk()).unwrap(), None);
    }
}

/// Every block that joined is of the same branch.
#[track_caller]
fn check_one_branch(change: &TipChange, one: &[String], other: &[String]) {
    let joined = hashes(&change.connected);
    assert!(!joined.is_empty());
    assert!(
        joined.iter().all(|hash| one.contains(hash))
            || joined.iter().all(|hash| other.contains(hash)),
        "{joined:?}"
    );
}

/// The node puts a verbose header together from several reads, so that during a reorg it can be another
/// block's, or have another block's parent.
#[test]
fn a_header_of_two_blocks_starts_the_walk_over() {
    for torn in ["another block's header", "another block's parent"] {
        let node = Node::with_blocks(4);
        let mut follower = attached(&node);
        let mined = node.chain.mine(1);
        let other = node.chain.branch(&node.chain.at(3), 2, 2);
        let mut block = node.chain.block(&mined[0]);
        if torn == "another block's header" {
            block = node.chain.block(&other[1]);
        } else {
            block.prev = other[0].clone();
        }
        let wrong = block.verbose_header(1);
        let chain = node.chain.clone();
        let asked = Arc::new(AtomicUsize::new(0));
        let for_calls = Arc::clone(&asked);
        node.fake.on_call("getblockheader", move |call| {
            let hash = String::from_utf8(call.params[2..66].to_vec()).unwrap();
            if for_calls.fetch_add(1, Ordering::SeqCst) < 2 {
                Answer::result(wrong.clone())
            } else {
                Answer::result(chain.block(&hash).verbose_header(1))
            }
        });
        let change = follower.sync(bulk()).unwrap().unwrap();
        assert_eq!(hashes(&change.connected), mined, "{torn}");
        assert_eq!(asked.load(Ordering::SeqCst), 3, "{torn}");
        check(&follower, &node.chain);
    }
}

/// CS-021: what does not fit together is not followed, however often it is asked for, and nothing moves.
#[test]
fn a_walk_that_never_fits_together() {
    let node = Node::with_blocks(4);
    let mut follower = attached(&node);
    let before = follower.tip().copied();
    node.chain.mine(3);

    // Headers that hash to what was asked for, with heights that do not go up by one.
    let chain = node.chain.clone();
    node.fake.on_call("getblockheader", move |call| {
        let hash = String::from_utf8(call.params[2..66].to_vec()).unwrap();
        let block = chain.block(&hash);
        let header = block.verbose_header(1);
        let height = format!("\"height\":{}", block.height);
        Answer::result(header.replace(&height, &format!("\"height\":{}", block.height * 2)))
    });
    assert_eq!(follower.sync(bulk()).unwrap_err(), ChainError::Unsettled);
    assert_eq!(follower.tip().copied(), before);

    // A tip that the node says is off the active chain.
    let chain = node.chain.clone();
    node.fake.on_call("getblockheader", move |call| {
        let hash = String::from_utf8(call.params[2..66].to_vec()).unwrap();
        Answer::result(chain.block(&hash).verbose_header(-1))
    });
    assert_eq!(follower.sync(bulk()).unwrap_err(), ChainError::Unsettled);

    // A tip the node does not know.
    node.fake
        .on("getblockheader", Answer::error(-5, "Block not found"));
    assert_eq!(follower.sync(bulk()).unwrap_err(), ChainError::Unsettled);
    assert_eq!(follower.tip().copied(), before);

    // A header that is no header is an error at once.
    node.fake.on("getblockheader", Answer::result("{}"));
    assert_eq!(
        follower.sync(bulk()).unwrap_err(),
        ChainError::Malformed("getblockheader")
    );
    let chain = node.chain.clone();
    node.fake.on_call("getblockheader", move |call| {
        let hash = String::from_utf8(call.params[2..66].to_vec()).unwrap();
        Answer::result(chain.block(&hash).verbose_header(1))
    });
    assert!(follower.sync(bulk()).unwrap().is_some());
    check(&follower, &node.chain);
}

/// The same on a first look, which comes to no block that is known already.
#[test]
fn a_first_walk_with_heights_that_do_not_go_up_by_one() {
    let node = Node::with_blocks(3);
    let chain = node.chain.clone();
    node.fake.on_call("getblockheader", move |call| {
        let hash = String::from_utf8(call.params[2..66].to_vec()).unwrap();
        let block = chain.block(&hash);
        let height = format!("\"height\":{}", block.height);
        let doubled = format!("\"height\":{}", block.height * 2);
        Answer::result(block.verbose_header(1).replace(&height, &doubled))
    });
    let mut follower = Follower::new(node.connect(), RECENT);
    assert_eq!(follower.sync(bulk()).unwrap_err(), ChainError::Unsettled);
    assert_eq!(follower.tip(), None);
}

/// A chain deeper than is remembered: the new recent chain, and no word on what left.
#[test]
fn a_reorg_past_the_recent_chain() {
    let node = Node::with_blocks(30);
    let mut follower = Follower::new(node.connect(), 10);
    follower.sync(bulk()).unwrap();
    assert_eq!(follower.recent().count(), 10);
    check(&follower, &node.chain);
    assert_eq!(follower.at(20), None);

    // Nine blocks deep: the fork is the oldest block that is remembered.
    let new = node.chain.branch(&node.chain.at(21), 12, 2);
    node.chain.activate(new.last().unwrap());
    let change = follower.sync(bulk()).unwrap().unwrap();
    assert!(change.reset, "twelve blocks are more than are remembered");
    assert!(change.disconnected.is_empty());
    assert_eq!(hashes(&change.connected), new[2..]);
    check(&follower, &node.chain);

    let new = node.chain.branch(&node.chain.at(24), 9, 3);
    node.chain.activate(new.last().unwrap());
    let change = follower.sync(bulk()).unwrap().unwrap();
    assert!(!change.reset);
    assert_eq!(change.disconnected.len(), 9);
    assert_eq!(hashes(&change.connected), new);
    check(&follower, &node.chain);

    // Ten deep: the fork is one block too far back.
    let new = node.chain.branch(&node.chain.at(23), 10, 4);
    node.chain.activate(new.last().unwrap());
    let change = follower.sync(bulk()).unwrap().unwrap();
    assert!(change.reset);
    assert_eq!(change.old_tip.unwrap().height, 33);
    check(&follower, &node.chain);
}

/// The node goes away in the middle of a walk, and comes back with more.
#[test]
fn a_node_that_goes_away_in_a_walk() {
    let node = Node::with_blocks(4);
    let mut follower = attached(&node);
    let before = follower.tip().copied();
    node.chain.mine(2);
    node.fake.on(
        "getblockheader",
        Answer::Fault(rbw_testkit::Fault::CloseBeforeReply),
    );
    assert_eq!(
        follower.sync(bulk()).unwrap_err(),
        ChainError::Link(LinkError::Lost)
    );
    node.go_away();
    assert_eq!(
        follower.sync(bulk()).unwrap_err(),
        ChainError::Link(LinkError::NotServing)
    );
    assert_eq!(follower.tip().copied(), before);
    let mined = node.chain.mine(2);
    node.come_back();
    let chain = node.chain.clone();
    node.fake.on_call("getblockheader", move |call| {
        let hash = String::from_utf8(call.params[2..66].to_vec()).unwrap();
        Answer::result(chain.block(&hash).verbose_header(1))
    });
    let change = follower.sync(bulk()).unwrap().unwrap();
    assert_eq!(change.connected.len(), 4);
    assert_eq!(hashes(&change.connected)[2..], mined);
    check(&follower, &node.chain);
}

/// What comes after the walk: the blocks themselves, each held against the one before it (CS-021).
#[test]
fn the_blocks_of_a_change_follow_each_other() {
    let node = Node::with_blocks(4);
    let chain = node.connect();
    let mut follower = attached(&node);
    node.chain.mine(3);
    let change = follower.sync(bulk()).unwrap().unwrap();
    let mut last = change.old_tip.unwrap().hash;
    for block in &change.connected {
        let raw = chain.raw_block(&block.hash, bulk()).unwrap();
        assert_eq!(raw.prev(), last);
        last = *raw.hash();
    }
    // A block of another branch does not follow.
    let other = node.chain.branch(&node.chain.at(3), 1, 2);
    let raw = chain.raw_block(&hash(&other[0]), bulk()).unwrap();
    assert_ne!(raw.prev(), last);
}
