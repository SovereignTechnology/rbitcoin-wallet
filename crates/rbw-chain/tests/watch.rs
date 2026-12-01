//! The watcher and its events.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rbw_chain::{Chain, ChainEvent, Network, WatchLimits, Watcher};
use rbw_nodelink::NodeLink;
use rbw_testkit::{Answer, Fault};

use common::{GENESIS, Node, PATIENCE, hash};

/// A watcher on a thread of its own; stopped when dropped.
struct Watch {
    events: Receiver<ChainEvent>,
    /// Where it said it is, which says nothing to the launcher.
    moves: Receiver<String>,
    link: NodeLink,
    thread: Option<JoinHandle<()>>,
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.link.interrupt();
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
            && !thread::panicking()
        {
            panic!("the watcher panicked");
        }
    }
}

fn quick() -> WatchLimits {
    WatchLimits {
        look_every: Duration::from_millis(100),
        warnings_every: Duration::from_millis(200),
        retry_start: Duration::from_millis(5),
        retry_max: Duration::from_millis(20),
        ..WatchLimits::default()
    }
}

fn network(chain: &str, genesis: &str) -> Network {
    Network {
        chain: chain.into(),
        genesis: hash(genesis),
    }
}

fn watch_for(node: &Node, network: Network, limits: WatchLimits) -> Watch {
    let link = node.link();
    let chain = Chain::new(link.clone());
    let (send, events) = channel();
    let (send_move, moves) = channel();
    let thread = thread::spawn(move || {
        Watcher::new(chain, network, limits, move |event| {
            if let ChainEvent::Moved(hash) = event {
                let _ = send_move.send(hash.to_hex());
            } else {
                let _ = send.send(event);
            }
        })
        .run();
    });
    Watch {
        events,
        moves,
        link,
        thread: Some(thread),
    }
}

fn watch(node: &Node) -> Watch {
    watch_for(node, network("regtest", GENESIS), quick())
}

impl Watch {
    #[track_caller]
    fn next(&self) -> ChainEvent {
        self.events.recv_timeout(PATIENCE).expect("no event came")
    }

    /// No event for a while.
    #[track_caller]
    fn quiet(&self) {
        assert_eq!(
            self.events.recv_timeout(Duration::from_millis(400)),
            Err(RecvTimeoutError::Timeout)
        );
    }

    #[track_caller]
    fn tips(&self, hashes: &[String], initial_download: bool) {
        for want in hashes {
            match self.next() {
                ChainEvent::Tip {
                    hash,
                    initial_download: flag,
                    ..
                } => {
                    assert_eq!(&hash.to_hex(), want);
                    assert_eq!(flag, initial_download);
                }
                other => panic!("{other:?}"),
            }
        }
    }
}

#[test]
fn tips_in_order() {
    let node = Node::with_blocks(3);
    let watch = watch(&node);
    assert_eq!(watch.next(), ChainEvent::NodeServing);
    watch.quiet();
    let mined = node.chain.mine(1);
    assert_eq!(
        watch.next(),
        ChainEvent::Tip {
            hash: hash(&mined[0]),
            height: 4,
            initial_download: false
        }
    );
    watch.tips(&node.chain.mine(5), false);
    // Core runs no command in the initial download; the event says so and is there.
    node.chain.lock().initial_download = true;
    watch.tips(&node.chain.mine(2), true);
    watch.quiet();
}

/// A reorg that the height wait cannot see: to a tip at the same height. The short timer does.
#[test]
fn a_reorg_to_the_same_height() {
    let node = Node::with_blocks(5);
    let watch = watch(&node);
    assert_eq!(watch.next(), ChainEvent::NodeServing);
    let other = node.chain.branch(&node.chain.at(3), 2, 2);
    node.chain.activate(&other[1]);
    // No block has more work than the old tip: the new tip alone.
    watch.tips(&other[1..], false);
    // Then a longer branch: the blocks with more work than the tip it replaces.
    let longer = node.chain.branch(&node.chain.at(2), 5, 3);
    node.chain.activate(&longer[4]);
    watch.tips(&longer[3..], false);
    // And a cut.
    let cut = node.chain.at(4);
    node.chain.activate(&cut);
    watch.tips(&[cut], false);
    watch.quiet();
}

#[test]
fn warnings_are_told_once_for_each_time_they_come() {
    let node = Node::with_blocks(1);
    node.chain.lock().warnings = vec!["first".into()];
    let watch = watch(&node);
    assert_eq!(watch.next(), ChainEvent::NodeServing);
    assert_eq!(watch.next(), ChainEvent::Warning("first".into()));
    watch.quiet();
    node.chain.lock().warnings = vec!["first".into(), "second".into()];
    assert_eq!(watch.next(), ChainEvent::Warning("second".into()));
    watch.quiet();
    // Gone and back again, with a look at the node's warnings between: the second of two that begin after
    // the change.
    node.chain.lock().warnings = vec!["second".into()];
    node.taken();
    let started = Instant::now();
    while node.asked("getblockchaininfo") < 2 {
        assert!(
            started.elapsed() < PATIENCE,
            "the warnings are not looked at"
        );
        thread::sleep(Duration::from_millis(2));
    }
    watch.quiet();
    node.chain.lock().warnings = vec!["second".into(), "first".into()];
    assert_eq!(watch.next(), ChainEvent::Warning("first".into()));
    // A block and a warning, in whichever order they are seen.
    node.chain.lock().warnings.push("third".into());
    let mined = node.chain.mine(1);
    let mut seen = [watch.next(), watch.next()];
    seen.sort_by_key(|event| matches!(event, ChainEvent::Warning(_)));
    assert!(matches!(&seen[0], ChainEvent::Tip { hash: h, .. } if h.to_hex() == mined[0]));
    assert_eq!(seen[1], ChainEvent::Warning("third".into()));
    watch.quiet();
}

#[test]
fn a_node_that_goes_away_and_comes_back() {
    let node = Node::with_blocks(3);
    node.fake.close_listener();
    let watch = watch(&node);
    // Not there yet: no event, it was never there.
    watch.quiet();
    node.come_back();
    assert_eq!(watch.next(), ChainEvent::NodeServing);

    node.go_away();
    assert_eq!(watch.next(), ChainEvent::NodeGone);
    watch.quiet();
    // What it did meanwhile is told when it is back, after the word that it is.
    node.chain.lock().warnings = vec!["came meanwhile".into()];
    let mined = node.chain.mine(3);
    node.come_back();
    assert_eq!(watch.next(), ChainEvent::NodeServing);
    watch.tips(&mined, false);
    assert_eq!(watch.next(), ChainEvent::Warning("came meanwhile".into()));
    // Warnings it had before are not new after another round.
    node.go_away();
    assert_eq!(watch.next(), ChainEvent::NodeGone);
    node.come_back();
    assert_eq!(watch.next(), ChainEvent::NodeServing);
    watch.quiet();
}

/// Core's warmup code, should a node send it, is a node that does not serve.
#[test]
fn a_node_in_warmup() {
    let node = Node::with_blocks(3);
    node.fake
        .on("getblockhash", Answer::error(-28, "Loading block index"));
    let watch = watch(&node);
    watch.quiet();
    node.fake
        .on("getblockhash", Answer::result(format!("\"{GENESIS}\"")));
    assert_eq!(watch.next(), ChainEvent::NodeServing);
    node.fake
        .on("waitforblockheight", Answer::error(-28, "Loading again"));
    assert_eq!(watch.next(), ChainEvent::NodeGone);
}

/// An overloaded or a slow node is there.
#[test]
fn a_busy_node_is_not_gone() {
    let node = Node::with_blocks(3);
    let watch = watch(&node);
    assert_eq!(watch.next(), ChainEvent::NodeServing);
    node.fake.inject(Fault::WorkQueueFull, 50);
    let mined = node.chain.mine(1);
    watch.tips(&mined, false);
    // A reply that is odd is an error, and the next look is right.
    node.fake.inject(Fault::NotJson, 3);
    let mined = node.chain.mine(1);
    watch.tips(&mined, false);
    watch.quiet();
}

/// A walk that takes longer than a look may is walked to its end all the same.
#[test]
fn a_slow_node_is_followed() {
    let node = Node::with_blocks(3);
    let limits = WatchLimits {
        look_deadline: Duration::from_millis(100),
        ..quick()
    };
    let watch = watch_for(&node, network("regtest", GENESIS), limits);
    assert_eq!(watch.next(), ChainEvent::NodeServing);
    let chain = node.chain.clone();
    node.fake.on_call("getblockheader", move |call| {
        thread::sleep(Duration::from_millis(300));
        let hash = String::from_utf8(call.params[2..66].to_vec()).unwrap();
        Answer::result(chain.block(&hash).verbose_header(1))
    });
    for _ in 0..2 {
        watch.tips(&node.chain.mine(2), false);
    }
    watch.quiet();
}

#[test]
fn a_node_of_another_network() {
    for expected in [
        network("regtest", &"ab".repeat(32)),
        network("signet", GENESIS),
    ] {
        let node = Node::with_blocks(3);
        let watch = watch_for(&node, expected, quick());
        assert_eq!(watch.next(), ChainEvent::WrongNetwork);
        watch.quiet();
        node.chain.mine(1);
        watch.quiet();
    }
}

/// `getblockchaininfo` fails after the block was seen: the block is told about when it answers.
#[test]
fn no_block_is_lost_between_two_calls() {
    let node = Node::with_blocks(3);
    let watch = watch(&node);
    assert_eq!(watch.next(), ChainEvent::NodeServing);
    node.fake
        .on("getblockchaininfo", Answer::error(-1, "not now"));
    let first = node.chain.mine(2);
    watch.quiet();
    let second = node.chain.mine(1);
    let chain = node.chain.clone();
    node.fake.on_call("getblockchaininfo", move |_| {
        let state = chain.lock();
        Answer::result(format!(
            "{{\"bestblockhash\":\"{}\",\"blocks\":6,\"chain\":\"regtest\",\"headers\":6,\
             \"initialblockdownload\":false,\"pruned\":false,\"warnings\":[]}}",
            state.active.last().unwrap()
        ))
    });
    watch.tips(&first, false);
    watch.tips(&second, false);
    watch.quiet();
}

/// Between blocks the watcher has one request under way, on one connection, and asks little.
#[test]
fn a_quiet_chain_costs_little() {
    let node = Node::with_blocks(3);
    let limits = WatchLimits {
        look_every: Duration::from_millis(100),
        ..WatchLimits::default()
    };
    let watch = watch_for(&node, network("regtest", GENESIS), limits);
    assert_eq!(watch.next(), ChainEvent::NodeServing);
    node.taken();
    thread::sleep(Duration::from_millis(1000));
    let methods = node.taken();
    assert!(
        methods
            .iter()
            .all(|method| method == "waitforblockheight" || method == "getbestblockhash"),
        "{methods:?}"
    );
    // Ten rounds of two, at most.
    assert!(methods.len() <= 24, "{}", methods.len());
    // The long poll's connection, and one of the budget.
    assert_eq!(node.fake.connections(), 2);
}

/// An interrupt ends the watcher wherever it is.
#[test]
fn an_interrupt_ends_the_watcher() {
    for serving in [true, false] {
        let node = Node::with_blocks(3);
        let limits = WatchLimits {
            look_every: PATIENCE,
            retry_start: PATIENCE,
            ..WatchLimits::default()
        };
        if !serving {
            node.fake.close_listener();
        }
        let watch = watch_for(&node, network("regtest", GENESIS), limits);
        if serving {
            assert_eq!(watch.next(), ChainEvent::NodeServing);
        }
        let started = Instant::now();
        drop(watch);
        assert!(started.elapsed() < PATIENCE / 2);
    }
}

/// Where the tip is, whichever way it moved: what the wallet processes wait for.
#[test]
fn every_move_is_said() {
    let node = Node::with_blocks(3);
    let watch = watch(&node);
    let next = || watch.moves.recv_timeout(PATIENCE).unwrap();
    assert_eq!(next(), node.chain.tip());
    let mined = node.chain.mine(1);
    assert_eq!(next(), mined[0]);
    // Back to a block it was at, which is no tip to tell about.
    let lower = node.chain.at(2);
    node.chain.activate(&lower);
    assert_eq!(next(), lower);
    // And to another branch, no higher.
    let other = node.chain.branch(&node.chain.at(1), 1, 5);
    node.chain.activate(&other[0]);
    assert_eq!(next(), other[0]);
    node.go_away();
    thread::sleep(Duration::from_millis(50));
    node.come_back();
    // It says where it is when the node is back.
    assert_eq!(next(), other[0]);
}
