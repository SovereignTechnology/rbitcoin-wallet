//! Many calls at once: the budget, the reserved connection, the long poll and the interrupt.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rbw_nodelink::{Limits, LinkError, NodeLink, Urgency};
use rbw_testkit::{Answer, Fault};

use common::{Gate, Node, OpenAtEnd, PATIENCE, barrier, get, limits, wait_until};

/// A node whose `slow` waits at the gate, and whose `ok` answers at once.
fn gated() -> (Node, OpenAtEnd) {
    let node = Node::start();
    let gate = Gate::default();
    let for_calls = gate.clone();
    node.fake.on("ok", Answer::result("1"));
    node.fake.on_call("slow", move |_| {
        for_calls.pass();
        Answer::result("2")
    });
    (node, OpenAtEnd(gate))
}

fn spawn_call(
    link: &NodeLink,
    method: &'static str,
    urgency: Urgency,
) -> JoinHandle<Result<Vec<u8>, LinkError>> {
    let link = link.clone();
    thread::spawn(move || link.call(&get(method), urgency))
}

/// `spec/04` CS-080: bulk calls fill their part of the budget, and the barrier's connection is free.
#[test]
fn the_reserved_connection_stays_free_under_load() {
    let (node, gate) = gated();
    let link = node.link();
    let bulk: Vec<_> = (0..12)
        .map(|_| spawn_call(&link, "slow", Urgency::bulk()))
        .collect();
    wait_until("three bulk calls are at the node", || gate.0.inside() == 3);
    // Every one of twenty barrier calls is answered while the bulk calls stay where they are.
    for _ in 0..20 {
        assert_eq!(link.call(&get("ok"), barrier()).unwrap(), b"1");
    }
    assert_eq!(gate.0.inside(), 3);
    assert_eq!(node.fake.connections(), 4);
    // A bulk call with a deadline does not get in either.
    let urgency = Urgency::bulk_until(Instant::now() + Duration::from_millis(50));
    assert_eq!(
        link.call(&get("ok"), urgency).unwrap_err(),
        LinkError::Overloaded
    );
    gate.0.open();
    for call in bulk {
        assert_eq!(call.join().unwrap().unwrap(), b"2");
    }
    assert_eq!(gate.0.most(), 3);
    assert_eq!(node.fake.connections(), 4, "every connection was kept");
}

/// Barrier calls count too: four at the node in all, and a fifth waits until its deadline.
#[test]
fn four_calls_at_the_node_and_no_more() {
    let (node, gate) = gated();
    let link = node.link();
    let calls: Vec<_> = (0..6)
        .map(|_| spawn_call(&link, "slow", barrier()))
        .collect();
    wait_until("four calls are at the node", || gate.0.inside() == 4);
    let urgency = Urgency::barrier(Instant::now() + Duration::from_millis(50));
    assert_eq!(
        link.call(&get("ok"), urgency).unwrap_err(),
        LinkError::Overloaded
    );
    gate.0.open();
    for call in calls {
        assert_eq!(call.join().unwrap().unwrap(), b"2");
    }
    assert_eq!(gate.0.most(), 4);
}

/// A call that pauses after a 503 gives its place to another meanwhile: "without holding anything the
/// barrier needs", and nothing another bulk call needs.
#[test]
fn a_pause_holds_nothing() {
    let node = Node::start();
    node.fake
        .on("first", Answer::result("1"))
        .on("second", Answer::result("2"));
    let link = node.link_with(Limits {
        inflight: 2,
        backoff_start: Duration::from_secs(2),
        ..limits()
    });
    node.fake.inject(Fault::WorkQueueFull, 1);
    let first = spawn_call(&link, "first", Urgency::bulk());
    wait_until("the first call was refused", || node.received() == 1);
    assert_eq!(link.call(&get("second"), Urgency::bulk()).unwrap(), b"2");
    assert_eq!(first.join().unwrap().unwrap(), b"1");
    assert_eq!(node.methods(), ["first", "second", "first"]);
}

/// CS-045: while a barrier call waits out a 503, no bulk call starts.
#[test]
fn bulk_waits_while_a_barrier_call_waits() {
    let node = Node::start();
    node.fake
        .on("bulk", Answer::result("2"))
        .on_call("barrier", |call| match call.count {
            1 => Answer::Fault(Fault::WorkQueueFull),
            _ => Answer::result("1"),
        });
    let link = node.link_with(Limits {
        backoff_start: Duration::from_secs(4),
        ..limits()
    });
    let waiting = spawn_call(&link, "barrier", barrier());
    wait_until("the barrier call is there", || node.received() == 1);
    // Nothing else is under way, so only the barrier call's pause can hold a bulk call up.
    wait_until("a bulk call is held up", || {
        let urgency = Urgency::bulk_until(Instant::now() + Duration::from_millis(20));
        link.call(&get("bulk"), urgency) == Err(LinkError::Overloaded)
    });
    let before = node.methods();
    assert_eq!(before[0], "barrier");
    // One without a deadline goes when the barrier call has stopped waiting.
    assert_eq!(link.call(&get("bulk"), Urgency::bulk()).unwrap(), b"2");
    assert_eq!(waiting.join().unwrap().unwrap(), b"1");
    let after = node.methods();
    assert_eq!(after.len(), before.len() + 2, "{after:?}");
    assert!(after[before.len()..].contains(&"barrier".to_owned()));
}

/// The long poll has its own connection, one at a time, and takes nothing of the budget.
#[test]
fn a_long_poll_is_outside_the_budget() {
    let (node, gate) = gated();
    let link = node.link();
    let calls: Vec<_> = [Urgency::bulk(), Urgency::bulk(), Urgency::bulk(), barrier()]
        .into_iter()
        .map(|urgency| spawn_call(&link, "slow", urgency))
        .collect();
    wait_until("the budget is used up", || gate.0.inside() == 4);
    assert_eq!(link.long_poll(&get("ok"), PATIENCE).unwrap(), b"1");

    let polls: Vec<_> = (0..2)
        .map(|_| {
            let link = link.clone();
            thread::spawn(move || link.long_poll(&get("slow"), PATIENCE))
        })
        .collect();
    wait_until("one poll is at the node", || gate.0.inside() == 5);
    thread::sleep(Duration::from_millis(50));
    assert_eq!(gate.0.inside(), 5, "the second waits");
    gate.0.open();
    for call in calls {
        assert_eq!(call.join().unwrap().unwrap(), b"2");
    }
    for poll in polls {
        assert_eq!(poll.join().unwrap().unwrap(), b"2");
    }
    assert_eq!(gate.0.most(), 5);
}

#[test]
fn a_long_poll_is_not_waited_for_without_limit() {
    let node = Node::start();
    node.fake.on("silent", Answer::Fault(Fault::Hang));
    let link = node.link_with(Limits {
        io_timeout: Duration::from_millis(100),
        ..limits()
    });
    let started = Instant::now();
    assert_eq!(
        link.long_poll(&get("silent"), Duration::from_millis(50))
            .unwrap_err(),
        LinkError::TimedOut
    );
    assert!(started.elapsed() >= Duration::from_millis(150));
    assert!(started.elapsed() < PATIENCE / 2);
}

#[test]
fn an_interrupt_ends_everything() {
    let node = Node::start();
    node.fake
        .on("silent", Answer::Fault(Fault::Hang))
        .on_call("busy", |_| Answer::Fault(Fault::WorkQueueFull));
    let link = node.link_with(Limits {
        inflight: 2,
        backoff_start: PATIENCE,
        backoff_max: PATIENCE,
        ..limits()
    });
    let link = Arc::new(link);
    // One reading its reply, one waiting for its place, one pausing after a 503, a long poll, a pause.
    let reading = spawn_call(&link, "silent", Urgency::bulk());
    wait_until("the first call is there", || node.received() == 1);
    let queued = spawn_call(&link, "silent", Urgency::bulk());
    let pausing = spawn_call(
        &link,
        "busy",
        Urgency::barrier(Instant::now() + 3 * PATIENCE),
    );
    wait_until("the barrier call was refused", || node.received() == 2);
    let poll = {
        let link = Arc::clone(&link);
        thread::spawn(move || link.long_poll(&get("silent"), PATIENCE))
    };
    wait_until("the poll is there", || node.received() == 3);
    let pause = {
        let link = Arc::clone(&link);
        thread::spawn(move || link.pause(PATIENCE))
    };
    let started = Instant::now();
    assert!(!link.is_interrupted());
    link.interrupt();
    for call in [reading, queued, pausing, poll] {
        assert_eq!(call.join().unwrap().unwrap_err(), LinkError::Interrupted);
    }
    assert!(!pause.join().unwrap());
    assert!(started.elapsed() < PATIENCE / 2);
    assert!(link.is_interrupted());
    assert_eq!(
        link.call(&get("ok"), barrier()).unwrap_err(),
        LinkError::Interrupted
    );
    assert_eq!(node.received(), 3);
}

/// The fakes answer other clients too, so a call that is there can come back while others wait: a place
/// that is given back goes to whoever waits.
#[test]
fn many_threads_share_the_budget() {
    let node = Node::start();
    node.fake
        .on_call("echo", |call| Answer::result(call.params));
    let link = node.link();
    let threads: Vec<_> = (0..16i64)
        .map(|n| {
            let link = link.clone();
            thread::spawn(move || {
                for m in 0..50i64 {
                    let urgency = if n == 0 { barrier() } else { Urgency::bulk() };
                    let params = rbw_nodelink::Params::new().int(n).int(m);
                    let request = rbw_nodelink::Request::read("echo", params);
                    let result = link.call(&request, urgency).unwrap();
                    assert_eq!(result, format!("[{n},{m}]").into_bytes());
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(node.received(), 800);
    assert!(node.fake.connections() <= 4, "{}", node.fake.connections());
}
