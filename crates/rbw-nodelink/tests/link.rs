//! One call at a time: what goes out, what comes back, and what is tried again.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::fs;
use std::time::{Duration, Instant};

use rbw_nodelink::{Credential, Limits, LinkError, NodeLink, Params, Request, Target, Urgency};
use rbw_testkit::{Answer, FakeNode, Fault, ReplyStyle, TempDir};

use common::{Node, PATIENCE, barrier, get, limits};

/// The text of a request the fake recorded.
fn body(node: &FakeNode, index: usize) -> String {
    String::from_utf8(node.requests()[index].body.clone()).unwrap()
}

#[test]
fn a_call_on_the_socket() {
    let node = Node::start();
    // Numbers, spacing and order no writer of ours would produce.
    let raw = br#"{"value" : 0.10000000,"n":1e2, "a":-0,"big":123456789012345678901234567890}"#;
    node.fake.on("gettxout", Answer::result(&raw[..]));
    let link = node.link();
    let request = Request::read("gettxout", Params::new().text("ab").int(3).flag(false));
    for urgency in [Urgency::bulk(), Urgency::bulk()] {
        assert_eq!(link.call(&request, urgency).unwrap(), raw);
    }

    let requests = node.fake.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(node.fake.connections(), 1, "the connection is kept");
    assert_eq!(requests[0].target, b"/");
    assert_eq!(requests[0].headers.find_first(b"Authorization"), None);
    assert_eq!(
        requests[0].headers.find_first(b"Content-Type"),
        Some(&b"application/json"[..])
    );
    assert_eq!(
        body(&node.fake, 0),
        r#"{"jsonrpc":"2.0","id":1,"method":"gettxout","params":["ab",3,false]}"#
    );
    assert_eq!(
        body(&node.fake, 1),
        r#"{"jsonrpc":"2.0","id":2,"method":"gettxout","params":["ab",3,false]}"#
    );
    // The barrier's connection is another one.
    assert_eq!(link.call(&request, barrier()).unwrap(), raw);
    assert_eq!(node.fake.connections(), 2);
}

#[test]
fn every_reply_style_reads_the_same() {
    for style in [ReplyStyle::Node, ReplyStyle::TitleCase, ReplyStyle::Chunked] {
        let node = Node::start();
        node.fake.set_reply_style(style);
        node.fake.on("ok", Answer::result("[1.0]"));
        let link = node.link();
        for _ in 0..2 {
            let result = link.call(&get("ok"), Urgency::bulk());
            assert_eq!(result.as_deref(), Ok(&b"[1.0]"[..]), "{style:?}");
        }
        node.fake.inject(Fault::Drip, 1);
        assert!(link.call(&get("ok"), Urgency::bulk()).is_ok(), "{style:?}");
        assert_eq!(node.fake.connections(), 1, "{style:?}");
    }
}

#[test]
fn an_error_of_the_node_keeps_its_code_and_message() {
    let node = Node::start();
    node.fake
        .on("bad", Answer::error(-8, "Block height out of range"))
        .on("warming", Answer::error(-28, "Loading block index\u{2026}"));
    let link = node.link();
    let error = link.call(&get("bad"), Urgency::bulk()).unwrap_err();
    let kept = error.node_error().unwrap();
    assert_eq!(kept.code(), -8);
    assert_eq!(kept.message(), b"Block height out of range");
    assert!(!error.is_not_serving());

    // Core's warmup code means what a refused connection means, and is not sent again.
    let before = node.received();
    let error = link.call(&get("warming"), barrier()).unwrap_err();
    assert!(error.is_not_serving());
    let kept = error.node_error().unwrap();
    assert_eq!(kept.code(), -28);
    assert_eq!(kept.message(), "Loading block index\u{2026}".as_bytes());
    assert_eq!(node.received(), before + 1);

    let error = link.call(&get("unknown"), Urgency::bulk()).unwrap_err();
    assert_eq!(error.node_error().unwrap().code(), -32601);
}

/// A TCP fake and a link with `credential` to it.
fn tcp(credential: Credential) -> (FakeNode, NodeLink) {
    let fake = FakeNode::tcp("t0ken").unwrap();
    fake.on("ok", Answer::result("1"));
    let target = Target::Tcp {
        addr: fake.tcp_addr().unwrap(),
        credential,
    };
    let link = NodeLink::new(target, limits());
    (fake, link)
}

#[test]
fn tcp_presents_the_token_of_its_file() {
    let dir = TempDir::new("token").unwrap();
    let file = dir.join("rpc.token");
    fs::write(&file, "t0ken\n").unwrap();
    let (fake, link) = tcp(Credential::TokenFile(file.clone()));
    assert_eq!(link.call(&get("ok"), Urgency::bulk()).unwrap(), b"1");
    assert_eq!(
        fake.requests()[0].headers.find_first(b"Authorization"),
        Some(&b"Bearer t0ken"[..])
    );

    // A node restarted with a new token: one refusal, the file read again, the call sent again.
    fake.set_token("n3w");
    fs::write(&file, "n3w").unwrap();
    fake.take_requests();
    assert_eq!(link.call(&get("ok"), Urgency::bulk()).unwrap(), b"1");
    assert_eq!(fake.requests().len(), 2);
    assert_eq!(link.call(&get("ok"), Urgency::bulk()).unwrap(), b"1");
    assert_eq!(fake.requests().len(), 3);

    // A token the node does not take: two requests and no more.
    fake.set_token("other");
    fake.take_requests();
    let error = link.call(&get("ok"), Urgency::bulk()).unwrap_err();
    assert_eq!(error, LinkError::Credentials);
    assert_eq!(fake.requests().len(), 2);

    // No file: the requests go out bare, and the file is looked for again before each.
    fs::remove_file(&file).unwrap();
    assert_eq!(
        link.call(&get("ok"), Urgency::bulk()).unwrap_err(),
        LinkError::Credentials
    );
    fake.take_requests();
    assert_eq!(
        link.call(&get("ok"), Urgency::bulk()).unwrap_err(),
        LinkError::Credentials
    );
    assert_eq!(
        fake.requests()[0].headers.find_first(b"Authorization"),
        None
    );
    fs::write(&file, "other").unwrap();
    fake.take_requests();
    assert_eq!(link.call(&get("ok"), Urgency::bulk()).unwrap(), b"1");
    assert_eq!(fake.requests().len(), 1);
}

#[test]
fn tcp_presents_the_cookie_of_its_file() {
    let dir = TempDir::new("cookie").unwrap();
    let file = dir.join(".cookie");
    fs::write(&file, "__cookie__:0123abcd").unwrap();
    let (fake, link) = tcp(Credential::CookieFile(file.clone()));
    // A node without a cookie takes none.
    assert_eq!(
        link.call(&get("ok"), Urgency::bulk()).unwrap_err(),
        LinkError::Credentials
    );
    fake.set_cookie("__cookie__:0123abcd");
    fake.take_requests();
    assert_eq!(link.call(&get("ok"), Urgency::bulk()).unwrap(), b"1");
    assert_eq!(
        fake.requests()[0].headers.find_first(b"Authorization"),
        Some(&b"Basic X19jb29raWVfXzowMTIzYWJjZA=="[..])
    );
    // A new cookie after a restart.
    fake.set_cookie("__cookie__:ffff");
    fs::write(&file, "__cookie__:ffff").unwrap();
    assert_eq!(link.call(&get("ok"), Urgency::bulk()).unwrap(), b"1");
    // A file the node would refuse is not sent.
    fs::write(&file, "__cookie__:ffff\n").unwrap();
    fake.inject(Fault::Unauthorized, 1);
    fake.take_requests();
    assert_eq!(
        link.call(&get("ok"), Urgency::bulk()).unwrap_err(),
        LinkError::Credentials
    );
    assert_eq!(
        fake.requests()[1].headers.find_first(b"Authorization"),
        None
    );
}

#[test]
fn a_full_work_queue_is_waited_out() {
    let node = Node::start();
    node.fake.on("ok", Answer::result("1"));
    let link = node.link_with(Limits {
        backoff_start: Duration::from_millis(20),
        backoff_max: Duration::from_millis(40),
        ..limits()
    });
    for urgency in [Urgency::bulk(), barrier()] {
        node.fake.take_requests();
        node.fake.inject(Fault::WorkQueueFull, 4);
        let started = Instant::now();
        assert_eq!(link.call(&get("ok"), urgency).unwrap(), b"1");
        // 20, 40, and then 40 each: it doubles and stops doubling.
        assert!(started.elapsed() >= Duration::from_millis(140));
        assert_eq!(node.received(), 5);
    }
    // The 503 keeps its connection: one for each of the two.
    assert_eq!(node.fake.connections(), 2);
}

/// `spec/04` CS-080: the barrier until its deadline, a bulk call without limit.
#[test]
fn a_work_queue_that_stays_full() {
    let node = Node::start();
    node.fake.on("ok", Answer::result("1"));
    node.fake.inject(Fault::WorkQueueFull, u32::MAX);
    let link = node.link();
    let time = Duration::from_millis(200);
    for urgency in [
        Urgency::barrier(Instant::now() + time),
        Urgency::bulk_until(Instant::now() + 2 * time),
    ] {
        node.fake.take_requests();
        assert_eq!(
            link.call(&get("ok"), urgency).unwrap_err(),
            LinkError::Overloaded
        );
        assert!(node.received() > 3, "{}", node.received());
    }
    // Far more refusals than either deadline allowed for.
    node.fake.clear_faults();
    node.fake.inject(Fault::WorkQueueFull, 200);
    node.fake.take_requests();
    assert_eq!(link.call(&get("ok"), Urgency::bulk()).unwrap(), b"1");
    assert_eq!(node.received(), 201);
}

/// The deadline ends a call before the pause that would reach it, so the answer comes within it.
#[test]
fn no_pause_goes_past_the_deadline() {
    let node = Node::start();
    node.fake.inject(Fault::WorkQueueFull, u32::MAX);
    let link = node.link_with(Limits {
        backoff_start: PATIENCE,
        backoff_max: PATIENCE,
        ..limits()
    });
    let started = Instant::now();
    let urgency = Urgency::barrier(started + Duration::from_secs(30));
    assert_eq!(
        link.call(&get("ok"), urgency).unwrap_err(),
        LinkError::Overloaded
    );
    assert!(started.elapsed() < Duration::from_secs(30));
    assert_eq!(node.received(), 1);
}

#[test]
fn a_reply_cut_short() {
    let node = Node::start();
    node.fake.on("ok", Answer::result("\"a longer result\""));
    let link = node.link();
    for fault in [Fault::CloseMidReply, Fault::CloseBeforeReply] {
        // On a connection of its own: an idle one that is closed is another case.
        node.fake.close_connections();
        node.fake.take_requests();
        node.fake.inject(fault.clone(), 1);
        assert_eq!(
            link.call(&get("ok"), Urgency::bulk()).unwrap(),
            b"\"a longer result\"",
            "{fault:?}"
        );
        assert_eq!(node.received(), 2, "{fault:?}");

        // Twice is enough.
        node.fake.close_connections();
        node.fake.take_requests();
        node.fake.inject(fault.clone(), 2);
        assert_eq!(
            link.call(&get("ok"), Urgency::bulk()).unwrap_err(),
            LinkError::Lost,
            "{fault:?}"
        );
        assert_eq!(node.received(), 2, "{fault:?}");

        // A call that may have changed something is never sent again.
        node.fake.take_requests();
        node.fake.inject(fault.clone(), 1);
        let write = Request::write("ok", Params::new());
        assert_eq!(
            link.call(&write, Urgency::bulk()).unwrap_err(),
            LinkError::Lost,
            "{fault:?}"
        );
        assert_eq!(node.received(), 1, "{fault:?}");
    }
    // The same with a connection kept from an earlier call: the node has the call and may have run it.
    for fault in [Fault::CloseMidReply, Fault::CloseBeforeReply] {
        assert!(link.call(&get("ok"), Urgency::bulk()).is_ok());
        node.fake.take_requests();
        let connections = node.fake.connections();
        node.fake.inject(fault.clone(), 1);
        let write = Request::write("ok", Params::new());
        assert_eq!(
            link.call(&write, Urgency::bulk()).unwrap_err(),
            LinkError::Lost,
            "{fault:?}"
        );
        assert_eq!(node.received(), 1, "{fault:?}");
        assert_eq!(node.fake.connections(), connections + 1, "{fault:?}");
        // So for a batch with one such call in it.
        assert!(link.call(&get("ok"), Urgency::bulk()).is_ok());
        node.fake.take_requests();
        node.fake.inject(fault.clone(), 1);
        assert_eq!(
            link.batch(&[get("ok"), write], Urgency::bulk())
                .unwrap_err(),
            LinkError::Lost,
            "{fault:?}"
        );
        assert_eq!(node.received(), 1, "{fault:?}");
    }
}

#[test]
fn a_kept_connection_that_the_node_closed() {
    let node = Node::start();
    node.fake.on("ok", Answer::result("1"));
    let link = node.link();
    assert_eq!(link.call(&get("ok"), Urgency::bulk()).unwrap(), b"1");
    node.fake.close_connections();
    assert_eq!(link.call(&get("ok"), Urgency::bulk()).unwrap(), b"1");
    assert_eq!((node.received(), node.fake.connections()), (2, 2));
    // Closed right after a reply.
    node.fake.inject(Fault::CloseAfterReply, 1);
    assert_eq!(link.call(&get("ok"), Urgency::bulk()).unwrap(), b"1");
    assert_eq!(link.call(&get("ok"), Urgency::bulk()).unwrap(), b"1");
    assert_eq!((node.received(), node.fake.connections()), (4, 3));
    // It is nothing to a call that may change something, which has a connection of its own.
    node.fake.close_connections();
    let write = Request::write("ok", Params::new());
    assert_eq!(link.call(&write, Urgency::bulk()).unwrap(), b"1");
    assert_eq!((node.received(), node.fake.connections()), (5, 4));
}

/// A kept connection that ends after the request and before a reply byte may have been closed while it was idle, so
/// it does not count as the one loss a call may have.
#[test]
fn a_kept_connection_that_ends_before_a_reply_byte() {
    let node = Node::start();
    node.fake.on("ok", Answer::result("1"));
    let link = node.link();
    assert_eq!(link.call(&get("ok"), Urgency::bulk()).unwrap(), b"1");
    // The kept one, then a new one, then one more: the second is the loss.
    node.fake.inject(Fault::CloseBeforeReply, 2);
    assert_eq!(link.call(&get("ok"), Urgency::bulk()).unwrap(), b"1");
    assert_eq!((node.received(), node.fake.connections()), (4, 3));
    // A loss more is too many.
    node.fake.inject(Fault::CloseBeforeReply, 3);
    assert_eq!(
        link.call(&get("ok"), Urgency::bulk()).unwrap_err(),
        LinkError::Lost
    );
    assert_eq!((node.received(), node.fake.connections()), (7, 5));
}

#[test]
fn an_idle_connection_is_not_used_for_ever() {
    let node = Node::start();
    node.fake.on("ok", Answer::result("1"));
    let link = node.link_with(Limits {
        idle_retire: Duration::ZERO,
        ..limits()
    });
    for _ in 0..3 {
        assert_eq!(link.call(&get("ok"), Urgency::bulk()).unwrap(), b"1");
    }
    assert_eq!(node.fake.connections(), 3);
}

#[test]
fn an_oversized_reply() {
    let node = Node::start();
    let large = format!("\"{}\"", "a".repeat(4000));
    node.fake
        .on("large", Answer::result(large.clone()))
        .on("ok", Answer::result("1"));
    let link = node.link_with(Limits {
        reply_max: 1000,
        ..limits()
    });
    for style in [ReplyStyle::Node, ReplyStyle::Chunked] {
        node.fake.set_reply_style(style);
        node.fake.take_requests();
        assert_eq!(
            link.call(&get("large"), Urgency::bulk()).unwrap_err(),
            LinkError::TooLarge,
            "{style:?}"
        );
        assert_eq!(node.received(), 1, "not asked for again");
        // Its connection is not used again.
        let before = node.fake.connections();
        assert_eq!(link.call(&get("ok"), Urgency::bulk()).unwrap(), b"1");
        assert_eq!(node.fake.connections(), before + 1, "{style:?}");
    }
    // Up to the limit it is read: 4002 bytes of result and the envelope.
    let link = node.link();
    assert_eq!(
        link.call(&get("large"), Urgency::bulk()).unwrap(),
        large.as_bytes()
    );
}

#[test]
fn a_reply_that_is_not_the_reply() {
    let node = Node::start();
    let link = node.link();
    for (answer, want) in [
        (Answer::Fault(Fault::NotHttp), None),
        (Answer::Fault(Fault::NotJson), Some(200)),
        (Answer::Fault(Fault::Status(404, b"no".to_vec())), Some(404)),
        (Answer::Fault(Fault::Status(500, Vec::new())), Some(500)),
        (
            Answer::Body(b"{\"result\":1,\"id\":999}".to_vec()),
            Some(200),
        ),
        (Answer::Body(b"[]".to_vec()), Some(200)),
        (Answer::Body(b"{\"id\":1}".to_vec()), Some(200)),
    ] {
        node.fake.on("odd", answer.clone());
        node.fake.take_requests();
        assert_eq!(
            link.call(&get("odd"), Urgency::bulk()).unwrap_err(),
            LinkError::Unexpected(want),
            "{answer:?}"
        );
        assert_eq!(node.received(), 1, "{answer:?}");
    }
}

#[test]
fn a_node_that_does_not_answer() {
    let node = Node::start();
    node.fake.on("silent", Answer::Fault(Fault::Hang));
    let link = node.link_with(Limits {
        reply_timeout: Duration::from_millis(50),
        ..limits()
    });
    assert_eq!(
        link.call(&get("silent"), Urgency::bulk()).unwrap_err(),
        LinkError::TimedOut
    );
    assert_eq!(node.received(), 1, "not asked again");
    // A call's own deadline, long before the link's.
    let link = node.link();
    let started = Instant::now();
    for urgency in [
        Urgency::barrier(started + Duration::from_millis(400)),
        Urgency::bulk_until(started + Duration::from_millis(800)),
    ] {
        assert_eq!(
            link.call(&get("silent"), urgency).unwrap_err(),
            LinkError::TimedOut
        );
    }
    assert!(started.elapsed() < PATIENCE / 2);
    // Its time is the whole call's: a deadline that is over sends nothing.
    node.fake.take_requests();
    assert_eq!(
        link.call(&get("ok"), Urgency::barrier(started))
            .unwrap_err(),
        LinkError::Overloaded
    );
    assert_eq!(node.received(), 0);
}

/// A node that is not there yet, is there, goes away, and comes back.
#[test]
fn a_node_that_goes_away_and_comes_back() {
    let node = Node::start();
    node.fake.on("ok", Answer::result("1"));
    let link = node.link();
    let Target::Unix(path) = node.target() else {
        panic!("a unix socket");
    };
    let nowhere = NodeLink::new(Target::Unix(path.with_file_name("none.sock")), limits());
    assert_eq!(
        nowhere.call(&get("ok"), Urgency::bulk()).unwrap_err(),
        LinkError::NotServing
    );

    // Refused from the first: as during a catch-up, when the node has not bound yet.
    node.fake.close_listener();
    let error = link.call(&get("ok"), barrier()).unwrap_err();
    assert_eq!(error, LinkError::NotServing);
    assert!(error.is_not_serving());
    assert_eq!(node.received(), 0);

    node.fake.reopen_listener().unwrap();
    assert_eq!(link.call(&get("ok"), Urgency::bulk()).unwrap(), b"1");
    // Gone while a connection is kept: closed under the request, and then refused.
    node.fake.close_listener();
    node.fake.close_connections();
    for _ in 0..2 {
        assert_eq!(
            link.call(&get("ok"), Urgency::bulk()).unwrap_err(),
            LinkError::NotServing
        );
    }
    // Gone with its socket.
    fs::remove_file(&path).unwrap();
    assert_eq!(
        link.call(&get("ok"), Urgency::bulk()).unwrap_err(),
        LinkError::NotServing
    );
    node.fake.reopen_listener().unwrap();
    assert_eq!(link.call(&get("ok"), Urgency::bulk()).unwrap(), b"1");
}

/// Anything but "refused" and "no socket" is tried twice more: here a path that cannot be a socket's.
#[test]
fn a_connect_that_fails_otherwise() {
    let dir = TempDir::short().unwrap();
    let path = dir.join("a".repeat(150));
    let link = |backoff_start| {
        let limits = Limits {
            backoff_start,
            ..limits()
        };
        NodeLink::new(Target::Unix(path.clone()), limits)
    };
    let started = Instant::now();
    assert_eq!(
        link(Duration::from_millis(20))
            .call(&get("ok"), Urgency::bulk())
            .unwrap_err(),
        LinkError::NotServing
    );
    assert!(started.elapsed() >= Duration::from_millis(40));

    // Not when the next try would come after the deadline.
    let started = Instant::now();
    let urgency = Urgency::barrier(started + Duration::from_secs(30));
    assert_eq!(
        link(PATIENCE).call(&get("ok"), urgency).unwrap_err(),
        LinkError::NotServing
    );
    assert!(started.elapsed() < Duration::from_secs(30));
}

#[test]
fn a_batch_is_one_request() {
    let node = Node::start();
    node.fake.on_call("echo", |call| {
        if call.params == b"[2]" {
            Answer::error(-5, "not two")
        } else {
            Answer::result(call.params)
        }
    });
    let link = node.link_with(Limits {
        batch_max: 3,
        ..limits()
    });
    let calls: Vec<Request> = (1..=3)
        .map(|n| Request::read("echo", Params::new().int(n)))
        .collect();
    let answers = link.batch(&calls, Urgency::bulk()).unwrap();
    assert_eq!(answers[0].as_deref(), Ok(&b"[1]"[..]));
    assert_eq!(answers[1].as_ref().unwrap_err().code(), -5);
    assert_eq!(answers[1].as_ref().unwrap_err().message(), b"not two");
    assert_eq!(answers[2].as_deref(), Ok(&b"[3]"[..]));
    assert_eq!(answers.len(), 3);
    assert_eq!(node.received(), 1);

    // None is no request; too many are none either.
    assert_eq!(link.batch(&[], Urgency::bulk()).unwrap(), []);
    let four = [calls.clone(), calls.clone()].concat();
    assert_eq!(
        link.batch(&four, Urgency::bulk()).unwrap_err(),
        LinkError::BatchTooLarge
    );
    assert_eq!(node.received(), 1);

    // The same rules as for one call: the 503, the lost connection, the odd reply.
    node.fake.inject(Fault::WorkQueueFull, 2);
    node.fake.inject(Fault::CloseMidReply, 1);
    assert_eq!(link.batch(&calls, Urgency::bulk()).unwrap().len(), 3);
    assert_eq!(node.received(), 5);
    node.fake.inject(Fault::CloseMidReply, 1);
    let mixed = [calls[0].clone(), Request::write("echo", Params::new())];
    assert_eq!(
        link.batch(&mixed, Urgency::bulk()).unwrap_err(),
        LinkError::Lost
    );
    node.fake
        .on("echo", Answer::Body(b"{\"result\":1,\"id\":1}".to_vec()));
    assert_eq!(
        link.batch(&calls, Urgency::bulk()).unwrap_err(),
        LinkError::Unexpected(Some(200))
    );
}
