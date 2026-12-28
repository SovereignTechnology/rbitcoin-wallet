//! Nothing a call carries and nothing the node says is in any error text (`spec/06` SE-001, SE-015).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::fs;
use std::time::{Duration, Instant};

use rbw_nodelink::{Credential, Limits, LinkError, NodeLink, Params, Request, Target, Urgency};
use rbw_testkit::{Answer, FakeNode, Fault, TempDir};

use common::{Node, limits};

/// In every parameter, reply, error text and credential of these tests.
const CANARY: &str = "c0ffee11c0ffee22";

#[track_caller]
fn assert_clean(what: &str, shown: &[String]) {
    for text in shown {
        assert!(!text.contains(CANARY), "{what}: {text}");
        assert!(!text.contains(&hex(CANARY)), "{what}: {text}");
        // As a `Debug` of the bytes would show it.
        assert!(
            !text.contains("99, 48, 102, 102, 101, 101"),
            "{what}: {text}"
        );
    }
}

fn hex(text: &str) -> String {
    text.bytes().map(|byte| format!("{byte:02x}")).collect()
}

fn shown(error: &LinkError) -> Vec<String> {
    let mut texts = vec![
        error.to_string(),
        format!("{error:?}"),
        format!("{error:#?}"),
    ];
    if let Some(node) = error.node_error() {
        texts.extend([node.to_string(), format!("{node:?}")]);
    }
    texts
}

#[test]
fn errors_show_nothing_of_the_call_and_nothing_of_the_reply() {
    let node = Node::start();
    let link = node.link_with(Limits {
        reply_max: 2000,
        reply_timeout: Duration::from_millis(100),
        ..limits()
    });
    let request = Request::read(
        "getrawtransaction",
        Params::new().text(CANARY).text(&hex(CANARY)),
    );
    assert_clean(
        "request",
        &[format!("{request:?}"), format!("{request:#?}")],
    );
    assert_clean("link", &[format!("{link:?}")]);
    let reply = |text: &str| Answer::Body(text.replace("X", CANARY).into_bytes());
    let mut seen = Vec::new();
    for answer in [
        Answer::error(
            -5,
            &format!("Invalid or non-wallet transaction id {CANARY}"),
        ),
        Answer::error(-28, CANARY),
        Answer::Error(format!("{{\"code\":\"{CANARY}\"}}").into_bytes()),
        Answer::Fault(Fault::Status(500, CANARY.as_bytes().to_vec())),
        Answer::Fault(Fault::Status(404, CANARY.as_bytes().to_vec())),
        Answer::Fault(Fault::Unauthorized),
        Answer::Fault(Fault::CloseMidReply),
        Answer::Fault(Fault::Hang),
        Answer::Fault(Fault::NotHttp),
        Answer::Result(format!("\"{}\"", CANARY.repeat(200)).into_bytes()),
        reply("{\"result\":\"X\",\"id\":\"X\"}"),
        reply("{\"error\":\"X\",\"id\":1}"),
        reply("\"X\""),
        reply("X"),
    ] {
        node.fake.on("getrawtransaction", answer.clone());
        let error = link.call(&request, Urgency::bulk()).unwrap_err();
        assert_clean(&format!("{answer:?}").replace(CANARY, "X"), &shown(&error));
        seen.push(std::mem::discriminant(&error));
        let batch = link.batch(std::slice::from_ref(&request), Urgency::bulk());
        assert_clean("batch", &[format!("{batch:?}")]);
    }
    // The list reaches the kinds it is meant to reach.
    for kind in [
        LinkError::TimedOut,
        LinkError::Lost,
        LinkError::Credentials,
        LinkError::TooLarge,
        LinkError::Unexpected(None),
    ] {
        assert!(seen.contains(&std::mem::discriminant(&kind)), "{kind:?}");
    }
    node.fake
        .on_call("getrawtransaction", |_| Answer::Fault(Fault::WorkQueueFull));
    // The next try would come after the deadline, however long the answer to this one takes.
    let link = node.link_with(Limits {
        backoff_start: Duration::from_secs(3600),
        backoff_max: Duration::from_secs(3600),
        ..limits()
    });
    let until = Instant::now() + Duration::from_secs(60);
    let error = link.call(&request, Urgency::barrier(until)).unwrap_err();
    assert_eq!(error, LinkError::Overloaded);
    assert_clean("overloaded", &shown(&error));
}

#[test]
fn credentials_are_in_no_text() {
    let dir = TempDir::new("secrets").unwrap();
    let token = dir.join("rpc.token");
    let cookie = dir.join(".cookie");
    fs::write(&token, CANARY).unwrap();
    fs::write(&cookie, format!("user:{CANARY}")).unwrap();
    let fake = FakeNode::tcp("other").unwrap();
    fake.set_cookie("user:other");
    for credential in [Credential::TokenFile(token), Credential::CookieFile(cookie)] {
        let target = Target::Tcp {
            addr: fake.tcp_addr().unwrap(),
            credential,
        };
        let link = NodeLink::new(target.clone(), limits());
        let request = Request::read("ok", Params::new());
        let error = link.call(&request, Urgency::bulk()).unwrap_err();
        assert_eq!(error, LinkError::Credentials);
        assert_clean("credentials", &shown(&error));
        assert_clean("target", &[format!("{target:?}"), format!("{link:#?}")]);
        // It was sent, so the test looks at the right thing.
        let sent = fake.take_requests();
        assert!(sent[0].headers.find_first(b"Authorization").is_some());
    }
}

/// On a unix socket no credential file is opened, so there is nothing to show (`spec/06` SE-040). The type
/// has no place for one; a request carries no header.
#[test]
fn the_socket_gets_no_credential() {
    let node = Node::start();
    node.fake.on("ok", Answer::result("1"));
    let link = node.link();
    link.call(&Request::read("ok", Params::new()), Urgency::bulk())
        .unwrap();
    // Nor after a 401, which the node's socket does not send.
    node.fake.inject(Fault::Unauthorized, 2);
    let error = link
        .call(&Request::read("ok", Params::new()), Urgency::bulk())
        .unwrap_err();
    assert_eq!(error, LinkError::Credentials);
    for request in node.fake.requests() {
        assert_eq!(request.headers.find_first(b"Authorization"), None);
    }
}
