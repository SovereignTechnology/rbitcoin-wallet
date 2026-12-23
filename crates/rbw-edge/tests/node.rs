//! The edge and a node: the real `rbw-edge` binary, the test as its launcher, and
//! `rbw_testkit::FakeNode` as the node on a unix socket or on TCP with a token (step S13 of
//! `docs/m0-plan.md`; `spec/01-transport.md` sections 6.1 and 6.3). Checks that mirror an assertion
//! of Core v32.1's functional tests name the file and line; `assert_recorded` compares with what the
//! 32.1 release binary answered.
//!
//! The product binary has the product's link numbers. Tests of a limit use the example
//! `rbw-edge-test-handlers`, whose numbers are in `common::test_link`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use common::{
    Binary, Edge, GENESIS, Http, Node, PATIENCE, assert_recorded, assert_reply, cookie_auth,
    header, json, node_bodies, node_config, node_params, post, probe_req, rpc, rpc_config,
    script_regtest, test_link,
};
use rbw_http::{ReceivedReply, RequestMethod};
use rbw_ipc::{Chain, Message, NodeLink, RecvError};
use rbw_testkit::{Answer, FakeNode, Fault, TempDir};

/// The body of a version 1 error reply with `"id":1`.
fn error_v1(code: i32, message: &str) -> Vec<u8> {
    format!(
        "{{\"result\":null,\"error\":{{\"code\":{code},\"message\":\"{message}\"}},\"id\":1}}\n"
    )
    .into_bytes()
}

/// A version 1 call with `"id":1`.
fn v1(method: &str, params: &str) -> String {
    format!(r#"{{"method":"{method}","params":{params},"id":1}}"#)
}

/// Waits until `done` says so.
#[track_caller]
fn wait_until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

/// Runs `calls` on connections of their own at the same time; the replies in the calls' order.
fn at_once(addr: SocketAddr, calls: &[String]) -> Vec<ReceivedReply> {
    let clients: Vec<_> = calls
        .iter()
        .map(|body| {
            let body = body.clone();
            thread::spawn(move || rpc(addr, body))
        })
        .collect();
    clients.into_iter().map(|c| c.join().unwrap()).collect()
}

/// The exchanges of the 32.1 binary that need the node, each compared with its record
/// (`conformance/probes/core-32.1/results/results.json`, `transport`) on status, headers and
/// body, with the node answering what Core's node answered. The requests are the probe's
/// (`probe.py`, `p_transport`). `interface_rpc.py` asserts several of them
/// (`core:test/functional/interface_rpc.py:182`, `:185`, `:197`, `:200`, `:215-217`).
#[test]
fn the_recorded_answers_of_core_with_a_node() {
    let node = Node::regtest();
    let (edge, addr) = node.start_edge(Binary::Product);
    let mut client = Http::connect(addr);
    let auth = cookie_auth();
    let count = |id, jsonrpc| probe_req("getblockcount", "[]", id, jsonrpc);
    let cases: [(&str, String); 13] = [
        ("v1_ok_raw", count(Some(1), None)),
        ("v2_ok_raw", count(Some(1), Some("2.0"))),
        (
            "v1_range_error",
            probe_req("getblockhash", "[999999]", Some(1), None),
        ),
        (
            "v2_range_error",
            probe_req("getblockhash", "[999999]", Some(1), Some("2.0")),
        ),
        (
            "batch_v1_mixed",
            format!(
                "[{},{}]",
                count(Some(1), None),
                probe_req("nosuchmethod", "[]", Some(2), None)
            ),
        ),
        (
            "batch_v2_mixed",
            format!(
                "[{},{}]",
                count(Some(1), Some("2.0")),
                probe_req("nosuchmethod", "[]", Some(2), Some("2.0"))
            ),
        ),
        ("v2_notification", count(None, Some("2.0"))),
        ("v1_no_id", count(None, None)),
        (
            "named_ok",
            probe_req("getblockhash", "{\"height\": 0}", Some(1), None),
        ),
        (
            "named_args_mix",
            probe_req("getblockhash", "{\"args\": [0]}", Some(1), None),
        ),
        (
            "params_null",
            r#"{"method":"getblockcount","params":null,"id":1}"#.to_owned(),
        ),
        (
            "params_missing",
            r#"{"method":"getblockcount","id":1}"#.to_owned(),
        ),
        (
            "string_id_echo",
            r#"{"method":"getblockcount","params":[],"id":"abc"}"#.to_owned(),
        ),
    ];
    for (name, body) in cases {
        let reply = client.request(post("/", Some(&auth), body));
        assert_recorded("transport", name, &reply);
    }
    // TR-054, TR-112 and the records `node_rpc_on_wallet_path` and
    // `node_rpc_on_unknown_wallet_path` (status 200, no error, a number): a method of the node
    // answers on a wallet path as on `/`, and the node is asked at `/`.
    node.fake.take_requests();
    for path in ["/wallet/w_hot", "/wallet/nope", "/wallet/"] {
        let reply = client.request(post(path, Some(&auth), count(Some(1), None)));
        assert_reply(&reply, 200, b"{\"result\":106,\"error\":null,\"id\":1}\n");
    }
    let requests = node.fake.requests();
    assert_eq!(requests.len(), 3);
    assert!(requests.iter().all(|r| r.target == b"/"), "{requests:?}");
    edge.shutdown();
}

/// TR-082 to TR-084 and TR-028: what the node is sent and what the client gets. One request per
/// call, `POST /` with exactly `{"jsonrpc":"2.0","id":<n>,"method":...,"params":[...]}`; every
/// parameter the client's own bytes, named ones in their position; no credential on a unix
/// socket and never the client's. The node's `result` and `error` bytes come back unchanged
/// inside the edge's envelope, under the client's id and version; the HTTP status of a version 1
/// error follows the node's code.
#[test]
fn a_call_is_forwarded_byte_for_byte() {
    let node = Node::regtest();
    // Odd spacing, unsorted keys, numbers no float holds, escapes in every spelling.
    let odd = "{ \"z\" : [ 1.50 , -0 , 1E+2 , 123456789012345678901234567890 , 0.00000001 ] ,\
               \t\"a\":\"\\u00e9\\/\\ud83d\\udd11 \\\" \\\\\" , \"n\" : null }";
    node.fake.on("getmempoolinfo", Answer::result(odd));
    node.fake.on_unknown(|call| match call.method {
        "echo" | "echojson" => Answer::result(call.params),
        "getbestblockhash" => Answer::result(format!("\"{GENESIS}\"")),
        "getrawtransaction" => Answer::Error(
            b"{ \"message\" : \"No such mempool or blockchain transaction\" , \"code\" : -5 }"
                .to_vec(),
        ),
        "decodescript" => Answer::error(-32601, "Method not found"),
        "getblockheader" => Answer::error(-32600, "odd"),
        _ => Answer::error(-32601, "Method not found"),
    });
    let (edge, addr) = node.start_edge(Binary::Product);
    let mut client = Http::connect(addr);
    let auth = cookie_auth();
    let mut ask = |body: &str| client.request(post("/", Some(&auth), body));

    // The result bytes, in both envelopes.
    let reply = ask(&v1("getmempoolinfo", "[]"));
    assert_reply(
        &reply,
        200,
        format!("{{\"result\":{odd},\"error\":null,\"id\":1}}\n").as_bytes(),
    );
    assert_eq!(header(&reply, "Content-Type"), Some("application/json"));
    let reply = ask(r#"{"jsonrpc":"2.0","id":"x","method":"getmempoolinfo"}"#);
    assert_reply(
        &reply,
        200,
        format!("{{\"jsonrpc\":\"2.0\",\"result\":{odd},\"id\":\"x\"}}\n").as_bytes(),
    );
    // `core:test/functional/rpc_users.py:24-33`, `:75`: the call of Core's auth test.
    let reply = ask("{\"method\": \"getbestblockhash\"}");
    assert_reply(
        &reply,
        200,
        format!("{{\"result\":\"{GENESIS}\",\"error\":null}}\n").as_bytes(),
    );

    // The request: its framing, its parameters, its headers.
    node.fake.take_requests();
    ask(&v1(
        "echo",
        "[ 1.50 ,\t\"\\u0041\\/\" , {\"k\" : [ 1e3 , -0 ] } ,\n 100000000000000000000000000001 , null ]",
    ));
    ask(&v1(
        "getblock",
        "{ \"verbosity\" : 2.0 , \"blockhash\" : \"00\\u0061b\" }",
    ));
    ask(&v1("getrawmempool", "[null, null]"));
    assert_eq!(
        node_params(&node.fake, "echo"),
        ["[1.50,\"\\u0041\\/\",{\"k\" : [ 1e3 , -0 ] },100000000000000000000000000001,null]"]
    );
    assert_eq!(
        node_params(&node.fake, "getblock"),
        ["[\"00\\u0061b\",2.0]"]
    );
    assert_eq!(node_params(&node.fake, "getrawmempool"), ["[]"]);
    let requests = node.fake.requests();
    assert_eq!(requests.len(), 3, "one request per call");
    for request in &requests {
        assert_eq!(request.http_method, RequestMethod::Post);
        assert_eq!(request.target, b"/");
        assert_eq!(request.headers.find_first(b"Authorization"), None);
        assert_eq!(
            request.headers.find_first_str(b"Content-Type"),
            Some("application/json")
        );
        let body = String::from_utf8(request.body.clone()).unwrap();
        let (head, rest) = body.split_once(",\"method\":").unwrap();
        let id = head.strip_prefix("{\"jsonrpc\":\"2.0\",\"id\":").unwrap();
        assert!(
            !id.is_empty() && id.bytes().all(|c| c.is_ascii_digit()),
            "{body}"
        );
        let method = request.method.as_deref().unwrap();
        let params = String::from_utf8(request.params.clone().unwrap()).unwrap();
        assert_eq!(
            rest,
            format!("\"{method}\",\"params\":{params}}}"),
            "{body}"
        );
        assert!(!body.contains("__cookie__"));
    }

    // The node's error object, unchanged, and the status of its code (TR-034).
    let reply = ask(&v1("getrawtransaction", "[\"00\"]"));
    assert_reply(
        &reply,
        500,
        b"{\"result\":null,\"error\":{ \"message\" : \"No such mempool or blockchain transaction\" , \"code\" : -5 },\"id\":1}\n",
    );
    assert_eq!(ask(&v1("decodescript", "[\"00\"]")).status, 404);
    assert_eq!(ask(&v1("getblockheader", "[\"00\"]")).status, 400);
    let reply = ask(r#"{"jsonrpc":"2.0","id":1,"method":"getrawtransaction","params":["00"]}"#);
    assert_reply(
        &reply,
        200,
        b"{\"jsonrpc\":\"2.0\",\"error\":{ \"message\" : \"No such mempool or blockchain transaction\" , \"code\" : -5 },\"id\":1}\n",
    );
    edge.shutdown();
}

/// Core's tests through the edge and a node that echoes:
/// `core:test/functional/rpc_named_arguments.py:25-35` (what `echojson` gives back),
/// `rpc_uptime.py:23-31` (`uptime` and `setmocktime` are the node's), and
/// `interface_rpc.py:209-226` (a notification runs at the node and is answered 204).
#[test]
fn cores_calls_reach_the_node_as_core_would_run_them() {
    let node = Node::regtest();
    node.fake.on_unknown(|call| match call.method {
        "echojson" => Answer::result(call.params),
        "uptime" => Answer::result("7"),
        "setmocktime" => Answer::result("null"),
        "generatetoaddress" if call.params.windows(15).any(|w| w == b"invalid_address") => {
            Answer::error(-5, "Error: Invalid address")
        }
        "generatetoaddress" => Answer::result("[\"00\"]"),
        _ => Answer::error(-32601, "Method not found"),
    });
    let (edge, addr) = node.start_edge(Binary::Product);
    let mut client = Http::connect(addr);
    let auth = cookie_auth();
    let mut result_of = |method: &str, params: &str| {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
        let reply = client.request(post("/", Some(&auth), body));
        assert_eq!(reply.status, 200, "{method} {params}");
        let reply = String::from_utf8(reply.body).unwrap();
        reply
            .strip_prefix("{\"jsonrpc\":\"2.0\",\"result\":")
            .and_then(|rest| rest.strip_suffix(",\"id\":1}\n"))
            .unwrap_or_else(|| panic!("{reply}"))
            .to_owned()
    };
    let nulls = |n: usize| vec!["null"; n].join(",");
    // `rpc_named_arguments.py:28-33`
    assert_eq!(result_of("echojson", "[]"), "[]");
    assert_eq!(
        result_of("echojson", r#"{"arg0":0,"arg9":9}"#),
        format!("[0,{},9]", nulls(8))
    );
    assert_eq!(result_of("echojson", r#"{"arg1":1}"#), "[null,1]");
    assert_eq!(
        result_of("echojson", r#"{"arg9":null}"#),
        format!("[{}]", nulls(10))
    );
    assert_eq!(
        result_of("echojson", r#"{"arg0":0,"arg3":3,"arg9":9}"#),
        format!("[0,{},3,{},9]", nulls(2), nulls(5))
    );
    assert_eq!(
        result_of("echojson", r#"{"args":[0,1],"arg3":3,"arg5":5}"#),
        "[0,1,null,3,null,5]"
    );
    // `rpc_named_arguments.py:25`
    assert_eq!(
        result_of("getblockhash", r#"{"height":0}"#),
        format!("\"{GENESIS}\"")
    );
    // `rpc_uptime.py:25`, `:29-31`
    assert_eq!(result_of("uptime", "[]"), "7");
    assert_eq!(result_of("setmocktime", "[1700000000]"), "null");
    assert_eq!(node_params(&node.fake, "setmocktime"), ["[1700000000]"]);

    // `interface_rpc.py:220-226`
    node.fake.take_requests();
    let notify = |params: &str| {
        format!(r#"{{"jsonrpc": "2.0", "method": "generatetoaddress", "params": {params}}}"#)
    };
    let reply = rpc(
        addr,
        notify(r#"[1, "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202"]"#),
    );
    assert_reply(&reply, 204, b"");
    assert_eq!(
        node_params(&node.fake, "generatetoaddress"),
        [r#"[1,"bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202"]"#]
    );
    let reply = rpc(addr, notify(r#"[1, "invalid_address"]"#));
    assert_reply(&reply, 204, b"");
    edge.shutdown();
}

/// TR-085: the items of a batch run in order, one at a time, each forwarded item as a request
/// of its own; a thousand items are a batch like any other. And TR-084 for size: a result of
/// 20 MiB comes back whole.
#[test]
fn batches_across_owners_and_large_replies() {
    let node = Node::regtest();
    let big = format!("\"{}\"", "b".repeat(20 * 1024 * 1024));
    let big_result = big.clone();
    node.fake.on_unknown(move |call| match call.method {
        "echo" => Answer::result(call.params),
        "getrawmempool" => Answer::result(big_result.clone()),
        _ => Answer::error(-32601, "Method not found"),
    });
    let (edge, addr) = node.start_edge(Binary::Product);
    node.fake.take_requests();

    let batch = r#"[{"jsonrpc":"2.0","id":"a","method":"echo","params":["first"]},
        {"jsonrpc":"2.0","id":"b","method":"getzmqnotifications"},
        {"jsonrpc":"2.0","id":"c","method":"getbalance"},
        {"id":"d","method":"getblockhash","params":[5]},
        {"jsonrpc":"2.0","method":"echo","params":["a notification"]},
        {"jsonrpc":"2.0","id":"e","method":"echo","params":["last"]}]"#;
    assert_reply(
        &rpc(addr, batch),
        200,
        b"[{\"jsonrpc\":\"2.0\",\"result\":[\"first\"],\"id\":\"a\"},\
          {\"jsonrpc\":\"2.0\",\"result\":[],\"id\":\"b\"},\
          {\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32601,\"message\":\"Method not found\"},\"id\":\"c\"},\
          {\"result\":null,\"error\":{\"code\":-8,\"message\":\"Block height out of range\"},\"id\":\"d\"},\
          {\"jsonrpc\":\"2.0\",\"result\":[\"last\"],\"id\":\"e\"}]\n",
    );
    let methods: Vec<String> = node
        .fake
        .take_requests()
        .into_iter()
        .map(|r| {
            format!(
                "{} {}",
                r.method.unwrap(),
                String::from_utf8(r.params.unwrap()).unwrap()
            )
        })
        .collect();
    assert_eq!(
        methods,
        [
            "echo [\"first\"]",
            "getblockhash [5]",
            "echo [\"a notification\"]",
            "echo [\"last\"]"
        ]
    );

    let items: Vec<String> = (0..1000)
        .map(|i| format!(r#"{{"jsonrpc":"2.0","id":{i},"method":"echo","params":[{i}]}}"#))
        .collect();
    let reply = rpc(addr, format!("[{}]", items.join(",")));
    let expected: Vec<String> = (0..1000)
        .map(|i| format!(r#"{{"jsonrpc":"2.0","result":[{i}],"id":{i}}}"#))
        .collect();
    assert_eq!(reply.status, 200);
    assert_eq!(
        String::from_utf8(reply.body).unwrap(),
        format!("[{}]\n", expected.join(","))
    );
    assert_eq!(
        node_params(&node.fake, "echo"),
        (0..1000).map(|i| format!("[{i}]")).collect::<Vec<_>>()
    );

    let reply = rpc(addr, v1("getrawmempool", "[]"));
    assert_eq!(reply.status, 200);
    // `{"result":` and `,"error":null,"id":1}` and the newline around it.
    assert_eq!(
        reply.body.len(),
        big.len() + 10 + 21 + 1,
        "the 20 MiB result"
    );
    assert!(reply.body.starts_with(b"{\"result\":\"bbbb"));
    assert!(reply.body.ends_with(b"bbbb\",\"error\":null,\"id\":1}\n"));
    edge.shutdown();
}

/// TR-071, TR-104 and `spec/07-launcher.md` LA-067: while the node is not there, a call for it is
/// `-28` and everything else is answered; once the node answers for the launcher's chain the
/// launcher is told, once, and calls go through. A node that goes away is `-28` again, and is
/// reported again when it is back.
#[test]
fn the_node_is_reported_when_it_serves() {
    let dir = TempDir::short().unwrap();
    let socket = dir.join("rpc.sock");
    let (mut edge, addr) = Edge::start_one(Binary::TestHandlers, node_config(&socket));
    let waiting = error_v1(-28, "Waiting for the node");
    assert_reply(&rpc(addr, v1("getblockcount", "[]")), 500, &waiting);
    assert_eq!(rpc(addr, v1("getzmqnotifications", "[]")).status, 200);
    assert_eq!(rpc(addr, v1("nosuchmethod", "[]")).status, 404);

    let fake = FakeNode::unix(&socket).unwrap();
    script_regtest(&fake);
    edge.wait_node_serving();
    assert_reply(
        &rpc(addr, v1("getblockcount", "[]")),
        200,
        b"{\"result\":106,\"error\":null,\"id\":1}\n",
    );
    // The probe asked for the chain, on the link, and stopped asking.
    let probes = node_bodies(&fake, "getblockchaininfo").len();
    assert!(probes >= 1);
    thread::sleep(Duration::from_millis(500));
    assert_eq!(node_bodies(&fake, "getblockchaininfo").len(), probes);

    // The node goes away: its listener closes and the pooled connection dies with its reply.
    fake.inject(Fault::CloseAfterReply, 1);
    assert_eq!(rpc(addr, v1("getblockcount", "[]")).status, 200);
    fake.close_listener();
    assert_reply(&rpc(addr, v1("getblockcount", "[]")), 500, &waiting);
    assert_reply(&rpc(addr, v1("getblockcount", "[]")), 500, &waiting);
    // And comes back.
    fake.reopen_listener().unwrap();
    edge.wait_node_serving();
    assert_eq!(rpc(addr, v1("getblockcount", "[]")).status, 200);

    edge.send(&Message::Shutdown);
    assert!(edge.wait_exit().success(), "{}", edge.log_text());
    // `node_serving` came once for each time the node started to answer, and nothing else.
    assert!(
        matches!(edge.recv(), Err(RecvError::Closed)),
        "{}",
        edge.log_text()
    );
    edge.checked_log();
}

/// The methods the fake received since the last look, without the probe's.
fn asked(fake: &FakeNode) -> Vec<String> {
    fake.take_requests()
        .into_iter()
        .filter_map(|request| Some((request.method?, request.params.unwrap_or_default())))
        .filter(|(method, _)| method != "getblockchaininfo")
        .map(|(method, params)| format!("{method} {}", String::from_utf8(params).unwrap()))
        .collect()
}

/// `spec/07-launcher.md` LA-057: what the options of the start leave to the edge. The node has its time before it is
/// reported, and before a client's call reaches it; the peers follow in their order, and one that the node does not
/// take is a warning. None of it is said again when the node answers again after a pause.
#[test]
fn the_node_is_given_its_time_and_its_peers_once() {
    let node = Node::regtest();
    node.fake.on("setmocktime", Answer::result("null"));
    node.fake.on_call("addnode", |call| {
        if call.params == br#"["no.such.name:18444","add"]"# {
            // An escape character, which a terminal would act on.
            Answer::error(-8, "no address for \u{1b}[31mno.such.name")
        } else {
            Answer::result("null")
        }
    });
    let mut config = node.config();
    config.mock_time = Some(1_700_000_000);
    config.add_nodes = [
        "192.0.2.1:18444",
        "no.such.name:18444",
        "[2001:db8::1]:8333",
    ]
    .map(str::to_owned)
    .into();
    let (mut edge, addr) = Edge::start_one(Binary::TestHandlers, config);
    edge.wait_node_serving();
    wait_until("three calls of addnode", || {
        node_params(&node.fake, "addnode").len() == 3
    });
    assert_eq!(
        asked(&node.fake),
        [
            "setmocktime [1700000000]",
            r#"addnode ["192.0.2.1:18444","add"]"#,
            r#"addnode ["no.such.name:18444","add"]"#,
            r#"addnode ["[2001:db8::1]:8333","add"]"#,
        ]
    );
    edge.wait_log(
        "all warning rbw-edge: the node did not take -addnode=no.such.name:18444: no address for 31mno.such.name",
    );
    assert_eq!(edge.count_log("did not take"), 1);

    // The node goes away and comes back: the time may be another by now, and a client may have taken a peer away.
    node.fake.inject(Fault::CloseAfterReply, 1);
    assert_eq!(rpc(addr, v1("getblockcount", "[]")).status, 200);
    node.fake.close_listener();
    assert_eq!(rpc(addr, v1("getblockcount", "[]")).status, 500);
    node.fake.reopen_listener().unwrap();
    edge.wait_node_serving();
    thread::sleep(Duration::from_millis(500));
    assert_eq!(asked(&node.fake), ["getblockcount []"]);
    edge.shutdown();
}

/// LA-057: while the node gives no answer to the call that sets its time it is asked again, and until it has the time
/// it is not reported and no client's call reaches it.
#[test]
fn the_nodes_time_is_asked_for_until_it_answers() {
    let node = Node::regtest();
    let answers = Arc::new(AtomicBool::new(false));
    let answer = Arc::clone(&answers);
    node.fake.on_call("setmocktime", move |_| {
        if answer.load(Ordering::SeqCst) {
            Answer::result("null")
        } else {
            Answer::Fault(Fault::CloseBeforeReply)
        }
    });
    let mut config = node.config();
    config.mock_time = Some(1_700_000_000);
    let (mut edge, addr) = Edge::start_one(Binary::TestHandlers, config);
    // A call that only reads is sent again once, so this is more than one look of the probe's.
    wait_until("the calls without an answer", || {
        node_params(&node.fake, "setmocktime").len() >= 6
    });
    assert_reply(
        &rpc(addr, v1("getblockcount", "[]")),
        500,
        &error_v1(-28, "Waiting for the node"),
    );
    answers.store(true, Ordering::SeqCst);
    edge.wait_node_serving();
    assert_eq!(rpc(addr, v1("getblockcount", "[]")).status, 200);
    let mut asked = asked(&node.fake);
    assert_eq!(asked.pop().as_deref(), Some("getblockcount []"));
    assert!(
        asked.iter().all(|call| call == "setmocktime [1700000000]"),
        "{asked:?}"
    );
    edge.shutdown();
}

/// LA-057: a node that does not take the time ends the start. The launcher hears why, in place of `node_serving`, and
/// the node is asked for nothing after that.
#[test]
fn a_time_that_the_node_does_not_take_ends_the_start() {
    let node = Node::regtest();
    let long = "x".repeat(2000);
    node.fake.on(
        "setmocktime",
        Answer::error(-8, &format!("Mocktime must be\u{7} in the range {long}")),
    );
    let mut config = node.config();
    config.mock_time = Some(1);
    config.add_nodes = vec!["192.0.2.1:18444".to_owned()];
    let (mut edge, addr) = Edge::start_one(Binary::TestHandlers, config);
    let Ok(Message::InitError { text }) = edge.recv() else {
        panic!("no init_error\n{}", edge.log_text());
    };
    let start =
        "rbitcoin-node does not take the time of -mocktime=1: Mocktime must be in the range xxx";
    assert!(text.starts_with(start), "{text}");
    assert!(text.len() < 1200, "{}", text.len());
    thread::sleep(Duration::from_millis(500));
    assert_eq!(asked(&node.fake), ["setmocktime [1]"]);
    assert_reply(
        &rpc(addr, v1("getblockcount", "[]")),
        500,
        &error_v1(-28, "Waiting for the node"),
    );
    edge.send(&Message::Shutdown);
    assert!(edge.wait_exit().success(), "{}", edge.log_text());
    assert!(
        matches!(edge.recv(), Err(RecvError::Closed)),
        "{}",
        edge.log_text()
    );
}

/// LA-067: a node that answers for another chain is never reported as serving, and nothing is
/// forwarded to it.
#[test]
fn a_node_of_another_chain_is_not_served() {
    let node = Node::regtest();
    node.fake.on(
        "getblockchaininfo",
        Answer::result("{\"chain\":\"main\",\"blocks\":1}"),
    );
    let (mut edge, addr) = Edge::start_one(Binary::TestHandlers, node.config());
    edge.wait_log("all warning rbw-edge: the node on the link answers for chain main, not regtest: not serving");
    wait_until("three probes", || {
        node_bodies(&node.fake, "getblockchaininfo").len() >= 3
    });
    assert_reply(
        &rpc(addr, v1("getblockcount", "[]")),
        500,
        &error_v1(-28, "Waiting for the node"),
    );
    assert!(node_bodies(&node.fake, "getblockcount").is_empty());
    assert_eq!(edge.count_log("answers for chain"), 1);

    // The same node for the chain it is on: reported.
    let mut config = node.config();
    config.chain = Chain::Main;
    let (mut main_edge, _) = Edge::start_one(Binary::TestHandlers, config);
    main_edge.wait_node_serving();
    main_edge.shutdown();

    edge.send(&Message::Shutdown);
    assert!(edge.wait_exit().success());
    assert!(
        matches!(edge.recv(), Err(RecvError::Closed)),
        "{}",
        edge.log_text()
    );
}

/// TR-102: the node's 503 is waited out with pauses of 50 ms, doubling; past the deadline a
/// request of which nothing ran is answered as Core answers its own overload, and in a batch of
/// which something ran the refused item and every later one are `-32603`. The node's 503 itself
/// never reaches a client.
#[test]
fn the_nodes_503_is_waited_out() {
    let node = Node::regtest();
    let (edge, addr) = node.start_edge(Binary::TestHandlers);
    node.fake.take_requests();

    // Three refusals: 50 + 100 + 200 ms of pauses, then the answer.
    node.fake.inject(Fault::WorkQueueFull, 3);
    let started = Instant::now();
    let reply = rpc(addr, v1("getblockcount", "[]"));
    assert_reply(&reply, 200, b"{\"result\":106,\"error\":null,\"id\":1}\n");
    assert!(
        started.elapsed() >= Duration::from_millis(350),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(node_bodies(&node.fake, "getblockcount").len(), 4);

    // Refused for good.
    node.fake.inject(Fault::WorkQueueFull, 1_000_000);
    let started = Instant::now();
    let reply = rpc(addr, v1("getblockcount", "[]"));
    let waited = started.elapsed();
    assert_reply(&reply, 503, b"Work queue depth exceeded");
    assert_eq!(header(&reply, "Cache-Control"), Some("no-store"));
    assert_eq!(
        header(&reply, "Content-Type"),
        Some("text/html; charset=ISO-8859-1")
    );
    assert!(waited >= Duration::from_secs(1), "{waited:?}");
    assert!(
        waited < test_link::ADMIT_DEADLINE + Duration::from_secs(60),
        "{waited:?}"
    );

    let batch = r#"[{"id":1,"method":"getzmqnotifications"},
        {"id":2,"method":"getblockcount"},
        {"id":3,"method":"getblockhash","params":[0]}]"#;
    let overload =
        "{\"result\":null,\"error\":{\"code\":-32603,\"message\":\"Work queue depth exceeded\"}";
    assert_reply(
        &rpc(addr, batch),
        200,
        format!("[{{\"result\":[],\"error\":null,\"id\":1}},{overload},\"id\":2}},{overload},\"id\":3}}]\n")
            .as_bytes(),
    );
    assert!(
        node_bodies(&node.fake, "getblockhash").is_empty(),
        "an item ran after the refusal"
    );

    // The node takes calls again, and so does the edge.
    node.fake.clear_faults();
    assert_eq!(rpc(addr, v1("getblockcount", "[]")).status, 200);
    edge.shutdown();
}

/// TR-103 and TR-106: each way a node can fail to answer a call that was sent, and that the edge
/// serves the next call after each. A call that only reads is sent again once; any other is
/// answered `-1`, since it may have run, and reaches the node once. A pooled connection that was
/// closed while idle is not a lost call, so only reads go on one.
#[test]
fn a_reply_that_does_not_come_is_answered() {
    let node = Node::regtest();
    node.fake.on("sendrawtransaction", Answer::result("\"00\""));
    node.fake.on(
        "getchaintips",
        Answer::Body(b"{\"jsonrpc\":\"2.0\",\"result\":[],\"id\":0}\n".to_vec()),
    );
    let (edge, addr) = node.start_edge(Binary::TestHandlers);
    let lost = error_v1(-1, "Node RPC connection lost; the call may have run");
    let send = v1("sendrawtransaction", "[\"00\"]");
    let read = v1("getblockcount", "[]");
    let sent = b"{\"result\":\"00\",\"error\":null,\"id\":1}\n";
    let count = b"{\"result\":106,\"error\":null,\"id\":1}\n";
    // After each case: the edge still serves, and a connection is in the pool again.
    let recover = || {
        node.fake.clear_faults();
        assert_reply(&rpc(addr, &read), 200, count);
        node.fake.take_requests();
    };
    recover();

    // Closed before a reply, with a connection in the pool: the node has the call, and may have run
    // it, so it is not sent again.
    let connections = node.fake.connections();
    node.fake.inject(Fault::CloseBeforeReply, 1);
    assert_reply(&rpc(addr, &send), 500, &lost);
    assert_eq!(node_bodies(&node.fake, "sendrawtransaction").len(), 1);
    assert_eq!(node.fake.connections(), connections + 1);
    recover();
    // A call that only reads: the first try is on the pooled connection, which counts as closed while
    // it was idle; the second is on a new one, and it is sent once more after that.
    node.fake.inject(Fault::CloseBeforeReply, 2);
    assert_reply(&rpc(addr, &read), 200, count);
    assert_eq!(node_bodies(&node.fake, "getblockcount").len(), 3);
    recover();
    node.fake.inject(Fault::CloseBeforeReply, 3);
    assert_reply(&rpc(addr, &read), 500, &lost);
    recover();

    // Closed in the middle of a reply: the call ran.
    node.fake.inject(Fault::CloseMidReply, 1);
    assert_reply(&rpc(addr, &send), 500, &lost);
    assert_eq!(node_bodies(&node.fake, "sendrawtransaction").len(), 1);
    recover();
    node.fake.inject(Fault::CloseMidReply, 1);
    assert_reply(&rpc(addr, &read), 200, count);
    recover();

    // Closed after a whole reply: the reply counts, and the next call finds the connection dead
    // and goes on a new one.
    let connections = node.fake.connections();
    node.fake.inject(Fault::CloseAfterReply, 1);
    assert_reply(&rpc(addr, &read), 200, count);
    assert_reply(&rpc(addr, &read), 200, count);
    assert_eq!(node.fake.connections(), connections + 1);
    recover();
    // A dead connection in the pool is nothing to a call that may change something.
    node.fake.inject(Fault::CloseAfterReply, 1);
    assert_reply(&rpc(addr, &read), 200, count);
    assert_reply(&rpc(addr, &send), 200, sent);
    assert_eq!(node_bodies(&node.fake, "sendrawtransaction").len(), 1);
    recover();

    // No reply in time (TR-106's timeout; `common::test_link::REPLY_TIMEOUT`), from a node that
    // is slow and from one that says nothing at all.
    for fault in [Fault::Delay(test_link::REPLY_TIMEOUT * 2), Fault::Hang] {
        node.fake.inject(fault.clone(), 1);
        let started = Instant::now();
        assert_reply(&rpc(addr, &read), 500, &lost);
        assert!(started.elapsed() >= test_link::REPLY_TIMEOUT, "{fault:?}");
        recover();
    }
    // A reply that is slow and in time, and one that comes a byte at a time.
    node.fake
        .inject(Fault::Delay(Duration::from_millis(300)), 1);
    assert_reply(&rpc(addr, &read), 200, count);
    node.fake.inject(Fault::Drip, 1);
    assert_reply(&rpc(addr, &read), 200, count);
    recover();

    // Replies that are not the JSON-RPC reply to the call (TR-106).
    let unexpected = |what: &str| error_v1(-1, &format!("Unexpected reply from node RPC ({what})"));
    for (fault, what) in [
        (Fault::NotHttp, "not HTTP"),
        (Fault::NotJson, "HTTP 200"),
        (Fault::Status(404, b"gone\n".to_vec()), "HTTP 404"),
        (Fault::Status(405, Vec::new()), "HTTP 405"),
        (Fault::Status(413, b"too large\n".to_vec()), "HTTP 413"),
        (Fault::Status(500, b"<html>".to_vec()), "HTTP 500"),
    ] {
        node.fake.inject(fault, 1);
        assert_reply(&rpc(addr, &send), 500, &unexpected(what));
        recover();
    }
    // Another id than the request's.
    assert_reply(
        &rpc(addr, v1("getchaintips", "[]")),
        500,
        &unexpected("HTTP 200"),
    );
    recover();

    // A reply larger than the link reads (`common::test_link::REPLY_MAX`).
    node.fake.on(
        "getrawmempool",
        Answer::result(format!("\"{}\"", "x".repeat(test_link::REPLY_MAX))),
    );
    assert_reply(
        &rpc(addr, v1("getrawmempool", "[]")),
        500,
        &error_v1(-1, "Node RPC reply too large"),
    );
    recover();

    // TR-111: a version 2 call gets the same errors with HTTP 200.
    node.fake.inject(Fault::NotJson, 1);
    let reply = rpc(
        addr,
        r#"{"jsonrpc":"2.0","id":1,"method":"sendrawtransaction","params":["00"]}"#,
    );
    assert_reply(
        &reply,
        200,
        b"{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-1,\"message\":\"Unexpected reply from node RPC (HTTP 200)\"},\"id\":1}\n",
    );
    edge.shutdown();
}

/// TR-100 and TR-105 on TCP: the edge reads the token from its file itself and sends it as
/// `Authorization: Bearer`; after a 401 it reads the file again and sends the request again, once;
/// a second 401 is `-1`, logged with the file's path and never the token. The client's own
/// credentials are never on the link (TR-028).
#[test]
fn the_token_is_read_from_its_file_and_again_after_a_401() {
    let dir = TempDir::short().unwrap();
    let token_file = dir.join("rpc.token");
    std::fs::write(&token_file, "t0ken-of-the-node-1\n").unwrap();
    let fake = FakeNode::tcp("t0ken-of-the-node-1").unwrap();
    script_regtest(&fake);
    let mut config = rpc_config();
    config.node = NodeLink::Tcp {
        addr: fake.tcp_addr().unwrap(),
        token_file: token_file.clone(),
    };
    let (mut edge, addr) = Edge::start_one(Binary::TestHandlers, config);
    edge.wait_node_serving();
    let count = b"{\"result\":106,\"error\":null,\"id\":1}\n";
    let read = v1("getblockcount", "[]");

    fake.take_requests();
    assert_reply(&rpc(addr, &read), 200, count);
    let requests = fake.take_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].headers.find_first_str(b"Authorization"),
        Some("Bearer t0ken-of-the-node-1")
    );
    assert_eq!(requests[0].headers.find_all(b"Authorization").len(), 1);

    // The node restarts with a new token: the file changes, the edge finds out by the 401.
    fake.set_token("t0ken-of-the-node-2");
    std::fs::write(&token_file, "t0ken-of-the-node-2").unwrap();
    assert_reply(&rpc(addr, &read), 200, count);
    assert_reply(&rpc(addr, &read), 200, count);

    // A token the file does not have: the edge's credentials are refused.
    fake.set_token("t0ken-of-the-node-3");
    let refused = error_v1(-1, "Node RPC rejected the edge's credentials");
    assert_reply(&rpc(addr, &read), 500, &refused);
    edge.wait_log(&format!(
        "all warning rbw-edge: the node refused the token of {}",
        token_file.display()
    ));
    // A file that cannot be read is the same to a client.
    std::fs::remove_file(&token_file).unwrap();
    assert_reply(&rpc(addr, &read), 500, &refused);
    // What the edge answers itself goes on, and with the right file the node's calls do too.
    assert_eq!(rpc(addr, v1("getzmqnotifications", "[]")).status, 200);
    std::fs::write(&token_file, "\n t0ken-of-the-node-3 \n").unwrap();
    assert_reply(&rpc(addr, &read), 200, count);

    let log = edge.shutdown().join("\n");
    assert!(!log.contains("t0ken"), "a token is in the log\n{log}");
}

/// TR-103, the pool: sequential calls share one connection; an idle one is closed after
/// `common::test_link::IDLE_RETIRE`; at most `POOL_MAX` idle ones are kept. TR-101, the budget:
/// at most `INFLIGHT` calls are with the node at a time, and a long poll does not count once it
/// is sent.
#[test]
fn the_pool_and_the_budget() {
    let node = Node::regtest();
    let now = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let (in_flight, peak) = (Arc::clone(&now), Arc::clone(&most));
    node.fake.on_unknown(move |call| {
        let running = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        peak.fetch_max(running, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(700));
        in_flight.fetch_sub(1, Ordering::SeqCst);
        match call.method {
            "getdifficulty" | "waitfornewblock" => Answer::result("1"),
            _ => Answer::error(-32601, "Method not found"),
        }
    });
    let mut config = node.config();
    config.limits.rpc_threads = 8;
    config.limits.rpc_max_connections = 32;
    let (edge, addr) = node.start_edge_with(Binary::TestHandlers, config);
    let read = v1("getblockcount", "[]");

    // One connection: the probe's, taken again by every call.
    for _ in 0..5 {
        assert_eq!(rpc(addr, &read).status, 200);
    }
    assert_eq!(node.fake.connections(), 1);

    // The budget: six calls at once, two with the node at a time.
    let slow: Vec<String> = (0..6).map(|_| v1("getdifficulty", "[]")).collect();
    assert!(at_once(addr, &slow).iter().all(|reply| reply.status == 200));
    assert_eq!(most.load(Ordering::SeqCst), test_link::INFLIGHT);
    // Two connections served them, and both are idle now.
    assert_eq!(node.fake.connections(), 2);

    // Long polls are outside the budget: four at once are all with the node, on four
    // connections, of which two are kept afterwards and two closed.
    most.store(0, Ordering::SeqCst);
    let polls: Vec<String> = (0..4).map(|_| v1("waitfornewblock", "[]")).collect();
    assert!(
        at_once(addr, &polls)
            .iter()
            .all(|reply| reply.status == 200)
    );
    assert_eq!(most.load(Ordering::SeqCst), 4);
    assert_eq!(node.fake.connections(), 4);
    assert!(
        at_once(addr, &polls)
            .iter()
            .all(|reply| reply.status == 200)
    );
    assert_eq!(node.fake.connections(), 4 + 4 - test_link::POOL_MAX);

    // Idle connections are retired: the next call opens a new one.
    let before = node.fake.connections();
    thread::sleep(test_link::IDLE_RETIRE + Duration::from_millis(500));
    assert_eq!(rpc(addr, &read).status, 200);
    assert_eq!(node.fake.connections(), before + 1);
    assert_eq!(now.load(Ordering::SeqCst), 0);
    edge.shutdown();
}

/// `core:test/functional/feature_shutdown.py:11-13`, `:21-32` and TR-016: while `waitfornewblock`
/// waits at the node, `getrpcinfo` lists it beside itself (`:26`); when the edge is stopped the
/// waiting call is answered with the node's tip, as Core answers it on exit, and the edge exits.
/// `core:test/functional/interface_rpc.py:228-238` (`test_work_queue_exceeded`) on the way: with
/// one worker and a queue of one, the third request is Core's 503.
#[test]
fn a_wait_call_is_answered_when_the_edge_stops() {
    let node = Node::regtest();
    node.fake
        .on_call("waitfornewblock", |_| Answer::Fault(Fault::Hang));
    let mut config = node.config();
    config.limits.rpc_threads = 2;
    let (mut edge, addr) = node.start_edge_with(Binary::Product, config);

    let mut waiting = Http::connect(addr);
    let auth = cookie_auth();
    waiting.send(post(
        "/",
        Some(&auth),
        r#"{"jsonrpc":"2.0","id":1,"method":"waitfornewblock","params":[]}"#,
    ));
    // `feature_shutdown.py:26`
    wait_until("two active commands", || {
        let info = json(&rpc(addr, v1("getrpcinfo", "[]")));
        let commands = info.find_value("result").find_value("active_commands");
        let methods: Vec<&str> = commands
            .values()
            .iter()
            .map(|c| c.find_value("method").get_str().unwrap())
            .collect();
        methods == ["waitfornewblock", "getrpcinfo"]
    });
    // `feature_shutdown.py:31`: stop, answered after its wait; the launcher then stops the edge.
    let reply = rpc(
        addr,
        r#"{"jsonrpc":"2.0","id":2,"method":"stop","params":[200]}"#,
    );
    assert_reply(
        &reply,
        200,
        b"{\"jsonrpc\":\"2.0\",\"result\":\"Test Core stopping\",\"id\":2}\n",
    );
    match edge.recv() {
        Ok(Message::StopRequested) => {}
        other => panic!("no stop_requested: {other:?}\n{}", edge.log_text()),
    }
    edge.send(&Message::Shutdown);
    // `feature_shutdown.py:12-13`: the waiting call returns the current block.
    let reply = waiting.reply();
    assert_reply(
        &reply,
        200,
        format!("{{\"jsonrpc\":\"2.0\",\"result\":{{\"hash\":\"{GENESIS}\",\"height\":106}},\"id\":1}}\n")
            .as_bytes(),
    );
    assert!(edge.wait_exit().success(), "{}", edge.log_text());
    edge.checked_log();

    // `interface_rpc.py:228-238`: `-rpcworkqueue=1 -rpcthreads=1` and three calls of
    // `waitfornewblock`.
    let node = Node::regtest();
    node.fake.on_call("waitfornewblock", |_| {
        thread::sleep(Duration::from_millis(2500));
        Answer::result(format!("{{\"hash\":\"{GENESIS}\",\"height\":106}}"))
    });
    let mut config = node.config();
    config.limits.rpc_threads = 1;
    config.limits.rpc_work_queue = 1;
    let (edge, addr) = node.start_edge_with(Binary::Product, config);
    let wait = post("/", Some(&auth), v1("waitfornewblock", "[500]"));
    let mut running = Http::connect(addr);
    running.send(&wait);
    wait_until("the first call at the node", || {
        !node_bodies(&node.fake, "waitfornewblock").is_empty()
    });
    let mut queued = Http::connect(addr);
    queued.send(&wait);
    edge.wait_log_count("Received a POST request for / from", 2);
    // `interface_rpc.py:86`
    let reply = Http::connect(addr).request(&wait);
    assert_reply(&reply, 503, b"Work queue depth exceeded");
    assert_eq!(running.reply().status, 200);
    assert_eq!(queued.reply().status, 200);
    edge.shutdown();
}
