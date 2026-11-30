//! JSON-RPC over real TCP against the real `rbw-edge` binary, with the test as its launcher: the
//! authentication, the envelope and the methods the edge answers itself (step S12 of
//! `docs/m0-plan.md`). No node is there: what would go to one answers `-28`, and `tests/node.rs`
//! has the calls that need one. Checks that mirror an assertion of Core v32.1's functional tests
//! name the file and line; `assert_recorded` compares with what the 32.1 release binary answered.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::{Duration, Instant};

use common::{
    Binary, COOKIE, Edge, End, Http, RT, assert_recorded, assert_reply, auth_entry, basic,
    cookie_auth, header, json, post, probe_req, request, rpc_config,
};
use rbw_http::BodyFraming;
use rbw_ipc::{Message, RecvError, WhitelistEntry};

const WWW_AUTHENTICATE: &str = "Basic realm=\"jsonrpc\"";

/// Posts `body` to `/` with the cookie on a connection of its own.
fn call(addr: std::net::SocketAddr, body: &str) -> rbw_http::ReceivedReply {
    Http::connect(addr).request(post("/", Some(&cookie_auth()), body))
}

/// `check_auth_required`, `check_wrong_credentials` and `check_malformed_auth_headers`
/// (`core:test/functional/interface_http.py:476-509`), `spec/01-transport.md` TR-020 and TR-021, and
/// the exchanges `transport.noauth` and `transport.badauth` of the 32.1 binary: 401 with
/// `WWW-Authenticate` and no body; at once without a header, after 250 ms and a log line that names
/// the peer for credentials that do not authorize (`core:src/httprpc.cpp:203-226`). The connection
/// stays open after either.
#[test]
fn a_request_without_valid_credentials_is_401() {
    let (edge, addr) = Edge::start_one(Binary::Product, rpc_config());
    let body = probe_req("getblockcount", "[]", Some(1), None);

    // :476-482
    let mut client = Http::connect(addr);
    let started = Instant::now();
    let reply = client.request(post("/", None, &body));
    let without_header = started.elapsed();
    assert_recorded("transport", "noauth", &reply);
    assert_eq!(header(&reply, "WWW-Authenticate"), Some(WWW_AUTHENTICATE));

    // :485-492, and `probe.py`'s `auth="bad"`
    let started = Instant::now();
    let reply = client.request(post("/", Some(&basic("__cookie__", "wrong")), &body));
    let wrong_password = started.elapsed();
    assert_recorded("transport", "badauth", &reply);
    assert_eq!(header(&reply, "WWW-Authenticate"), Some(WWW_AUTHENTICATE));
    assert!(
        wrong_password >= Duration::from_millis(250),
        "{wrong_password:?}"
    );
    common::note(&format!(
        "401 without a header after {without_header:?}, with a wrong password after {wrong_password:?}"
    ));
    let port = client.port();
    edge.wait_log(&format!(
        "all warning ThreadRPCServer incorrect password attempt from 127.0.0.1:{port}"
    ));
    assert_eq!(edge.count_log("incorrect password attempt"), 1);

    // :495-509
    let nocolon = format!("Basic {}", rbw_coreutil::encode_base64(b"nocolon"));
    for value in [
        "Bearer sometoken123",
        "Digest username=\"user\", realm=\"test\"",
        "Basic !!!notbase64!!!",
        nocolon.as_str(),
        "Basic ",
    ] {
        let reply = client.request(post("/", Some(value), &body));
        assert_reply(&reply, 401, b"");
        assert_eq!(
            header(&reply, "WWW-Authenticate"),
            Some(WWW_AUTHENTICATE),
            "{value}"
        );
    }
    edge.wait_log_count("incorrect password attempt", 6);
    assert_eq!(edge.count_log("incorrect password attempt"), 6);

    // The header's name in any case (`core:src/httprpc.cpp:204`), and the same connection still.
    let authorized = format!(
        "POST / HTTP/1.1\r\nAUTHORIZATION: {}\r\nContent-Length: 20\r\n\r\n{{\"method\":\"nothing\"}}",
        cookie_auth()
    );
    assert_eq!(client.request(authorized).status, 404);

    // Nothing of any credential is in the log: not the passwords, not the header values.
    let log = edge.shutdown().join("\n");
    for secret in [
        COOKIE.to_owned(),
        "wrong".to_owned(),
        cookie_auth(),
        basic("__cookie__", "wrong"),
        "sometoken123".to_owned(),
        "nocolon".to_owned(),
    ] {
        assert!(!log.contains(&secret), "{secret} is in the log\n{log}");
    }
}

/// The last row of `check_disallowed_http_methods` (`core:test/functional/interface_http.py:512-526`),
/// TR-006 (`core:src/httprpc.cpp:198-202`), and `transport.get_root`, `put_root` and
/// `post_other_path` of the 32.1 binary: anything but POST on an RPC path is 405 with Core's text,
/// before the credentials are looked at; a path that is no RPC path is the server's 404.
#[test]
fn only_post_is_handled() {
    let (edge, addr) = Edge::start_one(Binary::Product, rpc_config());
    let mut client = Http::connect(addr);
    let body = probe_req("getblockcount", "[]", Some(1), None);
    let auth = cookie_auth();

    let reply = client.request(request("GET", "/", Some(&auth), ""));
    assert_recorded("transport", "get_root", &reply);
    let reply = client.request(request("PUT", "/", Some(&auth), &body));
    assert_recorded("transport", "put_root", &reply);
    let reply = client.request(post("/other", Some(&auth), &body));
    assert_recorded("transport", "post_other_path", &reply);

    // Without credentials and on a wallet path it is the same 405; no 401 comes first.
    for (method, path) in [("GET", "/"), ("GET", "/wallet/w1"), ("PUT", "/wallet/")] {
        let reply = client.request(request(method, path, None, ""));
        assert_reply(&reply, 405, b"JSONRPC server handles only POST requests");
        assert_eq!(header(&reply, "WWW-Authenticate"), None);
        assert_eq!(header(&reply, "Cache-Control"), None);
    }
    // `/wallet` without the slash, and `/` with a query, are no RPC paths (TR-007).
    for path in ["/wallet", "/?x", "//", "/Wallet/w"] {
        let reply = client.request(post(path, Some(&auth), &body));
        assert_reply(&reply, 404, b"");
        assert_eq!(header(&reply, "Cache-Control"), Some("no-store"), "{path}");
    }
    edge.shutdown();
}

/// `core:test/functional/rpc_users.py:73-84` (`test_auth`) for each kind of credential the test
/// configures (`:42-46`, `:145-153`): the cookie, an `-rpcauth` line, and an `-rpcuser` and
/// `-rpcpassword` pair that is not ASCII, here as the entry the launcher makes of it (TR-022 to
/// TR-025). Core's test calls `getbestblockhash`, which needs the node (`tests/node.rs`); the method
/// here is one the edge answers.
#[test]
fn each_credential_authorizes_its_own_pair_only() {
    let mut config = rpc_config();
    // HMAC-SHA256(key = the salt's text, message = "rpcpassword\u{1f511}"), as the launcher
    // computes it (`core:src/httprpc.cpp:290-293`).
    config.auth.push(auth_entry(
        "rpcuser\u{1f4bb}",
        "0123456789abcdef0123456789abcdef",
        "ebfc08528fbd5c4ef96dca73aa5ec8d840ee70e60284a12e32332fb137cc2bb4",
    ));
    // TR-022, `probe:rpcauth-uppercase-hex`: a hash in upper case never matches.
    config
        .auth
        .push(auth_entry("upper", RT.1, &RT.2.to_uppercase()));
    let (edge, addr) = Edge::start_one(Binary::Product, config);
    let status = |user: &str, password: &str| {
        let body = "{\"method\": \"getzmqnotifications\"}";
        Http::connect(addr)
            .request(post("/", Some(&basic(user, password)), body))
            .status
    };

    for (user, password) in [
        ("__cookie__", COOKIE),
        (RT.0, RT.3),
        ("rpcuser\u{1f4bb}", "rpcpassword\u{1f511}"),
    ] {
        // :75, :78, :81, :84
        assert_eq!(status(user, password), 200, "{user}");
        assert_eq!(status(user, &format!("{password}wrong")), 401, "{user}");
        assert_eq!(status(&format!("{user}wrong"), password), 401, "{user}");
        assert_eq!(
            status(&format!("{user}wrong"), &format!("{password}wrong")),
            401
        );
    }
    // One user's password under another user's name.
    assert_eq!(status("__cookie__", RT.3), 401);
    assert_eq!(status(RT.0, COOKIE), 401);
    assert_eq!(status("upper", RT.3), 401);
    assert_eq!(status("", ""), 401);
    let log = edge.shutdown().join("\n");
    assert!(!log.contains(RT.3) && !log.contains(RT.2), "{log}");
}

/// `core:test/functional/rpc_users.py:178-181`: with no credential configured (`-norpcauth`, and
/// no cookie) nobody is authorized.
#[test]
fn without_credentials_nobody_is_authorized() {
    let (edge, addr) = Edge::start_one(Binary::Product, common::config());
    for (user, password) in [
        ("user1", "bitcoin"),
        (RT.0, RT.3),
        ("__cookie__", COOKIE),
        ("", ""),
    ] {
        let reply = Http::connect(addr).request(post(
            "/",
            Some(&basic(user, password)),
            "{\"method\": \"help\"}",
        ));
        assert_reply(&reply, 401, b"");
    }
    edge.shutdown();
}

/// `core:test/functional/rpc_whitelist.py:75-91` over the wire, for one user of each kind, and
/// TR-027: the 403 has no body and Core's warning is logged (`core:src/httprpc.cpp:109`, `:117`).
#[test]
fn the_whitelist_answers_403() {
    let mut config = rpc_config();
    config.whitelist = vec![WhitelistEntry {
        user: b"rt".to_vec(),
        methods: vec![b"getzmqnotifications".to_vec(), b"help".to_vec()],
    }];
    config.whitelist_default = true;
    let (edge, addr) = Edge::start_one(Binary::Product, config);
    let rt = basic(RT.0, RT.3);
    let mut client = Http::connect(addr);

    // A method outside the user's set.
    let reply = client.request(post("/", Some(&rt), "{\"method\": \"getnetworkinfo\"}"));
    assert_reply(&reply, 403, b"");
    assert_eq!(header(&reply, "WWW-Authenticate"), None);
    assert_eq!(
        header(&reply, "Content-Type"),
        Some("text/html; charset=ISO-8859-1")
    );
    edge.wait_log("all warning RPC User rt not allowed to call method getnetworkinfo");
    // A method inside it.
    let reply = client.request(post(
        "/",
        Some(&rt),
        "{\"method\": \"getzmqnotifications\"}",
    ));
    assert_reply(&reply, 200, b"{\"result\":[],\"error\":null}\n");
    // A batch with one method outside it: nothing runs.
    let batch = "[{\"method\":\"help\",\"id\":1},{\"method\":\"stop\",\"id\":2}]";
    assert_reply(&client.request(post("/", Some(&rt), batch)), 403, b"");
    // The user of the cookie has no whitelist, and the default is on (`:99-103`).
    let reply = client.request(post("/", Some(&cookie_auth()), "{\"method\": \"help\"}"));
    assert_reply(&reply, 403, b"");
    edge.wait_log("all warning RPC User __cookie__ not allowed to call any methods");
    // One connection served all four: a 403 closes nothing.
    edge.shutdown();
}

/// The exchanges of the 32.1 binary that this layer decides without the node, each compared with
/// its record (`conformance/probes/core-32.1/results/results.json`, `transport`): status, headers
/// and body. The requests are the probe's (`probe.py`, `p_transport`).
#[test]
fn the_recorded_answers_of_core() {
    let (edge, addr) = Edge::start_one(Binary::Product, rpc_config());
    let mut client = Http::connect(addr);
    let auth = cookie_auth();
    let cases: [(&str, String); 11] = [
        (
            "v11_ok_raw",
            probe_req("getblockcount", "[]", Some(1), Some("1.1")),
        ),
        (
            "v1_unknown_method",
            probe_req("nosuchmethod", "[]", Some(1), None),
        ),
        (
            "v2_unknown_method",
            probe_req("nosuchmethod", "[]", Some(1), Some("2.0")),
        ),
        (
            "v1_type_error",
            probe_req("getblockhash", "[\"abc\"]", Some(1), None),
        ),
        (
            "v2_type_error",
            probe_req("getblockhash", "[\"abc\"]", Some(1), Some("2.0")),
        ),
        ("parse_error", "{".to_owned()),
        ("empty_body", String::new()),
        ("top_level_string", "\"x\"".to_owned()),
        ("batch_empty", "[]".to_owned()),
        ("batch_non_object", "[1]".to_owned()),
        (
            "named_unknown_key",
            probe_req(
                "getblockhash",
                "{\"height\": 0, \"bogus\": 1}",
                Some(1),
                None,
            ),
        ),
    ];
    for (name, body) in cases {
        let reply = client.request(post("/", Some(&auth), body));
        assert_recorded("transport", name, &reply);
    }
    edge.shutdown();
}

/// `core:test/functional/interface_rpc.py:96-105` (`test_getrpcinfo`), `:179-207`
/// (`test_http_status_codes`, the rows the edge decides alone) and `:145-177` (batches of methods
/// the edge answers): the bytes on the wire. JSON replies carry exactly `Content-Type:
/// application/json` and end with a newline (TR-008, `core:src/httprpc.cpp:243-244`).
#[test]
fn the_envelope_over_the_wire() {
    let config = rpc_config();
    let log_path = config.log_path.to_str().unwrap().to_owned();
    let (edge, addr) = Edge::start_one(Binary::Product, config);
    let mut client = Http::connect(addr);
    let auth = cookie_auth();
    let mut ask = |body: &str| client.request(post("/", Some(&auth), body));

    // :99-105
    let reply = ask(r#"{"jsonrpc":"2.0","id":1,"method":"getrpcinfo","params":[]}"#);
    assert_eq!(reply.status, 200);
    assert_eq!(header(&reply, "Content-Type"), Some("application/json"));
    assert_eq!(reply.body.last(), Some(&b'\n'));
    let info = json(&reply);
    let info = info.find_value("result");
    assert_eq!(info.find_value("active_commands").len(), 1);
    let command = info.find_value("active_commands").at(0);
    assert_eq!(
        command.find_value("method").get_str().unwrap(),
        "getrpcinfo"
    );
    assert!(command.find_value("duration").get_int::<i64>().unwrap() >= 0);
    assert_eq!(info.find_value("logpath").get_str().unwrap(), log_path);

    // :184 and :199
    let reply = ask(r#"{"version": "1.1", "id": 0, "method": "invalidmethod", "params": []}"#);
    assert_reply(
        &reply,
        404,
        b"{\"result\":null,\"error\":{\"code\":-32601,\"message\":\"Method not found\"},\"id\":0}\n",
    );
    let reply = ask(r#"{"jsonrpc": "2.0", "id": 0, "method": "invalidmethod", "params": []}"#);
    assert_reply(
        &reply,
        200,
        b"{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32601,\"message\":\"Method not found\"},\"id\":0}\n",
    );
    // :186-193
    let parse_error =
        b"{\"result\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error\"},\"id\":null}\n";
    assert_reply(&ask(""), 500, parse_error);
    assert_reply(&ask("this is bad"), 500, parse_error);
    // :202-207
    assert_reply(
        &ask(r#"{"jsonrpc": 2, "method": "getblockcount"}"#),
        400,
        b"{\"result\":null,\"error\":{\"code\":-32600,\"message\":\"jsonrpc field must be a string\"}}\n",
    );
    assert_reply(
        &ask(r#"{"jsonrpc": "3.0", "method": "getblockcount"}"#),
        400,
        b"{\"result\":null,\"error\":{\"code\":-32600,\"message\":\"JSON-RPC version not supported\"}}\n",
    );
    // A notification is answered 204 with no body and no header of a body (TR-034).
    let reply = ask(r#"{"jsonrpc": "2.0", "method": "getzmqnotifications"}"#);
    assert_reply(&reply, 204, b"");
    assert_eq!(header(&reply, "Content-Type"), None);
    assert_eq!(header(&reply, "Content-Length"), None);

    // A batch: entries in order, one for each item that is no notification, HTTP 200 whatever
    // they hold; all notifications is 204; no items is `[]`.
    let batch = r#"[{"jsonrpc":"2.0","id":1,"method":"getzmqnotifications"},
        {"jsonrpc":"2.0","method":"help"},
        {"id":2,"method":"invalidmethod"},
        {"jsonrpc":"2.0","id":3,"pizza":"sausage"},
        7]"#;
    assert_reply(
        &ask(batch),
        200,
        b"[{\"jsonrpc\":\"2.0\",\"result\":[],\"id\":1},\
          {\"result\":null,\"error\":{\"code\":-32601,\"message\":\"Method not found\"},\"id\":2},\
          {\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"Missing method\"},\"id\":3},\
          {\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"Invalid Request object\"},\"id\":3}]\n",
    );
    let notifications = r#"[{"jsonrpc":"2.0","method":"help"},{"jsonrpc":"2.0","method":"x"}]"#;
    assert_reply(&ask(notifications), 204, b"");
    assert_reply(&ask("[]"), 200, b"[]\n");

    // A call for the node, with no node: -28 (TR-071), in the status of its version.
    let reply = ask(&probe_req("getblockcount", "[]", Some(1), None));
    assert_reply(
        &reply,
        500,
        b"{\"result\":null,\"error\":{\"code\":-28,\"message\":\"Waiting for the node\"},\"id\":1}\n",
    );
    assert_eq!(
        ask(&probe_req("getblockcount", "[]", Some(1), Some("2.0"))).status,
        200
    );
    edge.shutdown();
}

/// `core:test/functional/rpc_help.py:123-150` (`test_categories`) and `:152-160` (`dump_help`), and
/// `rpc_named_arguments.py:20-23`, over the wire. The titles are those of a build without wallet
/// and external signer, with ZMQ (TR-073).
#[test]
fn help_over_the_wire() {
    let (edge, addr) = Edge::start_one(Binary::Product, rpc_config());
    let v2 = |params: &str| {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"help","params":{params}}}"#);
        let reply = call(addr, &body);
        assert_eq!(reply.status, 200, "{params}");
        json(&reply)
    };
    let error_of = |params: &str| {
        let reply = v2(params);
        let error = reply.find_value("error");
        (
            error.find_value("code").get_int::<i64>().unwrap(),
            error.find_value("message").get_str().unwrap().to_owned(),
        )
    };

    // :127 wrong argument count: -1 and the help of `help`
    let (code, message) = error_of(r#"["foo", "bar"]"#);
    assert_eq!(code, -1);
    assert!(message.starts_with("help ( \"command\" )\n"), "{message}");
    // :131 invalid argument
    let (code, message) = error_of("[0]");
    assert_eq!(code, -3);
    assert!(
        message.contains("JSON value of type number is not of expected type string"),
        "{message}"
    );
    // :134 help of unknown command
    assert_eq!(
        v2(r#"["foo"]"#).find_value("result").get_str().unwrap(),
        "help: unknown command: foo"
    );
    // :137-150 command titles
    let listing = v2("[]");
    let listing = listing.find_value("result").get_str().unwrap().to_owned();
    let titles: Vec<&str> = listing
        .lines()
        .filter(|line| line.starts_with("=="))
        .map(|line| &line[3..line.len() - 3])
        .collect();
    assert_eq!(
        titles,
        [
            "Blockchain",
            "Control",
            "Mining",
            "Network",
            "Rawtransactions",
            "Util",
            "Zmq"
        ]
    );
    // :155-160: the help of every listed command is there
    let mut client = Http::connect(addr);
    let auth = cookie_auth();
    let mut calls = 0;
    for line in listing.lines() {
        if line.is_empty() || line.starts_with("==") {
            continue;
        }
        let name = line.split(' ').next().unwrap();
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"help","params":["{name}"]}}"#);
        let reply = json(&client.request(post("/", Some(&auth), body)));
        let text = reply.find_value("result").get_str().unwrap().to_owned();
        assert!(text.starts_with(name), "{name}: {text}");
        calls += 1;
    }
    assert!(calls > 50, "{calls}");
    // :75 the conversion dump is an array of rows
    assert!(
        v2(r#"["dump_all_command_conversions"]"#)
            .find_value("result")
            .is_array()
    );

    // `rpc_named_arguments.py:20-21`, `:23`
    let reply = v2(r#"{"command":"getblockchaininfo"}"#);
    assert!(
        reply
            .find_value("result")
            .get_str()
            .unwrap()
            .starts_with("getblockchaininfo\n")
    );
    let (code, message) = error_of(r#"{"random":"getblockchaininfo"}"#);
    assert_eq!(
        (code, message.as_str()),
        (-8, "Unknown named parameter random")
    );
    edge.shutdown();
}

/// TR-007, TR-054, TR-080: a path under `/wallet/` is served by the same handler; a method that
/// reads no wallet answers there as on `/`; a wallet method answers `Method not found` on either
/// path, as in a Core built without a wallet. (The 32.1 record `transport_no_wallets` is of a
/// build with wallet support and no wallet loaded, which answers `-18` there.)
#[test]
fn a_wallet_path_is_the_same_handler() {
    let (edge, addr) = Edge::start_one(Binary::Product, rpc_config());
    let mut client = Http::connect(addr);
    let auth = cookie_auth();
    let help = probe_req("help", "[\"foo\"]", Some(1), None);
    let on_root = client.request(post("/", Some(&auth), &help));
    assert_eq!(on_root.status, 200);
    for path in [
        "/wallet/",
        "/wallet/nope",
        "/wallet/sub%2Fw_path",
        "/wallet/a?b=c",
        "/wallet/%",
    ] {
        let reply = client.request(post(path, Some(&auth), &help));
        assert_reply(&reply, 200, &on_root.body);
        for method in ["getwalletinfo", "listwallets", "getbalance"] {
            let reply = client.request(post(
                path,
                Some(&auth),
                probe_req(method, "[]", Some(1), None),
            ));
            assert_reply(
                &reply,
                404,
                b"{\"result\":null,\"error\":{\"code\":-32601,\"message\":\"Method not found\"},\"id\":1}\n",
            );
        }
        // Authentication is the same there.
        assert_eq!(client.request(post(path, None, &help)).status, 401);
    }
    let reply = client.request(post(
        "/",
        Some(&auth),
        probe_req("getwalletinfo", "[]", Some(1), None),
    ));
    assert_eq!(reply.status, 404);
    edge.shutdown();
}

/// TR-072, `spec/07-launcher.md` LA-009, `core:test/functional/rpc_users.py:137` and
/// `feature_shutdown.py:31`: `stop` is answered `<CLIENT_NAME> stopping`, as the 32.1 binary
/// answers it with its own name (`results.json` `stop_result_run1`), and only then the launcher is
/// told, once. The edge keeps serving until the launcher says `shutdown`.
#[test]
fn stop_is_answered_then_the_launcher_is_told() {
    let (mut edge, addr) = Edge::start_one(Binary::Product, rpc_config());
    let mut client = Http::connect(addr);
    let rt = basic(RT.0, RT.3);

    // `rpc_users.py:137`: `{"method": "stop"}` with the `rpcauth` user
    let reply = client.request(post("/", Some(&rt), "{\"method\": \"stop\"}"));
    assert_reply(
        &reply,
        200,
        b"{\"result\":\"Test Core stopping\",\"error\":null}\n",
    );
    match edge.recv() {
        Ok(Message::StopRequested) => {}
        other => panic!("no stop_requested: {other:?}\n{}", edge.log_text()),
    }
    // Still serving, and a second `stop`, with Core's hidden `wait`
    // (`core:src/rpc/server.cpp:166`, `:175-177`), is answered after it and not reported again.
    let started = Instant::now();
    let body = r#"{"jsonrpc":"2.0","id":"s","method":"stop","params":[300]}"#;
    let reply = client.request(post("/", Some(&rt), body));
    assert_reply(
        &reply,
        200,
        b"{\"jsonrpc\":\"2.0\",\"result\":\"Test Core stopping\",\"id\":\"s\"}\n",
    );
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert_eq!(
        call(addr, "{\"method\": \"help\", \"params\": [\"x\"]}").status,
        200
    );

    edge.send(&Message::Shutdown);
    let status = edge.wait_exit();
    assert!(status.success(), "{status:?}\n{}", edge.log_text());
    // Nothing more came on the control channel.
    assert!(
        matches!(edge.recv(), Err(RecvError::Closed)),
        "{}",
        edge.log_text()
    );
    assert_eq!(client.end(), End::Closed);
    let log = edge.checked_log();
    for line in [
        "rpc debug Starting RPC",
        "rpc debug Starting HTTP RPC server",
        "http debug Registering HTTP handler for / (exactmatch 1)",
        "http debug Registering HTTP handler for /wallet/ (exactmatch 0)",
        "rpc debug Interrupting HTTP RPC server",
        "rpc debug Interrupting RPC",
        "rpc debug Stopping HTTP RPC server",
        "rpc debug Stopping RPC",
        "rpc debug RPC stopped.",
    ] {
        assert!(log.iter().any(|l| l == line), "{line}\n{}", log.join("\n"));
    }
}

/// The line `JSONRPCRequest::parse` logs (`core:src/rpc/request.cpp:241-247`), which
/// `core:test/functional/interface_http.py:672-677` greps as `method=invalidrpc_<n> `: the method
/// and the id sanitized, the user, and with `-logips` the peer. It is a `rpc` debug line, and no
/// parameter is in it.
#[test]
fn the_request_line_of_the_log() {
    let mut config = rpc_config();
    config.log_ips = true;
    let (edge, addr) = Edge::start_one(Binary::Product, config);
    let mut client = Http::connect(addr);
    let port = client.port();
    let auth = cookie_auth();
    for i in 1..=3 {
        // :677
        let body = format!("{{\"method\": \"invalidrpc_{i}\"}}");
        assert_eq!(client.request(post("/", Some(&auth), body)).status, 404);
        edge.wait_log(&format!(
            "rpc debug ThreadRPCServer method=invalidrpc_{i} user=__cookie__ peeraddr=127.0.0.1:{port} id="
        ));
    }
    let body = r#"{"id":"a b\n<c>","method":"help<\u0000>","params":["sEcReT-pArAm"]}"#;
    client.request(post("/", Some(&basic(RT.0, RT.3)), body));
    edge.wait_log(&format!(
        "rpc debug ThreadRPCServer method=help user=rt peeraddr=127.0.0.1:{port} id=a bc"
    ));
    // A batch logs each item that has a method, as it comes to it.
    let batch = r#"[{"id":1,"method":"first"},{"id":2},{"id":[3],"method":"third"}]"#;
    client.request(post("/", Some(&auth), batch));
    edge.wait_log("ThreadRPCServer method=first user=__cookie__ peeraddr=");
    edge.wait_log(&format!(
        "rpc debug ThreadRPCServer method=third user=__cookie__ peeraddr=127.0.0.1:{port} id="
    ));
    let log = edge.shutdown().join("\n");
    assert!(!log.contains("sEcReT-pArAm"), "{log}");

    // Without `-logips` the peer is not in the line, and without the category there is no line.
    let (edge, addr) = Edge::start_one(Binary::Product, rpc_config());
    call(addr, r#"{"id":17,"method":"invalidrpc_1"}"#);
    edge.wait_log("rpc debug ThreadRPCServer method=invalidrpc_1 user=__cookie__ id=17");
    edge.shutdown();
    let mut quiet = rpc_config();
    quiet.log = Vec::new();
    let (edge, addr) = Edge::start_one(Binary::Product, quiet);
    assert_eq!(
        call(addr, r#"{"id":17,"method":"invalidrpc_1"}"#).status,
        404
    );
    let log = edge.shutdown();
    assert!(
        !log.iter().any(|line| line.contains("ThreadRPCServer")),
        "{log:?}"
    );
}

/// What stock `bitcoin-cli` depends on (`core:src/bitcoin-cli.cpp:887`, `:1089-1116`; TR-009): its
/// request says `Connection: close`, and the connection is closed once the JSON reply is written;
/// and an HTTP/1.0 request gets its JSON without a length, ended by the end of the connection.
#[test]
fn a_json_reply_follows_the_requests_connection_header() {
    let (edge, addr) = Edge::start_one(Binary::Product, rpc_config());
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"getzmqnotifications","params":[]}"#;
    let want = b"{\"jsonrpc\":\"2.0\",\"result\":[],\"id\":1}\n";
    let auth = cookie_auth();

    let mut client = Http::connect(addr);
    let reply = client.request(format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nAuthorization: {auth}\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    ));
    assert_reply(&reply, 200, want);
    assert_eq!(header(&reply, "Connection"), Some("close"));
    assert_eq!(
        header(&reply, "Content-Length"),
        Some(want.len().to_string().as_str())
    );
    assert_eq!(client.end(), End::Closed);

    let mut client = Http::connect(addr);
    let reply = client.request(format!(
        "POST / HTTP/1.0\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    ));
    assert_reply(&reply, 200, want);
    assert_eq!(reply.framing, BodyFraming::UntilClose);
    assert_eq!(header(&reply, "Content-Type"), Some("application/json"));
    edge.shutdown();
}
