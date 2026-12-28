//! The JSON-RPC server without sockets: bodies in, status and body out, with a link that records
//! what would go to the node. Tests that mirror an assertion of Core's functional tests name the
//! file and line; `results.json` is `conformance/probes/core-32.1/results/results.json`, the
//! answers of the 32.1 release binary.

use std::num::NonZeroUsize;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Mutex;

use rbw_ipc::{Chain, Limits, MessageReader, NodeLink as NodeLinkConfig, WhitelistEntry};

use rbw_worker::WALLET_METHODS;

use super::*;
use crate::pool::lock;

/// The regtest genesis block (`core:test/functional/interface_rpc.py:122`).
const GENESIS: &str = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";

/// A link that records each call and answers as a small node would: a block count, the genesis
/// hash at height 0 and Core's error above it, an error for one address, and for everything else
/// the call's own parameters.
struct FakeLink {
    calls: Arc<Mutex<Vec<(String, String)>>>,
    /// `(long_poll, read_only)` of each call.
    flags: Arc<Mutex<Vec<(bool, bool)>>>,
    /// The fault every call meets, if any.
    fault: Arc<Mutex<Option<LinkFault>>>,
}

impl NodeLink for FakeLink {
    fn call(&self, call: &NodeCall<'_>) -> Result<Outcome, LinkFault> {
        let method = call.method;
        let params = String::from_utf8_lossy(call.params).into_owned();
        lock(&self.calls).push((method.to_owned(), params.clone()));
        lock(&self.flags).push((call.long_poll, call.read_only));
        if let Some(fault) = *lock(&self.fault) {
            return Err(fault);
        }
        let node_error = |code: i32, message: &str| {
            Outcome::Error(ErrorObject {
                // The node writes sorted keys with no spaces; whatever it writes is passed on.
                json: format!("{{\"code\":{code},\"message\":\"{message}\"}}").into_bytes(),
                code,
            })
        };
        Ok(match (method, params.as_str()) {
            ("getblockcount", _) => Outcome::Result(b"0".to_vec()),
            ("getblockhash", "[0]") => Outcome::Result(format!("\"{GENESIS}\"").into_bytes()),
            ("getblockhash", _) => node_error(-8, "Block height out of range"),
            ("generatetoaddress", params) if params.contains("invalid_address") => {
                node_error(-5, "Invalid address")
            }
            _ => Outcome::Result(params.into_bytes()),
        })
    }
}

struct Fixture {
    rpc: Rpc,
    calls: Arc<Mutex<Vec<(String, String)>>>,
    flags: Arc<Mutex<Vec<(bool, bool)>>>,
    fault: Arc<Mutex<Option<LinkFault>>>,
    launcher: MessageReader,
    log: Log,
}

fn config(whitelist: &[(&str, &[&str])], whitelist_default: bool) -> EdgeConfig {
    EdgeConfig {
        chain: Chain::Regtest,
        client_name: "Test Core".into(),
        binds: Vec::new(),
        allow: Vec::new(),
        auth: Vec::new(),
        cookie: None,
        gui: None,
        whitelist: whitelist
            .iter()
            .map(|(user, methods)| WhitelistEntry {
                user: user.as_bytes().to_vec(),
                methods: methods.iter().map(|m| m.as_bytes().to_vec()).collect(),
            })
            .collect(),
        whitelist_default,
        limits: Limits {
            rpc_threads: 1,
            rpc_work_queue: 1,
            rpc_server_timeout: 0,
            rpc_max_connections: 1,
        },
        node: NodeLinkConfig::Unix {
            path: PathBuf::from("/nonexistent/rpc.sock"),
        },
        node_health: None,
        util: false,
        wallets: false,
        log: Vec::new(),
        log_path: PathBuf::from("/data/regtest/debug.log"),
        log_ips: false,
        mock_time: None,
        add_nodes: Vec::new(),
    }
}

impl Fixture {
    fn with(whitelist: &[(&str, &[&str])], whitelist_default: bool, serving: bool) -> Self {
        Self::build(whitelist, whitelist_default, serving, None, false)
    }

    /// An edge with a process that answers `rbw-util`'s methods by `handler`.
    fn with_util<F>(handler: F) -> Self
    where
        F: Fn(&Call) -> Result<Vec<u8>, RpcError> + Send + Sync + 'static,
    {
        let (edge_end, util_end) = UnixStream::pair().unwrap();
        thread::spawn(move || rbw_worker::serve(&util_end, NonZeroUsize::MIN, &handler));
        let util = Client::new(edge_end).unwrap();
        Self::build(&[], false, true, Some(util), false)
    }

    /// An edge that has the wallet's methods, and no wallet loaded.
    fn with_wallets() -> Self {
        Self::build(&[], false, true, None, true)
    }

    fn build(
        whitelist: &[(&str, &[&str])],
        whitelist_default: bool,
        serving: bool,
        util: Option<Client>,
        wallets: bool,
    ) -> Self {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let flags = Arc::new(Mutex::new(Vec::new()));
        let fault = Arc::new(Mutex::new((!serving).then_some(LinkFault::NotServing)));
        let link = FakeLink {
            calls: Arc::clone(&calls),
            flags: Arc::clone(&flags),
            fault: Arc::clone(&fault),
        };
        let (edge_end, launcher_end) = UnixStream::pair().unwrap();
        let control = Control::new(edge_end);
        let rpc = Rpc::new(
            &config(whitelist, whitelist_default),
            Box::new(link),
            util,
            wallets.then(|| Arc::new(Wallets::new(control.clone()))),
            control,
            None,
        );
        rpc.warmup_finished();
        Self {
            rpc,
            calls,
            flags,
            fault,
            launcher: MessageReader::new(launcher_end, 1 << 16),
            log: Log::new(),
        }
    }

    /// Makes every call to the node from now on meet `fault`, or none.
    fn set_fault(&self, fault: Option<LinkFault>) {
        *lock(&self.fault) = fault;
    }

    fn new() -> Self {
        Self::with(&[], false, true)
    }

    /// Status, body and whether `stop` ran, for `body` posted by `user`.
    fn post_as(&self, user: &str, body: impl AsRef<[u8]>) -> (i32, String, bool) {
        self.post_from(user, false, body)
    }

    /// The same for a user who is the graphical interface, or is not.
    fn post_from(&self, user: &str, gui: bool, body: impl AsRef<[u8]>) -> (i32, String, bool) {
        let caller = Caller {
            log: &self.log,
            user: user.as_bytes(),
            gui,
            peer: None,
            wallet: None,
        };
        let (answer, stop) = self.rpc.execute_http_rpc(body.as_ref(), &caller);
        match answer {
            HttpAnswer::Empty(status) => (status.0, String::new(), stop),
            HttpAnswer::Json(status, reply) => (status.0, String::from_utf8(reply).unwrap(), stop),
            HttpAnswer::Overloaded => (503, "Work queue depth exceeded".to_owned(), stop),
        }
    }

    fn post(&self, body: impl AsRef<[u8]>) -> (i32, String) {
        let (status, reply, _) = self.post_as("alice", body);
        (status, reply)
    }

    /// The calls the link saw since the last look.
    fn calls(&self) -> Vec<(String, String)> {
        std::mem::take(&mut *lock(&self.calls))
    }

    /// The parameters the link saw for the one call `body` makes.
    fn forwarded(&self, body: &str) -> String {
        let (status, reply) = self.post(body);
        let mut calls = self.calls();
        assert_eq!(calls.len(), 1, "{body}: {status} {reply}");
        calls.remove(0).1
    }
}

fn error_body_v1(code: i32, message: &str, id: &str) -> String {
    format!("{{\"result\":null,\"error\":{{\"code\":{code},\"message\":\"{message}\"}}{id}}}\n")
}

/// TR-080 and `spec/02-rpc-overlay.toml`: who answers each of Core's 176 methods today.
#[test]
fn the_routing_table() {
    let by_route = |want: fn(Route) -> bool| -> Vec<&'static str> {
        rbw_rpc_model::methods()
            .iter()
            .filter(|m| want(route(m)))
            .map(|m| m.name)
            .collect()
    };
    assert_eq!(
        by_route(|r| matches!(r, Route::Local(_))),
        [
            "getopenrpcinfo",
            "getrpcinfo",
            "getzmqnotifications",
            "help",
            "logging",
            "rpc.discover",
            "stop",
            "syncwithvalidationinterfacequeue",
        ]
    );
    // Every method of owner `proxy` or `proxy-observed` but `generatetodescriptor`, whose
    // parameter is a descriptor (TR-081), and no other.
    let forwarded = by_route(|r| r == Route::Forward);
    assert_eq!(forwarded.len(), 63);
    for name in [
        "getblockcount",
        "uptime",
        "echojson",
        "sendrawtransaction",
        "generatetoaddress",
    ] {
        assert!(forwarded.contains(&name), "{name}");
    }
    assert_eq!(
        by_route(|r| r == Route::Wallet).len(),
        WALLET_METHODS.len() + 2
    );
    assert_eq!(by_route(|r| r == Route::Util), UTIL_METHODS);
    assert_eq!(by_route(|r| r == Route::Convert), ["generatetodescriptor"]);
    // Not answered: the node lacks them, or what will answer them is not built.
    let nobody = by_route(|r| r == Route::NotFound);
    assert_eq!(
        nobody.len(),
        176 - 8 - 63 - UTIL_METHODS.len() - 1 - WALLET_METHODS.len() - 2
    );
    assert!(nobody.contains(&"gettxoutsetinfo"));
    // Those that Core does not have are the wallet's process's.
    for m in rbw_rpc_model::own_methods() {
        assert_eq!(route(m), Route::Wallet, "{}", m.name);
    }
    for m in rbw_rpc_model::methods()
        .iter()
        .chain(rbw_rpc_model::own_methods())
    {
        for (util, wallets) in [(false, false), (true, false), (false, true), (true, true)] {
            assert_eq!(
                served(m, util, wallets),
                matches!(route(m), Route::Local(_) | Route::Forward)
                    || (util && matches!(route(m), Route::Util | Route::Convert))
                    || (wallets && route(m) == Route::Wallet),
                "{}",
                m.name
            );
        }
        if route(m) == Route::Util {
            assert!(
                matches!(m.owner, Owner::Local | Owner::Gapfill),
                "{}",
                m.name
            );
        }
        if let Route::Local(_) = route(m) {
            assert!(
                matches!(m.owner, Owner::Local | Owner::Gapfill),
                "{}",
                m.name
            );
        }
    }
}

/// TR-050 (`core:src/wallet/rpc/util.cpp:53-60`, `core:src/common/url.cpp:13-40`).
#[test]
fn the_wallet_name_is_the_decoded_rest_of_the_target() {
    assert_eq!(wallet_name(b"/"), None);
    assert_eq!(wallet_name(b"/wallet"), None);
    for (target, name) in [
        (&b"/wallet/"[..], &b""[..]),
        (b"/wallet/w1", b"w1"),
        (b"/wallet/sub%2Fw_path", b"sub/w_path"),
        (b"/wallet/a%2fb", b"a/b"),
        (b"/wallet/a+b", b"a+b"),
        (b"/wallet/a%20b", b"a b"),
        (b"/wallet/a%", b"a%"),
        (b"/wallet/a%4", b"a%4"),
        (b"/wallet/a?x=%31", b"a?x=1"),
        (b"/wallet/a/b", b"a/b"),
    ] {
        assert_eq!(wallet_name(target).as_deref(), Some(name));
    }
}

/// TR-030, TR-031: `core:test/functional/interface_rpc.py:186-193`, and `results.json`
/// `transport.parse_error`, `empty_body`, `top_level_string`.
#[test]
fn a_body_that_is_no_request_is_a_parse_error() {
    let f = Fixture::new();
    let parse_error = error_body_v1(-32700, "Parse error", ",\"id\":null");
    for body in [
        &b""[..],
        b"{",
        b"this is bad",
        b"{\"method\":\"help\"} x",
        b"\xff",
    ] {
        assert_eq!(f.post(body), (500, parse_error.clone()));
    }
    let top_level = error_body_v1(-32700, "Top-level object parse error", ",\"id\":null");
    for body in ["\"x\"", "1", "null", "true", " -0.5e1 "] {
        assert_eq!(f.post(body), (500, top_level.clone()), "{body}");
    }
    assert!(f.calls().is_empty());
}

/// TR-034: `core:test/functional/interface_rpc.py:179-207` (`test_http_status_codes`), and
/// `results.json` `transport.v1_unknown_method`, `v2_unknown_method`, `v11_ok_raw`.
#[test]
fn the_status_of_a_singleton() {
    let f = Fixture::new();
    // :182, :184, :185: version 1.1 requests as Core's test sends them
    let v1 = |method: &str, params: &str| {
        format!(r#"{{"version": "1.1", "id": 0, "method": "{method}", "params": {params}}}"#)
    };
    assert_eq!(
        f.post(v1("getblockhash", "[0]")),
        (
            200,
            format!("{{\"result\":\"{GENESIS}\",\"error\":null,\"id\":0}}\n")
        )
    );
    assert_eq!(
        f.post(v1("invalidmethod", "[]")),
        (404, error_body_v1(-32601, "Method not found", ",\"id\":0"))
    );
    assert_eq!(
        f.post(v1("getblockhash", "[42]")),
        (
            500,
            error_body_v1(-8, "Block height out of range", ",\"id\":0")
        )
    );

    // :197, :199, :200: the same in version 2 are all HTTP 200
    let v2 = |method: &str, params: &str| {
        format!(r#"{{"jsonrpc": "2.0", "id": 0, "method": "{method}", "params": {params}}}"#)
    };
    assert_eq!(
        f.post(v2("getblockhash", "[0]")),
        (
            200,
            format!("{{\"jsonrpc\":\"2.0\",\"result\":\"{GENESIS}\",\"id\":0}}\n")
        )
    );
    assert_eq!(
        f.post(v2("invalidmethod", "[]")),
        (
            200,
            "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32601,\"message\":\"Method not found\"},\"id\":0}\n"
                .to_owned()
        )
    );
    assert_eq!(
        f.post(v2("getblockhash", "[42]")),
        (
            200,
            "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-8,\"message\":\"Block height out of range\"},\"id\":0}\n"
                .to_owned()
        )
    );

    // :202-207: an envelope that cannot be read is an HTTP error whatever it says of its version
    assert_eq!(
        f.post(r#"{"jsonrpc": 2, "method": "getblockcount"}"#),
        (
            400,
            error_body_v1(-32600, "jsonrpc field must be a string", "")
        )
    );
    assert_eq!(
        f.post(r#"{"jsonrpc": "3.0", "method": "getblockcount"}"#),
        (
            400,
            error_body_v1(-32600, "JSON-RPC version not supported", "")
        )
    );
    // `transport.v11_ok_raw`
    assert_eq!(
        f.post(r#"{"method": "getblockcount", "params": [], "id": 1, "jsonrpc": "1.1"}"#),
        (
            400,
            error_body_v1(-32600, "JSON-RPC version not supported", ",\"id\":1")
        )
    );

    // TR-034 row 4: an envelope error after the version is known is answered in that version
    // with the status of its code (`core:src/httprpc.cpp:46` is an `Assume`).
    assert_eq!(
        f.post(r#"{"jsonrpc":"2.0","id":1}"#),
        (
            400,
            "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"Missing method\"},\"id\":1}\n"
                .to_owned()
        )
    );
    assert_eq!(
        f.post(r#"{"jsonrpc":"2.0","id":1,"method":"x","params":1}"#),
        (
            400,
            "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"Params must be an array or object\"},\"id\":1}\n"
                .to_owned()
        )
    );
    // The same without `id`: not the 204 of a notification, the error.
    assert_eq!(
        f.post(r#"{"jsonrpc":"2.0"}"#),
        (
            400,
            "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"Missing method\"}}\n"
                .to_owned()
        )
    );
    assert_eq!(
        f.post(r#"{"jsonrpc":"2.0","method":"x","params":1}"#).0,
        400
    );
    assert_eq!(
        f.post("{}"),
        (400, error_body_v1(-32600, "Missing method", ""))
    );
}

/// TR-034: `core:test/functional/interface_rpc.py:209-226`: a version 2 request without `id` runs
/// and is answered 204 whatever came of it; `"id":null` is an id.
#[test]
fn notifications_run_and_get_no_reply() {
    let f = Fixture::new();
    // :211-213
    assert_eq!(
        f.post(r#"{"jsonrpc": "2.0", "id": null, "method": "getblockcount"}"#),
        (
            200,
            "{\"jsonrpc\":\"2.0\",\"result\":0,\"id\":null}\n".to_owned()
        )
    );
    // :215, :217
    assert_eq!(
        f.post(r#"{"version": "1.1", "id": 0, "method": "getblockcount", "params": []}"#)
            .0,
        200
    );
    assert_eq!(
        f.post(r#"{"jsonrpc": "2.0", "id": 0, "method": "getblockcount", "params": []}"#)
            .0,
        200
    );
    f.calls();
    // :220-222: the command worked even though there was no response
    let generate = r#"{"jsonrpc": "2.0", "method": "generatetoaddress", "params": [1, "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202"]}"#;
    assert_eq!(f.post(generate), (204, String::new()));
    assert_eq!(
        f.calls(),
        [(
            "generatetoaddress".to_owned(),
            r#"[1,"bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202"]"#.to_owned()
        )]
    );
    // :224: no error response for notifications even if they are invalid
    let invalid =
        r#"{"jsonrpc": "2.0", "method": "generatetoaddress", "params": [1, "invalid_address"]}"#;
    assert_eq!(f.post(invalid), (204, String::new()));
    assert_eq!(
        f.post(r#"{"jsonrpc":"2.0","method":"nosuchmethod"}"#),
        (204, String::new())
    );
    // `results.json` `transport.v1_no_id`: version 1 without `id` is no notification.
    assert_eq!(
        f.post(r#"{"method": "getblockcount", "params": []}"#),
        (200, "{\"result\":0,\"error\":null}\n".to_owned())
    );
}

/// What one item of Core's batch test is sent as and answered with
/// (`core:test/functional/interface_rpc.py:22-59`: `BatchOptions`, `format_request`,
/// `format_response`).
#[derive(Clone, Copy, Default)]
struct BatchOptions {
    version: Option<u8>,
    notification: bool,
    request_fields: Option<&'static str>,
    /// Replaces the item's own result or error.
    response_fields: Option<&'static str>,
}

/// `test_batch_request` (`core:test/functional/interface_rpc.py:107-143`): the four calls, each
/// formatted by `options(idx)` or left out, and the reply the test expects, here as Core's exact
/// bytes (the test compares parsed JSON).
fn check_batch(f: &Fixture, options: impl Fn(usize) -> Option<BatchOptions>) {
    let calls = [
        (
            r#""method": "getblockcount""#,
            "\"result\":0".to_owned(),
            true,
        ),
        (
            r#""method": "invalidmethod""#,
            "\"error\":{\"code\":-32601,\"message\":\"Method not found\"}".to_owned(),
            false,
        ),
        (
            r#""method": "getblockhash", "params": [0]"#,
            format!("\"result\":\"{GENESIS}\""),
            true,
        ),
        (
            r#""pizza": "sausage""#,
            "\"error\":{\"code\":-32600,\"message\":\"Missing method\"}".to_owned(),
            false,
        ),
    ];
    let mut request = Vec::new();
    let mut response = Vec::new();
    for (idx, (call, result, is_result)) in calls.iter().enumerate() {
        let idx = idx + 1;
        let Some(options) = options(idx) else {
            continue;
        };
        let mut fields = Vec::new();
        match options.version {
            Some(1) => fields.push(r#""version": "1.1""#.to_owned()),
            Some(2) => fields.push(r#""jsonrpc": "2.0""#.to_owned()),
            _ => {}
        }
        if !options.notification {
            fields.push(format!(r#""id": {idx}"#));
        }
        fields.push((*call).to_owned());
        if let Some(extra) = options.request_fields {
            fields.push(extra.to_owned());
        }
        request.push(format!("{{{}}}", fields.join(", ")));

        if options.version == Some(2) && options.notification {
            continue;
        }
        let v2 = options.version == Some(2);
        let mut reply = String::from("{");
        if v2 {
            reply.push_str("\"jsonrpc\":\"2.0\",");
        }
        match options.response_fields {
            Some(fields) => reply.push_str(fields),
            None if v2 => reply.push_str(result),
            None if *is_result => reply.push_str(&format!("{result},\"error\":null")),
            None => reply.push_str(&format!("\"result\":null,{result}")),
        }
        if !options.notification {
            reply.push_str(&format!(",\"id\":{idx}"));
        }
        reply.push('}');
        response.push(reply);
    }
    let body = format!("[{}]", request.join(", "));
    let got = f.post(&body);
    if response.is_empty() && !request.is_empty() {
        assert_eq!(got, (204, String::new()), "{body}");
    } else {
        assert_eq!(got, (200, format!("[{}]\n", response.join(","))), "{body}");
    }
}

/// TR-035: `core:test/functional/interface_rpc.py:145-177` (`test_batch_requests`), every case.
#[test]
fn batches_as_cores_test_sends_them() {
    let f = Fixture::new();
    let with_version = |version| {
        Some(BatchOptions {
            version,
            ..BatchOptions::default()
        })
    };
    // :147 empty batch request
    check_batch(&f, |_| None);
    // :150 basic JSON-RPC 2.0 batch request
    check_batch(&f, |_| with_version(Some(2)));
    // :153 JSON-RPC 2.0 batch with notifications
    check_batch(&f, |idx| {
        Some(BatchOptions {
            version: Some(2),
            notification: idx < 2,
            ..BatchOptions::default()
        })
    });
    // :156 JSON-RPC 2.0 batch of ALL notifications
    check_batch(&f, |_| {
        Some(BatchOptions {
            version: Some(2),
            notification: true,
            ..BatchOptions::default()
        })
    });
    // :160 nonstandard JSON-RPC 1.1 batch request
    check_batch(&f, |_| with_version(Some(1)));
    // :163 nonstandard mixed JSON-RPC 1.1/2.0 batch request
    check_batch(&f, |idx| {
        with_version(Some(if idx % 2 == 1 { 2 } else { 1 }))
    });
    // :166 nonstandard batch request without version numbers
    check_batch(&f, |_| with_version(None));
    // :169 nonstandard batch request without version numbers or ids
    check_batch(&f, |_| {
        Some(BatchOptions {
            notification: true,
            ..BatchOptions::default()
        })
    });
    // :172 nonstandard jsonrpc 1.0 version number is accepted
    check_batch(&f, |_| {
        Some(BatchOptions {
            request_fields: Some(r#""jsonrpc": "1.0""#),
            ..BatchOptions::default()
        })
    });
    // :175-177 unrecognized jsonrpc version number is rejected
    check_batch(&f, |_| {
        Some(BatchOptions {
            request_fields: Some(r#""jsonrpc": "2.1""#),
            response_fields: Some(
                "\"result\":null,\"error\":{\"code\":-32600,\"message\":\"JSON-RPC version not supported\"}",
            ),
            ..BatchOptions::default()
        })
    });
}

/// TR-035, the stale id and version of 32.1 (`core:src/httprpc.cpp:159-170`,
/// `core:src/rpc/request.cpp:204-213`, `core:src/rpc/request.h:57`, `:65`): an item that is no
/// object is answered with what the item before it left. `results.json` `transport.batch_empty`
/// and `batch_non_object` are the first two; `conformance/inventory.toml` (`interface_rpc.py`)
/// says where newer Core differs.
#[test]
fn an_item_that_is_no_object_carries_the_item_before_it() {
    let f = Fixture::new();
    let invalid = |envelope: &str, id: &str| {
        format!(
            "{{{envelope}\"error\":{{\"code\":-32600,\"message\":\"Invalid Request object\"}}{id}}}"
        )
    };
    assert_eq!(f.post("[]"), (200, "[]\n".to_owned()));
    assert_eq!(
        f.post("[1]"),
        (
            200,
            format!("[{}]\n", invalid("\"result\":null,", ",\"id\":null"))
        )
    );
    // After a version 1 item with an id: its id, version 1.
    assert_eq!(
        f.post(r#"[{"id":7,"method":"getblockcount"}, 5]"#),
        (
            200,
            format!(
                "[{{\"result\":0,\"error\":null,\"id\":7}},{}]\n",
                invalid("\"result\":null,", ",\"id\":7")
            )
        )
    );
    // After a version 2 item with an id: its id, version 2.
    assert_eq!(
        f.post(r#"[{"jsonrpc":"2.0","id":7,"method":"getblockcount"}, 5, "x"]"#),
        (
            200,
            format!(
                "[{{\"jsonrpc\":\"2.0\",\"result\":0,\"id\":7}},{0},{0}]\n",
                invalid("\"jsonrpc\":\"2.0\",", ",\"id\":7")
            )
        )
    );
    // After a version 2 notification it is a notification too, and dropped.
    assert_eq!(
        f.post(r#"[{"jsonrpc":"2.0","method":"getblockcount"}, 5]"#),
        (204, String::new())
    );
    // After a version 1 item without an id: no id.
    assert_eq!(
        f.post(r#"[{"method":"getblockcount"}, []]"#),
        (
            200,
            format!(
                "[{{\"result\":0,\"error\":null}},{}]\n",
                invalid("\"result\":null,", "")
            )
        )
    );
    // An item whose version is refused is answered in version 1 with its own id, if it has one
    // (`core:src/rpc/request.cpp:209-216`).
    assert_eq!(
        f.post(r#"[{"jsonrpc":"2.0","id":1,"method":"getblockcount"},{"jsonrpc":"9","method":"getblockcount"}]"#),
        (
            200,
            "[{\"jsonrpc\":\"2.0\",\"result\":0,\"id\":1},{\"result\":null,\"error\":{\"code\":-32600,\"message\":\"JSON-RPC version not supported\"}}]\n"
                .to_owned()
        )
    );
}

/// TR-085: the items of a batch run in order, one at a time, whoever answers them, and a
/// thousand of them are a batch like any other. `results.json` `transport.batch_v1_mixed` and
/// `batch_v2_mixed` are the first two shapes.
#[test]
fn a_batch_mixes_owners_in_order() {
    let f = Fixture::new();
    let body = r#"[{"method": "getblockcount", "params": [], "id": 1}, {"method": "nosuchmethod", "params": [], "id": 2}]"#;
    assert_eq!(
        f.post(body),
        (
            200,
            "[{\"result\":0,\"error\":null,\"id\":1},{\"result\":null,\"error\":{\"code\":-32601,\"message\":\"Method not found\"},\"id\":2}]\n"
                .to_owned()
        )
    );
    f.calls();

    let body = r#"[
        {"jsonrpc":"2.0","id":"a","method":"echo","params":["first"]},
        {"jsonrpc":"2.0","id":"b","method":"getzmqnotifications"},
        {"jsonrpc":"2.0","id":"c","method":"getbalance"},
        {"jsonrpc":"2.0","id":"d","method":"createmultisig","params":[1,[]]},
        {"jsonrpc":"2.0","id":"e","method":"echo","params":["second"]},
        {"jsonrpc":"2.0","id":"f","method":"syncwithvalidationinterfacequeue"}
    ]"#;
    let not_found = "\"error\":{\"code\":-32601,\"message\":\"Method not found\"}";
    assert_eq!(
        f.post(body),
        (
            200,
            format!(
                "[{{\"jsonrpc\":\"2.0\",\"result\":[\"first\"],\"id\":\"a\"}},\
                 {{\"jsonrpc\":\"2.0\",\"result\":[],\"id\":\"b\"}},\
                 {{\"jsonrpc\":\"2.0\",{not_found},\"id\":\"c\"}},\
                 {{\"jsonrpc\":\"2.0\",{not_found},\"id\":\"d\"}},\
                 {{\"jsonrpc\":\"2.0\",\"result\":[\"second\"],\"id\":\"e\"}},\
                 {{\"jsonrpc\":\"2.0\",\"result\":null,\"id\":\"f\"}}]\n"
            )
        )
    );
    assert_eq!(
        f.calls(),
        [
            ("echo".to_owned(), "[\"first\"]".to_owned()),
            ("echo".to_owned(), "[\"second\"]".to_owned())
        ]
    );

    let items: Vec<String> = (0..1000)
        .map(|i| format!(r#"{{"jsonrpc":"2.0","id":{i},"method":"echo","params":[{i}]}}"#))
        .collect();
    let (status, reply) = f.post(format!("[{}]", items.join(",")));
    assert_eq!(status, 200);
    let expected: Vec<String> = (0..1000)
        .map(|i| format!(r#"{{"jsonrpc":"2.0","result":[{i}],"id":{i}}}"#))
        .collect();
    assert_eq!(reply, format!("[{}]\n", expected.join(",")));
    let calls = f.calls();
    assert_eq!(calls.len(), 1000);
    assert!(
        calls
            .iter()
            .enumerate()
            .all(|(i, (_, params))| *params == format!("[{i}]"))
    );
}

/// A batch's reply is bounded: past the bound the request fails as a whole.
#[test]
fn a_batch_reply_is_cut_at_its_bound() {
    let mut f = Fixture::new();
    f.rpc.batch_reply_max = 600;
    let item = |i: usize| {
        format!(
            r#"{{"id":{i},"method":"echo","params":["{}"]}}"#,
            "x".repeat(100)
        )
    };
    let batch = |n: usize| format!("[{}]", (0..n).map(item).collect::<Vec<_>>().join(","));
    let (status, reply) = f.post(batch(4));
    assert_eq!(status, 200);
    assert!(reply.len() > 400 && reply.len() < 600, "{}", reply.len());
    assert_eq!(f.calls().len(), 4);

    assert_eq!(
        f.post(batch(50)),
        (
            500,
            error_body_v1(-32603, "Batch reply too large", ",\"id\":null")
        )
    );
    // The items up to the bound ran; none after it.
    assert_eq!(f.calls().len(), 5);
    assert_eq!(BATCH_REPLY_MAX, 256 * 1024 * 1024);
}

/// TR-027 and TR-039, with the users of `core:test/functional/rpc_whitelist.py:42-60` as the
/// launcher hands them over (`core:src/httprpc.cpp:315-334`), and the test's own calls (`:75-91`).
#[test]
fn the_whitelist_of_cores_test() {
    let whitelist: &[(&str, &[&str])] = &[
        ("user1", &["getbestblockhash", "getblockcount", ""]),
        ("user2", &["getblockcount"]),
        ("strangedude", &[""]),
        ("strangedude2", &[]),
        ("strangedude3", &["getblockcount", ""]),
        ("strangedude4", &["getblockcount"]),
        ("strangedude5", &["getblockcount"]),
    ];
    let call = |f: &Fixture, user: &str, method: &str| {
        f.post_as(user, format!(r#"{{"method": "{method}"}}"#)).0
    };
    for default in [false, true] {
        let f = Fixture::with(whitelist, default, true);
        // :75-78 a non permitted permission
        assert_eq!(call(&f, "user1", "getnetworkinfo"), 403);
        assert_eq!(call(&f, "user2", "getnetworkinfo"), 403);
        // :80-85 "Strange test 1" and "2"
        assert_eq!(call(&f, "strangedude", "getnetworkinfo"), 403);
        assert_eq!(call(&f, "strangedude2", "getnetworkinfo"), 403);
        assert!(f.calls().is_empty());
        // :86-91 "Strange test 3", "4", "5"
        assert_eq!(call(&f, "strangedude3", "getblockcount"), 200);
        assert_eq!(call(&f, "strangedude4", "getbestblockhash"), 403);
        assert_eq!(call(&f, "strangedude5", "getblockcount"), 200);
        // :113-126 (`test_users_permissions`): each permission of each user is 200, and a
        // method outside the set 403
        assert_eq!(call(&f, "user1", "getbestblockhash"), 200);
        assert_eq!(call(&f, "user1", "getblockcount"), 200);
        assert_eq!(call(&f, "user2", "getblockcount"), 200);
        assert_eq!(call(&f, "user1", "getblockchaininfo"), 403);
        assert_eq!(call(&f, "user2", "getblockchaininfo"), 403);
        assert_eq!(call(&f, "user2", "getbestblockhash"), 403);
        // :128-139 (`test_rpcwhitelistdefault_permissions`): a user without a whitelist
        assert_eq!(
            call(&f, "strangedude6", "getblockcount"),
            if default { 403 } else { 200 }
        );
    }
}

/// TR-029: no whitelist holds for the graphical interface that started the launcher, neither the default nor one that
/// an operator has for a user of the same name.
#[test]
fn no_whitelist_holds_for_the_graphical_interface() {
    let f = Fixture::with(&[("__gui__", &["getblockcount"])], true, true);
    let single = r#"{"method":"getblockhash","params":[0]}"#;
    let batch = r#"[{"method":"getblockhash","params":[0]}]"#;
    for body in [single, batch] {
        assert_eq!(f.post_from("__gui__", true, body).0, 200, "{body}");
    }
    assert_eq!(f.calls().len(), 2);
    // The operator's user of that name.
    for body in [single, batch] {
        assert_eq!(f.post_from("__gui__", false, body).0, 403, "{body}");
    }
    assert!(f.calls().is_empty());
}

/// TR-027's three places (`core:src/httprpc.cpp:107-119`, `:134-151`) and what comes before each.
#[test]
fn where_the_whitelist_is_checked() {
    let f = Fixture::with(&[("carol", &["getblockcount", "help"])], true, true);

    // 1. A user without a whitelist under the default: 403 for any body that is JSON, a scalar
    //    and an empty batch included. A body that is not JSON is refused first (`:232-236`).
    for body in [
        r#"{"method":"getblockcount"}"#,
        "[]",
        "1",
        "{}",
        r#"[{"method":"x"}]"#,
    ] {
        assert_eq!(
            f.post_as("dave", body),
            (403, String::new(), false),
            "{body}"
        );
    }
    assert_eq!(f.post_as("dave", "{").0, 500);

    // 2. A singleton: the envelope's errors win; then the method is looked up in the set.
    assert_eq!(f.post_as("carol", "{}").0, 400);
    assert_eq!(f.post_as("carol", r#"{"method":1}"#).0, 400);
    assert_eq!(
        f.post_as("carol", r#"{"method":"getblockcount","params":1}"#)
            .0,
        400
    );
    assert_eq!(
        f.post_as("carol", r#"{"method":"getblockhash","params":[0]}"#)
            .0,
        403
    );
    assert_eq!(f.post_as("carol", r#"{"method":"nosuchmethod"}"#).0, 403);
    assert_eq!(f.post_as("carol", r#"{"method":"getblockcount"}"#).0, 200);
    assert_eq!(f.post_as("carol", "1").0, 500);
    f.calls();

    // 3. A batch, before anything runs.
    assert_eq!(
        f.post_as("carol", r#"[{"method":"getblockcount"},5]"#),
        (
            400,
            error_body_v1(-32600, "Invalid Request object", ",\"id\":null"),
            false
        )
    );
    // `find_value("method").get_str()` throws for anything but a string (`:144`, `:191-192`).
    assert_eq!(
        f.post_as("carol", r#"[{"method":"getblockcount"},{"id":3}]"#),
        (
            500,
            error_body_v1(
                -32700,
                "JSON value of type null is not of expected type string",
                ",\"id\":null"
            ),
            false
        )
    );
    assert_eq!(
        f.post_as("carol", r#"[{"method":7}]"#),
        (
            500,
            error_body_v1(
                -32700,
                "JSON value of type number is not of expected type string",
                ",\"id\":null"
            ),
            false
        )
    );
    assert_eq!(
        f.post_as(
            "carol",
            r#"[{"method":"getblockcount"},{"method":"getblockhash","params":[0]}]"#
        ),
        (403, String::new(), false)
    );
    assert!(f.calls().is_empty(), "a refused batch ran something");
    assert_eq!(
        f.post_as("carol", r#"[{"method":"getblockcount","id":1},{"method":"help","params":["x"],"id":2}]"#),
        (
            200,
            "[{\"result\":0,\"error\":null,\"id\":1},{\"result\":\"help: unknown command: x\",\"error\":null,\"id\":2}]\n"
                .to_owned(),
            false
        )
    );
    assert_eq!(f.post_as("carol", "[]"), (200, "[]\n".to_owned(), false));
}

/// TR-037, TR-039 (`core:src/rpc/server.cpp:859-866`): in warmup every call is `-28` with the
/// status, an unknown method, `help` and `stop` included, and nothing runs; the whitelist is
/// asked before that. `results.json` `warmup_samples` has the shape of the reply.
#[test]
fn warmup_comes_before_the_method() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let link = FakeLink {
        calls: Arc::clone(&calls),
        flags: Arc::default(),
        fault: Arc::default(),
    };
    let (edge_end, _launcher_end) = UnixStream::pair().unwrap();
    let rpc = Rpc::new(
        &config(&[("carol", &["help"])], false),
        Box::new(link),
        None,
        None,
        Control::new(edge_end),
        None,
    );
    let log = Log::new();
    let post = |user: &str, body: &str| {
        let caller = Caller {
            log: &log,
            user: user.as_bytes(),
            gui: false,
            peer: None,
            wallet: None,
        };
        match rpc.execute_http_rpc(body.as_bytes(), &caller) {
            (HttpAnswer::Json(status, reply), stop) => {
                (status.0, String::from_utf8(reply).unwrap(), stop)
            }
            (HttpAnswer::Empty(status), stop) => (status.0, String::new(), stop),
            (HttpAnswer::Overloaded, stop) => (503, String::new(), stop),
        }
    };
    let warming = (
        500,
        error_body_v1(-28, "RPC server started", ",\"id\":1"),
        false,
    );
    for method in [
        "nosuchmethod",
        "help",
        "stop",
        "getblockcount",
        "getbalance",
    ] {
        let body = format!(r#"{{"method":"{method}","id":1}}"#);
        assert_eq!(post("alice", &body), warming, "{method}");
    }
    assert_eq!(
        post("alice", r#"{"jsonrpc":"2.0","method":"stop","id":1}"#),
        (
            200,
            "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-28,\"message\":\"RPC server started\"},\"id\":1}\n"
                .to_owned(),
            false
        )
    );
    assert_eq!(post("carol", r#"{"method":"stop","id":1}"#).0, 403);
    assert_eq!(post("carol", r#"{"method":"help","id":1}"#), warming);
    assert!(lock(&calls).is_empty());

    rpc.warmup_finished();
    assert_eq!(post("alice", r#"{"method":"getblockcount","id":1}"#).0, 200);
    assert_eq!(post("alice", r#"{"method":"nosuchmethod","id":1}"#).0, 404);
}

/// TR-038, TR-080, TR-119: a name that is no method, a method the node lacks, a wallet method and
/// a method whose process is not built all answer `Method not found`, and none reaches the node.
/// `results.json` `transport_no_wallets` is a 32.1 with wallet support and no wallet loaded, which
/// says `-18` there; a Core built without a wallet has no such method (`core:src/httprpc.cpp:347`,
/// `core:src/rpc/server.cpp:869-876`).
#[test]
fn what_nobody_answers_is_method_not_found() {
    let f = Fixture::new();
    for method in [
        "nosuchmethod",
        "getinfo",
        "",
        "GETBLOCKCOUNT",
        "getblockcount ",
        "gettxoutsetinfo",
        "dumptxoutset",
        "getwalletinfo",
        "getbalance",
        "listwallets",
        "createwallet",
        "enumeratesigners",
        "createmultisig",
        "validateaddress",
        "scantxoutset",
        "getdescriptorinfo",
    ] {
        let body = format!(r#"{{"method": "{method}", "params": [], "id": 1}}"#);
        assert_eq!(
            f.post(&body),
            (404, error_body_v1(-32601, "Method not found", ",\"id\":1")),
            "{method}"
        );
    }
    // Their parameters are not looked at: they are another process's to check.
    assert_eq!(
        f.post(r#"{"method":"getbalance","params":{"bogus":1,"bogus":2},"id":1}"#)
            .0,
        404
    );
    assert!(f.calls().is_empty());
}

/// TR-080, SE-013: a call for `rbw-util` gets there as the client wrote it, with who asked, and its outcome
/// comes back as it is.
#[test]
fn a_call_for_rbw_util_is_handed_over_unread() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let f = Fixture::with_util({
        let seen = Arc::clone(&seen);
        move |call: &Call| {
            lock(&seen).push(call.clone());
            match call.params.as_slice() {
                b"[\"error\"]" => Err(RpcError::new(
                    RpcErrorCode::InvalidAddressOrKey,
                    "Invalid \"address\"",
                )),
                _ => Ok(b"{\"isvalid\":1.10}".to_vec()),
            }
        }
    });
    let result = "{\"result\":{\"isvalid\":1.10},\"error\":null,\"id\":1}\n";
    // What is not for the edge to check is not checked: the parameters' names, types and number.
    for params in [
        r#"[]"#,
        r#"[ "\u0061" , 1.10 ]"#,
        r#"{"address" :"x","bogus":1,"bogus":2}"#,
    ] {
        let body = format!(r#"{{"method":"validateaddress","params":{params},"id":1}}"#);
        assert_eq!(f.post(&body), (200, result.to_owned()), "{params}");
        assert_eq!(lock(&seen).last().unwrap().params, params.as_bytes());
    }
    // No parameters are an empty array.
    for body in [
        r#"{"method":"validateaddress","id":1}"#,
        r#"{"method":"validateaddress","params":null,"id":1}"#,
    ] {
        assert_eq!(f.post(body), (200, result.to_owned()));
        assert_eq!(lock(&seen).last().unwrap().params, b"[]");
    }
    // An error, in both versions.
    assert_eq!(
        f.post(r#"{"method":"verifymessage","params":["error"],"id":1}"#),
        (
            500,
            error_body_v1(-5, "Invalid \\\"address\\\"", ",\"id\":1")
        )
    );
    assert_eq!(
        f.post(r#"{"jsonrpc":"2.0","method":"verifymessage","params":["error"],"id":1}"#),
        (
            200,
            "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-5,\"message\":\"Invalid \\\"address\\\"\"},\"id\":1}\n"
                .to_owned()
        )
    );
    // The envelope.
    let caller = Caller {
        log: &f.log,
        user: b"some\xffone",
        gui: false,
        peer: Some("127.0.0.1:5"),
        wallet: Some(b"w/1"),
    };
    let body = br#"{"method":"signmessagewithprivkey","params":["k","m"],"id":1}"#;
    f.rpc.execute_http_rpc(body, &caller);
    let calls = lock(&seen);
    let last = calls.last().unwrap();
    assert_eq!(last.method, b"signmessagewithprivkey");
    assert_eq!(last.user, b"some\xffone");
    assert_eq!(last.peer.as_deref(), Some(b"127.0.0.1:5".as_slice()));
    assert_eq!(last.wallet.as_deref(), Some(b"w/1".as_slice()));
    // Nothing of it went to the node.
    assert!(f.calls().is_empty());
}

/// CF-050: with a check, a result of the front's own that is not what its method's description says is Core's error of
/// it, whoever of the front made it; an error stays what it is, and the node's results are not looked at.
#[test]
fn a_result_of_the_fronts_own_is_held_against_its_description() {
    let mut f = Fixture::with_util(|call: &Call| match call.params.as_slice() {
        b"[\"error\"]" => Err(RpcError::new(
            RpcErrorCode::InvalidAddressOrKey,
            "Invalid address",
        )),
        _ => Ok(b"{}".to_vec()),
    });
    let seen = Arc::new(Mutex::new(Vec::new()));
    f.rpc.result_check = Some(Box::new({
        let seen = Arc::clone(&seen);
        move |method, result| {
            lock(&seen).push((method.to_owned(), result.to_vec()));
            (method != "getzmqnotifications").then(|| "not \"this\"".to_owned())
        }
    }));
    let refused = error_body_v1(-1, "not \\\"this\\\"", ",\"id\":1");
    let post = |method: &str, params: &str| {
        f.post(format!(
            r#"{{"method":"{method}","params":{params},"id":1}}"#
        ))
    };
    assert_eq!(post("validateaddress", "[]"), (500, refused.clone()));
    assert_eq!(post("getrpcinfo", "[]"), (500, refused));
    assert_eq!(
        post("getzmqnotifications", "[]"),
        (200, "{\"result\":[],\"error\":null,\"id\":1}\n".to_owned())
    );
    assert_eq!(
        post("validateaddress", r#"["error"]"#),
        (500, error_body_v1(-5, "Invalid address", ",\"id\":1"))
    );
    assert_eq!(post("getblockcount", "[]").0, 200);
    let seen: Vec<String> = lock(&seen)
        .iter()
        .map(|(method, _)| method.clone())
        .collect();
    assert_eq!(
        seen,
        ["validateaddress", "getrpcinfo", "getzmqnotifications"]
    );
}

/// With `rbw-util` its methods are served: `help` lists them, and a batch holds them among the others.
#[test]
fn the_methods_of_rbw_util_are_served_with_it() {
    let f = Fixture::with_util(|call: &Call| Ok(call.params.clone()));
    let value = |body: &str| Value::read(f.post(body).1).unwrap();
    let help = value(r#"{"method":"help","id":1}"#);
    let listing = help.find_value("result").get_str().unwrap();
    let text = value(r#"{"method":"help","params":["verifymessage"],"id":1}"#);
    assert!(
        text.find_value("result")
            .get_str()
            .unwrap()
            .starts_with("verifymessage")
    );
    let document = value(r#"{"method":"getopenrpcinfo","id":1}"#);
    let methods = document.find_value("result").find_value("methods");
    for name in UTIL_METHODS {
        assert!(
            listing
                .lines()
                .any(|line| line.split(' ').next() == Some(*name)),
            "{name}"
        );
        assert!(
            methods
                .values()
                .iter()
                .any(|entry| entry.find_value("name").get_str() == Ok(*name)),
            "{name}"
        );
    }
    assert_eq!(
        f.post(
            r#"[{"method":"uptime","id":1},{"method":"verifymessage","params":[7],"id":2},{"method":"nosuchmethod","id":3}]"#
        ),
        (
            200,
            "[{\"result\":[],\"error\":null,\"id\":1},{\"result\":[7],\"error\":null,\"id\":2},{\"result\":null,\"error\":{\"code\":-32601,\"message\":\"Method not found\"},\"id\":3}]\n"
                .to_owned()
        )
    );
}

/// A process that is gone is an error of the call, and the edge goes on.
#[test]
fn a_call_for_an_rbw_util_that_is_gone_is_an_error() {
    let (edge_end, util_end) = UnixStream::pair().unwrap();
    drop(util_end);
    let f = Fixture::build(
        &[],
        false,
        true,
        Some(Client::new(edge_end).unwrap()),
        false,
    );
    for _ in 0..2 {
        assert_eq!(
            f.post(r#"{"method":"validateaddress","params":["x"],"id":1}"#),
            (500, error_body_v1(-1, "rbw-util has stopped", ",\"id\":1"))
        );
    }
    assert_eq!(f.post(r#"{"method":"uptime","id":1}"#).0, 200);
}

/// TR-040 to TR-042 for the methods the edge checks: `results.json` `transport.named_unknown_key`,
/// `v1_type_error` and `v2_type_error` byte for byte, and
/// `core:test/functional/rpc_help.py:126-134`.
#[test]
fn parameters_are_checked_before_anything_runs() {
    let f = Fixture::new();
    assert_eq!(
        f.post(r#"{"method": "getblockhash", "params": {"height": 0, "bogus": 1}, "id": 1}"#),
        (
            500,
            error_body_v1(-8, "Unknown named parameter bogus", ",\"id\":1")
        )
    );
    let wrong_type = "Wrong type passed:\\n{\\n    \\\"Position 1 (height)\\\": \\\"JSON value of type string is not of expected type number\\\"\\n}";
    assert_eq!(
        f.post(r#"{"method": "getblockhash", "params": ["abc"], "id": 1}"#),
        (500, error_body_v1(-3, wrong_type, ",\"id\":1"))
    );
    assert_eq!(
        f.post(r#"{"method": "getblockhash", "params": ["abc"], "id": 1, "jsonrpc": "2.0"}"#),
        (
            200,
            format!(
                "{{\"jsonrpc\":\"2.0\",\"error\":{{\"code\":-3,\"message\":\"{wrong_type}\"}},\"id\":1}}\n"
            )
        )
    );
    assert!(f.calls().is_empty());

    // `rpc_help.py:127`: a wrong number of arguments is -1 with the method's help as the message.
    let (status, reply) = f.post(r#"{"method":"help","params":["foo","bar"],"id":1}"#);
    assert_eq!(status, 500);
    let reply = Value::read(reply).unwrap();
    let error = reply.find_value("error");
    assert_eq!(error.find_value("code").get_int::<i32>().unwrap(), -1);
    assert_eq!(
        error.find_value("message").get_str().unwrap(),
        rbw_rpc_model::method("help").unwrap().help
    );
    // `rpc_help.py:131`
    let (status, reply) = f.post(r#"{"method":"help","params":[0],"id":1}"#);
    assert_eq!(status, 500);
    assert!(reply.contains("\"code\":-3"), "{reply}");
    assert!(
        reply.contains("JSON value of type number is not of expected type string"),
        "{reply}"
    );
    // `rpc_help.py:134`
    assert_eq!(
        f.post(r#"{"method":"help","params":["foo"],"id":1}"#),
        (
            200,
            "{\"result\":\"help: unknown command: foo\",\"error\":null,\"id\":1}\n".to_owned()
        )
    );
    // A forwarded method too: too many arguments never reach the node.
    assert_eq!(
        f.post(r#"{"method":"getblockcount","params":[1],"id":1}"#)
            .0,
        500
    );
    assert_eq!(
        f.post(r#"{"method":"getblockhash","params":[],"id":1}"#).0,
        500
    );
    assert!(f.calls().is_empty());
}

/// `core:test/functional/rpc_named_arguments.py:20-35`, as far as the edge decides: what `help`
/// answers, which errors come back, and what the node is sent. `AuthServiceProxy` sends named
/// arguments as the `params` object and mixed ones under `args`
/// (`core:test/functional/test_framework/authproxy.py:107-124`).
#[test]
fn named_arguments_of_cores_test() {
    let f = Fixture::new();
    let v2 = |method: &str, params: &str| {
        format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#)
    };
    // :20-21
    let (_, reply) = f.post(v2("help", r#"{"command":"getblockchaininfo"}"#));
    let reply = Value::read(reply).unwrap();
    assert!(
        reply
            .find_value("result")
            .get_str()
            .unwrap()
            .starts_with("getblockchaininfo\n")
    );
    // :23
    let (_, reply) = f.post(v2("help", r#"{"random":"getblockchaininfo"}"#));
    assert!(
        reply.contains("{\"code\":-8,\"message\":\"Unknown named parameter random\"}"),
        "{reply}"
    );
    assert!(f.calls().is_empty());

    // :25-26
    assert_eq!(f.forwarded(&v2("getblockhash", r#"{"height":0}"#)), "[0]");
    assert_eq!(
        f.forwarded(&v2("getblock", &format!(r#"{{"blockhash":"{GENESIS}"}}"#))),
        format!("[\"{GENESIS}\"]")
    );
    // :28-33: `echojson` answers with its parameters, so what is forwarded is what Core's test
    // gets back from a node that echoes
    let nulls = |n: usize| vec!["null"; n].join(",");
    assert_eq!(f.forwarded(&v2("echojson", "[]")), "[]");
    assert_eq!(
        f.forwarded(&v2("echojson", r#"{"arg0":0,"arg9":9}"#)),
        format!("[0,{},9]", nulls(8))
    );
    assert_eq!(f.forwarded(&v2("echojson", r#"{"arg1":1}"#)), "[null,1]");
    assert_eq!(
        f.forwarded(&v2("echojson", r#"{"arg9":null}"#)),
        format!("[{}]", nulls(10))
    );
    assert_eq!(
        f.forwarded(&v2("echojson", r#"{"arg0":0,"arg3":3,"arg9":9}"#)),
        format!("[0,{},3,{},9]", nulls(2), nulls(5))
    );
    assert_eq!(
        f.forwarded(&v2("echojson", r#"{"args":[0,1],"arg3":3,"arg5":5}"#)),
        "[0,1,null,3,null,5]"
    );
    // :34-35
    for params in [
        r#"{"args":[0,1],"arg1":1}"#,
        r#"{"args":[0,null,2],"arg1":1}"#,
    ] {
        let (status, reply) = f.post(v2("echojson", params));
        assert_eq!(status, 200);
        assert!(
            reply.contains(
                "{\"code\":-8,\"message\":\"Parameter arg1 specified twice both as positional and named argument\"}"
            ),
            "{reply}"
        );
    }
    assert!(f.calls().is_empty());
    // `results.json` `transport.named_ok` and `named_args_mix`
    assert_eq!(
        f.post(r#"{"method": "getblockhash", "params": {"args": [0]}, "id": 1}"#),
        (
            200,
            format!("{{\"result\":\"{GENESIS}\",\"error\":null,\"id\":1}}\n")
        )
    );
}

/// TR-063, TR-083: each forwarded parameter is the client's own bytes, in its position; trailing
/// nulls go, interior ones stay; named-only parameters become their options object.
#[test]
fn forwarded_parameters_are_the_clients_bytes() {
    let f = Fixture::new();
    let v1 = |method: &str, params: &str| format!(r#"{{"method":"{method}","params":{params}}}"#);
    // Number text, escapes and inner spacing survive; the spacing between parameters does not.
    assert_eq!(
        f.forwarded(&v1(
            "echo",
            "[ 1.50 ,\t\"\\u0041\\/\" , {\"k\" : [ 1e3 , -0 ] } ,\n 100000000000000000000000000001 ]"
        )),
        "[1.50,\"\\u0041\\/\",{\"k\" : [ 1e3 , -0 ] },100000000000000000000000000001]"
    );
    assert_eq!(
        f.forwarded(&v1(
            "getblock",
            "{ \"verbosity\" : 2.0 , \"blockhash\" : \"00\\u0061b\" }"
        )),
        "[\"00\\u0061b\",2.0]"
    );
    // `verbosity|verbose`: the alias is the same position.
    assert_eq!(
        f.forwarded(&v1("getblock", r#"{"blockhash":"00","verbose":false}"#)),
        "[\"00\",false]"
    );

    // Trailing nulls are dropped, given by position or by name; interior ones are kept.
    assert_eq!(
        f.forwarded(&v1("getblockheader", r#"["00", null]"#)),
        "[\"00\"]"
    );
    assert_eq!(f.forwarded(&v1("getrawmempool", "[null, null]")), "[]");
    assert_eq!(
        f.forwarded(&v1("getrawmempool", "[null, true]")),
        "[null,true]"
    );
    assert_eq!(
        f.forwarded(&v1("getrawmempool", r#"{"mempool_sequence":null}"#)),
        "[]"
    );
    assert_eq!(
        f.forwarded(&v1("getrawmempool", r#"{"mempool_sequence":false}"#)),
        "[null,false]"
    );
    assert_eq!(f.forwarded(r#"{"method":"getrawmempool"}"#), "[]");
    assert_eq!(
        f.forwarded(r#"{"method":"getrawmempool","params":null}"#),
        "[]"
    );
    // `echo` and `echojson` answer with their parameters: nothing is dropped
    // (`core:test/functional/rpc_named_arguments.py:31`).
    assert_eq!(f.forwarded(&v1("echo", "[1, null, null]")), "[1,null,null]");

    // Named-only parameters are gathered in declared order under the request's keys
    // (`core:src/rpc/server.cpp:785-793`, `:820-823`); an options object given whole is copied.
    assert_eq!(
        f.forwarded(&v1(
            "importmempool",
            r#"{"apply_unbroadcast_set": true ,"filepath":"/tmp/m.dat", "use_current_time" : false}"#
        )),
        "[\"/tmp/m.dat\",{\"use_current_time\":false,\"apply_unbroadcast_set\":true}]"
    );
    assert_eq!(
        f.forwarded(&v1(
            "importmempool",
            r#"{"filepath":"/tmp/m.dat","options":{ "use_current_time":true }}"#
        )),
        "[\"/tmp/m.dat\",{ \"use_current_time\":true }]"
    );
    assert_eq!(
        f.forwarded(&v1(
            "importmempool",
            r#"{"args":["/tmp/m.dat"],"apply_fee_delta_priority":true}"#
        )),
        "[\"/tmp/m.dat\",{\"apply_fee_delta_priority\":true}]"
    );
    // The builder itself, on the two shapes without a `params` object.
    let method = rbw_rpc_model::method("echo").unwrap();
    let body = br#"["a"]"#;
    let whole = Span {
        start: 0,
        end: body.len(),
    };
    let parsed = Value::read(body).unwrap();
    assert_eq!(
        forward_params(method, body, Params::Array(whole), &parsed).unwrap(),
        b"[\"a\"]"
    );
    assert_eq!(
        forward_params(method, body, Params::Empty, &Value::array()).unwrap(),
        b"[]"
    );
}

/// TR-081: a descriptor is never forwarded. Without `rbw-util` `generatetodescriptor` is answered by
/// nobody, and `generateblock` reaches the node with an address only
/// (`core:src/rpc/mining.cpp:336-342`).
#[test]
fn a_descriptor_never_reaches_the_node() {
    let f = Fixture::new();
    assert_eq!(
        f.post(r#"{"method":"generatetodescriptor","params":[1,"raw(51)"],"id":1}"#),
        (404, error_body_v1(-32601, "Method not found", ",\"id\":1"))
    );
    for output in ["raw(51)", "wpkh(02aa)#checksum", "addr(bcrt1q)", "("] {
        let body = format!(r#"{{"method":"generateblock","params":["{output}",[]],"id":1}}"#);
        assert_eq!(
            f.post(&body),
            (
                500,
                error_body_v1(
                    -1,
                    "generateblock: a descriptor as output needs rbw-util",
                    ",\"id\":1"
                )
            ),
            "{output}"
        );
        let named = format!(
            r#"{{"method":"generateblock","params":{{"transactions":[],"output":"{output}"}},"id":1}}"#
        );
        assert_eq!(f.post(&named).0, 500, "{output}");
    }
    assert!(f.calls().is_empty());
    assert_eq!(
        f.forwarded(r#"{"method":"generateblock","params":["bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202",[]]}"#),
        r#"["bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202",[]]"#
    );
    assert_eq!(
        f.forwarded(r#"{"method":"generatetoaddress","params":[1,"bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202"]}"#),
        r#"[1,"bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202"]"#
    );
}

/// TR-081, CS-084: with `rbw-util` the node gets the parameters it makes of the client's, which is asked as for
/// a method of its own; and nothing when it refuses them or answers with what is no list.
#[test]
fn the_node_gets_what_rbw_util_makes_of_a_descriptor() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let f = Fixture::with_util({
        let seen = Arc::clone(&seen);
        move |call: &Call| {
            lock(&seen).push((call.method.clone(), call.params.clone()));
            match call.params.as_slice() {
                b"[\"no\"]" => Err(RpcError::new(RpcErrorCode::InvalidAddressOrKey, "no")),
                b"[\"object\"]" => Ok(b"{}".to_vec()),
                b"[\"half\"]" => Ok(b"[1".to_vec()),
                b"[\"more\"]" => Ok(b"[1],\"method\":\"stop\"".to_vec()),
                _ => Ok(b"[1,\"raw(51)\"]".to_vec()),
            }
        }
    });
    let asked = || std::mem::take(&mut *lock(&seen));
    let node = || f.calls();
    let converted = "[1,\"raw(51)\"]".to_owned();

    let (status, _) =
        f.post(r#"{"method":"generatetodescriptor","params":[ 1, "wpkh(\u0061)" ],"id":1}"#);
    assert_eq!(status, 200);
    assert_eq!(
        asked(),
        [(
            b"generatetodescriptor".to_vec(),
            b"[ 1, \"wpkh(\\u0061)\" ]".to_vec()
        )]
    );
    assert_eq!(
        node(),
        [("generatetodescriptor".to_owned(), converted.clone())]
    );

    // `generateblock` has an address or a descriptor, and an address goes as it is.
    f.post(
        r#"{"method":"generateblock","params":{"transactions":[],"output":"combo(02)"},"id":1}"#,
    );
    assert_eq!(
        asked(),
        [(
            b"generateblock".to_vec(),
            br#"{"transactions":[],"output":"combo(02)"}"#.to_vec()
        )]
    );
    assert_eq!(node(), [("generateblock".to_owned(), converted)]);
    f.post(r#"{"method":"generateblock","params":["bcrt1q",[]],"id":1}"#);
    assert!(asked().is_empty());
    assert_eq!(
        node(),
        [("generateblock".to_owned(), "[\"bcrt1q\",[]]".to_owned())]
    );

    for (params, code, message) in [
        ("[\"no\"]", -5, "no"),
        ("[\"object\"]", -32603, "Unexpected answer from rbw-util"),
        ("[\"half\"]", -32603, "Unexpected answer from rbw-util"),
        ("[\"more\"]", -32603, "Unexpected answer from rbw-util"),
    ] {
        let body = format!(r#"{{"method":"generatetodescriptor","params":{params},"id":1}}"#);
        assert_eq!(
            f.post(&body),
            (500, error_body_v1(code, message, ",\"id\":1")),
            "{params}"
        );
    }
    assert!(node().is_empty());

    // Listed with the others; and a node that is not serving is asked last.
    let help = f.post(r#"{"method":"help","params":["generatetodescriptor"],"id":1}"#);
    assert!(
        help.1.contains("generatetodescriptor num_blocks"),
        "{}",
        help.1
    );
    *lock(&f.fault) = Some(LinkFault::NotServing);
    assert_eq!(
        f.post(r#"{"method":"generatetodescriptor","params":[1,"raw(51)"],"id":1}"#),
        (500, error_body_v1(-28, "Waiting for the node", ",\"id\":1"))
    );
}

/// TR-071, TR-104: a call for the node while the node is not serving is `-28`; a call that needs
/// no node is answered as ever.
#[test]
fn a_node_that_is_not_serving_is_28() {
    let f = Fixture::with(&[], false, false);
    assert_eq!(
        f.post(r#"{"method":"getblockcount","id":1}"#),
        (500, error_body_v1(-28, "Waiting for the node", ",\"id\":1"))
    );
    assert_eq!(
        f.post(r#"{"jsonrpc":"2.0","method":"getblockcount","id":1}"#),
        (
            200,
            "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-28,\"message\":\"Waiting for the node\"},\"id\":1}\n"
                .to_owned()
        )
    );
    assert_eq!(f.post(r#"{"method":"getzmqnotifications","id":1}"#).0, 200);
    assert_eq!(f.post(r#"{"method":"nosuchmethod","id":1}"#).0, 404);
    // The parameters are checked first: Core's answer for a bad call does not wait for the node.
    assert_eq!(
        f.post(r#"{"method":"getblockcount","params":[1],"id":1}"#)
            .0,
        500
    );
    assert_eq!(f.calls().len(), 2);
}

/// Section 6.3 of `spec/01-transport.md`: what a client gets for each thing the link cannot
/// deliver. TR-111: for a version 1 request these are all HTTP 500 with a JSON body, which
/// JoinMarket takes as an error of the call, never as a dead server.
#[test]
fn link_faults_are_answered_as_the_spec_says() {
    let f = Fixture::new();
    for (fault, code, message) in [
        (LinkFault::NotServing, -28, "Waiting for the node"),
        // TR-103
        (
            LinkFault::Lost,
            -1,
            "Node RPC connection lost; the call may have run",
        ),
        // TR-105
        (
            LinkFault::Credentials,
            -1,
            "Node RPC rejected the edge's credentials",
        ),
        // TR-106
        (
            LinkFault::Unexpected(Some(404)),
            -1,
            "Unexpected reply from node RPC (HTTP 404)",
        ),
        (
            LinkFault::Unexpected(Some(200)),
            -1,
            "Unexpected reply from node RPC (HTTP 200)",
        ),
        (
            LinkFault::Unexpected(None),
            -1,
            "Unexpected reply from node RPC (not HTTP)",
        ),
        (LinkFault::TooLarge, -1, "Node RPC reply too large"),
        // TR-016: a long poll other than a wait call, ended by the edge's stop
        (LinkFault::ShuttingDown, -9, "Shutting down"),
    ] {
        f.set_fault(Some(fault));
        assert_eq!(
            f.post(r#"{"method":"getblockcount","id":1}"#),
            (500, error_body_v1(code, message, ",\"id\":1")),
            "{fault:?}"
        );
        let (status, reply) = f.post(r#"{"jsonrpc":"2.0","method":"getblockcount","id":1}"#);
        assert_eq!(status, 200, "{fault:?}");
        assert!(reply.contains(&format!("\"code\":{code},")), "{reply}");
        // What the edge answers itself goes on, and so does the next call.
        assert_eq!(f.post(r#"{"method":"getzmqnotifications","id":1}"#).0, 200);
    }
    f.set_fault(None);
    assert_eq!(f.post(r#"{"method":"getblockcount","id":1}"#).0, 200);
}

/// TR-102: a call the node did not admit until the deadline. A request of which nothing has run
/// is answered as Core answers overload, 503 and `Work queue depth exceeded`; in a batch of which
/// something has run, that item and every later one answer `-32603` and do not run.
#[test]
fn a_node_that_admits_nothing_is_cores_overload() {
    let f = Fixture::new();
    f.set_fault(Some(LinkFault::Overloaded));
    let overloaded = (503, "Work queue depth exceeded".to_owned());
    assert_eq!(f.post(r#"{"method":"getblockcount","id":1}"#), overloaded);
    assert_eq!(
        f.post(r#"{"jsonrpc":"2.0","method":"getblockcount","id":1}"#),
        overloaded
    );
    assert_eq!(
        f.post(r#"{"jsonrpc":"2.0","method":"getblockcount"}"#),
        overloaded
    );
    // A batch whose first call for the node is refused, with nothing run before it: the same,
    // also behind items that ran nothing.
    assert_eq!(f.post(r#"[{"method":"getblockcount","id":1}]"#), overloaded);
    assert_eq!(
        f.post(r#"[7,{"method":"nosuchmethod","id":1},{"method":"getblockcount","id":2},{"method":"help","id":3}]"#),
        overloaded
    );
    f.calls();

    // Something ran before: the batch is answered, and nothing runs after the refused item.
    let work_queue = "{\"code\":-32603,\"message\":\"Work queue depth exceeded\"}";
    let body = r#"[{"method":"getzmqnotifications","id":1},
        {"method":"getblockcount","id":2},
        {"jsonrpc":"2.0","method":"getblockhash","params":[0],"id":3},
        {"method":"stop","id":4},
        {"jsonrpc":"2.0","method":"getblockcount"},
        {"id":5},
        {"method":"nosuchmethod","id":6}]"#;
    assert_eq!(
        f.post_as("alice", body),
        (
            200,
            format!(
                "[{{\"result\":[],\"error\":null,\"id\":1}},\
                 {{\"result\":null,\"error\":{work_queue},\"id\":2}},\
                 {{\"jsonrpc\":\"2.0\",\"error\":{work_queue},\"id\":3}},\
                 {{\"result\":null,\"error\":{work_queue},\"id\":4}},\
                 {{\"result\":null,\"error\":{{\"code\":-32600,\"message\":\"Missing method\"}},\"id\":5}},\
                 {{\"result\":null,\"error\":{work_queue},\"id\":6}}]\n"
            ),
            false
        )
    );
    // The node was asked once, for the item that was refused.
    assert_eq!(f.calls(), [("getblockcount".to_owned(), "[]".to_owned())]);
}

/// TR-101 and TR-103: which forwarded calls are long polls, and which may be sent again.
#[test]
fn long_polls_and_read_only_calls_are_marked() {
    let f = Fixture::new();
    let flags = |body: &str| {
        f.post(body);
        let flags = std::mem::take(&mut *lock(&f.flags));
        assert_eq!(flags.len(), 1, "{body}");
        flags[0]
    };
    for (body, long_poll, read_only) in [
        (r#"{"method":"waitfornewblock"}"#, true, false),
        (r#"{"method":"waitforblock","params":["00"]}"#, true, false),
        (
            r#"{"method":"waitforblockheight","params":[5,1000]}"#,
            true,
            false,
        ),
        (
            r#"{"method":"getblocktemplate","params":[{"rules":["segwit"],"longpollid":"x1"}]}"#,
            true,
            false,
        ),
        (
            r#"{"method":"getblocktemplate","params":{"template_request":{"longpollid":"x1"}}}"#,
            true,
            false,
        ),
        (
            r#"{"method":"getblocktemplate","params":[{"rules":["segwit"]}]}"#,
            false,
            false,
        ),
        (
            r#"{"method":"getblocktemplate","params":[{"longpollid":null}]}"#,
            false,
            false,
        ),
        (
            r#"{"method":"getblocktemplate","params":[{}]}"#,
            false,
            false,
        ),
        (r#"{"method":"getblockcount"}"#, false, true),
        (r#"{"method":"getrawmempool","params":[true]}"#, false, true),
        (r#"{"method":"uptime"}"#, false, true),
        (
            r#"{"method":"sendrawtransaction","params":["00"]}"#,
            false,
            false,
        ),
        (
            r#"{"method":"generatetoaddress","params":[1,"a"]}"#,
            false,
            false,
        ),
        (r#"{"method":"setmocktime","params":[0]}"#, false, false),
        (r#"{"method":"ping"}"#, false, false),
    ] {
        assert_eq!(flags(body), (long_poll, read_only), "{body}");
    }
    // The list is closed, sorted, and holds forwarded methods only.
    assert!(READ_ONLY.is_sorted());
    for name in READ_ONLY {
        let method = rbw_rpc_model::method(name).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(route(method), Route::Forward, "{name}");
        assert_eq!(method.owner, Owner::Proxy, "{name}");
    }
    // Every forwarded method whose name says it only reads is on it.
    for method in rbw_rpc_model::methods() {
        if route(method) == Route::Forward
            && method.name.starts_with("get")
            && method.name != "getblocktemplate"
        {
            assert!(READ_ONLY.contains(&method.name), "{}", method.name);
        }
    }
}

/// The local methods through the whole path: `core:test/functional/interface_rpc.py:96-105`
/// (`test_getrpcinfo`), `rpc_help.py:136-150` (the category titles of a build without wallet and
/// external signer, with ZMQ), `rpc_help.py:75` (the conversion dump), TR-072.
#[test]
fn the_local_methods() {
    let f = Fixture::new();
    let result = |body: &str| {
        let (status, reply) = f.post(body);
        assert_eq!(status, 200, "{body}: {reply}");
        let reply = Value::read(reply).unwrap();
        assert!(reply.find_value("error").is_null(), "{body}");
        reply.find_value("result").clone()
    };

    let info = result(r#"{"method":"getrpcinfo","id":1}"#);
    let commands = info.find_value("active_commands");
    assert_eq!(commands.len(), 1);
    assert_eq!(
        commands.at(0).find_value("method").get_str().unwrap(),
        "getrpcinfo"
    );
    assert!(
        commands
            .at(0)
            .find_value("duration")
            .get_int::<i64>()
            .unwrap()
            >= 0
    );
    assert_eq!(
        info.find_value("logpath").get_str().unwrap(),
        "/data/regtest/debug.log"
    );
    // Nothing is left in the list, also not by calls that failed.
    f.post(r#"{"method":"help","params":[1],"id":1}"#);
    f.post(r#"{"method":"getblockhash","params":[42],"id":1}"#);
    assert_eq!(
        result(r#"{"method":"getrpcinfo","id":1}"#)
            .find_value("active_commands")
            .len(),
        1
    );

    let listing = result(r#"{"method":"help","id":1}"#);
    let titles: Vec<&str> = listing
        .get_str()
        .unwrap()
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
    // Every listed method is one this listener answers, and its help is there.
    for line in listing.get_str().unwrap().lines() {
        if line.is_empty() || line.starts_with("==") {
            continue;
        }
        let name = line.split(' ').next().unwrap();
        assert!(
            rbw_rpc_model::method(name).is_some_and(|m| served(m, false, false)),
            "{name}"
        );
        let text = result(&format!(
            r#"{{"method":"help","params":["{name}"],"id":1}}"#
        ));
        assert!(text.get_str().unwrap().starts_with(name), "{name}");
    }
    assert_eq!(
        result(r#"{"method":"help","params":["getbalance"],"id":1}"#)
            .get_str()
            .unwrap(),
        "help: unknown command: getbalance"
    );
    // The dump has every method, those that nobody answers here too, but no wallet's without wallets.
    let dumped = |f: &Fixture| -> Vec<String> {
        let (_, reply) =
            f.post(r#"{"method":"help","params":["dump_all_command_conversions"],"id":1}"#);
        let rows = Value::read(reply).unwrap();
        let name = |row: &Value| row.at(0).get_str().unwrap().to_owned();
        rows.find_value("result")
            .values()
            .iter()
            .map(name)
            .collect()
    };
    let (without, with) = (dumped(&f), dumped(&Fixture::with_wallets()));
    let has = |rows: &[String], method: &str| rows.iter().any(|name| name == method);
    for name in &without {
        let method = rbw_rpc_model::method(name);
        assert!(method.is_some_and(|m| m.owner != Owner::Wallet), "{name}");
    }
    assert!(has(&without, "dumptxoutset") && has(&with, "dumptxoutset"));
    assert!(has(&with, "getbalance"));

    assert_eq!(
        result(r#"{"method":"getzmqnotifications","id":1}"#).len(),
        0
    );
    assert!(result(r#"{"method":"syncwithvalidationinterfacequeue","id":1}"#).is_null());
    let doc = result(r#"{"method":"rpc.discover","id":1}"#);
    assert_eq!(
        doc,
        result(r#"{"method":"getopenrpcinfo","params":{"show_hidden":false},"id":1}"#)
    );
    for entry in doc.find_value("methods").values() {
        let name = entry.find_value("name").get_str().unwrap();
        assert!(
            rbw_rpc_model::method(name).is_some_and(|m| served(m, false, false)),
            "{name}"
        );
    }
    assert!(f.calls().len() == 1, "only getblockhash went to the node");
}

/// TR-072, `spec/07-launcher.md` LA-009: `stop` answers `<CLIENT_NAME> stopping`
/// (`core:src/rpc/server.cpp:158`), and the caller is told that it ran.
#[test]
fn stop_is_answered_and_reported() {
    let mut f = Fixture::new();
    assert_eq!(
        f.post_as("alice", r#"{"method": "stop"}"#),
        (
            200,
            "{\"result\":\"Test Core stopping\",\"error\":null}\n".to_owned(),
            true
        )
    );
    // In a batch, with a wait, as a notification: it ran.
    assert!(
        f.post_as(
            "alice",
            r#"[{"method":"help","id":1},{"method":"stop","params":[1],"id":2}]"#
        )
        .2
    );
    assert_eq!(
        f.post_as(
            "alice",
            r#"{"jsonrpc":"2.0","method":"stop","params":{"wait":1}}"#
        ),
        (204, String::new(), true)
    );
    // A `stop` that did not run is not reported.
    assert!(
        !f.post_as("alice", r#"{"method":"stop","params":["now"]}"#)
            .2
    );
    assert!(!f.post_as("alice", r#"{"method":"stop","params":[1,2]}"#).2);
    assert!(!f.post_as("alice", r#"{"method":"help"}"#).2);
    // Nothing went to the launcher: that is the HTTP handler's to do, after the reply.
    drop(f.rpc);
    assert!(matches!(
        f.launcher.read_message(None),
        Err(rbw_ipc::RecvError::Closed)
    ));
}

/// Core's calls end at their interruption points once `InterruptRPC` ran; `rbw-util` is told.
#[test]
fn an_interruption_reaches_rbw_util() {
    struct Told(std::sync::mpsc::Sender<()>);
    impl rbw_worker::Handler for Told {
        fn call(&self, call: &Call) -> Result<Vec<u8>, RpcError> {
            Ok(call.params.clone())
        }
        fn interrupt(&self) {
            let _ = self.0.send(());
        }
    }
    let (sender, told) = std::sync::mpsc::channel();
    let (edge_end, util_end) = UnixStream::pair().unwrap();
    let serving = thread::spawn(move || {
        rbw_worker::serve(&util_end, NonZeroUsize::MIN, &Told(sender)).unwrap();
    });
    let f = Fixture::build(
        &[],
        false,
        true,
        Some(Client::new(edge_end).unwrap()),
        false,
    );
    assert!(told.try_recv().is_err());
    f.rpc.interrupt(&f.log);
    told.recv().unwrap();
    // It still answers.
    let (status, body) = f.post(r#"{"method":"verifymessage","params":["a","b","c"],"id":1}"#);
    assert_eq!(status, 200, "{body}");
    drop(f);
    drop(told);
    drop(serving);
}
