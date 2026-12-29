//! HTTP over real TCP against the real `rbw-edge` binary, and against the same `main` with test
//! handlers where a check needs a handler. The checks that mirror `interface_http.py` or
//! `httpserver_tests.cpp` of Core v32.1 name the file and line.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::{ErrorKind, Write};
use std::thread;
use std::time::{Duration, Instant};

use common::{Binary, Edge, End, Http, MAX_BODY_SIZE, PATIENCE, assert_reply, config, get, header};
use rbw_http::BodyFraming;
use rbw_ipc::Message;

/// Core's `MAX_HEADERS_SIZE` (`core:src/httpserver.h:78`).
const MAX_HEADERS_SIZE: usize = 8192;

/// `-rpcservertimeout` in the idle tests, in seconds: Core's test uses the same
/// (`core:test/functional/interface_http.py:26`).
const TIMEOUT: u32 = 2;

/// Long enough for the server's 50 ms turn to have come several times.
const A_WHILE: Duration = Duration::from_millis(400);

/// A reply waits until the launcher has the lines before it in `debug.log` (`spec/07-launcher.md` LA-214), and only when
/// there are any; `shutdown` ends the wait.
#[test]
fn a_reply_comes_after_its_lines_are_logged() {
    let (mut edge, addr) = Edge::start_one(Binary::Product, config());
    // The answers of the harness come at once.
    assert_reply(&Http::connect(addr).request(get("/none")), 404, b"");

    edge.keep_log_sync();
    let mut client = Http::connect(addr);
    // The edge serves a moment before it begins to ask: a reply of that moment waits for nothing.
    let mut early = 0;
    loop {
        client.send(get("/none"));
        // Less than what a reply waits at most.
        if client.is_quiet_for(Duration::from_millis(200)) {
            break;
        }
        assert_reply(&client.reply(), 404, b"");
        early += 1;
        assert!(early < 1000, "no reply waits\n{}", edge.log_text());
    }
    let asked = |edge: &mut Edge| match edge.recv() {
        Ok(Message::LogSync { seq }) => seq,
        other => panic!("no log_sync: {other:?}\n{}", edge.log_text()),
    };
    let seq = asked(&mut edge);
    edge.send(&Message::LogSynced { seq });
    assert_reply(&client.reply(), 404, b"");

    // That quiet would also be there if the reply before had gone out first and the edge had asked only then: the thread
    // that writes these replies waits, and with it every request. So once more, with no question left open.
    while let Ok(Some(seq)) = edge.log_sync_within(A_WHILE) {
        edge.send(&Message::LogSynced { seq });
    }
    client.send(get("/none"));
    let seq = asked(&mut edge);
    assert!(
        client.is_quiet_for(Duration::from_millis(200)),
        "the reply is there before the launcher has the lines"
    );
    edge.send(&Message::LogSynced { seq });
    assert_reply(&client.reply(), 404, b"");

    // A launcher that says nothing holds a reply for a second.
    let begun = Instant::now();
    client.send(get("/none"));
    assert_reply(&client.reply(), 404, b"");
    assert!(begun.elapsed() >= Duration::from_millis(900));
    edge.shutdown();

    // Nothing is logged, nothing is asked.
    let mut silent = config();
    silent.log = Vec::new();
    let (mut edge, addr) = Edge::start_one(Binary::Product, silent);
    edge.keep_log_sync();
    let mut client = Http::connect(addr);
    let _ = client.request(get("/none"));
    // What the start logged may be asked about once.
    if let Ok(Some(seq)) = edge.log_sync_within(A_WHILE) {
        edge.send(&Message::LogSynced { seq });
    }
    assert_reply(&client.request(get("/none")), 404, b"");
    assert_eq!(edge.log_sync_within(A_WHILE), Ok(None));
    edge.shutdown();
}

/// `check_default_connection`, `check_keepalive_connection` and `check_close_connection`
/// (`core:test/functional/interface_http.py:168-223`), and HTTP/1.0 (`spec/01-transport.md` TR-009,
/// `core:src/httpserver.cpp:553-599`, `:1328-1337`). The replies are the 404 of a path nobody
/// registered; `tests/rpc.rs` repeats the three checks with a JSON-RPC answer in their place.
#[test]
fn only_the_request_decides_whether_the_connection_stays_open() {
    let (edge, addr) = Edge::start_one(Binary::Product, config());

    // HTTP/1.1 without a `Connection` header, twice on one connection.
    let mut client = Http::connect(addr);
    for _ in 0..2 {
        let reply = client.request(get("/none"));
        assert_reply(&reply, 404, b"");
        assert_eq!((reply.version.major, reply.version.minor), (1, 1));
        assert_eq!(header(&reply, "Connection"), None);
        assert_eq!(header(&reply, "Content-Length"), Some("0"));
        assert!(header(&reply, "Date").is_some_and(|date| date.ends_with(" GMT")));
        assert!(
            client.is_quiet_for(A_WHILE),
            "closed after a keep-alive reply"
        );
    }

    // `Connection: keep-alive`, twice.
    let mut client = Http::connect(addr);
    for _ in 0..2 {
        let reply = client.request("GET /none HTTP/1.1\r\nConnection: keep-alive\r\n\r\n");
        assert_reply(&reply, 404, b"");
        assert!(client.is_quiet_for(A_WHILE));
    }

    // `Connection: close`: the reply says so and the server closes once it is written.
    let mut client = Http::connect(addr);
    let reply = client.request("GET /none HTTP/1.1\r\nConnection: close\r\n\r\n");
    assert_reply(&reply, 404, b"");
    assert_eq!(header(&reply, "Connection"), Some("close"));
    assert_eq!(client.end(), End::Closed);

    // HTTP/1.0: no `Date`, no `Content-Length`, and the end of the connection ends the body.
    let mut client = Http::connect(addr);
    let reply = client.request("GET /none HTTP/1.0\r\n\r\n");
    assert_reply(&reply, 404, b"");
    assert_eq!((reply.version.major, reply.version.minor), (1, 0));
    assert_eq!(reply.framing, BodyFraming::UntilClose);
    assert_eq!(header(&reply, "Date"), None);
    assert_eq!(header(&reply, "Connection"), None);

    // HTTP/1.0 with `Connection: keep-alive` stays open and says so.
    let mut client = Http::connect(addr);
    for _ in 0..2 {
        let reply = client.request("GET /none HTTP/1.0\r\nConnection: keep-alive\r\n\r\n");
        assert_reply(&reply, 404, b"");
        assert_eq!(header(&reply, "Connection"), Some("keep-alive"));
        assert_eq!(header(&reply, "Content-Length"), Some("0"));
        assert_eq!(header(&reply, "Date"), None);
        assert!(client.is_quiet_for(A_WHILE));
    }

    // The reply's version is the request's.
    let reply = Http::connect(addr).request("GET /none HTTP/1.7\r\n\r\n");
    assert_eq!((reply.status, reply.version.minor), (404, 7));
    edge.shutdown();
}

/// `http_server_socket_tests` (`core:src/test/httpserver_tests.cpp:780-904`) over a real socket: a
/// request as `bitcoin-cli` sends it is read, its handler's reply comes back as exactly the 146 bytes
/// Core's test counts (`:875-888`; here in the order Core's writer gives them), with the `Date` of the
/// fixed clock, and the connection is closed because the request said so (`:890-896`). The request is
/// Core's (`:19-26`) with the target and body of this test's echo handler, and without its
/// `Authorization` header, which nothing reads at this step.
#[test]
fn a_reply_is_byte_for_byte_cores() {
    let (edge, addr) = Edge::start_one(Binary::TestHandlers, config());
    let mut client = Http::connect(addr);
    let port = client.port();
    client.send(
        "POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: 7\r\n\r\n874140\n",
    );
    let mut actual = Vec::new();
    std::io::Read::read_to_end(&mut client.stream, &mut actual).unwrap();
    let expected = "HTTP/1.1 200 OK\r\n\
                    Date: Wed, 11 Dec 2024 00:47:09 GMT\r\n\
                    Content-Length: 7\r\n\
                    Content-Type: text/html; charset=ISO-8859-1\r\n\
                    Connection: close\r\n\
                    \r\n\
                    874140\n";
    assert_eq!(String::from_utf8_lossy(&actual), expected);
    assert_eq!(actual.len(), 146);
    // `core:src/test/httpserver_tests.cpp:848-853`: the peer as the server names it.
    edge.wait_log(&format!(
        "http debug Received a POST request for /echo from 127.0.0.1:{port} (id=0)"
    ));
    edge.shutdown();
}

/// `check_disallowed_http_methods` and `check_path_traversal`
/// (`core:test/functional/interface_http.py:512-540`), `spec/01-transport.md` TR-006 and TR-007: an
/// unknown method is 405 before routing (`core:src/httpserver.cpp:138-144`), a path nobody registered
/// is 404 (`:197-199`), and a registered path is matched exactly or as a prefix (`:152-161`). The last
/// row of Core's method list, GET on `/`, is the RPC handler's 405: `tests/rpc.rs`.
#[test]
fn unknown_methods_are_405_and_unregistered_paths_404() {
    let (edge, addr) = Edge::start_one(Binary::TestHandlers, config());
    let mut client = Http::connect(addr);
    for method in ["TRACE", "CONNECT", "DELETE", "PATCH", "OPTIONS", "get", ""] {
        // `/echo` is registered: the method is refused before the path is looked at.
        let reply = client.request(format!("{method} /echo HTTP/1.1\r\nHost: test\r\n\r\n"));
        assert_reply(&reply, 405, b"");
        assert_eq!(
            header(&reply, "Cache-Control"),
            Some("no-store"),
            "{method}"
        );
        assert_eq!(
            header(&reply, "Content-Type"),
            Some("text/html; charset=ISO-8859-1")
        );
    }
    let port = client.port();
    edge.wait_log_count(
        &format!(
            "http debug HTTP request from 127.0.0.1:{port} rejected: Unknown HTTP request method"
        ),
        7,
    );

    for path in [
        "/../etc/passwd",
        "/../../etc/shadow",
        "/%2e%2e/%2e%2e/etc/passwd",
        "/..%2Fetc%2Fpasswd",
        "/.%2e/.%2e/etc/passwd",
        "/valid/../../../etc/passwd",
        "//",
        "/?x",
        "/wallet",
        "/echo/",
        "/echo?x=1",
        "/ECHO",
        "/bytes",
        "http://test/echo",
    ] {
        let reply = client.request(get(path));
        assert_reply(&reply, 404, b"");
        assert_eq!(header(&reply, "Cache-Control"), Some("no-store"), "{path}");
    }

    // The handlers themselves: an exact match, and a prefix with the rest of the target as its path.
    let reply = client.request("PUT /echo HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello");
    assert_reply(&reply, 200, b"hello");
    assert_eq!(header(&reply, "Cache-Control"), None);
    assert_reply(&client.request(get("/bytes/3")), 200, b"xxx");
    let log = edge.shutdown();
    assert!(
        log.iter()
            .any(|l| l == "http debug Registering HTTP handler for /echo (exactmatch 1)"),
        "{}",
        log.join("\n")
    );
    assert!(
        log.iter()
            .any(|l| l == "http debug Registering HTTP handler for /bytes/ (exactmatch 0)")
    );
}

/// `check_null_byte_in_uri`, `check_invalid_http_version`, `check_duplicate_content_length` and
/// `check_whitespace_in_headers` (`core:test/functional/interface_http.py:579-645`), with
/// `send_bad_and_tolerate_disconnect` (`:112-126`): each request is answered 400, Core's log line for
/// the reply is written, and the connection is dropped (`spec/01-transport.md` TR-003 to TR-005;
/// `core:src/httpserver.cpp:1110-1121`).
#[test]
fn an_unreadable_request_gets_a_400_and_the_connection_is_dropped() {
    let (edge, addr) = Edge::start_one(Binary::Product, config());
    let cases: [(&[u8], &str); 9] = [
        (
            b"GET /safe\x00/../etc/passwd HTTP/1.1\r\nHost: test\r\n\r\n",
            "Invalid request line contains NUL",
        ),
        (b"GET / \r\n\r\n", "HTTP request line too short"),
        (b"GET / HTTP/9.9\r\nHost: localhost\r\n\r\n", "HTTP bad version"),
        (b"GET / HTTP/INVALID\r\nHost: localhost\r\n\r\n", ""),
        (b"GET / NOTHTTP/1.1\r\nHost: localhost\r\n\r\n", ""),
        (
            b"POST / HTTP/1.1\r\nContent-Length: 26\r\nContent-Length: 999\r\n\r\n{\"method\":\"getblockcount\"}",
            "Differing Content-Length values",
        ),
        (
            b"POST / HTTP/1.1\r\nAuthorization : Basic dTpw\r\nContent-Length: 2\r\n\r\n{}",
            "Invalid header field-name contains whitespace",
        ),
        (
            b"POST / HTTP/1.1\r\nAuthorization: Basic \r\n dTpw\r\nContent-Length: 2\r\n\r\n{}",
            "",
        ),
        (b"POST / HTTP/1.1\r\nContent-Length: 2x\r\n\r\n{}", "Cannot parse Content-Length value"),
    ];
    for (request, what) in cases {
        let shown = String::from_utf8_lossy(request).into_owned();
        let mut client = Http::connect(addr);
        let port = client.port();
        let reply = client.request(request);
        assert_reply(&reply, 400, b"");
        assert_eq!(
            (reply.version.major, reply.version.minor),
            (1, 1),
            "{shown:?}"
        );
        assert_eq!(
            header(&reply, "Cache-Control"),
            Some("no-store"),
            "{shown:?}"
        );
        client.end();
        let error = edge.wait_log(&format!(
            "http debug Error reading HTTP request from client 127.0.0.1:{port} (id="
        ));
        assert!(
            error.ends_with(&format!("): {what}")) || what.is_empty(),
            "{error}"
        );
        // `core:test/functional/interface_http.py:121`
        edge.wait_log(&format!("to send buffer for client 127.0.0.1:{port} (id="))
            .find("http debug HTTPResponse (status code: 400 size: ")
            .unwrap_or_else(|| panic!("{shown:?}\n{}", edge.log_text()));
        edge.wait_log(&format!(
            "http debug Disconnecting HTTP client 127.0.0.1:{port} (id="
        ));
    }

    // The 400 is built from the request as far as it was read: an HTTP/1.0 request line that was
    // read gives an HTTP/1.0 reply (`core:src/httpserver.cpp:1119`).
    let mut client = Http::connect(addr);
    let reply = client.request("GET / HTTP/1.0\r\nno colon here\r\n\r\n");
    assert_reply(&reply, 400, b"");
    assert_eq!(reply.version.minor, 0);
    assert_eq!(reply.framing, BodyFraming::UntilClose);
    edge.shutdown();
}

/// `check_excessive_request_size` (`core:test/functional/interface_http.py:226-300`) and the second
/// half of `check_chunked_transfer` (`:377-416`): the limits of a line, of the header block and of the
/// body, each just kept and just broken. Where Core's test expects 200 from the RPC handler this
/// expects the 404 of a server without one: the request was read whole either way.
#[test]
fn the_size_limits_are_cores() {
    let (edge, addr) = Edge::start_one(Binary::Product, config());

    // A long target below the limit, and one of the limit's own length.
    let reply =
        Http::connect(addr).request(get(&format!("/{}", "x".repeat(MAX_HEADERS_SIZE - 1000))));
    assert_reply(&reply, 404, b"");
    let mut client = Http::connect(addr);
    assert_reply(
        &client.request(get(&format!("/{}", "x".repeat(MAX_HEADERS_SIZE)))),
        400,
        b"",
    );
    client.end();
    edge.wait_log("): max_line_length exceeded by LineReader");

    // Many short header lines, below and above the limit for all of them together.
    let many = |lines: usize| {
        let headers: String = (0..lines)
            .map(|i| format!("header_{i:04}: foo\r\n"))
            .collect();
        format!("GET /x HTTP/1.1\r\n{headers}\r\n")
    };
    let line = "header_0000: foo\r\n".len();
    let reply = Http::connect(addr).request(many((MAX_HEADERS_SIZE - 1000) / line));
    assert_reply(&reply, 404, b"");
    let mut client = Http::connect(addr);
    assert_reply(&client.request(many(MAX_HEADERS_SIZE / line + 1)), 400, b"");
    client.end();
    edge.wait_log("): HTTP headers exceed size limit");

    // A body of exactly the limit is read whole and answered.
    let mut client = Http::connect(addr);
    client.send(format!(
        "POST /x HTTP/1.1\r\nContent-Length: {MAX_BODY_SIZE}\r\n\r\n"
    ));
    client.send(vec![b'0'; MAX_BODY_SIZE]);
    assert_reply(&client.reply(), 404, b"");

    // One byte more is refused when the headers are in, before any byte of the body is sent.
    let mut client = Http::connect(addr);
    let port = client.port();
    let reply = client.request(format!(
        "POST /x HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
        MAX_BODY_SIZE + 1
    ));
    assert_reply(&reply, 413, b"");
    assert_eq!(reply.reason, b"Content too large");
    assert_eq!(header(&reply, "Cache-Control"), Some("no-store"));
    assert_eq!(client.end(), End::Closed);
    edge.wait_log(&format!(
        "http debug HTTP request body too large from client 127.0.0.1:{port} (id="
    ));
    edge.wait_log("): Max body size exceeded");

    // A chunk that would take the body over the limit is refused at its size line.
    let mut client = Http::connect(addr);
    client.send("POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n0123456789abcdef\r\n");
    let reply = client.request(format!("{:x}\r\n", MAX_BODY_SIZE - 15));
    assert_reply(&reply, 413, b"");
    assert_eq!(client.end(), End::Closed);
    edge.wait_log("): Chunk will exceed max body size");
    edge.shutdown();
}

/// The first half of `check_chunked_transfer` and `check_request_smuggling_cl_te`
/// (`core:test/functional/interface_http.py:355-375`, `:543-576`): a chunked body is put together,
/// and `Transfer-Encoding` wins over `Content-Length`. The handler echoes the body it was given.
#[test]
fn a_chunked_body_is_read_whole_and_transfer_encoding_wins() {
    let (edge, addr) = Edge::start_one(Binary::TestHandlers, config());
    let mut client = Http::connect(addr);
    let parts: [Vec<u8>; 6] = [
        b"{\"method\": \"submitblock\", \"params\": [\"".to_vec(),
        vec![b'0'; 1_000_000],
        vec![b'1'; 1_000_000],
        vec![b'2'; 1_000_000],
        vec![b'3'; 1_000_000],
        b"\"]}".to_vec(),
    ];
    client.send("POST /echo HTTP/1.1\r\nHost: test\r\nTransfer-encoding: chunked\r\n\r\n");
    for part in &parts {
        client.send(format!("{:X}\r\n", part.len()));
        client.send(part);
        client.send("\r\n");
    }
    client.send("0\r\n\r\n");
    let reply = client.reply();
    assert_eq!(reply.status, 200);
    assert!(
        reply.body == parts.concat(),
        "{} bytes came back",
        reply.body.len()
    );

    // Content-Length says 4, which is the length of the chunk-size line alone.
    let body = b"{\"method\":\"getblockcount\"}";
    let mut request = format!(
        "POST /echo HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    request.extend_from_slice(b"\r\n0\r\n\r\n");
    assert_reply(&client.request(request), 200, body);
    // Nothing of it was left over to be taken for a second request.
    assert_reply(&client.request(get("/bytes/2")), 200, b"xx");
    edge.shutdown();
}

/// `check_pipelining`, without and with an invalid second request
/// (`core:test/functional/interface_http.py:303-352`; `spec/01-transport.md` TR-010): one request of
/// a connection is in flight at a time, the next is not even parsed before the reply to the first is
/// queued (`core:src/httpserver.cpp:1087-1090`), and a bad request behind a slow one is refused only
/// after the slow one's reply.
#[test]
fn pipelined_requests_are_answered_in_order_one_at_a_time() {
    let (edge, addr) = Edge::start_one(Binary::TestHandlers, config());
    let mut other = Http::connect(addr);

    let mut client = Http::connect(addr);
    client.send(get("/hold/first") + &get("/bytes/3"));
    edge.wait_log("rpc debug test handler started for /hold/first");
    assert!(client.is_quiet_for(A_WHILE));
    assert_eq!(
        edge.count_log("request for /bytes/3 "),
        0,
        "{}",
        edge.log_text()
    );
    assert_reply(&other.request(get("/release/first")), 200, b"ok\n");
    assert_reply(&client.reply(), 200, b"released\n");
    assert_reply(&client.reply(), 200, b"xxx");

    let mut client = Http::connect(addr);
    let port = client.port();
    let bad = format!(
        "POST /{} HTTP/1.1\r\nContent-Length: 2\r\n\r\n{{}}",
        "x".repeat(MAX_HEADERS_SIZE * 2)
    );
    client.send(get("/hold/second") + &bad);
    edge.wait_log("rpc debug test handler started for /hold/second");
    assert!(client.is_quiet_for(A_WHILE));
    let refusal = format!("http debug Error reading HTTP request from client 127.0.0.1:{port} ");
    assert_eq!(edge.count_log(&refusal), 0, "{}", edge.log_text());
    assert_reply(&other.request(get("/release/second")), 200, b"ok\n");
    assert_reply(&client.reply(), 200, b"released\n");
    assert_reply(&client.reply(), 400, b"");
    client.end();
    edge.wait_log(&refusal);
    edge.shutdown();
}

/// `check_idle_timeout` (`core:test/functional/interface_http.py:426-450`; `spec/01-transport.md`
/// TR-011): a request that is never finished is dropped after `-rpcservertimeout`, not at once; a
/// complete one is answered and its connection is still open afterwards.
#[test]
fn an_unfinished_request_is_dropped_after_the_idle_timeout() {
    let mut config = config();
    config.limits.rpc_server_timeout = TIMEOUT;
    let (edge, addr) = Edge::start_one(Binary::Product, config);

    let mut client = Http::connect(addr);
    let port = client.port();
    let started = Instant::now();
    client.send("GET /test1 HTTP/1.1\r\nHost: somehost\r\n");
    assert_eq!(client.end(), End::Closed);
    let took = started.elapsed();
    // Core counts whole seconds: the drop comes between the timeout and one second more after the
    // last byte, plus the server's turn.
    assert!(
        took >= Duration::from_secs(TIMEOUT.into()) && took < PATIENCE,
        "{took:?}"
    );
    edge.wait_log(&format!(
        "http debug HTTP client idle timeout 127.0.0.1:{port} (id=0)"
    ));

    let mut client = Http::connect(addr);
    let reply = client.request("GET /test2 HTTP/1.1\r\nHost: somehost\r\n\r\n");
    assert_reply(&reply, 404, b"");
    assert!(client.is_quiet_for(Duration::from_millis(100)));
    edge.shutdown();
}

/// `check_server_busy_idle_timeout` (`core:test/functional/interface_http.py:453-473`): a connection
/// whose request is with a worker for longer than the timeout is not dropped
/// (`core:src/httpserver.cpp:1173-1175`); once answered it is idle, and then it is.
#[test]
fn a_request_in_flight_is_not_timed_out() {
    let mut config = config();
    config.limits.rpc_server_timeout = TIMEOUT;
    let (edge, addr) = Edge::start_one(Binary::TestHandlers, config);
    let mut client = Http::connect(addr);
    // Longer than the timeout and a second, as in Core's test.
    client.send(get("/sleep/3300"));
    assert_reply(&client.reply(), 200, b"slept\n");
    let answered = Instant::now();
    assert!(client.is_quiet_for(Duration::from_millis(100)));
    assert_eq!(client.end(), End::Closed);
    // Not at once: Core's test allows a second less than the timeout, for the jitter between the
    // server writing the reply and this thread reading it.
    let took = answered.elapsed();
    assert!(
        took >= Duration::from_secs(1) && took < PATIENCE,
        "{took:?}"
    );
    let log = edge.shutdown();
    assert_eq!(
        log.iter()
            .filter(|l| l.contains("http debug HTTP client idle timeout"))
            .count(),
        1,
        "{}",
        log.join("\n")
    );
}

/// `check_connection_limit` (`core:test/functional/interface_http.py:648-721`;
/// `spec/01-transport.md` TR-012): at `-rpcmaxconnections` the server stops accepting; one more
/// client connects, because the kernel takes it, but is not read from until one of the others leaves
/// (`core:src/httpserver.cpp:994-1016`).
#[test]
fn clients_over_the_connection_cap_wait_unaccepted() {
    let mut config = config();
    config.limits.rpc_max_connections = 3;
    let (edge, addr) = Edge::start_one(Binary::Product, config);
    let accepted = "http debug HTTP Connection accepted from";

    let mut clients: Vec<Http> = (0..3).map(|_| Http::connect(addr)).collect();
    for client in &mut clients {
        assert_reply(&client.request(get("/none")), 404, b"");
    }
    edge.wait_log_count(accepted, 3);

    let mut waiting = Http::connect(addr);
    waiting.send(get("/waiting"));
    assert!(
        waiting.is_quiet_for(Duration::from_secs(1)),
        "served over the cap"
    );
    assert_eq!(edge.count_log(accepted), 3, "{}", edge.log_text());
    assert_eq!(edge.count_log("/waiting"), 0, "{}", edge.log_text());

    // All original clients are still connected.
    for client in &mut clients {
        assert_reply(&client.request(get("/none")), 404, b"");
    }
    // One leaves; the waiting one is accepted and answered.
    drop(clients.pop());
    assert_reply(&waiting.reply(), 404, b"");
    edge.wait_log_count(accepted, 4);
    edge.shutdown();
}

/// `check_slow_read_throttle` (`core:test/functional/interface_http.py:845-903`;
/// `spec/01-transport.md` TR-010): a client that pipelines requests for large replies and reads none
/// is served until more than 32 MiB of replies wait unsent, and no further
/// (`core:src/httpserver.cpp:1131-1134`); reading pulls out the cork, and every reply arrives whole.
/// This is also where a reply leaves in many partial writes (`core:src/httpserver.cpp:1313-1342`).
#[test]
fn replies_stop_being_made_while_more_than_32_mib_wait_unsent() {
    const SIZE: usize = 8 * 1024 * 1024;
    const REQUESTS: usize = 12;
    let (edge, addr) = Edge::start_one(Binary::TestHandlers, config());
    let mut client = Http::connect(addr);
    let uri = format!("/bytes/{SIZE}");
    client.send(get(&uri).repeat(REQUESTS));

    // Wait until the number of requests handed to a worker stops growing.
    let handled = format!("http debug Received a GET request for {uri} ");
    let min_count = MAX_BODY_SIZE / SIZE;
    let deadline = Instant::now() + PATIENCE;
    let (mut count, mut same_since) = (0, Instant::now());
    while count <= min_count || same_since.elapsed() < Duration::from_secs(2) {
        assert!(
            Instant::now() < deadline,
            "{count} handled\n{}",
            edge.log_text()
        );
        thread::sleep(Duration::from_millis(50));
        let now = edge.count_log(&handled);
        if now != count {
            (count, same_since) = (now, Instant::now());
        }
    }
    assert!(
        count < REQUESTS,
        "the whole batch of {REQUESTS} was handled: nothing was held back"
    );

    // Drain: every reply arrives, complete.
    for i in 0..REQUESTS {
        let reply = client.reply();
        assert_eq!((reply.status, reply.body.len()), (200, SIZE), "reply {i}");
        assert!(reply.body.iter().all(|&c| c == b'x'), "reply {i}");
    }
    edge.wait_log_count(&handled, REQUESTS);
    assert!(client.is_quiet_for(Duration::from_millis(100)));
    // The connection is not left waiting to send with nothing to send: the fault that
    // `http_socket_error_tests` guards against (`core:src/test/httpserver_tests.cpp:1021-1046`).
    assert_reply(&client.request(get("/bytes/1")), 200, b"x");
    edge.shutdown();
}

/// `check_pipelined_data_is_throttled` (`core:test/functional/interface_http.py:724-842`): while a
/// request is in flight the server reads at most once more from its connection, at most 64 KiB
/// (`core:src/httpserver.cpp:1043-1049`, `:933`), and whatever else the client sends stays in the
/// kernel until the client cannot send any more. Core's test reads the same log line (`:811`).
#[test]
fn nothing_more_is_read_from_a_connection_while_its_request_is_in_flight() {
    let (edge, addr) = Edge::start_one(Binary::TestHandlers, config());
    let mut client = Http::connect(addr);
    let port = client.port();
    let first = get("/hold/flood");
    client.send(&first);
    edge.wait_log("rpc debug test handler started for /hold/flood");

    // A second request with a body of 32 MiB, pushed until the socket takes no more for a while.
    client.send(format!(
        "POST /echo HTTP/1.1\r\nContent-Length: {MAX_BODY_SIZE}\r\n\r\n"
    ));
    client.stream.set_nonblocking(true).unwrap();
    let chunk = vec![b'0'; 1 << 16];
    let (mut sent, mut blocked_since) = (0usize, None);
    loop {
        match client.stream.write(&chunk) {
            Ok(n) => {
                sent += n;
                blocked_since = None;
                assert!(
                    sent + chunk.len() <= MAX_BODY_SIZE,
                    "the client could send {sent} bytes: the server is not holding back"
                );
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                let since = *blocked_since.get_or_insert_with(Instant::now);
                if since.elapsed() > Duration::from_secs(2) {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => panic!("flooding: {error}"),
        }
    }
    client.stream.set_nonblocking(false).unwrap();

    // What the server read from this connection, by its own account.
    let prefix = format!(" bytes from 127.0.0.1:{port} (id=0): total=");
    let totals: Vec<usize> = edge
        .log_lines()
        .iter()
        .filter_map(|line| line.split_once(&prefix))
        .filter_map(|(_, rest)| rest.split_once(" buffered="))
        .map(|(total, _)| total.parse().unwrap())
        .collect();
    let read = totals.iter().copied().max().unwrap();
    assert!(
        read <= first.len() + 0x10000 && read < sent,
        "the server read {read} bytes of {sent} sent while busy: {totals:?}"
    );

    // The request in flight is answered; the flood was not in its way.
    assert_reply(
        &Http::connect(addr).request(get("/release/flood")),
        200,
        b"ok\n",
    );
    assert_reply(&client.reply(), 200, b"released\n");
    drop(client);
    edge.shutdown();
}

/// `spec/01-transport.md` TR-013 (`test_work_queue_exceeded` of `interface_rpc.py` needs the RPC
/// handler and waits for step S12): with one worker and `-rpcworkqueue=1`, one request runs, one
/// waits, and the next is refused with 503 and Core's body and warning
/// (`core:src/httpserver.cpp:166-170`). Requests being run are not counted, only those that wait
/// (`core:src/util/threadpool.h:274`). The refused client keeps its connection.
#[test]
fn a_full_work_queue_answers_503() {
    let mut config = config();
    config.limits.rpc_threads = 1;
    config.limits.rpc_work_queue = 1;
    let (edge, addr) = Edge::start_one(Binary::TestHandlers, config);
    let (mut running, mut waiting, mut refused) = (
        Http::connect(addr),
        Http::connect(addr),
        Http::connect(addr),
    );

    running.send(get("/sleep/5000"));
    edge.wait_log("rpc debug test handler started for /sleep/5000");
    waiting.send(get("/bytes/1"));
    edge.wait_log("http debug Received a GET request for /bytes/1 ");
    let reply = refused.request(get("/bytes/2"));
    assert_reply(&reply, 503, b"Work queue depth exceeded");
    assert_eq!(header(&reply, "Cache-Control"), Some("no-store"));
    assert_eq!(header(&reply, "Content-Length"), Some("25"));
    edge.wait_log(
        "all warning Request rejected because http work queue depth exceeded, it can be increased \
         with the -rpcworkqueue= setting",
    );

    assert_reply(&running.reply(), 200, b"slept\n");
    assert_reply(&waiting.reply(), 200, b"x");
    assert_reply(&refused.request(get("/bytes/2")), 200, b"xx");
    let log = edge.shutdown();
    assert!(
        log.iter()
            .any(|l| l == "http debug set work queue of depth 1")
    );
    assert!(
        log.iter()
            .any(|l| l == "all info Starting HTTP server with 1 worker threads")
    );
}

/// `spec/01-transport.md` TR-014 (`probe:edge-internal-fault`): a handler that fails is answered 500
/// with `Connection: close` and `Cache-Control: no-store` and Core's warning
/// (`core:src/httpserver.cpp:172-188`); the header is only a header, the connection follows the
/// request (`:592-599`). A panic is Core's `catch (...)`, and so is a handler that returns without a
/// reply. A handler cannot put two replies on a connection.
#[test]
fn a_failing_handler_is_answered_500_and_the_connection_follows_the_request() {
    let (edge, addr) = Edge::start_one(Binary::TestHandlers, config());
    let mut client = Http::connect(addr);
    for (path, body) in [
        ("/fail", "the handler failed"),
        ("/panic", "unknown error"),
        ("/silent", "unknown error"),
    ] {
        let reply = client.request(get(path));
        assert_reply(&reply, 500, body.as_bytes());
        assert_eq!(header(&reply, "Connection"), Some("close"), "{path}");
        assert_eq!(header(&reply, "Cache-Control"), Some("no-store"), "{path}");
        // Still open, and still served.
        assert_reply(&client.request(get("/bytes/1")), 200, b"x");
    }
    assert_reply(&client.request(get("/twice")), 200, b"first\n");
    assert_reply(&client.request(get("/bytes/2")), 200, b"xx");

    // With `Connection: close` in the request the connection is closed after the 500.
    let reply = client.request("GET /panic HTTP/1.1\r\nConnection: close\r\n\r\n");
    assert_reply(&reply, 500, b"unknown error");
    assert_eq!(reply.headers.find_all(b"Connection"), [b"close"]);
    assert_eq!(client.end(), End::Closed);

    let log = edge.shutdown();
    let has = |line: &str| assert!(log.iter().any(|l| l == line), "{line}\n{}", log.join("\n"));
    has(
        "all warning Unexpected error while processing request for '/fail'. Error msg: 'the handler failed'",
    );
    has("all warning Unknown error while processing request for '/panic'");
    has("all warning Unknown error while processing request for '/silent'");
    has(
        "all warning Unexpected error while processing request for '/twice'. Error msg: 'failed after replying'",
    );
    // The panic itself is one line of the log contract, and nothing else reached standard error.
    let panics: Vec<&String> = log
        .iter()
        .filter(|l| l.contains("rbw-edge: panic at "))
        .collect();
    assert_eq!(panics.len(), 2, "{}", log.join("\n"));
    assert!(
        panics
            .iter()
            .all(|l| l.starts_with("all error rbw-edge: panic at ")
                && l.ends_with(": the handler panicked")),
        "{panics:?}"
    );
}

/// A client that closes while its request is with a worker is dropped when the socket thread reads
/// the end of its stream (`core:src/httpserver.cpp:950-956`), and the reply made for it later goes
/// nowhere (`:601-603`). The server goes on.
#[test]
fn a_reply_for_a_client_that_left_is_dropped() {
    let (edge, addr) = Edge::start_one(Binary::TestHandlers, config());
    let mut client = Http::connect(addr);
    let port = client.port();
    client.send(get("/hold/gone"));
    edge.wait_log("rpc debug test handler started for /hold/gone");
    drop(client);
    edge.wait_log(&format!(
        "http debug Received EOF from 127.0.0.1:{port} (id=0)"
    ));
    edge.wait_log(&format!(
        "http debug Disconnecting HTTP client 127.0.0.1:{port} (id=0)"
    ));

    let mut other = Http::connect(addr);
    assert_reply(&other.request(get("/release/gone")), 200, b"ok\n");
    assert_reply(&other.request(get("/bytes/1")), 200, b"x");
    let log = edge.shutdown();
    let replies_to_the_gone = format!("to send buffer for client 127.0.0.1:{port} ");
    assert!(
        !log.iter().any(|l| l.contains(&replies_to_the_gone)),
        "{}",
        log.join("\n")
    );
}

/// The three log lines Core's test greps (`core:test/functional/interface_http.py:121`, `:811`,
/// `:884`) and the lines around them, each with Core's text (`core:src/httpserver.cpp:885-887`,
/// `:971-978`, `:1135-1141`, `:637-643`, `:1318-1323`, `:951-955`, `:942-947`, `:1206-1209`). A
/// request-target with a control byte and a byte that is not UTF-8 is logged escaped and raw, as
/// Core's log has it.
#[test]
fn the_log_lines_of_a_request_are_cores() {
    let (edge, addr) = Edge::start_one(Binary::Product, config());
    let mut client = Http::connect(addr);
    let port = client.port();
    let who = format!("127.0.0.1:{port} (id=0)");
    let request = b"GET /a\rb\xff HTTP/1.1\r\nHost: test\r\n\r\n";
    let n = request.len();
    assert_reply(&client.request(request), 404, b"");
    drop(client);

    edge.wait_log(&format!("http debug HTTP Connection accepted from {who}"));
    edge.wait_log(&format!(
        "http debug Received {n} bytes from {who}: total={n} buffered={n}"
    ));
    let response = edge.wait_log(&format!(") added to send buffer for client {who}"));
    let size = response
        .strip_prefix("http debug HTTPResponse (status code: 404 size: ")
        .and_then(|rest| rest.split_once(')'))
        .unwrap_or_else(|| panic!("{response}"))
        .0;
    edge.wait_log(&format!("http debug Sent {size} bytes to client {who}"));
    edge.wait_log(&format!("http debug Received EOF from {who}"));
    edge.wait_log(&format!("http debug Disconnecting HTTP client {who}"));
    let received = [
        b"http debug Received a GET request for /a\\x0db\xff from ".as_slice(),
        who.as_bytes(),
    ]
    .concat();
    assert!(edge.log_bytes().contains(&received), "{}", edge.log_text());

    // The next connection has the next id. It closes with its reply unread, which the system turns
    // into a reset: Core's line for a read that failed (`core:src/httpserver.cpp:939-948`), with the
    // error as Core prints it (`core:src/util/syserror.cpp:34`).
    let mut client = Http::connect(addr);
    let who = format!("127.0.0.1:{} (id=1)", client.port());
    client.send(get("/none"));
    edge.wait_log(&format!("http debug HTTP Connection accepted from {who}"));
    edge.wait_log(&format!(" bytes to client {who}"));
    drop(client);
    edge.wait_log(&format!(
        "http debug Permanent read error from {who}: Connection reset by peer (104)"
    ));
    edge.wait_log(&format!("http debug Disconnecting HTTP client {who}"));
    edge.shutdown();
}

/// Without `-debug=http` the lines of that category are not written; Core's unconditional lines are
/// (`core:src/util/log.h:125-144`).
#[test]
fn without_the_http_category_only_unconditional_lines_are_written() {
    let mut config = config();
    config.log = Vec::new();
    let (edge, addr) = Edge::start_one(Binary::Product, config);
    assert_reply(&Http::connect(addr).request(get("/none")), 404, b"");
    let log = edge.shutdown();
    assert_eq!(log, ["all info Starting HTTP server with 4 worker threads"]);
}
