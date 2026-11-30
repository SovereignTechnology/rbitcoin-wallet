//! What Core's functional test `test/functional/interface_http.py` asserts, as far as this layer decides
//! it: one test per `check_` function of that script, under its name, with the bytes its client sends.
//!
//! The script talks to a running server. Here the same bytes go through [`Connection`], and the test
//! checks the decision this crate makes (a request, a 400, a 413, keep-alive or close, held back). What
//! belongs to the socket driver and the RPC handler (steps S11 and S12) is named in each test and not
//! tested: status codes that come from routing and authentication, timers, connection counts, log lines.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rbw_http::{
    Connection, MAX_BODY_SIZE, MAX_HEADERS_SIZE, ParseError, ReadOutcome, Rejection, ReplyParser,
    ReplyProgress, Request, RequestMethod, RequestState, StatusCode,
};

const NOW: i64 = 1_733_878_029;
/// `BitcoinHTTPConnection.headers` (`core:test/functional/interface_http.py:35`).
const AUTH: &str = "Authorization: Basic X19jb29raWVfXzpzZWNyZXQ=";

/// A request as Python's `http.client` writes it for `conn.request(method, path, body, headers)`.
fn py_request(method: &str, path: &str, body: &[u8], headers: &[&str]) -> Vec<u8> {
    let mut out = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:18443\r\nAccept-Encoding: identity\r\n"
    )
    .into_bytes();
    if method == "POST" || !body.is_empty() {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    for header in headers {
        out.extend_from_slice(format!("{header}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// `BitcoinHTTPConnection.post_raw` (`core:test/functional/interface_http.py:77`).
fn post_raw(path: &str, body: &str) -> Vec<u8> {
    format!(
        "POST {path} HTTP/1.1\r\n{AUTH}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn try_read(conn: &mut Connection) -> ReadOutcome {
    conn.try_read_request(0, NOW)
}

#[track_caller]
fn complete(outcome: ReadOutcome) -> Request {
    match outcome {
        ReadOutcome::Complete(request) => request,
        other => panic!("expected a complete request, got {other:?}"),
    }
}

#[track_caller]
fn rejected(outcome: ReadOutcome) -> Rejection {
    match outcome {
        ReadOutcome::Rejected(rejection) => rejection,
        other => panic!("expected a rejection, got {other:?}"),
    }
}

/// The one outcome of `input` on a new connection.
fn outcome_of(input: &[u8]) -> ReadOutcome {
    let mut conn = Connection::new();
    conn.receive(input);
    try_read(&mut conn)
}

/// Answers `req` with `status` and `body` and gives the reply's bytes as text.
fn answer(conn: &mut Connection, req: &mut Request, status: StatusCode, body: &str) -> String {
    let reply = req.write_reply(status, body.len(), NOW);
    conn.reply_queued(reply.keep_alive);
    String::from_utf8(reply.to_bytes(body.as_bytes())).unwrap()
}

/// What the script's `send_bad_and_tolerate_disconnect` and its `startswith("HTTP/1.1 400")` checks
/// expect of a request (`core:test/functional/interface_http.py:114`): a 400 in HTTP/1.1, logged by Core
/// as `HTTPResponse (status code: 400 ...`, and then the connection is closed.
#[track_caller]
fn assert_bad_request(input: &[u8], error: ParseError) {
    let mut conn = Connection::new();
    conn.receive(input);
    let rejection = rejected(try_read(&mut conn));
    assert_eq!(rejection.error, error);
    assert_eq!(rejection.status.0, 400);
    assert!(
        rejection
            .reply
            .head()
            .starts_with(b"HTTP/1.1 400 Bad Request\r\nCache-Control: no-store\r\n")
    );
    assert!(conn.must_disconnect());
}

/// `core:test/functional/interface_http.py:168`: HTTP/1.1 without a `Connection` header stays open.
#[test]
fn check_default_connection() {
    let mut conn = Connection::new();
    for body in [
        "{\"method\": \"getbestblockhash\"}",
        "{\"method\": \"getchaintips\"}",
    ] {
        conn.receive(&py_request("POST", "/", body.as_bytes(), &[AUTH]));
        let mut req = complete(try_read(&mut conn));
        assert_eq!(req.method(), RequestMethod::Post);
        assert_eq!(req.uri(), b"/");
        assert_eq!(req.body(), body.as_bytes());
        let reply = answer(
            &mut conn,
            &mut req,
            StatusCode::OK,
            "{\"result\":\"00\",\"error\":null}\n",
        );
        assert!(!reply.contains("Connection:"));
        // Connection still open after request
        assert!(conn.keep_alive());
        assert!(!conn.must_disconnect());
    }
}

/// `core:test/functional/interface_http.py:198`: the same with `Connection: keep-alive`.
#[test]
fn check_keepalive_connection() {
    let mut conn = Connection::new();
    for body in [
        "{\"method\": \"getbestblockhash\"}",
        "{\"method\": \"getchaintips\"}",
    ] {
        conn.receive(&py_request(
            "POST",
            "/",
            body.as_bytes(),
            &[AUTH, "Connection: keep-alive"],
        ));
        let mut req = complete(try_read(&mut conn));
        let reply = answer(&mut conn, &mut req, StatusCode::OK, "{}\n");
        assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(!reply.contains("Connection:"));
        assert!(conn.keep_alive());
    }
}

/// `core:test/functional/interface_http.py:216`: `Connection: close` closes after the reply.
#[test]
fn check_close_connection() {
    let mut conn = Connection::new();
    let body = "{\"method\": \"getbestblockhash\"}";
    conn.receive(&py_request(
        "POST",
        "/",
        body.as_bytes(),
        &[AUTH, "Connection: close"],
    ));
    let mut req = complete(try_read(&mut conn));
    let reply = answer(&mut conn, &mut req, StatusCode::OK, "{}\n");
    assert!(reply.contains("\r\nConnection: close\r\n\r\n"));
    // Connection closed after response: the driver closes once the reply is written out.
    assert!(!conn.keep_alive());
}

/// `core:test/functional/interface_http.py:226`. The 404 for the paths is the router's (S11); that the
/// requests are read at all, and the 400 and 413, are decided here.
#[test]
fn check_excessive_request_size() {
    // Large URI plus up to 1000 bytes of default headers still below total limit.
    let path = format!("/{}", "x".repeat(MAX_HEADERS_SIZE - 1000));
    let req = complete(outcome_of(&py_request("GET", &path, b"", &[AUTH])));
    assert_eq!(req.uri(), path.as_bytes());

    // Excessive URI size plus default headers breaks the limit.
    let path = format!("/{}", "x".repeat(MAX_HEADERS_SIZE));
    assert_bad_request(
        &py_request("GET", &path, b"", &[AUTH]),
        ParseError::LineTooLong,
    );

    // Many small header lines is ok; too many exceeds the total headers size allowed.
    let header_line_length = "header_0000: foo\r\n".len();
    let headers_below_limit = (MAX_HEADERS_SIZE - 1000) / header_line_length;
    let headers_above_limit = MAX_HEADERS_SIZE / header_line_length;
    let with_headers = |count: usize| {
        let lines: Vec<String> = (0..count).map(|i| format!("header_{i:04}: foo")).collect();
        let mut headers: Vec<&str> = vec![AUTH];
        headers.extend(lines.iter().map(String::as_str));
        py_request("GET", "/x", b"", &headers)
    };
    let req = complete(outcome_of(&with_headers(headers_below_limit)));
    assert_eq!(req.headers().len(), headers_below_limit + 3);
    assert_bad_request(
        &with_headers(headers_above_limit),
        ParseError::HeadersTooLarge,
    );

    // A body of MAX_BODY_SIZE - 1 bytes is awaited (the script's "large request body size is ok").
    let limit = usize::try_from(MAX_BODY_SIZE).unwrap();
    let mut conn = Connection::new();
    conn.receive(
        format!(
            "POST / HTTP/1.1\r\n{AUTH}\r\nContent-Length: {}\r\n\r\n",
            limit - 1
        )
        .as_bytes(),
    );
    assert_eq!(try_read(&mut conn), ReadOutcome::Incomplete);
    assert_eq!(conn.request().unwrap().state(), RequestState::NeedsBody);
    assert!(!conn.must_disconnect());

    // MAX_BODY_SIZE + 1: the script reads `413 Content too large` while it is still sending the body,
    // so the reply must not wait for it. Here it comes with the last header byte.
    let mut conn = Connection::new();
    conn.receive(
        format!(
            "POST / HTTP/1.1\r\n{AUTH}\r\nContent-Length: {}\r\n\r\n",
            limit + 1
        )
        .as_bytes(),
    );
    let rejection = rejected(try_read(&mut conn));
    assert_eq!(rejection.error, ParseError::BodyTooLarge);
    let reply = String::from_utf8(rejection.reply.head()).unwrap();
    assert!(reply.contains("413 Content too large"));
    assert!(reply.starts_with("HTTP/1.1 413 Content too large\r\nCache-Control: no-store\r\n"));
    assert!(conn.must_disconnect());
}

/// `core:test/functional/interface_http.py:303`, both variants: replies come in the order of the
/// requests, and a second request that is bad is refused only after the first was answered.
#[test]
fn check_pipelining() {
    let first = post_raw(
        "/",
        "{\"method\": \"waitforblockheight\", \"params\": [201]}",
    );
    for with_invalid_second_request in [false, true] {
        let second = if with_invalid_second_request {
            post_raw(
                &format!("/{}", "x".repeat(MAX_HEADERS_SIZE * 2)),
                "{\"method\": \"getblockcount\"}",
            )
        } else {
            post_raw("/", "{\"method\": \"getblockcount\"}")
        };
        let mut conn = Connection::new();
        conn.receive(&first);
        conn.receive(&second);

        let mut req = complete(try_read(&mut conn));
        assert!(
            req.body()
                .starts_with(b"{\"method\": \"waitforblockheight\"")
        );
        // The server does not respond to the second request until the first has been handled, bad or
        // not: nothing is read from the buffer while a request is out.
        for _ in 0..3 {
            assert_eq!(try_read(&mut conn), ReadOutcome::Busy);
        }
        assert!(conn.request_busy());
        assert!(!conn.must_disconnect());
        let mut res = answer(
            &mut conn,
            &mut req,
            StatusCode::OK,
            "{\"result\":{\"hash\":\"00\",\"height\":201},\"error\":null}\n",
        );

        if with_invalid_second_request {
            let rejection = rejected(try_read(&mut conn));
            assert_eq!(rejection.error, ParseError::LineTooLong);
            res.push_str(&String::from_utf8(rejection.reply.to_bytes(b"")).unwrap());
            assert_eq!(res.matches("HTTP/1.1 200").count(), 1);
            assert_eq!(res.matches("HTTP/1.1 400").count(), 1);
            assert!(res.find("HTTP/1.1 200").unwrap() < res.find("HTTP/1.1 400").unwrap());
        } else {
            let mut req = complete(try_read(&mut conn));
            assert_eq!(req.body(), b"{\"method\": \"getblockcount\"}");
            res.push_str(&answer(
                &mut conn,
                &mut req,
                StatusCode::OK,
                "{\"result\":201,\"error\":null}\n",
            ));
            assert_eq!(res.matches("HTTP/1.1 200").count(), 2);
            let chunks: Vec<&str> = res.split("\"result\":").collect();
            assert!(chunks[1].starts_with("{\"hash\":"));
            assert!(chunks[2].starts_with("201"));
        }
    }
}

/// Python's `http.client` chunk coding (`cpython:Lib/http/client.py`, `_send_output` with
/// `encode_chunked`): `{len:X}\r\n`, the data, `\r\n`.
fn py_chunk(data: &[u8]) -> Vec<u8> {
    [format!("{:X}\r\n", data.len()).as_bytes(), data, b"\r\n"].concat()
}

/// `core:test/functional/interface_http.py:355`: a chunked request of 4 MB is read; one of 40 MB is
/// answered 413 at the size line of the chunk that would pass 32 MiB, before that chunk's data.
#[test]
fn check_chunked_transfer() {
    let head = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1:18443\r\nAccept-Encoding: identity\r\n{AUTH}\r\nTransfer-encoding: chunked\r\n\r\n"
    );
    let open = b"{\"method\": \"submitblock\", \"params\": [\"";
    let close = b"\"]}";

    let mut conn = Connection::new();
    conn.receive(head.as_bytes());
    conn.receive(&py_chunk(open));
    for digit in *b"0123" {
        assert_eq!(try_read(&mut conn), ReadOutcome::Incomplete);
        conn.receive(&py_chunk(&vec![digit; 1_000_000]));
    }
    conn.receive(&py_chunk(close));
    assert_eq!(try_read(&mut conn), ReadOutcome::Incomplete);
    conn.receive(b"0\r\n\r\n");
    let req = complete(try_read(&mut conn));
    assert_eq!(req.body().len(), open.len() + 4_000_000 + close.len());
    assert!(req.body().starts_with(open));
    assert!(req.body().ends_with(b"3\"]}"));
    assert!(conn.recv_buffer().is_empty());

    // Excessive size.
    let mut conn = Connection::new();
    conn.receive(head.as_bytes());
    conn.receive(&py_chunk(open));
    for digit in *b"012" {
        conn.receive(&py_chunk(&vec![digit; 10_000_000]));
        assert_eq!(try_read(&mut conn), ReadOutcome::Incomplete);
        assert!(conn.recv_buffer().is_empty());
    }
    assert_eq!(
        conn.request().unwrap().body().len(),
        open.len() + 30_000_000
    );
    // The size line of the fourth chunk, and not one byte of its data.
    conn.receive(b"989680\r\n");
    let rejection = rejected(try_read(&mut conn));
    assert_eq!(rejection.error, ParseError::ChunkTooLarge);
    assert!(
        String::from_utf8(rejection.reply.head())
            .unwrap()
            .contains("413 Content too large")
    );
    assert!(conn.must_disconnect());
}

/// `core:test/functional/interface_http.py:426`. The timer is the driver's (S11); what it needs from
/// here is that an unfinished request is "not busy", so that the timeout applies to it.
#[test]
fn check_idle_timeout() {
    // Copied from http_incomplete_test_() in regress_http.c in libevent.
    // A complete request would have an additional "\r\n" at the end.
    let mut conn = Connection::new();
    conn.receive(b"GET /test1 HTTP/1.1\r\nHost: somehost\r\n");
    assert_eq!(try_read(&mut conn), ReadOutcome::Incomplete);
    assert_eq!(conn.request().unwrap().state(), RequestState::NeedsHeaders);
    assert!(!conn.request_busy());
    assert!(conn.wants_receive());
    assert!(!conn.must_disconnect());

    // Sanity check -- complete requests don't timeout waiting for completion
    let mut conn = Connection::new();
    conn.receive(b"GET /test2 HTTP/1.1\r\nHost: somehost\r\n\r\n");
    let mut req = complete(try_read(&mut conn));
    assert_eq!(
        (req.method(), req.uri()),
        (RequestMethod::Get, &b"/test2"[..])
    );
    // The router's answer for an unknown path (core:src/httpserver.cpp:198), written with this crate.
    let reply = req.write_no_store_error_reply(StatusCode::NOT_FOUND, 0, NOW);
    conn.reply_queued(reply.keep_alive);
    assert!(reply.head().starts_with(b"HTTP/1.1 404 Not Found"));
    // Still open
    assert!(conn.keep_alive());
}

/// `core:test/functional/interface_http.py:453`: no idle timeout while the server works on a request.
/// The driver skips the timeout while `request_busy` (`core:src/httpserver.cpp:1173-1175`).
#[test]
fn check_server_busy_idle_timeout() {
    let mut conn = Connection::new();
    conn.receive(&post_raw(
        "/",
        "{\"method\": \"waitforblockheight\", \"params\": [201]}",
    ));
    let mut req = complete(try_read(&mut conn));
    assert!(conn.request_busy());
    answer(&mut conn, &mut req, StatusCode::OK, "{}\n");
    // The connection is still open, and idle again.
    assert!(!conn.request_busy());
    assert!(conn.keep_alive());
}

/// `core:test/functional/interface_http.py:476`, `:485`, `:495`. That the answer is 401 is the RPC
/// handler's decision (S12); how Core's 401 looks on the wire is this crate's
/// (`core:src/httprpc.cpp:206-207`), and a client must find the `WWW-Authenticate` header in it.
#[test]
fn check_auth_required() {
    for authorization in [
        None,
        Some("Authorization: Basic X19jb29raWVfXzp3cm9uZ19wYXNzd29yZA=="),
        Some("Authorization: Bearer sometoken123"),
        Some("Authorization: Digest username=\"user\", realm=\"test\""),
        Some("Authorization: Basic !!!notbase64!!!"),
        Some("Authorization: Basic "),
    ] {
        let headers: Vec<&str> = authorization.into_iter().collect();
        let mut conn = Connection::new();
        conn.receive(&py_request(
            "POST",
            "/",
            b"{\"method\": \"getbestblockhash\"}",
            &headers,
        ));
        let mut req = complete(try_read(&mut conn));
        // The header reaches the handler as sent, trimmed; `Basic ` loses its trailing space.
        let expected =
            authorization.map(|line| line["Authorization: ".len()..].trim_end().as_bytes());
        assert_eq!(req.header(b"authorization"), expected);

        req.write_header("WWW-Authenticate", "Basic realm=\"jsonrpc\"");
        let reply = req.write_reply(StatusCode::UNAUTHORIZED, 0, NOW);
        let mut parser = ReplyParser::new(1024, false);
        let ReplyProgress::Complete { reply, .. } = parser.feed(&reply.head()).unwrap() else {
            panic!("the 401 is complete with its headers");
        };
        assert_eq!(reply.status, 401);
        assert_eq!(reply.reason, b"Unauthorized");
        assert_eq!(
            reply.headers.find_first(b"WWW-Authenticate"),
            Some(&b"Basic realm=\"jsonrpc\""[..])
        );
        assert!(reply.keep_alive());
    }
}

/// `core:test/functional/interface_http.py:512`. The 405 is written by the router for a method this
/// layer reports as unknown (`core:src/httpserver.cpp:139-143`), and by the RPC handler for GET
/// (`core:src/httprpc.cpp:199-200`).
#[test]
fn check_disallowed_http_methods() {
    for method in ["TRACE", "CONNECT", "DELETE", "PATCH", "OPTIONS"] {
        let mut req = complete(outcome_of(&py_request(method, "/", b"", &[AUTH])));
        assert_eq!(req.method(), RequestMethod::Unknown, "{method}");
        assert_eq!(req.method().as_str(), "unknown");
        let reply = req.write_no_store_error_reply(StatusCode::BAD_METHOD, 0, NOW);
        assert!(
            reply
                .head()
                .starts_with(b"HTTP/1.1 405 Method Not Allowed\r\nCache-Control: no-store\r\n")
        );
    }
    // RPC endpoint '/' only handles POST
    let mut req = complete(outcome_of(&py_request("GET", "/", b"", &[AUTH])));
    assert_eq!(req.method(), RequestMethod::Get);
    let body = "JSONRPC server handles only POST requests";
    let reply = req.write_reply(StatusCode::BAD_METHOD, body.len(), NOW);
    let reply = String::from_utf8(reply.to_bytes(body.as_bytes())).unwrap();
    assert!(reply.starts_with("HTTP/1.1 405 Method Not Allowed\r\nDate: "));
    assert!(reply.ends_with("Content-Length: 41\r\nContent-Type: text/html; charset=ISO-8859-1\r\n\r\nJSONRPC server handles only POST requests"));
}

/// `core:test/functional/interface_http.py:527`. The 404 is the router's; what it needs from here is
/// the path exactly as sent, with nothing decoded or resolved, so that none of these equals `/`.
#[test]
fn check_path_traversal() {
    for path in [
        "/../etc/passwd",
        "/../../etc/shadow",
        "/%2e%2e/%2e%2e/etc/passwd",
        "/..%2Fetc%2Fpasswd",
        "/.%2e/.%2e/etc/passwd",
        "/valid/../../../etc/passwd",
    ] {
        let req = complete(outcome_of(&py_request("GET", path, b"", &[AUTH])));
        assert_eq!(req.uri(), path.as_bytes());
        assert_eq!(req.uri_str(), Some(path));
    }
}

/// `core:test/functional/interface_http.py:543`: with both `Content-Length` and `Transfer-Encoding:
/// chunked`, the chunked body is the body, and nothing of it is left over as a second request.
#[test]
fn check_request_smuggling_cl_te() {
    let body = b"{\"method\":\"getblockcount\"}";
    let chunk_size_line = format!("{:x}\r\n", body.len());
    assert_eq!(chunk_size_line, "1a\r\n");
    let raw = [
        format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n{AUTH}\r\nContent-Length: {}\r\nTransfer-Encoding: chunked\r\n\r\n{chunk_size_line}",
            chunk_size_line.len()
        )
        .as_bytes(),
        body,
        b"\r\n0\r\n\r\n",
    ]
    .concat();
    let mut conn = Connection::new();
    conn.receive(&raw);
    let req = complete(try_read(&mut conn));
    assert_eq!(req.body(), body);
    assert!(conn.recv_buffer().is_empty());
}

/// `core:test/functional/interface_http.py:579`.
#[test]
fn check_duplicate_content_length() {
    let body = "{\"method\":\"getblockcount\"}";
    let raw = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n{AUTH}\r\nContent-Length: {}\r\nContent-Length: 999\r\n\r\n{body}",
        body.len()
    );
    assert_bad_request(raw.as_bytes(), ParseError::DifferingContentLength);
}

/// `core:test/functional/interface_http.py:600`.
#[test]
fn check_null_byte_in_uri() {
    let raw = format!("GET /safe\0/../etc/passwd HTTP/1.1\r\nHost: 127.0.0.1\r\n{AUTH}\r\n\r\n");
    assert_bad_request(raw.as_bytes(), ParseError::RequestLineNul);
}

/// `core:test/functional/interface_http.py:616`. Each is answered as HTTP/1.1, whatever it claimed.
#[test]
fn check_invalid_http_version() {
    // HTTP/0.9 -- no version
    assert_bad_request(b"GET / \r\n\r\n", ParseError::RequestLineTooShort);
    // far-future version
    assert_bad_request(
        b"GET / HTTP/9.9\r\nHost: localhost\r\n\r\n",
        ParseError::BadVersion,
    );
    // non-numeric version
    assert_bad_request(
        b"GET / HTTP/INVALID\r\nHost: localhost\r\n\r\n",
        ParseError::RequestLineMalformed,
    );
    // wrong protocol name
    assert_bad_request(
        b"GET / NOTHTTP/1.1\r\nHost: localhost\r\n\r\n",
        ParseError::RequestLineMalformed,
    );
}

/// `core:test/functional/interface_http.py:631`.
#[test]
fn check_whitespace_in_headers() {
    let body = b"{\"method\": \"getbestblockhash\"}";
    // Extra whitespace before colon in header.
    let spaced = "Authorization : Basic X19jb29raWVfXzpzZWNyZXQ=";
    assert_bad_request(
        &py_request("POST", "/", body, &[spaced]),
        ParseError::HeaderNameWhitespace,
    );
    // Extra whitespace at start of new line ("line folding"): http.client sends the LF as given. The
    // continuation is a header line of its own here; base64 has no colon, and that test comes first.
    let folded = "Authorization: Basic \n X19jb29raWVfXzpzZWNyZXQ=";
    assert_bad_request(
        &py_request("POST", "/", body, &[folded]),
        ParseError::HeaderMissingColon,
    );
    let folded = "X-Folded: a\n b: c";
    assert_bad_request(
        &py_request("POST", "/", body, &[folded]),
        ParseError::HeaderNameWhitespace,
    );
}

/// `core:test/functional/interface_http.py:724` and `:845`. Both watch Core's log to see the server
/// stop: `Received %d bytes ... total=%llu buffered=%zu` stops growing while a request is out, and
/// `Received a GET request for <uri> ` stops appearing while more than 32 MiB of replies are unsent. The
/// socket side is the driver's; the two decisions and the numbers for the log lines are here.
#[test]
fn check_pipelined_data_is_throttled_and_check_slow_read_throttle() {
    // A request is out: whatever is in the buffer stays there, and the socket is not read.
    let mut conn = Connection::new();
    conn.receive(&post_raw(
        "/",
        "{\"method\": \"waitforblockheight\", \"params\": [201]}",
    ));
    let mut blocking = complete(try_read(&mut conn));
    let flood = post_raw(
        "/",
        &format!(
            "{{\"method\": \"submitblock\", \"params\": [\"{}\"]}}",
            "0".repeat(70_000)
        ),
    );
    let piece = &flood[..rbw_http::RECV_BUFFER_SIZE];
    conn.receive(piece);
    assert_eq!(try_read(&mut conn), ReadOutcome::Busy);
    assert!(!conn.wants_receive());
    assert_eq!(conn.recv_buffer().len(), 65_536);
    let received = u64::try_from(
        post_raw(
            "/",
            "{\"method\": \"waitforblockheight\", \"params\": [201]}",
        )
        .len(),
    )
    .unwrap()
        + 65_536;
    assert_eq!(conn.total_bytes_received(), received);
    // First reply is for the blocking request; then the flood is read on.
    answer(&mut conn, &mut blocking, StatusCode::OK, "{}\n");
    assert_eq!(try_read(&mut conn), ReadOutcome::Incomplete);
    assert!(conn.wants_receive());
    assert!(conn.recv_buffer().is_empty());

    // A batch of GETs for a 7 MiB reply, none of the replies read by the client.
    let uri = format!("/rest/block/{}.json", "0f".repeat(32));
    let single_req = format!("GET {uri} HTTP/1.1\r\nHost: somehost\r\n\r\n");
    let num_req = 0x10000 / single_req.len();
    let response_body_size = 7 * 1024 * 1024 + 4096;
    let min_count = usize::try_from(MAX_BODY_SIZE).unwrap() / response_body_size;

    let mut conn = Connection::new();
    conn.receive(single_req.repeat(num_req).as_bytes());
    let mut send_buffer = 0;
    let mut count = 0;
    loop {
        match conn.try_read_request(send_buffer, NOW) {
            ReadOutcome::Complete(mut req) => {
                // Core logs "Received a GET request for <uri> " here, and only here.
                assert_eq!((req.method().as_str(), req.uri()), ("GET", uri.as_bytes()));
                count += 1;
                let reply = req.write_reply(StatusCode::OK, response_body_size, NOW);
                conn.reply_queued(reply.keep_alive);
                send_buffer += reply.head().len() + response_body_size;
            }
            ReadOutcome::Held => break,
            other => panic!("unexpected {other:?}"),
        }
    }
    // Response progress stalled: more than MAX_BODY_SIZE // response_body_size requests were handled,
    // and not the whole batch.
    assert_eq!(min_count, 4);
    assert_eq!(count, 5);
    assert!(count > min_count && count < num_req);
    assert!(u64::try_from(send_buffer).unwrap() > MAX_BODY_SIZE);
    // It stays stalled while the client does not read ...
    assert_eq!(conn.try_read_request(send_buffer, NOW), ReadOutcome::Held);
    // ... and pulling out the cork restores the flow.
    let limit = usize::try_from(MAX_BODY_SIZE).unwrap();
    let req = complete(conn.try_read_request(limit, NOW));
    assert_eq!(req.uri(), uri.as_bytes());
}
