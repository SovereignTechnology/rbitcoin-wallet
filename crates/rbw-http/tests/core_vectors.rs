//! Bitcoin Core v32.1's own unit-test cases for its HTTP server (`core:src/test/httpserver_tests.cpp`),
//! then edge cases Core's tests leave out.
//!
//! Part 1 holds one Rust test per Core test case, under Core's name, with Core's inputs and expected values
//! in Core's order. The cases Core writes against mock sockets are ported as "these bytes arrive, this
//! comes out"; a comment at its place names each assertion that was left out and why. Part 2 is this
//! crate's own: every limit at n-1, n and n+1, line endings, NUL bytes, pipelining at every split point,
//! chunked bodies, every reason phrase, and the reply writer's whole decision table.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fmt::Debug;

use rbw_http::{
    Connection, Headers, LineReader, MAX_BODY_SIZE, MAX_HEADERS_SIZE, MIN_REQUEST_LINE_LENGTH,
    ParseError, ReadOutcome, Rejection, Reply, Request, RequestMethod, RequestState, Response,
    StatusCode, Version, get_query_parameter_from_uri,
};

// ---------------------------------------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------------------------------------

/// Wed Dec 11 00:47:09 2024 UTC, the clock of `core:src/test/httpserver_tests.cpp:784`.
const NOW: i64 = 1_733_878_029;
/// `NOW` as Core prints it (`core:src/test/httpserver_tests.cpp:888`).
const DATE: &str = "Date: Wed, 11 Dec 2024 00:47:09 GMT\r\n";
/// The default type of `core:src/httpserver.cpp:589`.
const HTML: &str = "Content-Type: text/html; charset=ISO-8859-1\r\n";

/// `MAX_BODY_SIZE` as a length.
fn max_body() -> usize {
    usize::try_from(MAX_BODY_SIZE).unwrap()
}

/// `LineReader reader(buf, MAX_HEADERS_SIZE)`.
fn reader(buf: &[u8]) -> LineReader<'_> {
    LineReader::new(buf, MAX_HEADERS_SIZE)
}

/// `BOOST_CHECK_EXCEPTION(.., std::runtime_error, HasReason{reason})`: the call failed with exactly this
/// text, and not as a `ContentTooLargeError`.
fn assert_throws<T: Debug>(result: Result<T, ParseError>, reason: &str) {
    let error = result.expect_err(reason);
    assert_eq!(error.what(), reason);
    assert_eq!(error.to_string(), reason);
    assert!(!error.is_content_too_large(), "{reason}");
    assert_eq!(error.status(), StatusCode::BAD_REQUEST);
}

/// `BOOST_CHECK_EXCEPTION(.., ContentTooLargeError, HasReason{reason})`.
fn assert_throws_too_large<T: Debug>(result: Result<T, ParseError>, reason: &str) {
    let error = result.expect_err(reason);
    assert_eq!(error.what(), reason);
    assert!(error.is_content_too_large(), "{reason}");
    assert_eq!(error.status(), StatusCode::CONTENT_TOO_LARGE);
}

/// `HTTPRemoteClient::TryReadRequest(client)` with an empty send buffer.
fn try_read(conn: &mut Connection) -> ReadOutcome {
    conn.try_read_request(0, NOW)
}

/// The request `TryReadRequest` returned.
#[track_caller]
fn complete(outcome: ReadOutcome) -> Request {
    match outcome {
        ReadOutcome::Complete(request) => request,
        other => panic!("expected a complete request, got {other:?}"),
    }
}

/// The rejection `TryReadRequest` wrote.
#[track_caller]
fn rejected(outcome: ReadOutcome) -> Rejection {
    match outcome {
        ReadOutcome::Rejected(rejection) => rejection,
        other => panic!("expected a rejection, got {other:?}"),
    }
}

/// `client->GetRequest()->GetState()`.
#[track_caller]
fn state(conn: &Connection) -> RequestState {
    conn.request().expect("a request in progress").state()
}

/// `req->WriteReply(status, body)` on a connection: the reply's bytes.
fn write_reply(
    conn: &mut Connection,
    req: &mut Request,
    status: StatusCode,
    body: &[u8],
) -> Vec<u8> {
    let reply = req.write_reply(status, body.len(), NOW);
    conn.reply_queued(reply.keep_alive);
    reply.to_bytes(body)
}

/// A request read from `head` with the three `Load` calls, all of which must succeed.
#[track_caller]
fn load(head: &[u8]) -> Request {
    let mut req = Request::new();
    let mut reader = reader(head);
    assert_eq!(req.load_control_data(&mut reader), Ok(true));
    assert_eq!(req.load_headers(&mut reader), Ok(true));
    assert_eq!(req.load_body(&mut reader), Ok(true));
    req
}

/// The reply to the request `head` as text, and its keep-alive flag.
#[track_caller]
fn reply_to(head: &[u8], status: StatusCode, body_len: usize) -> (String, bool) {
    let reply = load(head).write_reply(status, body_len, NOW);
    (String::from_utf8(reply.head()).unwrap(), reply.keep_alive)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

// ---------------------------------------------------------------------------------------------------------
// Part 1: Core's cases
// ---------------------------------------------------------------------------------------------------------

/// HTTP request captured from bitcoin-cli (`core:src/test/httpserver_tests.cpp:19`).
const FULL_REQUEST: &[u8] = b"POST / HTTP/1.1\r\n\
Host: 127.0.0.1\r\n\
Connection: close\r\n\
Content-Type: application/json\r\n\
Authorization: Basic X19jb29raWVfXzo5OGQ5ODQ3MWNmNjg0NzAzYTkzN2EzNzk0ZDFlODQ1NjZmYTRkZjJiMzFkYjhhODI4ZGY4MjVjOTg5ZGI4OTVl\r\n\
Content-Length: 46\r\n\
\r\n\
{\"method\":\"getblockcount\",\"params\":[],\"id\":1}\n";

/// `core:src/test/httpserver_tests.cpp:30`.
#[test]
fn test_query_parameters() {
    let get = |uri: &str, key: &str| {
        get_query_parameter_from_uri(uri.as_bytes(), key.as_bytes())
            .map(|value| String::from_utf8(value).unwrap())
    };
    let some = |value: &str| Some(value.to_owned());

    // Tolerate a URI with invalid characters (% not followed by hex digits)
    let uri = "/rest/endpoint/someresource.json?p1=v1&p2=v2%";
    assert_eq!(get(uri, "p1"), some("v1"));
    assert_eq!(get(uri, "p2"), some("v2%"));

    // No parameters
    let uri = "localhost:8080/rest/headers/someresource.json";
    assert_eq!(get(uri, "p1"), None);

    // Single parameter
    let uri = "localhost:8080/rest/endpoint/someresource.json?p1=v1";
    assert_eq!(get(uri, "p1"), some("v1"));
    assert_eq!(get(uri, "p2"), None);

    // Multiple parameters
    let uri = "/rest/endpoint/someresource.json?p1=v1&p2=v2";
    assert_eq!(get(uri, "p1"), some("v1"));
    assert_eq!(get(uri, "p2"), some("v2"));

    // If the query string contains duplicate keys, the first value is returned
    let uri = "/rest/endpoint/someresource.json?p1=v1&p1=v2";
    assert_eq!(get(uri, "p1"), some("v1"));

    // Invalid query string syntax is the same as not having parameters
    let uri = "/rest/endpoint/someresource.json&p1=v1&p2=v2";
    assert_eq!(get(uri, "p1"), None);

    // Multiple parameters, some characters encoded
    let uri = "/rest/endpoint/someresource.json?p1=v1%20&p2=100%25";
    assert_eq!(get(uri, "p1"), some("v1 "));
    assert_eq!(get(uri, "p2"), some("100%"));

    // Encoded query delimiters are part of the parameter value, not structure.
    let uri = "/rest/endpoint/someresource.json?p=a%26b%3Dc%23frag&other=x";
    assert_eq!(get(uri, "p"), some("a&b=c#frag"));
    assert_eq!(get(uri, "other"), some("x"));

    // An encoded question mark in the path does not introduce a query section.
    let uri = "/rest/endpoint/someresource.json%3Fp1%3Dv1%26p2%3D100%25";
    assert_eq!(get(uri, "p1"), None);
}

/// `core:src/test/httpserver_tests.cpp:76`.
#[test]
fn http_headers_tests() {
    {
        // Writing response headers
        let mut headers = Headers::new();
        assert_eq!(headers.find_first(b"Cache-Control"), None);
        headers.write("Cache-Control", "no-cache");
        // Check case-insensitive key matching
        assert_eq!(headers.find_first(b"Cache-Control"), Some(&b"no-cache"[..]));
        assert_eq!(headers.find_first(b"cache-control"), Some(&b"no-cache"[..]));
        // Additional values are appended, compared case-insensitive
        headers.write("cache-control", "max-age=60");
        assert_eq!(headers.find_first(b"Cache-Control"), Some(&b"no-cache"[..]));
        assert_eq!(
            headers.find_all(b"Cache-Control"),
            vec![&b"no-cache"[..], &b"max-age=60"[..]]
        );
        // Add a few more
        headers.write("Pie", "apple");
        headers.write("Sandwich", "ham");
        headers.write("Coffee", "black");
        assert_eq!(headers.find_first(b"Pie"), Some(&b"apple"[..]));
        // Remove
        headers.remove_all(b"Pie");
        assert_eq!(headers.find_first(b"Pie"), None);
        // Combine for transmission
        let headers_string = headers.stringify();
        assert_eq!(
            text(&headers_string),
            "Cache-Control: no-cache\r\n\
             cache-control: max-age=60\r\n\
             Sandwich: ham\r\n\
             Coffee: black\r\n\
             \r\n"
        );
    }
    {
        // Reading request headers captured from bitcoin-cli
        let bitcoin_cli_headers: &[u8] = b"Host: 127.0.0.1\r\n\
            Connection: close\r\n\
            Content-Type: application/json\r\n\
            Authorization: Basic X19jb29raWVfXzozYzJkNTAxNDFlMGJiYmVhMTI5ODg3NzI5MTM3NTRmNThkNjc2OWMwZTYxZjgzNTgyNzEwYTY1OGRkYjVmZGQ3\r\n\
            Content-Length: 46\r\n";
        let mut reader = reader(bitcoin_cli_headers);
        let mut headers = Headers::new();
        // Core ignores the result: the block has no empty line, so it is `false`.
        assert_eq!(headers.read(&mut reader, true), Ok(false));
        assert_eq!(headers.find_first_str(b"Host"), Some("127.0.0.1"));
        assert_eq!(headers.find_first_str(b"Connection"), Some("close"));
        assert_eq!(
            headers.find_first_str(b"Content-Type"),
            Some("application/json")
        );
        assert_eq!(
            headers.find_first_str(b"Authorization"),
            Some(
                "Basic X19jb29raWVfXzozYzJkNTAxNDFlMGJiYmVhMTI5ODg3NzI5MTM3NTRmNThkNjc2OWMwZTYxZjgzNTgyNzEwYTY1OGRkYjVmZGQ3"
            )
        );
        assert_eq!(headers.find_first_str(b"Content-Length"), Some("46"));
        assert_eq!(headers.find_first(b"Pizza"), None);
    }
    // Ensure invalid headers are rejected
    {
        // missing a colon
        let mut reader = reader(b"key value\n");
        assert_throws(
            Headers::new().read(&mut reader, true),
            "HTTP header missing colon (:)",
        );
    }
    {
        // missing a key
        let mut reader = reader(b":value\n");
        assert_throws(
            Headers::new().read(&mut reader, true),
            "Empty HTTP header name",
        );
    }
    {
        // contains NUL
        let input = b"X-Custom: foo\0bar\n";
        assert_eq!(input.len(), 18);
        let mut reader = reader(input);
        assert_throws(
            Headers::new().read(&mut reader, true),
            "Header contains invalid character",
        );
    }
    {
        // contains bare \r (not followed by \n)
        let mut reader = reader(b"X-Custom: foo\rbar\n");
        assert_throws(
            Headers::new().read(&mut reader, true),
            "Header contains invalid character",
        );
    }
    {
        // contains odd \r preceding the expected CRLF
        let mut reader = reader(b"X-Custom: foo\r\r\n");
        assert_throws(
            Headers::new().read(&mut reader, true),
            "Header contains invalid character",
        );
    }
    {
        // key contains whitespace
        let mut reader = reader(b"key : value\n");
        assert_throws(
            Headers::new().read(&mut reader, true),
            "Invalid header field-name contains whitespace",
        );
    }
    {
        // Individual lines are below MAX_HEADERS_SIZE but the total is excessive
        let excessive_headers = b"key:value\n".repeat(820);
        assert!(excessive_headers.len() > MAX_HEADERS_SIZE);
        let mut reader = reader(&excessive_headers);
        assert_throws(
            Headers::new().read(&mut reader, true),
            "HTTP headers exceed size limit",
        );
    }
    {
        // Ok
        let mut reader = reader(b"key: value\n");
        let mut headers = Headers::new();
        assert_eq!(headers.read(&mut reader, true), Ok(false));
        assert_eq!(headers.find_first_str(b"key"), Some("value"));
    }
}

/// `core:src/test/httpserver_tests.cpp:175`.
#[test]
fn http_response_tests() {
    // Typical HTTP 1.1 response headers
    let mut headers = Headers::new();
    headers.write("Content-Length", "41");

    // Response points to headers which already exist because some of them
    // are set before we even know what the response will be.
    let res = Response {
        version: Version { major: 1, minor: 1 },
        status: StatusCode::OK,
        headers,
    };
    assert_eq!(
        text(&res.stringify_headers()),
        "HTTP/1.1 200 OK\r\n\
         Content-Length: 41\r\n\
         \r\n"
    );
}

/// `core:src/test/httpserver_tests.cpp:194`.
#[test]
fn http_request_tests() {
    {
        let mut req = Request::new();
        let mut reader = reader(FULL_REQUEST);
        assert_eq!(req.load_control_data(&mut reader), Ok(true));
        assert_eq!(req.load_headers(&mut reader), Ok(true));
        assert_eq!(req.load_body(&mut reader), Ok(true));
        assert_eq!(req.method(), RequestMethod::Post);
        assert_eq!(req.uri(), b"/");
        assert_eq!(req.version().major, 1);
        assert_eq!(req.version().minor, 1);
        assert_eq!(req.header(b"Host"), Some(&b"127.0.0.1"[..]));
        assert_eq!(req.header(b"Connection"), Some(&b"close"[..]));
        assert_eq!(req.header(b"Content-Type"), Some(&b"application/json"[..]));
        assert_eq!(
            req.header(b"Authorization"),
            Some(&b"Basic X19jb29raWVfXzo5OGQ5ODQ3MWNmNjg0NzAzYTkzN2EzNzk0ZDFlODQ1NjZmYTRkZjJiMzFkYjhhODI4ZGY4MjVjOTg5ZGI4OTVl"[..])
        );
        assert_eq!(req.header(b"Content-Length"), Some(&b"46"[..]));
        assert_eq!(
            req.body(),
            b"{\"method\":\"getblockcount\",\"params\":[],\"id\":1}\n"
        );
    }
    {
        // Malformed: no spaces between data
        let mut req = Request::new();
        let mut reader = reader(b"GET/HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n");
        assert_throws(
            req.load_control_data(&mut reader),
            "HTTP request line too short",
        );
    }
    {
        // Malformed: too many spaces
        let mut req = Request::new();
        let mut reader = reader(b"GET / HTTP / 1.0\r\nHost: 127.0.0.1\r\n\r\n");
        assert_throws(
            req.load_control_data(&mut reader),
            "HTTP request line malformed",
        );
    }
    {
        // Malformed: slash missing before version
        let mut req = Request::new();
        let mut reader = reader(b"GET / HTTP1.0\r\nHost: 127.0.0.1\r\n\r\n");
        assert_throws(
            req.load_control_data(&mut reader),
            "HTTP request line too short",
        );
    }
    {
        // Malformed: no decimal in version
        let mut req = Request::new();
        let mut reader = reader(b"GET / HTTP/11\r\nHost: 127.0.0.1\r\n\r\n");
        assert_throws(
            req.load_control_data(&mut reader),
            "HTTP request line too short",
        );
    }
    {
        // Malformed: version is not a number
        let mut req = Request::new();
        let mut reader = reader(b"GET / HTTP/1.x\r\nHost: 127.0.0.1\r\n\r\n");
        assert_throws(req.load_control_data(&mut reader), "HTTP bad version");
    }
    {
        // Malformed: version is out of range
        let mut req = Request::new();
        let mut reader = reader(b"GET / HTTP/2.0\r\nHost: 127.0.0.1\r\n\r\n");
        assert_throws(req.load_control_data(&mut reader), "HTTP bad version");
    }
    {
        // Malformed: version is out of range
        let mut req = Request::new();
        let mut reader = reader(b"GET / HTTP/0.9\r\nHost: 127.0.0.1\r\n\r\n");
        assert_throws(req.load_control_data(&mut reader), "HTTP bad version");
    }
    {
        // Malformed: version is out of range
        let mut req = Request::new();
        let mut reader = reader(b"GET / HTTP/-1.0\r\nHost: 127.0.0.1\r\n\r\n");
        assert_throws(req.load_control_data(&mut reader), "HTTP bad version");
    }
    {
        // Malformed: version is not exactly two integers and a dot
        let mut req = Request::new();
        let mut reader = reader(b"GET / HTTP/1.00\r\nHost: 127.0.0.1\r\n\r\n");
        assert_throws(req.load_control_data(&mut reader), "HTTP bad version");
    }
    {
        // Malformed: contains NUL
        let mut req = Request::new();
        let input = &b"GET /safe\0/etc/passwd HTTP/1.00\r\nHost: 127.0.0.1\r\n\r\n"[..50];
        let mut reader = reader(input);
        assert_throws(
            req.load_control_data(&mut reader),
            "Invalid request line contains NUL",
        );
    }
    {
        // Malformed: differing Content-Length values, case insensitive
        let differing_length = b"GET / HTTP/1.1\n\
            Host: 127.0.0.1\n\
            Content-Length: 8\n\
            content-length: 9\n\n\
            12345678";
        let mut req = Request::new();
        let mut reader = reader(differing_length);
        assert_eq!(req.load_control_data(&mut reader), Ok(true));
        assert_eq!(req.load_headers(&mut reader), Ok(true));
        assert_throws(
            req.load_body(&mut reader),
            "Differing Content-Length values",
        );
    }
    {
        // Ok: multiple same Content-Length values
        let differing_length = b"GET / HTTP/1.1\n\
            Host: 127.0.0.1\n\
            Content-Length: 8\n\
            content-length: 8\n\n\
            12345678";
        let mut req = Request::new();
        let mut reader = reader(differing_length);
        assert_eq!(req.load_control_data(&mut reader), Ok(true));
        assert_eq!(req.load_headers(&mut reader), Ok(true));
        assert_eq!(req.load_body(&mut reader), Ok(true));
    }
    {
        // Ok
        let mut req = Request::new();
        let mut reader = reader(b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n");
        assert_eq!(req.load_control_data(&mut reader), Ok(true));
        assert_eq!(req.load_headers(&mut reader), Ok(true));
        assert_eq!(req.load_body(&mut reader), Ok(true));
        assert_eq!(req.method(), RequestMethod::Get);
        assert_eq!(req.uri(), b"/");
        assert_eq!(req.version().major, 1);
        assert_eq!(req.version().minor, 0);
        assert_eq!(req.header(b"Host"), Some(&b"127.0.0.1"[..]));
        // no body is OK
        assert_eq!(req.body(), b"");
    }
    {
        // Malformed: missing colon
        let mut req = Request::new();
        let mut reader = reader(b"GET / HTTP/1.0\r\nHost=127.0.0.1\r\n\r\n");
        assert_eq!(req.load_control_data(&mut reader), Ok(true));
        assert_throws(
            req.load_headers(&mut reader),
            "HTTP header missing colon (:)",
        );
    }
    {
        // We might not have received enough data from the client which is not
        // an error. We return false so the caller can try again later when the
        // buffer has more data.
        let mut req = Request::new();
        let mut reader = reader(b"GET / HTTP/1.0\r\nHost: ");
        assert_eq!(req.load_control_data(&mut reader), Ok(true));
        assert_eq!(req.load_headers(&mut reader), Ok(false));
    }
    {
        // No Content-Length: body is not read
        let mut req = Request::new();
        let mut reader = reader(b"GET / HTTP/1.0\r\n\r\n{\"method\":\"getblockcount\"}");
        assert_eq!(req.load_control_data(&mut reader), Ok(true));
        assert_eq!(req.load_headers(&mut reader), Ok(true));
        assert_eq!(req.load_body(&mut reader), Ok(true));
        // Don't try to read request body if Content-Length is missing
        assert_eq!(req.body(), b"");
    }
    {
        // Malformed: Content-Length is not a number
        let mut req = Request::new();
        let mut reader = reader(
            b"GET / HTTP/1.0\r\nContent-Length: eleven\r\n\r\n{\"method\":\"getblockcount\"}",
        );
        assert_eq!(req.load_control_data(&mut reader), Ok(true));
        assert_eq!(req.load_headers(&mut reader), Ok(true));
        assert_throws(
            req.load_body(&mut reader),
            "Cannot parse Content-Length value",
        );
    }
    {
        // Malformed: Content-Length is negative
        let mut req = Request::new();
        let mut reader =
            reader(b"GET / HTTP/1.0\r\nContent-Length: -8\r\n\r\n{\"method\":\"getblockcount\"}");
        assert_eq!(req.load_control_data(&mut reader), Ok(true));
        assert_eq!(req.load_headers(&mut reader), Ok(true));
        assert_throws(
            req.load_body(&mut reader),
            "Cannot parse Content-Length value",
        );
    }
    {
        // Content-Length exceeds limit
        let excessive_size = max_body() + 1;
        let mut request =
            format!("GET / HTTP/1.0\r\nContent-Length: {excessive_size}\r\n\r\n").into_bytes();
        request.resize(request.len() + excessive_size, b'x');
        let mut req = Request::new();
        let mut reader = reader(&request);
        assert_eq!(req.load_control_data(&mut reader), Ok(true));
        assert_eq!(req.load_headers(&mut reader), Ok(true));
        assert_throws_too_large(req.load_body(&mut reader), "Max body size exceeded");
    }
    {
        // Content-Length exactly on the limit
        let mut request =
            format!("GET / HTTP/1.0\r\nContent-Length: {MAX_BODY_SIZE}\r\n\r\n").into_bytes();
        request.resize(request.len() + max_body(), b'x');
        let mut req = Request::new();
        let mut reader = reader(&request);
        assert_eq!(req.load_control_data(&mut reader), Ok(true));
        assert_eq!(req.load_headers(&mut reader), Ok(true));
        assert_eq!(req.load_body(&mut reader), Ok(true));
    }
    {
        // Content-Length indicates more data than we have in the buffer.
        // Not an error; we wait for more data before completing the body.
        let mut req = Request::new();
        let mut reader =
            reader(b"GET / HTTP/1.0\r\nContent-Length: 1024\r\n\r\n{\"method\":\"getblockcount\"}");
        assert_eq!(req.load_control_data(&mut reader), Ok(true));
        assert_eq!(req.load_headers(&mut reader), Ok(true));
        assert_eq!(req.load_body(&mut reader), Ok(false));
    }
    {
        // Support "chunked" transfer. Chunk lengths are ascii-encoded hex integers, whitespace ignored
        let mut req = Request::new();
        let ok_chunked = b"GET / HTTP/1.0\n\
            Transfer-Encoding: chunked\n\
            \n\
            10\n\
            {\"method\":\"getbl\n\
            \x20  a    \n\
            ockcount\"}\n\
            0\n\
            \n";
        let mut reader = reader(ok_chunked);
        assert_eq!(req.load_control_data(&mut reader), Ok(true));
        assert_eq!(req.load_headers(&mut reader), Ok(true));
        assert_eq!(req.load_body(&mut reader), Ok(true));
        assert_eq!(req.body(), b"{\"method\":\"getblockcount\"}");
    }
    {
        // Prevent "chunked" transfer from exceeding size limit
        let mut req = Request::new();
        let excessive_chunk_size = b"GET / HTTP/1.0\n\
            Transfer-Encoding: chunked\n\
            \n\
            10\n\
            {\"method\":\"getbl\n\
            20000000\n\
            ockcount\"}\n\
            0\n\
            \n";
        let mut reader = reader(excessive_chunk_size);
        assert_eq!(req.load_control_data(&mut reader), Ok(true));
        assert_eq!(req.load_headers(&mut reader), Ok(true));
        assert_throws_too_large(
            req.load_body(&mut reader),
            "Chunk will exceed max body size",
        );
    }
    {
        // Allow (but ignore) Chunk Extensions
        let mut req = Request::new();
        let ok_chunked = b"GET / HTTP/1.0\n\
            Transfer-Encoding: chunked\n\
            \n\
            10;sha256=715790e8a3b09d704ac9641f42d183a5ebc5fd939663de23da548519ac2165e5\n\
            {\"method\":\"getbl\n\
            \x20  a   ;    compressed\n\
            ockcount\"}\n\
            0;why;would;anyone;do;this;\n\
            Expires: Wed, 21 Oct 2026 07:28:00 GMT\n\
            \n";
        let mut reader = reader(ok_chunked);
        assert_eq!(req.load_control_data(&mut reader), Ok(true));
        assert_eq!(req.load_headers(&mut reader), Ok(true));
        assert_eq!(req.load_body(&mut reader), Ok(true));
        assert_eq!(req.body(), b"{\"method\":\"getblockcount\"}");
        // Chunk Trailer was parsed, but ignored
        assert_eq!(reader.remaining(), 0);
        assert_eq!(req.header(b"Expires"), None);
    }
    {
        // Invalid "chunked" transfer, using roman numerals instead of hex for chunk length
        let mut req = Request::new();
        let invalid_chunked = b"GET / HTTP/1.0\n\
            Transfer-Encoding: chunked\n\
            \n\
            XVI\n\
            {\"method\":\"getbl\n\
            X\n\
            ockcount\"}\n\
            0\n\
            \n";
        let mut reader = reader(invalid_chunked);
        assert_eq!(req.load_control_data(&mut reader), Ok(true));
        assert_eq!(req.load_headers(&mut reader), Ok(true));
        assert_throws(
            req.load_body(&mut reader),
            "Cannot parse chunk length value",
        );
    }
    {
        // Invalid "chunked" transfer, missing chunk termination \n
        let mut req = Request::new();
        let invalid_chunked = b"GET / HTTP/1.0\n\
            Transfer-Encoding: chunked\n\
            \n\
            10\n\
            {\"method\":\"getbl\
            a\n\
            ockcount\"}\
            0\n\
            \n"; // "a\n" is interpreted as extra data at the end of the `0x10`-sized chunk
        let mut reader = reader(invalid_chunked);
        assert_eq!(req.load_control_data(&mut reader), Ok(true));
        assert_eq!(req.load_headers(&mut reader), Ok(true));
        assert_throws(req.load_body(&mut reader), "Improperly terminated chunk");
    }
}

/// `core:src/test/httpserver_tests.cpp:479`. Core's `DummyClient` is an `HTTPRemoteClient` whose receive
/// buffer the test appends to; [`Connection::receive`] is that.
#[test]
fn http_request_state_tests() {
    {
        // Step through state machine
        let mut client = Connection::new();
        assert!(client.request().is_none());

        client.receive(b"POST / HTTP/1.0\n");
        assert_eq!(try_read(&mut client), ReadOutcome::Incomplete);
        assert_eq!(state(&client), RequestState::NeedsHeaders);

        client.receive(b"Host: 127.0.0.1\nContent-Length: 10\n\n");
        assert_eq!(try_read(&mut client), ReadOutcome::Incomplete);
        assert_eq!(state(&client), RequestState::NeedsBody);

        client.receive(b"I miss you\n");
        let req = complete(try_read(&mut client));
        assert_eq!(req.state(), RequestState::Complete);
    }
    {
        // Read body over multiple data pushes, multiple requests in same push
        let mut client = Connection::new();
        assert!(client.request().is_none());

        client.receive(b"POST / HTTP/1.0\nHost: 127.0.0.1\nContent-Length: 10\n\nI miss");
        assert_eq!(try_read(&mut client), ReadOutcome::Incomplete);
        // Because of the Content-Length header we know the body is not complete
        assert_eq!(state(&client), RequestState::NeedsBody);

        // Finish sending first request and include second request in the same buffer
        client.receive(b" youGET /endpoint HTTP/1.0\n\n");
        let mut req = complete(try_read(&mut client));
        assert_eq!(req.state(), RequestState::Complete);
        assert_eq!(req.uri(), b"/");
        assert!(client.request().is_none());
        assert_eq!(req.body(), b"I miss you");
        write_reply(&mut client, &mut req, StatusCode::OK, b""); // Mark client as no longer busy
        // Next request sitting in buffer
        assert_eq!(client.recv_buffer().len(), 24);

        // Read second request
        let req = complete(try_read(&mut client));
        assert!(client.request().is_none());
        assert_eq!(req.state(), RequestState::Complete);
        assert_eq!(req.uri(), b"/endpoint");
        assert_eq!(req.body().len(), 0);
        // Buffer is cleared
        assert_eq!(client.recv_buffer().len(), 0);
    }
    {
        // A Content-Length body is drained out of the receive buffer as it
        // arrives, instead of accumulating there until the request is complete.
        let mut client = Connection::new();
        assert!(client.request().is_none());

        client.receive(b"POST / HTTP/1.0\nContent-Length: 30000\n\n");
        assert_eq!(try_read(&mut client), ReadOutcome::Incomplete);
        assert_eq!(state(&client), RequestState::NeedsBody);

        // Body arrives in 10kB pieces. Each one is copied onto m_body and
        // erased from the receive buffer, which never holds more than one piece.
        for i in 1..=3 {
            client.receive(&[b'x'; 10000]);
            assert_eq!(client.recv_buffer().len(), 10000);
            let outcome = try_read(&mut client);
            if i < 3 {
                assert_eq!(outcome, ReadOutcome::Incomplete);
                assert_eq!(client.request().unwrap().body().len(), 10000 * i);
            } else {
                let req = complete(outcome);
                assert_eq!(req.body().len(), 10000 * i);
                assert_eq!(req.state(), RequestState::Complete);
                assert!(client.request().is_none());
            }
            assert_eq!(client.recv_buffer().len(), 0);
        }
    }
    {
        // A body sent in the same push as the next request is split correctly
        let mut client = Connection::new();
        assert!(client.request().is_none());

        client.receive(b"POST / HTTP/1.0\nContent-Length: 4\n\nbodyGET /next HTTP/1.0\n\n");
        let req = complete(try_read(&mut client));
        assert_eq!(req.state(), RequestState::Complete);
        assert_eq!(req.body(), b"body");
        // Only the second request is left over
        assert_eq!(client.recv_buffer().len(), 20);
    }
    {
        // Chunked transfer with state
        let mut client = Connection::new();
        assert!(client.request().is_none());

        // First chunk is incomplete
        client.receive(b"GET / HTTP/1.0\nTransfer-Encoding: chunked\n\n10\n{\"method");
        assert_eq!(try_read(&mut client), ReadOutcome::Incomplete);
        let req = client.request().unwrap();
        assert_eq!(req.chunk_size(), Some(16));
        assert_eq!(req.chunk_progress(), 8);
        assert_eq!(req.body().len(), 8);
        assert_eq!(req.state(), RequestState::NeedsBody);

        // More data arrives, chunk is completed.
        client.receive(b"\":\"getbl\n");
        assert_eq!(try_read(&mut client), ReadOutcome::Incomplete);
        let req = client.request().unwrap();
        // State is reset
        assert_eq!(req.chunk_size(), None);
        assert_eq!(req.chunk_progress(), 0);
        // New data is added to body but body is still incomplete
        assert_eq!(req.body().len(), 16);
        assert_eq!(req.state(), RequestState::NeedsBody);

        // Next chunk arrives without terminal CRLF
        client.receive(b"a\nockcount\"}");
        assert_eq!(try_read(&mut client), ReadOutcome::Incomplete);
        let req = client.request().unwrap();
        assert_eq!(req.chunk_size(), Some(10));
        assert_eq!(req.chunk_progress(), 10);
        assert_eq!(req.body().len(), 26);
        assert_eq!(req.state(), RequestState::NeedsBody);

        // Chunk terminal CRLF arrives with final (size 0) chunk
        client.receive(b"\n0\n\n");
        let req = complete(try_read(&mut client));
        // Body size hasn't changed
        assert_eq!(req.body().len(), 26);
        // We're done
        assert_eq!(req.state(), RequestState::Complete);
        assert_eq!(req.body(), b"{\"method\":\"getblockcount\"}");
    }
    {
        // Invalid headers: error state stops reading
        let mut client = Connection::new();

        // Request is in the buffer
        client.receive(b"POST / HTTP/1.0\nHost: 127.0.0.1\n");
        assert!(!client.recv_buffer().is_empty());
        assert_eq!(try_read(&mut client), ReadOutcome::Incomplete);
        assert_eq!(state(&client), RequestState::NeedsHeaders);
        client.receive(b"Invalid header with no colon\n\nbody is not read");
        // Reading throws an error, sets state
        let rejection = rejected(try_read(&mut client));
        assert_eq!(rejection.error.what(), "HTTP header missing colon (:)");
        assert_eq!(state(&client), RequestState::Error);

        // We read up to the invalid line
        assert_eq!(
            client.request().unwrap().header(b"Host"),
            Some(&b"127.0.0.1"[..])
        );
        // Buffer was cleared, client should just be disconnected now
        assert!(client.recv_buffer().is_empty());
        assert!(client.must_disconnect());

        // Even if more data comes in, trying to read again in error state is a no-op
        client.receive(b"Content-Length: 2\n\nok");
        assert_eq!(client.recv_buffer().len(), 21);
        assert_eq!(try_read(&mut client), ReadOutcome::Failed);
        assert_eq!(client.recv_buffer().len(), 21);
    }
    {
        // Headers sent in batches that are below MAX_HEADERS_SIZE but the total is excessive
        let mut client = Connection::new();
        assert!(client.request().is_none());
        assert_eq!(try_read(&mut client), ReadOutcome::Incomplete);
        assert_eq!(state(&client), RequestState::Init);

        client.receive(b"POST /huge HTTP/1.0\n");
        assert_eq!(try_read(&mut client), ReadOutcome::Incomplete);
        assert_eq!(state(&client), RequestState::NeedsHeaders);

        for _ in 0..410 {
            client.receive(b"key:value\n");
        }
        assert_eq!(try_read(&mut client), ReadOutcome::Incomplete);
        assert_eq!(state(&client), RequestState::NeedsHeaders);

        for _ in 0..409 {
            client.receive(b"key:value\n");
        }
        assert_eq!(try_read(&mut client), ReadOutcome::Incomplete);
        assert_eq!(state(&client), RequestState::NeedsHeaders);

        // We're at 819 x 10-byte headers
        // The limit is 8192, three more bytes should throw.
        client.receive(b"k:\n");
        let rejection = rejected(try_read(&mut client));
        assert_eq!(rejection.error.what(), "HTTP headers exceed size limit");
        assert_eq!(state(&client), RequestState::Error);
    }
    {
        // Client sends chunks that are below the limit but the total is excessive
        let mut client = Connection::new();
        assert_eq!(try_read(&mut client), ReadOutcome::Incomplete);
        assert_eq!(state(&client), RequestState::Init);

        client.receive(b"POST /huge HTTP/1.0\n");
        assert_eq!(try_read(&mut client), ReadOutcome::Incomplete);
        assert_eq!(state(&client), RequestState::NeedsHeaders);

        client.receive(b"Transfer-Encoding: chunked\n\n");
        assert_eq!(try_read(&mut client), ReadOutcome::Incomplete);
        assert_eq!(state(&client), RequestState::NeedsBody);

        // Send 16-byte chunk
        client.receive(b"10\nno auto updates!\n");
        assert_eq!(try_read(&mut client), ReadOutcome::Incomplete);
        assert_eq!(state(&client), RequestState::NeedsBody);

        // The next chunk will be of size 32MiB - 16 + 1, below the limit
        // on its own but not if it were added to the total cumulative body so far.
        // We don't need to actually send or prepare this amount of data.
        client.receive(b"1fffff1\n");
        let rejection = rejected(try_read(&mut client));
        assert_eq!(rejection.error.what(), "Chunk will exceed max body size");
        assert_eq!(rejection.status, StatusCode::CONTENT_TOO_LARGE);
        assert_eq!(state(&client), RequestState::Error);
    }
    {
        // Ensure chunk trailer is parsed over state lines
        let mut client = Connection::new();
        assert!(client.request().is_none());

        // Send a 1-byte chunk then send the 0-chunk with a trailer but no terminal CRLF
        client.receive(
            b"GET / HTTP/1.0\nTransfer-Encoding: chunked\n\n1\nx\n0\nDigest: sha-4=deadbeef\n",
        );
        assert_eq!(try_read(&mut client), ReadOutcome::Incomplete);
        assert_eq!(state(&client), RequestState::NeedsBody);

        // Send first part of another trailer line
        client.receive(b"Expires:");
        assert_eq!(try_read(&mut client), ReadOutcome::Incomplete);
        assert_eq!(state(&client), RequestState::NeedsBody);

        // Finish the trailer line
        client.receive(b"never\n");
        assert_eq!(try_read(&mut client), ReadOutcome::Incomplete);
        assert_eq!(state(&client), RequestState::NeedsBody);

        // Terminate
        client.receive(b"\n");
        let req = complete(try_read(&mut client));
        assert_eq!(req.state(), RequestState::Complete);
        assert_eq!(req.body(), b"x");
    }
    {
        // Ensure chunk trailer counts towards the headers size limit
        let mut client = Connection::new();
        assert!(client.request().is_none());

        client.receive(b"POST /huge HTTP/1.0\nTransfer-Encoding: chunked\n"); //   27 bytes
        for _ in 0..816 {
            client.receive(b"key:value\n"); // 8160
        }
        client.receive(b"\n1\nx\n0\n"); //    1
        assert_eq!(try_read(&mut client), ReadOutcome::Incomplete);
        assert_eq!(state(&client), RequestState::NeedsBody);

        // We're in the trailer section with a total of 8188 bytes of headers.
        // The limit is 8192, five more bytes should throw.
        client.receive(b"k:vv\n");
        let rejection = rejected(try_read(&mut client));
        assert_eq!(rejection.error.what(), "HTTP headers exceed size limit");
        assert_eq!(state(&client), RequestState::Error);
    }
}

/// `core:src/test/httpserver_tests.cpp:780`, the part that is protocol: the request the mock client sends
/// is read, and the reply to it is the 146 bytes Core's test waits for.
///
/// Not ported, because the socket driver decides them (step S11): the bind error text for an onion address
/// (`:800-804`), the listening and connection counts (`:810-820`, `:829`, `:893`), `GetPeer()` and
/// `GetOrigin()` being `5.5.5.5:6789` (`:848`, `:853`), and the waits on mock pipes.
#[test]
fn http_server_socket_tests() {
    let mut client = Connection::new();
    client.receive(FULL_REQUEST);
    let mut req = complete(try_read(&mut client));
    // Check the received request
    assert_eq!(
        req.body(),
        b"{\"method\":\"getblockcount\",\"params\":[],\"id\":1}\n"
    );

    // Respond to request
    let actual = write_reply(&mut client, &mut req, StatusCode::OK, b"874140\n");

    // Check the sent response
    assert_eq!(actual.len(), 146);
    let actual = text(&actual);
    assert!(actual.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(actual.ends_with("\r\n874140\n"));
    assert!(actual.contains("Connection: close\r\n"));
    assert!(actual.contains("Content-Length: 7\r\n"));
    assert!(actual.contains("Content-Type: text/html; charset=ISO-8859-1\r\n"));
    assert!(actual.contains("Date: Wed, 11 Dec 2024 00:47:09 GMT\r\n"));
    // Core's comment says the order is unspecified; its code fixes it (`core:src/httpserver.cpp:535-599`).
    assert_eq!(
        actual,
        format!(
            "HTTP/1.1 200 OK\r\n{DATE}Content-Length: 7\r\n{HTML}Connection: close\r\n\r\n874140\n"
        )
    );

    // The connection is closed automatically, because keep-alive was not set by the client and we are
    // done responding to their request.
    assert!(!client.keep_alive());
    assert!(!client.request_busy());
}

/// `core:src/test/httpserver_tests.cpp:906`, the part that is protocol: three keep-alive requests, two of
/// them in one read, are answered in order with replies of Core's `reply_length`, and the connection
/// stays open.
///
/// Not ported, because the socket driver decides them (step S11): the retry after a send that would block
/// (`:944-966`), the `Sent %d bytes to client` log lines that show two replies leaving in one write
/// (`:988-997`), and the `m_send_ready` race (`:1021-1030`).
#[test]
fn http_socket_error_tests() {
    // All replies will be the same size
    let reply_length = "HTTP/1.1 200 OK\r\n\
        Date: Thu, 01 Jan 2026 00:00:00 GMT\r\n\
        Content-Length: 10\r\n\
        Content-Type: text/html; charset=ISO-8859-1\r\n\
        \r\n\
        height: 0\n"
        .len();
    // 2026-01-01T00:00:00Z
    let now = 1_767_225_600;

    // Use keep-alive so the server holds the connection open for all requests.
    let keepalive_request =
        text(FULL_REQUEST).replace("Connection: close", "Connection: keep-alive");
    let all_requests = keepalive_request.repeat(2);

    let mut client = Connection::new();
    client.receive(all_requests.as_bytes());
    let mut actual = Vec::new();
    for height in 0..3 {
        if height == 2 {
            // Send the third request.
            assert_eq!(client.try_read_request(0, now), ReadOutcome::Incomplete);
            client.receive(keepalive_request.as_bytes());
        }
        let mut req = complete(client.try_read_request(0, now));
        // Only one request per connection is ever in flight.
        assert_eq!(client.try_read_request(0, now), ReadOutcome::Busy);
        let body = format!("height: {height}\n");
        let reply = req.write_reply(StatusCode::OK, body.len(), now);
        assert!(reply.keep_alive);
        client.reply_queued(reply.keep_alive);
        let bytes = reply.to_bytes(body.as_bytes());
        assert_eq!(bytes.len(), reply_length);
        actual.extend_from_slice(&bytes);
    }

    // All replies were received
    let actual = text(&actual);
    assert_eq!(actual.len(), 3 * reply_length);
    for height in 0..3 {
        assert!(actual.contains(&format!("height: {height}")));
    }
    assert!(actual.starts_with(
        "HTTP/1.1 200 OK\r\n\
         Date: Thu, 01 Jan 2026 00:00:00 GMT\r\n\
         Content-Length: 10\r\n\
         Content-Type: text/html; charset=ISO-8859-1\r\n\
         \r\n\
         height: 0\n"
    ));
    assert!(client.keep_alive());
}

// `core:src/test/httpserver_tests.cpp:1063`, `http_server_rejects_disallowed_client_before_read`, has no
// counterpart here: it tests the allow list at accept time, before any byte is read, which is the driver's
// (step S11, requirement TR-002).

// ---------------------------------------------------------------------------------------------------------
// Part 2: this crate's own cases
// ---------------------------------------------------------------------------------------------------------

/// What a byte stream produces when every complete request is answered at once.
#[derive(Debug, PartialEq, Eq)]
enum Event {
    Request(Box<Request>),
    Rejected(ParseError, String),
}

/// Reads every request that is ready, answering each so that the next can be read.
fn drain(conn: &mut Connection, events: &mut Vec<Event>) {
    loop {
        match try_read(conn) {
            ReadOutcome::Complete(request) => {
                assert_eq!(try_read(conn), ReadOutcome::Busy);
                conn.reply_queued(true);
                events.push(Event::Request(Box::new(request)));
            }
            ReadOutcome::Rejected(rejection) => {
                events.push(Event::Rejected(
                    rejection.error,
                    text(&rejection.reply.head()),
                ));
            }
            ReadOutcome::Incomplete | ReadOutcome::Failed => return,
            other => panic!("unexpected {other:?}"),
        }
    }
}

/// The events of `stream` when it arrives in the given pieces.
fn events_of(pieces: &[&[u8]]) -> Vec<Event> {
    let mut conn = Connection::new();
    let mut events = Vec::new();
    for piece in pieces {
        conn.receive(piece);
        drain(&mut conn, &mut events);
    }
    events
}

/// The single outcome of `input` arriving at once on a new connection.
fn outcome_of(input: &[u8]) -> ReadOutcome {
    let mut conn = Connection::new();
    conn.receive(input);
    try_read(&mut conn)
}

/// The error that `input` is refused with.
#[track_caller]
fn error_of(input: &[u8]) -> ParseError {
    rejected(outcome_of(input)).error
}

#[test]
fn constants_are_cores() {
    // core:src/httpserver.h:72, :78, :82
    assert_eq!(MIN_REQUEST_LINE_LENGTH, 14);
    assert_eq!(MAX_HEADERS_SIZE, 8192);
    assert_eq!(MAX_BODY_SIZE, 33_554_432);
    // core:src/httpserver.cpp:933
    assert_eq!(rbw_http::RECV_BUFFER_SIZE, 65_536);
    // core:src/httpserver.h:34, :40, :42, :47
    assert_eq!(rbw_http::DEFAULT_HTTP_THREADS, 16);
    assert_eq!(rbw_http::DEFAULT_HTTP_WORKQUEUE, 64);
    assert_eq!(rbw_http::DEFAULT_HTTP_SERVER_TIMEOUT, 30);
    assert_eq!(rbw_http::DEFAULT_MAX_HTTP_CONNECTIONS, 16);
}

#[test]
fn every_error_has_cores_text() {
    let all = [
        (
            ParseError::LineTooLong,
            "max_line_length exceeded by LineReader",
            false,
        ),
        (
            ParseError::NotEnoughData,
            "Not enough data in buffer",
            false,
        ),
        (
            ParseError::HeadersTooLarge,
            "HTTP headers exceed size limit",
            false,
        ),
        (
            ParseError::HeaderInvalidCharacter,
            "Header contains invalid character",
            false,
        ),
        (
            ParseError::HeaderMissingColon,
            "HTTP header missing colon (:)",
            false,
        ),
        (
            ParseError::HeaderNameWhitespace,
            "Invalid header field-name contains whitespace",
            false,
        ),
        (ParseError::HeaderNameEmpty, "Empty HTTP header name", false),
        (
            ParseError::RequestLineTooShort,
            "HTTP request line too short",
            false,
        ),
        (
            ParseError::RequestLineNul,
            "Invalid request line contains NUL",
            false,
        ),
        (
            ParseError::RequestLineMalformed,
            "HTTP request line malformed",
            false,
        ),
        (ParseError::BadVersion, "HTTP bad version", false),
        (
            ParseError::BadChunkLength,
            "Cannot parse chunk length value",
            false,
        ),
        (
            ParseError::ChunkTooLarge,
            "Chunk will exceed max body size",
            true,
        ),
        (
            ParseError::ChunkNotTerminated,
            "Improperly terminated chunk",
            false,
        ),
        (
            ParseError::DifferingContentLength,
            "Differing Content-Length values",
            false,
        ),
        (
            ParseError::BadContentLength,
            "Cannot parse Content-Length value",
            false,
        ),
        (ParseError::BodyTooLarge, "Max body size exceeded", true),
    ];
    for (error, what, too_large) in all {
        assert_eq!(error.what(), what);
        assert_eq!(error.to_string(), what);
        assert_eq!(error.is_content_too_large(), too_large);
        let status = if too_large { 413 } else { 400 };
        assert_eq!(error.status(), StatusCode(status));
    }
}

/// `HTTPStatusReasonString` (`core:src/rpc/protocol.h:28`), every code Core names and one it does not.
#[test]
fn every_reason_phrase() {
    let all = [
        (StatusCode::OK, 200, "OK"),
        (StatusCode::NO_CONTENT, 204, "No Content"),
        (StatusCode::BAD_REQUEST, 400, "Bad Request"),
        (StatusCode::UNAUTHORIZED, 401, "Unauthorized"),
        (StatusCode::FORBIDDEN, 403, "Forbidden"),
        (StatusCode::NOT_FOUND, 404, "Not Found"),
        (StatusCode::BAD_METHOD, 405, "Method Not Allowed"),
        (StatusCode::CONTENT_TOO_LARGE, 413, "Content too large"),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            500,
            "Internal Server Error",
        ),
        (StatusCode::SERVICE_UNAVAILABLE, 503, "Service Unavailable"),
        (StatusCode(418), 418, ""),
        (StatusCode(100), 100, ""),
        (StatusCode(0), 0, ""),
        (StatusCode(-1), -1, ""),
    ];
    for (status, code, reason) in all {
        assert_eq!(status, StatusCode(code));
        assert_eq!(status.reason(), reason);
        let res = Response {
            version: Version::default(),
            status,
            headers: Headers::new(),
        };
        assert_eq!(
            text(&res.stringify_headers()),
            format!("HTTP/1.1 {code} {reason}\r\n\r\n")
        );
    }
    // Core's defaults: version 1.1, status 500 (core:src/httpserver.h:139-146).
    assert_eq!(
        text(&Response::default().stringify_headers()),
        "HTTP/1.1 500 Internal Server Error\r\n\r\n"
    );
    // core:src/httpserver.cpp:550
    for (code, needs_body) in [
        (-1, true),
        (0, true),
        (99, true),
        (100, false),
        (199, false),
    ] {
        assert_eq!(StatusCode(code).needs_body(), needs_body, "{code}");
    }
    for (code, needs_body) in [
        (200, true),
        (204, false),
        (205, true),
        (304, true),
        (500, true),
    ] {
        assert_eq!(StatusCode(code).needs_body(), needs_body, "{code}");
    }
}

#[test]
fn request_line_length_limits() {
    // 13, 14 and 15 bytes (core:src/httpserver.cpp:386).
    assert_eq!(
        error_of(b"GET  HTTP/1.0\n"),
        ParseError::RequestLineTooShort
    );
    assert_eq!(
        error_of(b"GET /HTTP/1.0\n"),
        ParseError::RequestLineTooShort
    );
    assert_eq!(outcome_of(b"GET / HTTP/1.0\n"), ReadOutcome::Incomplete);
    assert_eq!(outcome_of(b"GET /a HTTP/1.0\n"), ReadOutcome::Incomplete);
    // The length is tested first, so a short line is "too short" whatever else is wrong with it.
    assert_eq!(error_of(b"\0\n"), ParseError::RequestLineTooShort);
    assert_eq!(error_of(b"\n"), ParseError::RequestLineTooShort);
    assert_eq!(error_of(b"\r\n"), ParseError::RequestLineTooShort);
    // Fourteen bytes with an empty target are a request.
    let req = complete(outcome_of(b"POST  HTTP/1.1\n\n"));
    assert_eq!((req.method(), req.uri()), (RequestMethod::Post, &b""[..]));

    // The line limit of the reader, MAX_HEADERS_SIZE, counts everything before the LF, a CR included
    // (core:src/httpserver.cpp:1226, core:src/util/string.cpp:35).
    let line = |len: usize, end: &str| {
        let target = "x".repeat(len - "GET / HTTP/1.1".len());
        format!("GET /{target} HTTP/1.1{end}").into_bytes()
    };
    assert_eq!(line(8192, "\n").len(), 8193);
    for (input, expected) in [
        (line(8191, "\n"), None),
        (line(8192, "\n"), None),
        (line(8193, "\n"), Some(ParseError::LineTooLong)),
        (line(8190, "\r\n"), None),
        (line(8191, "\r\n"), None),
        (line(8192, "\r\n"), Some(ParseError::LineTooLong)),
    ] {
        let mut conn = Connection::new();
        conn.receive(&input);
        match expected {
            None => {
                assert_eq!(try_read(&mut conn), ReadOutcome::Incomplete);
                assert_eq!(state(&conn), RequestState::NeedsHeaders);
                assert!(conn.recv_buffer().is_empty());
            }
            Some(error) => {
                let rejection = rejected(try_read(&mut conn));
                assert_eq!(rejection.error, error);
                assert_eq!(rejection.status, StatusCode::BAD_REQUEST);
            }
        }
    }

    // A line without its LF waits in the buffer until it is one byte too long.
    let mut conn = Connection::new();
    conn.receive(&line(8192, ""));
    assert_eq!(try_read(&mut conn), ReadOutcome::Incomplete);
    assert_eq!(state(&conn), RequestState::Init);
    assert_eq!(conn.recv_buffer().len(), 8192);
    conn.receive(b"y");
    assert_eq!(rejected(try_read(&mut conn)).error, ParseError::LineTooLong);
    assert!(conn.recv_buffer().is_empty());
    // ... or until the LF comes.
    let mut conn = Connection::new();
    conn.receive(&line(8192, ""));
    assert_eq!(try_read(&mut conn), ReadOutcome::Incomplete);
    conn.receive(b"\n");
    assert_eq!(try_read(&mut conn), ReadOutcome::Incomplete);
    assert_eq!(state(&conn), RequestState::NeedsHeaders);
}

#[test]
fn request_line_shapes() {
    // Methods are compared exactly (core:src/httpserver.cpp:396-406).
    for (line, method) in [
        ("GET /abc HTTP/1.1", RequestMethod::Get),
        ("POST /ab HTTP/1.1", RequestMethod::Post),
        ("HEAD /ab HTTP/1.1", RequestMethod::Head),
        ("PUT /abc HTTP/1.1", RequestMethod::Put),
        ("get /abc HTTP/1.1", RequestMethod::Unknown),
        ("Get /abc HTTP/1.1", RequestMethod::Unknown),
        ("DELETE / HTTP/1.1", RequestMethod::Unknown),
        ("GETT /ab HTTP/1.1", RequestMethod::Unknown),
        (" /abcdef HTTP/1.1", RequestMethod::Unknown),
        ("\u{e9} /abcdef HTTP/1.1", RequestMethod::Unknown),
    ] {
        let req = complete(outcome_of(format!("{line}\n\n").as_bytes()));
        assert_eq!(req.method(), method, "{line}");
    }
    for (method, name) in [
        (RequestMethod::Get, "GET"),
        (RequestMethod::Post, "POST"),
        (RequestMethod::Head, "HEAD"),
        (RequestMethod::Put, "PUT"),
        (RequestMethod::Unknown, "unknown"),
    ] {
        assert_eq!(method.as_str(), name);
    }

    // Versions 1.0 to 1.9 and nothing else (core:src/httpserver.cpp:410-421).
    for minor in 0..=9u8 {
        let req = complete(outcome_of(format!("GET / HTTP/1.{minor}\n\n").as_bytes()));
        assert_eq!(req.version(), Version { major: 1, minor });
    }
    use ParseError::{BadVersion, RequestLineMalformed, RequestLineNul};
    for (line, error) in [
        // not exactly three parts
        ("GET  / HTTP/1.1", RequestLineMalformed),
        (" GET / HTTP/1.1", RequestLineMalformed),
        ("GET / HTTP/1.1 ", RequestLineMalformed),
        ("GET /a b HTTP/1.1", RequestLineMalformed),
        ("GET\t/\tHTTP/1.1", RequestLineMalformed),
        ("GET /abcdefghijk", RequestLineMalformed),
        ("GETGETGETGETGET", RequestLineMalformed),
        // the last "HTTP/" is not at the start of the third part
        ("GET /abcd HTTP", RequestLineMalformed),
        ("GET / http/1.1", RequestLineMalformed),
        ("GET / XHTTP/1.1", RequestLineMalformed),
        ("GET / HTTP/HTTP/1.1", RequestLineMalformed),
        ("GET / HTTP/1.1HTTP/", RequestLineMalformed),
        // not two fields around one dot
        ("GET /abc HTTP/", RequestLineMalformed),
        ("GET /ab HTTP/1", RequestLineMalformed),
        ("GET / HTTP/1.1.1", RequestLineMalformed),
        ("GET / HTTP/1..1", RequestLineMalformed),
        // fields that are not one character, or not 1 and a digit
        ("GET /a HTTP/1.", BadVersion),
        ("GET /a HTTP/.1", BadVersion),
        ("GET / HTTP/1.10", BadVersion),
        ("GET / HTTP/11.0", BadVersion),
        ("GET / HTTP/3.0", BadVersion),
        ("GET / HTTP/0.0", BadVersion),
        ("GET / HTTP/a.1", BadVersion),
        ("GET / HTTP/1.a", BadVersion),
        ("GET / HTTP/+.1", BadVersion),
        ("GET / HTTP/1.-", BadVersion),
        ("GET / HTTP/1. ", RequestLineMalformed),
        // A CR that is not directly before the LF is part of the line.
        ("GET / HTTP/1.1\r\r", BadVersion),
        ("GET / HTTP/1.1\0", RequestLineNul),
        ("\0ET / HTTP/1.1", RequestLineNul),
    ] {
        assert_eq!(error_of(format!("{line}\n").as_bytes()), error, "{line:?}");
    }

    // The target is taken as it is: bytes that are not text, a CR, a tab, percent signs, a fragment.
    for target in [
        &b"/\xff\xfe"[..],
        b"/a\rb",
        b"/a\tb",
        b"*",
        b"http://example.org:8332/wallet/x?y=1#z",
        b"/%2e%2e/%00",
        b"//",
    ] {
        let input = [b"GET ", target, b" HTTP/1.1\r\n\r\n"].concat();
        let req = complete(outcome_of(&input));
        assert_eq!(req.uri(), target);
        assert_eq!(req.uri_str(), std::str::from_utf8(target).ok());
    }

    // Method and target are stored before the version is checked, and the version is not: the 400
    // reply is an HTTP/1.1 reply (core:src/httpserver.cpp:396-421).
    let mut conn = Connection::new();
    conn.receive(b"PUT /x HTTP/1.x\n");
    let rejection = rejected(try_read(&mut conn));
    let req = conn.request().unwrap();
    assert_eq!((req.method(), req.uri()), (RequestMethod::Put, &b"/x"[..]));
    assert_eq!(req.version(), Version { major: 1, minor: 1 });
    assert_eq!(
        rejection.reply.response.version,
        Version { major: 1, minor: 1 }
    );
}

#[test]
fn header_block_limits() {
    // All header lines with their line ends and the empty line: 8192 bytes pass, 8193 do not
    // (core:src/httpserver.cpp:305). The request line is not counted.
    let block = |last: &str| {
        let mut block = b"key:value\n".repeat(818);
        block.extend_from_slice(last.as_bytes());
        block.push(b'\n');
        block
    };
    let fits = block("k:23456789\n");
    assert_eq!(fits.len(), 8192);
    let req = complete(outcome_of(&[b"GET / HTTP/1.1\n", &fits[..]].concat()));
    assert_eq!(req.headers().len(), 819);
    assert_eq!(req.header(b"k"), Some(&b"23456789"[..]));

    let under = block("k:2345678\n");
    assert_eq!(under.len(), 8191);
    let req = complete(outcome_of(&[b"GET / HTTP/1.1\n", &under[..]].concat()));
    assert_eq!(req.headers().len(), 819);

    let over = block("k:234567890\n");
    assert_eq!(over.len(), 8193);
    assert_eq!(
        error_of(&[b"GET / HTTP/1.1\n", &over[..]].concat()),
        ParseError::HeadersTooLarge
    );

    // The count runs over all calls: the same bytes one at a time give the same answers.
    for (block, expected) in [(&fits, None), (&over, Some(ParseError::HeadersTooLarge))] {
        let mut conn = Connection::new();
        conn.receive(b"GET / HTTP/1.1\n");
        let mut last = ReadOutcome::Incomplete;
        for byte in block.iter() {
            assert_eq!(last, ReadOutcome::Incomplete);
            conn.receive(&[*byte]);
            last = try_read(&mut conn);
        }
        match expected {
            None => assert_eq!(complete(last).headers().len(), 819),
            Some(error) => assert_eq!(rejected(last).error, error),
        }
    }

    // One header line may fill the block: 8190 bytes, its LF, and the empty line.
    let name_and_colon = "k:".len();
    let long = |len: usize| format!("k:{}\n\n", "v".repeat(len - name_and_colon)).into_bytes();
    let req = complete(outcome_of(&[b"GET / HTTP/1.1\n", &long(8190)[..]].concat()));
    assert_eq!(req.header(b"k").unwrap().len(), 8188);
    assert_eq!(
        error_of(&[b"GET / HTTP/1.1\n", &long(8191)[..]].concat()),
        ParseError::HeadersTooLarge
    );
    // Past the reader's line limit it is the reader that refuses.
    assert_eq!(
        error_of(&[b"GET / HTTP/1.1\n", &long(8193)[..]].concat()),
        ParseError::LineTooLong
    );
}

#[test]
fn header_line_rules() {
    let headers_of = |block: &[u8]| {
        let mut headers = Headers::new();
        let mut reader = reader(block);
        let done = headers.read(&mut reader, true);
        (done, headers, reader.consumed())
    };
    let pairs = |headers: &Headers| {
        headers
            .iter()
            .map(|(name, value)| (text(name), text(value)))
            .collect::<Vec<_>>()
    };
    let pair = |name: &str, value: &str| (name.to_owned(), value.to_owned());

    // Values are trimmed of Core's six whitespace characters on both sides; names are kept; the first
    // colon splits; order and duplicates are kept.
    let (done, headers, consumed) =
        headers_of(b"A:1\r\nb: \t two words \x0b\x0c\r\nA:\nC::x:\nEmpty:   \nA: 3\r\n\r\nrest");
    assert_eq!(done, Ok(true));
    assert_eq!(consumed, 51);
    assert_eq!(
        pairs(&headers),
        vec![
            pair("A", "1"),
            pair("b", "two words"),
            pair("A", ""),
            pair("C", ":x:"),
            pair("Empty", ""),
            pair("A", "3"),
        ]
    );
    assert_eq!(headers.len(), 6);
    assert!(!headers.is_empty());
    assert_eq!(headers.find_first(b"a"), Some(&b"1"[..]));
    assert_eq!(headers.find_all(b"a"), vec![&b"1"[..], b"", b"3"]);
    assert_eq!(headers.find_first_str(b"B"), Some("two words"));
    assert_eq!(headers.find_all(b"missing"), Vec::<&[u8]>::new());

    // Only A to Z fold: other bytes compare as they are.
    let mut headers = Headers::new();
    headers.write(&b"X-\xc9t\xe9"[..], &b"\xff"[..]);
    assert_eq!(headers.find_first(b"x-\xc9T\xe9"), Some(&b"\xff"[..]));
    assert_eq!(headers.find_first(b"x-\xe9t\xe9"), None);
    assert_eq!(headers.find_first_str(b"X-\xc9t\xe9"), None);
    assert_eq!(headers.stringify(), b"X-\xc9t\xe9: \xff\r\n\r\n");
    headers.remove_all(b"x-\xc9T\xe9");
    assert!(headers.is_empty());
    assert_eq!(headers.stringify(), b"\r\n");

    // Nothing but whitespace and the colon is checked in a name.
    let (done, headers, _) = headers_of(b"\x01(odd)\xff@name;: v\n\n");
    assert_eq!(done, Ok(true));
    assert_eq!(headers.find_first(b"\x01(ODD)\xff@NAME;"), Some(&b"v"[..]));

    use ParseError::{
        HeaderInvalidCharacter, HeaderMissingColon, HeaderNameEmpty, HeaderNameWhitespace,
    };
    for (block, error) in [
        (&b"no colon\n\n"[..], HeaderMissingColon),
        (b" folded: continuation\n\n", HeaderNameWhitespace),
        (b"\tfolded: continuation\n\n", HeaderNameWhitespace),
        (b"na me: v\n\n", HeaderNameWhitespace),
        (b"name\t: v\n\n", HeaderNameWhitespace),
        (b"name\x0b: v\n\n", HeaderNameWhitespace),
        (b"name\x0c: v\n\n", HeaderNameWhitespace),
        (b" : v\n\n", HeaderNameWhitespace),
        (b": v\n\n", HeaderNameEmpty),
        (b":\n\n", HeaderNameEmpty),
        // The character test comes before the colon test and the name tests.
        (b"no colon\0\n\n", HeaderInvalidCharacter),
        (b"\r: v\n\n", HeaderInvalidCharacter),
        (b"na\0me: v\n\n", HeaderInvalidCharacter),
        (b"name: v\0\n\n", HeaderInvalidCharacter),
        (b"name: v\r\r\n\n", HeaderInvalidCharacter),
        (b"name: a\rb\r\n\n", HeaderInvalidCharacter),
        // A line that is only a CR is not the empty line.
        (b"\r\r\n", HeaderInvalidCharacter),
    ] {
        let (done, headers, _) = headers_of(block);
        assert_eq!(done, Err(error), "{:?}", text(block));
        assert!(headers.is_empty());
    }

    // Lines before a bad one stay; with `write` off nothing is stored but everything is checked.
    let (done, headers, _) = headers_of(b"Good: 1\nbad\n\n");
    assert_eq!(done, Err(HeaderMissingColon));
    assert_eq!(pairs(&headers), vec![pair("Good", "1")]);
    let mut headers = Headers::new();
    let mut unread = reader(b"Good: 1\n\nbad\n\n");
    assert_eq!(headers.read(&mut unread, false), Ok(true));
    assert!(headers.is_empty());
    assert_eq!(headers.read(&mut unread, false), Err(HeaderMissingColon));
}

#[test]
fn line_endings() {
    // LF, CR LF and a mix give the same request (core:src/util/string.cpp:35).
    let shape = |req: &Request| {
        let headers: Vec<_> = req
            .headers()
            .iter()
            .map(|(n, v)| (text(n), text(v)))
            .collect();
        (
            req.method(),
            text(req.uri()),
            req.version(),
            headers,
            text(req.body()),
        )
    };
    let lf = complete(outcome_of(
        b"POST /p HTTP/1.1\nHost: h\nContent-Length: 3\n\nabc",
    ));
    let crlf = complete(outcome_of(
        b"POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc",
    ));
    let mixed = complete(outcome_of(
        b"POST /p HTTP/1.1\nHost: h\r\nContent-Length: 3\n\r\nabc",
    ));
    assert_eq!(shape(&lf), shape(&crlf));
    assert_eq!(shape(&lf), shape(&mixed));
    assert_eq!(lf.body(), b"abc");

    // A CR alone does not end a line.
    assert_eq!(
        error_of(b"GET / HTTP/1.1\rHost: h\n\n"),
        ParseError::RequestLineMalformed
    );
    assert_eq!(outcome_of(b"GET / HTTP/1.1\r"), ReadOutcome::Incomplete);

    // Core does not skip empty lines before a request line (RFC 9112 2.2 says a server SHOULD): a
    // CR LF left over after a body is a request line of length 0, answered 400.
    assert_eq!(
        error_of(b"\r\nGET / HTTP/1.1\r\n\r\n"),
        ParseError::RequestLineTooShort
    );
    let events =
        events_of(&[b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\nok\r\nGET / HTTP/1.1\r\n\r\n"]);
    assert_eq!(events.len(), 2);
    assert!(matches!(&events[0], Event::Request(req) if req.body() == b"ok"));
    assert!(matches!(
        &events[1],
        Event::Rejected(ParseError::RequestLineTooShort, _)
    ));
}

#[test]
fn nul_bytes() {
    assert_eq!(
        error_of(b"GET /a\0b HTTP/1.1\n\n"),
        ParseError::RequestLineNul
    );
    assert_eq!(
        error_of(b"GET / HTTP/1.1\nA: b\0\n\n"),
        ParseError::HeaderInvalidCharacter
    );
    assert_eq!(
        error_of(b"GET / HTTP/1.1\nA\0: b\n\n"),
        ParseError::HeaderInvalidCharacter
    );
    // A body is bytes.
    let req = complete(outcome_of(
        b"POST / HTTP/1.1\nContent-Length: 5\n\n\0a\0\n\0",
    ));
    assert_eq!(req.body(), b"\0a\0\n\0");
    let chunked = |body: &[u8]| [b"POST / HTTP/1.1\nTransfer-Encoding: chunked\n\n", body].concat();
    let req = complete(outcome_of(&chunked(b"3\n\0\n\0\n0\n\n")));
    assert_eq!(req.body(), b"\0\n\0");
    // In a chunk-size line it spoils the number, in an extension it is not looked at, in a trailer it is
    // refused as in a header.
    assert_eq!(
        error_of(&chunked(b"1\0\nx\n0\n\n")),
        ParseError::BadChunkLength
    );
    assert_eq!(
        error_of(&chunked(b"\x001\nx\n0\n\n")),
        ParseError::BadChunkLength
    );
    assert_eq!(
        complete(outcome_of(&chunked(b"1;\0\nx\n0\n\n"))).body(),
        b"x"
    );
    assert_eq!(
        error_of(&chunked(b"1\nx\n0\nT: \0\n\n")),
        ParseError::HeaderInvalidCharacter
    );
}

#[test]
fn body_framing_follows_cores_order() {
    let body_of = |head: &str, rest: &[u8]| {
        let mut conn = Connection::new();
        conn.receive(&[head.as_bytes(), rest].concat());
        let req = complete(try_read(&mut conn));
        (text(req.body()), text(conn.recv_buffer()))
    };
    let both = |body: &str, left: &str| (body.to_owned(), left.to_owned());

    // Chunked wins, and Content-Length is then not even parsed (core:src/httpserver.cpp:434-435).
    for content_length in ["4", "0", "999", "banana", "-1", "99999999999999999999", ""] {
        let head = format!(
            "POST / HTTP/1.1\r\nContent-Length: {content_length}\r\nTransfer-Encoding: chunked\r\n\r\n"
        );
        assert_eq!(
            body_of(&head, b"3\r\nabc\r\n0\r\n\r\nnext"),
            both("abc", "next")
        );
    }
    // ... also with two Content-Length lines that disagree.
    assert_eq!(
        body_of(
            "POST / HTTP/1.1\nContent-Length: 1\nContent-Length: 2\nTransfer-Encoding: chunked\n\n",
            b"1\nx\n0\n\n"
        ),
        both("x", "")
    );
    // The value is compared whole, without regard to case, after trimming.
    for value in ["chunked", "Chunked", "CHUNKED", "  chunked\t"] {
        let head = format!("POST / HTTP/1.1\nTransfer-Encoding:{value}\n\n");
        assert_eq!(body_of(&head, b"1\nx\n0\n\n"), both("x", ""), "{value:?}");
    }
    // Anything else is not chunked. With no Content-Length the request then has no body and the chunks
    // are what follows it.
    for value in [
        "gzip, chunked",
        "chunked, gzip",
        "chunked;q=1",
        "identity",
        "",
        "chunke",
    ] {
        let head = format!("POST / HTTP/1.1\nTransfer-Encoding: {value}\n\n");
        assert_eq!(
            body_of(&head, b"1\nx\n0\n\n"),
            both("", "1\nx\n0\n\n"),
            "{value:?}"
        );
    }
    // Only the first Transfer-Encoding line counts.
    assert_eq!(
        body_of(
            "POST / HTTP/1.1\nTransfer-Encoding: identity\nTransfer-Encoding: chunked\n\n",
            b"1\nx\n0\n\n"
        ),
        both("", "1\nx\n0\n\n")
    );
    assert_eq!(
        body_of(
            "POST / HTTP/1.1\nTransfer-Encoding: chunked\nTransfer-Encoding: identity\n\n",
            b"1\nx\n0\n\n"
        ),
        both("x", "")
    );
    // Not chunked, with a Content-Length: that many bytes.
    assert_eq!(
        body_of(
            "POST / HTTP/1.1\nTransfer-Encoding: gzip\nContent-Length: 2\n\n",
            b"1\nx\n"
        ),
        both("1\n", "x\n")
    );
    // No Content-Length: no body, for every method.
    for method in ["GET", "POST", "PUT", "HEAD", "BREW"] {
        assert_eq!(
            body_of(&format!("{method} / HTTP/1.1\n\n"), b"data"),
            both("", "data")
        );
    }
    assert_eq!(
        body_of("POST / HTTP/1.1\nContent-Length: 0\n\n", b"data"),
        both("", "data")
    );
    assert_eq!(
        body_of("GET / HTTP/1.1\nContent-Length: 4\n\n", b"data"),
        both("data", "")
    );
}

#[test]
fn content_length_values() {
    let outcome = |values: &[&str]| {
        let mut head = "POST / HTTP/1.1\n".to_owned();
        for value in values {
            head.push_str(&format!("Content-Length:{value}\n"));
        }
        head.push_str("\n12345");
        outcome_of(head.as_bytes())
    };
    // `ToIntegral<uint64_t>` of the trimmed value (core:src/httpserver.cpp:518).
    for value in ["5", " 5", "5 ", "\t5\t", "05", "000005"] {
        assert_eq!(complete(outcome(&[value])).body(), b"12345", "{value:?}");
    }
    assert_eq!(complete(outcome(&["3"])).body(), b"123");
    assert_eq!(complete(outcome(&["0"])).body(), b"");
    for value in [
        "", " ", "+5", "-5", "-0", "5.0", "0x5", "5 5", "5,5", "five", "5\x0b5",
    ] {
        let rejection = rejected(outcome(&[value]));
        assert_eq!(rejection.error, ParseError::BadContentLength, "{value:?}");
        assert_eq!(rejection.status, StatusCode::BAD_REQUEST);
    }
    // 2^64 does not parse, which is a 400; 2^64-1 parses and is too large, which is a 413.
    assert_eq!(
        rejected(outcome(&["18446744073709551616"])).status,
        StatusCode::BAD_REQUEST
    );
    let rejection = rejected(outcome(&["18446744073709551615"]));
    assert_eq!(rejection.error, ParseError::BodyTooLarge);
    assert_eq!(rejection.status, StatusCode::CONTENT_TOO_LARGE);

    // Repeated values must be the same bytes, not the same number (core:src/httpserver.cpp:513-516).
    assert_eq!(complete(outcome(&["5", "5", " 5 "])).body(), b"12345");
    for values in [["5", "05"], ["5", "6"], ["5", ""], ["x", "y"]] {
        assert_eq!(
            rejected(outcome(&values)).error,
            ParseError::DifferingContentLength
        );
    }
    // The comparison comes first: two equal values that are not numbers fail as "cannot parse".
    assert_eq!(
        rejected(outcome(&["x", "x"])).error,
        ParseError::BadContentLength
    );
}

#[test]
fn body_size_limits() {
    let megabyte = vec![b'x'; 1 << 20];
    // 32 MiB - 1 and 32 MiB are read; the bytes leave the receive buffer as they arrive.
    for length in [max_body() - 1, max_body()] {
        let mut conn = Connection::new();
        conn.receive(format!("POST / HTTP/1.1\r\nContent-Length: {length}\r\n\r\n").as_bytes());
        assert_eq!(try_read(&mut conn), ReadOutcome::Incomplete);
        assert_eq!(state(&conn), RequestState::NeedsBody);
        let mut sent = 0;
        let mut last = ReadOutcome::Incomplete;
        while sent < length {
            assert_eq!(last, ReadOutcome::Incomplete);
            let piece = &megabyte[..megabyte.len().min(length - sent)];
            conn.receive(piece);
            sent += piece.len();
            last = try_read(&mut conn);
            assert!(conn.recv_buffer().is_empty());
        }
        assert_eq!(complete(last).body().len(), length);
    }

    // 32 MiB + 1 is refused when the headers end, before any byte of the body.
    let mut conn = Connection::new();
    conn.receive(format!("POST / HTTP/1.1\r\nContent-Length: {}\r\n", max_body() + 1).as_bytes());
    assert_eq!(try_read(&mut conn), ReadOutcome::Incomplete);
    conn.receive(b"\r\n");
    let rejection = rejected(try_read(&mut conn));
    assert_eq!(rejection.error, ParseError::BodyTooLarge);
    assert_eq!(rejection.status, StatusCode::CONTENT_TOO_LARGE);
    assert_eq!(
        text(&rejection.reply.head()),
        format!(
            "HTTP/1.1 413 Content too large\r\nCache-Control: no-store\r\n{DATE}Content-Length: 0\r\n{HTML}\r\n"
        )
    );
    assert!(conn.must_disconnect());

    // Chunked: a chunk may be as large as what is left of the limit (core:src/httpserver.cpp:455-457).
    let chunk_line = |already: &[u8], size: u64| {
        let mut conn = Connection::new();
        conn.receive(b"POST / HTTP/1.1\nTransfer-Encoding: chunked\n\n");
        conn.receive(already);
        conn.receive(format!("{size:x}\n").as_bytes());
        let outcome = try_read(&mut conn);
        (outcome, conn.request().unwrap().chunk_size())
    };
    assert_eq!(
        chunk_line(b"", MAX_BODY_SIZE - 1),
        (ReadOutcome::Incomplete, Some(MAX_BODY_SIZE - 1))
    );
    assert_eq!(
        chunk_line(b"", MAX_BODY_SIZE),
        (ReadOutcome::Incomplete, Some(MAX_BODY_SIZE))
    );
    let (outcome, chunk_size) = chunk_line(b"", MAX_BODY_SIZE + 1);
    assert_eq!(rejected(outcome).error, ParseError::ChunkTooLarge);
    assert_eq!(chunk_size, Some(MAX_BODY_SIZE + 1));
    let first = b"10\nno auto updates!\n";
    assert_eq!(
        chunk_line(first, MAX_BODY_SIZE - 17).0,
        ReadOutcome::Incomplete
    );
    assert_eq!(
        chunk_line(first, MAX_BODY_SIZE - 16).0,
        ReadOutcome::Incomplete
    );
    let rejection = rejected(chunk_line(first, MAX_BODY_SIZE - 15).0);
    assert_eq!(rejection.error, ParseError::ChunkTooLarge);
    assert_eq!(rejection.status, StatusCode::CONTENT_TOO_LARGE);
    assert!(
        rejection
            .reply
            .head()
            .starts_with(b"HTTP/1.1 413 Content too large\r\n")
    );

    // A chunked body of exactly 32 MiB, in two chunks, is read.
    let mut conn = Connection::new();
    conn.receive(b"POST / HTTP/1.1\nTransfer-Encoding: chunked\n\n100000\n");
    conn.receive(&megabyte);
    conn.receive(format!("\n{:x}\n", max_body() - megabyte.len()).as_bytes());
    assert_eq!(try_read(&mut conn), ReadOutcome::Incomplete);
    for _ in 1..32 {
        conn.receive(&megabyte);
        assert_eq!(try_read(&mut conn), ReadOutcome::Incomplete);
        assert!(conn.recv_buffer().is_empty());
    }
    // Nothing more fits: one more byte in a further chunk is refused.
    let mut over = conn.clone();
    over.receive(b"\n1\n");
    assert_eq!(
        rejected(try_read(&mut over)).error,
        ParseError::ChunkTooLarge
    );
    conn.receive(b"\n0\n\n");
    assert_eq!(complete(try_read(&mut conn)).body().len(), max_body());
}

#[test]
fn chunked_bodies() {
    let chunked = |body: &[u8]| [b"POST / HTTP/1.1\nTransfer-Encoding: chunked\n\n", body].concat();
    let body_of = |body: &[u8]| {
        let mut conn = Connection::new();
        conn.receive(&chunked(body));
        let req = complete(try_read(&mut conn));
        (text(req.body()), text(conn.recv_buffer()))
    };
    let both = |body: &str, left: &str| (body.to_owned(), left.to_owned());

    // Sizes: hexadecimal of either case, leading zeros, Core's whitespace around them, extensions.
    for size in [
        "a",
        "A",
        "0a",
        "000000000000000000000A",
        " a",
        "a ",
        "\ta\x0b",
        "a\r",
        "a;x",
        "a ;x=\"y\"",
        "a;;;",
    ] {
        let body = format!("{size}\n0123456789\n0\n\n");
        assert_eq!(body_of(body.as_bytes()), both("0123456789", ""), "{size:?}");
    }
    // The last chunk: any spelling of zero.
    for last in ["0", "00", "0000000000000000000", " 0 ", "0;last", "0\r"] {
        let body = format!("1\nx\n{last}\n\nnext");
        assert_eq!(body_of(body.as_bytes()), both("x", "next"), "{last:?}");
    }
    assert_eq!(body_of(b"0\n\n"), both("", ""));
    assert_eq!(body_of(b"0\r\n\r\n"), both("", ""));
    // Chunk data is bytes: line ends and chunk framing inside it are data.
    assert_eq!(body_of(b"7\n\n0\n\n1\nx\n0\n\n"), both("\n0\n\n1\nx", ""));
    assert_eq!(
        body_of(b"2\r\n\r\n\r\n1\nx\r\n0\r\n\r\n"),
        both("\r\nx", "")
    );
    // Trailers are checked and dropped.
    assert_eq!(body_of(b"1\nx\n0\nA: 1\r\nB:2\n\nnext"), both("x", "next"));

    use ParseError::{
        BadChunkLength, ChunkNotTerminated, ChunkTooLarge, HeaderMissingColon, HeaderNameWhitespace,
    };
    for (body, error) in [
        // not a hexadecimal u64
        (&b"\nx\n0\n\n"[..], BadChunkLength),
        (b" \nx\n0\n\n", BadChunkLength),
        (b";ext\nx\n0\n\n", BadChunkLength),
        (b"0x1\nx\n0\n\n", BadChunkLength),
        (b"1h\nx\n0\n\n", BadChunkLength),
        (b"+1\nx\n0\n\n", BadChunkLength),
        (b"-1\nx\n0\n\n", BadChunkLength),
        (b"-0\n\n", BadChunkLength),
        (b"1 0\nx\n0\n\n", BadChunkLength),
        (b"g\nx\n0\n\n", BadChunkLength),
        (b"10000000000000000\nx\n0\n\n", BadChunkLength),
        // a u64, and too large
        (b"ffffffffffffffff\nx\n0\n\n", ChunkTooLarge),
        (b"2000001\nx\n0\n\n", ChunkTooLarge),
        // the line after the data is not empty
        (b"1\nxy\n0\n\n", ChunkNotTerminated),
        (b"1\nx\r\r\n0\n\n", ChunkNotTerminated),
        (b"1\nx \n0\n\n", ChunkNotTerminated),
        (b"2\nx\n0\n\n", ChunkNotTerminated),
        // an empty line where a size is due
        (b"1\nx\n\n0\n\n", BadChunkLength),
        // trailers follow the header rules
        (b"1\nx\n0\nno colon\n\n", HeaderMissingColon),
        (b"1\nx\n0\n folded: x\n\n", HeaderNameWhitespace),
    ] {
        assert_eq!(error_of(&chunked(body)), error, "{:?}", text(body));
    }

    // A chunk-size line and a chunk terminator are lines of the reader: at most 8192 bytes.
    let long_extension = |len: usize| format!("1;{}\nx\n0\n\n", "e".repeat(len - 2)).into_bytes();
    assert_eq!(body_of(&long_extension(8192)), both("x", ""));
    assert_eq!(
        error_of(&chunked(&long_extension(8193))),
        ParseError::LineTooLong
    );
    let mut garbage = b"1\nx".to_vec();
    garbage.resize(garbage.len() + 8193, b' ');
    assert_eq!(error_of(&chunked(&garbage)), ParseError::LineTooLong);

    // What is waited for, and what the request shows meanwhile.
    for (body, chunk_size, progress, read) in [
        (&b""[..], None, 0, 0),
        (b"5", None, 0, 0),
        (b"5\n", Some(5), 0, 0),
        (b"5\nab", Some(5), 2, 2),
        (b"5\nabcde", Some(5), 5, 5),
        (b"5\nabcde\r", Some(5), 5, 5),
        (b"5\nabcde\r\n", None, 0, 5),
        (b"5\nabcde\n0", None, 0, 5),
        (b"5\nabcde\n0\n", Some(0), 0, 5),
        (b"5\nabcde\n0\nT: 1\n", Some(0), 0, 5),
        (b"5\nabcde\n0\nT: 1\n\r", Some(0), 0, 5),
    ] {
        let mut conn = Connection::new();
        conn.receive(&chunked(body));
        assert_eq!(
            try_read(&mut conn),
            ReadOutcome::Incomplete,
            "{:?}",
            text(body)
        );
        let req = conn.request().unwrap();
        assert_eq!(req.state(), RequestState::NeedsBody);
        assert_eq!(
            (req.chunk_size(), req.chunk_progress(), req.body().len()),
            (chunk_size, progress, read),
            "{:?}",
            text(body)
        );
    }
}

/// Three requests in one stream, with a body by length, a chunked body with extension and trailers, and
/// none; then one that is refused.
const PIPELINE: &[u8] =
    b"POST /one HTTP/1.1\r\nHost: a\r\nContent-Length: 12\r\n\r\nhello\r\nworld\
GET /two?x=1 HTTP/1.0\nConnection: keep-alive\nTransfer-Encoding: chunked\n\n\
3;ext\r\nabc\r\n10\n0123456789abcdef\n0\nTrailer: dropped\r\n\r\n\
HEAD /three HTTP/1.9\r\nA: 1\r\nA: 2\r\n\r\n\
GET /four HTTP/1.1\r\nbroken header\r\n\r\n";

#[test]
fn pipelined_requests_at_every_split() {
    let whole = events_of(&[PIPELINE]);
    assert_eq!(whole.len(), 4);
    let Event::Request(one) = &whole[0] else {
        panic!("{:?}", whole[0]);
    };
    assert_eq!(
        (one.method(), one.uri(), one.body()),
        (RequestMethod::Post, &b"/one"[..], &b"hello\r\nworld"[..])
    );
    let Event::Request(two) = &whole[1] else {
        panic!("{:?}", whole[1]);
    };
    assert_eq!(
        (two.method(), two.uri(), two.body()),
        (
            RequestMethod::Get,
            &b"/two?x=1"[..],
            &b"abc0123456789abcdef"[..]
        )
    );
    assert_eq!(two.version(), Version { major: 1, minor: 0 });
    assert_eq!(two.query_parameter(b"x"), Some(b"1".to_vec()));
    assert_eq!(two.header(b"Trailer"), None);
    let Event::Request(three) = &whole[2] else {
        panic!("{:?}", whole[2]);
    };
    assert_eq!(
        (three.method(), three.uri(), three.body()),
        (RequestMethod::Head, &b"/three"[..], &b""[..])
    );
    assert_eq!(three.headers().find_all(b"a"), vec![&b"1"[..], b"2"]);
    assert_eq!(
        whole[3],
        Event::Rejected(
            ParseError::HeaderMissingColon,
            format!(
                "HTTP/1.1 400 Bad Request\r\nCache-Control: no-store\r\n{DATE}Content-Length: 0\r\n{HTML}\r\n"
            )
        )
    );

    // Two pieces, cut at every position.
    for cut in 0..=PIPELINE.len() {
        let (first, second) = PIPELINE.split_at(cut);
        assert_eq!(events_of(&[first, second]), whole, "cut at {cut}");
    }
    // One byte at a time.
    let bytes: Vec<&[u8]> = PIPELINE.chunks(1).collect();
    assert_eq!(events_of(&bytes), whole);
    // Pieces of every size up to 64.
    for size in 2..=64 {
        let pieces: Vec<&[u8]> = PIPELINE.chunks(size).collect();
        assert_eq!(events_of(&pieces), whole, "pieces of {size}");
    }
}

#[test]
fn connection_states() {
    let mut conn = Connection::new();
    // A new connection: nothing in progress, the socket is to be read.
    assert!(conn.request().is_none());
    assert!(conn.wants_receive());
    assert!(!conn.request_busy());
    assert!(!conn.keep_alive());
    assert!(!conn.must_disconnect());
    assert_eq!(conn.total_bytes_received(), 0);
    // An empty read changes nothing.
    conn.receive(b"");
    assert_eq!(conn.total_bytes_received(), 0);

    // Bytes that were not looked at yet: parse first, do not read (core:src/httpserver.cpp:1043-1049).
    conn.receive(b"GET /a HTTP/1.1\r\n");
    assert!(!conn.wants_receive());
    assert_eq!(conn.total_bytes_received(), 17);
    assert_eq!(try_read(&mut conn), ReadOutcome::Incomplete);
    // Mid-request: read.
    assert!(conn.wants_receive());
    assert!(conn.recv_buffer().is_empty());

    // Two requests arrive. The first is handed out and the connection is busy.
    conn.receive(b"\r\nGET /b HTTP/1.1\r\nConnection: close\r\n\r\n");
    assert_eq!(conn.total_bytes_received(), 17 + 40);
    let mut first = complete(try_read(&mut conn));
    assert_eq!(first.uri(), b"/a");
    assert!(conn.request().is_none());
    assert!(conn.request_busy());
    // Pipelined bytes wait; the socket is not read while they do.
    assert_eq!(conn.recv_buffer().len(), 38);
    assert!(!conn.wants_receive());
    assert_eq!(try_read(&mut conn), ReadOutcome::Busy);
    assert_eq!(try_read(&mut conn), ReadOutcome::Busy);
    assert!(conn.request().is_none());
    assert_eq!(conn.recv_buffer().len(), 38);

    // The reply frees it.
    let reply = first.write_reply(StatusCode::OK, 0, NOW);
    conn.reply_queued(reply.keep_alive);
    assert!(!conn.request_busy());
    assert!(conn.keep_alive());

    // With more than MAX_BODY_SIZE bytes still to send, the next request is read but held back
    // (core:src/httpserver.cpp:1131-1134); at exactly MAX_BODY_SIZE it is handed out.
    assert_eq!(
        conn.try_read_request(max_body() + 1, NOW),
        ReadOutcome::Held
    );
    let held = conn.request().unwrap();
    assert_eq!(
        (held.state(), held.uri()),
        (RequestState::Complete, &b"/b"[..])
    );
    assert!(!conn.request_busy());
    assert!(conn.recv_buffer().is_empty());
    assert!(conn.wants_receive());
    assert_eq!(conn.try_read_request(usize::MAX, NOW), ReadOutcome::Held);
    let mut second = complete(conn.try_read_request(max_body(), NOW));
    assert_eq!(second.uri(), b"/b");
    assert!(conn.request_busy());
    let reply = second.write_reply(StatusCode::OK, 0, NOW);
    conn.reply_queued(reply.keep_alive);
    // The request said `Connection: close`: Core closes once the reply is written out.
    assert!(!conn.keep_alive());
    assert!(!conn.must_disconnect());

    // Nothing left: a fresh request in state Init, and the socket is to be read.
    assert_eq!(try_read(&mut conn), ReadOutcome::Incomplete);
    assert_eq!(state(&conn), RequestState::Init);
    assert!(conn.wants_receive());

    // A refusal: the reply, the flags, and nothing more is read.
    conn.receive(b"GET / HTTP/1.1\r\nbad\r\n\r\nGET / HTTP/1.1\r\n\r\n");
    let rejection = rejected(try_read(&mut conn));
    assert_eq!(rejection.error, ParseError::HeaderMissingColon);
    assert_eq!(rejection.status, StatusCode::BAD_REQUEST);
    assert!(rejection.reply.keep_alive);
    assert!(conn.must_disconnect());
    assert!(!conn.request_busy());
    assert!(conn.recv_buffer().is_empty());
    assert_eq!(state(&conn), RequestState::Error);
    assert_eq!(try_read(&mut conn), ReadOutcome::Failed);
    conn.receive(b"GET / HTTP/1.1\r\n\r\n");
    assert_eq!(try_read(&mut conn), ReadOutcome::Failed);
    assert_eq!(conn.recv_buffer().len(), 18);
    assert_eq!(conn.total_bytes_received(), 17 + 40 + 41 + 18);

    // `Default` is `new`.
    let mut conn = Connection::default();
    assert_eq!(try_read(&mut conn), ReadOutcome::Incomplete);
    assert_eq!(Request::default(), Request::new());
    assert_eq!(conn.request(), Some(&Request::new()));
}

/// The send-backlog threshold (`core:src/httpserver.cpp:1134`): a complete request is held back only
/// while MORE than `MAX_BODY_SIZE` bytes of replies wait to be sent.
#[test]
fn send_backlog_threshold() {
    for (backlog, held) in [
        (0, false),
        (max_body() - 1, false),
        (max_body(), false),
        (max_body() + 1, true),
        (usize::MAX, true),
    ] {
        let mut conn = Connection::new();
        conn.receive(b"GET / HTTP/1.1\r\n\r\n");
        let outcome = conn.try_read_request(backlog, NOW);
        if held {
            assert_eq!(outcome, ReadOutcome::Held, "{backlog}");
            assert_eq!(state(&conn), RequestState::Complete);
            assert!(!conn.request_busy());
        } else {
            assert_eq!(complete(outcome).uri(), b"/", "{backlog}");
            assert!(conn.request().is_none());
            assert!(conn.request_busy());
        }
    }
}

/// The replies Core writes for a request it cannot read (`core:src/httpserver.cpp:1099-1122`): built from
/// the request as far as it got.
#[test]
fn rejection_replies() {
    let reply_of = |input: &[u8]| {
        let rejection = rejected(outcome_of(input));
        assert_eq!(rejection.status, rejection.error.status());
        assert_eq!(rejection.reply.response.status, rejection.status);
        (
            text(&rejection.reply.to_bytes(b"")),
            rejection.reply.keep_alive,
        )
    };
    let no_store = "Cache-Control: no-store\r\n";

    // An unreadable request line: HTTP/1.1, whatever the line said.
    for input in [
        &b"garbage\n"[..],
        b"GET / HTTP/1.0 \n",
        b"GET / HTTP/2.0\n",
        b"GET / HTTP/1.x\n",
        b"GET /\0 HTTP/1.0\n",
    ] {
        assert_eq!(
            reply_of(input),
            (
                format!(
                    "HTTP/1.1 400 Bad Request\r\n{no_store}{DATE}Content-Length: 0\r\n{HTML}\r\n"
                ),
                true
            ),
            "{:?}",
            text(input)
        );
    }
    // After a good request line the reply has its version. HTTP/1.0: no Date, no Content-Length.
    assert_eq!(
        reply_of(b"GET / HTTP/1.0\nbad\n"),
        (
            format!("HTTP/1.0 400 Bad Request\r\n{no_store}{HTML}\r\n"),
            false
        )
    );
    assert_eq!(
        reply_of(b"GET / HTTP/1.7\nbad\n"),
        (
            format!("HTTP/1.7 400 Bad Request\r\n{no_store}{DATE}Content-Length: 0\r\n{HTML}\r\n"),
            true
        )
    );
    // Headers read before the bad line count.
    assert_eq!(
        reply_of(b"GET / HTTP/1.0\nConnection: Keep-Alive\nbad\n"),
        (
            format!(
                "HTTP/1.0 400 Bad Request\r\n{no_store}Connection: keep-alive\r\nContent-Length: 0\r\n{HTML}\r\n"
            ),
            true
        )
    );
    assert_eq!(
        reply_of(b"GET / HTTP/1.1\nConnection: close\nbad\n"),
        (
            format!(
                "HTTP/1.1 400 Bad Request\r\n{no_store}{DATE}Content-Length: 0\r\n{HTML}Connection: close\r\n\r\n"
            ),
            false
        )
    );
    // ... but not headers after it.
    assert_eq!(
        reply_of(b"GET / HTTP/1.1\nbad\nConnection: close\n\n"),
        (
            format!("HTTP/1.1 400 Bad Request\r\n{no_store}{DATE}Content-Length: 0\r\n{HTML}\r\n"),
            true
        )
    );
    // 413, for both ways of being too large.
    let too_large = (
        format!(
            "HTTP/1.1 413 Content too large\r\n{no_store}{DATE}Content-Length: 0\r\n{HTML}\r\n"
        ),
        true,
    );
    assert_eq!(
        reply_of(b"POST / HTTP/1.1\nContent-Length: 33554433\n\n"),
        too_large
    );
    assert_eq!(
        reply_of(b"POST / HTTP/1.1\nTransfer-Encoding: chunked\n\n2000001\n"),
        too_large
    );
    assert_eq!(
        reply_of(b"POST / HTTP/1.0\nConnection: close\nContent-Length: 33554433\n\n"),
        (
            format!("HTTP/1.0 413 Content too large\r\n{no_store}{HTML}Connection: close\r\n\r\n"),
            false
        )
    );
}

/// `HTTPRequest::WriteReply` (`core:src/httpserver.cpp:535-599`): every branch.
#[test]
fn write_reply_decision_table() {
    let ok = StatusCode::OK;
    let length = "Content-Length: 3\r\n";

    // HTTP/1.1 and later: Date, Content-Length, default type; kept alive.
    for minor in 1..=9 {
        assert_eq!(
            reply_to(format!("GET / HTTP/1.{minor}\n\n").as_bytes(), ok, 3),
            (
                format!("HTTP/1.{minor} 200 OK\r\n{DATE}{length}{HTML}\r\n"),
                true
            )
        );
    }
    // `Connection: keep-alive` adds nothing there.
    assert_eq!(
        reply_to(b"GET / HTTP/1.1\nConnection: keep-alive\n\n", ok, 3),
        (format!("HTTP/1.1 200 OK\r\n{DATE}{length}{HTML}\r\n"), true)
    );
    // `Connection: close`, in any case: echoed last, and the connection closes.
    for value in ["close", "Close", "CLOSE", " close "] {
        assert_eq!(
            reply_to(
                format!("GET / HTTP/1.1\nConnection:{value}\n\n").as_bytes(),
                ok,
                3
            ),
            (
                format!("HTTP/1.1 200 OK\r\n{DATE}{length}{HTML}Connection: close\r\n\r\n"),
                false
            )
        );
    }
    // HTTP/1.0: nothing but the type; closed after the reply.
    assert_eq!(
        reply_to(b"GET / HTTP/1.0\n\n", ok, 3),
        (format!("HTTP/1.0 200 OK\r\n{HTML}\r\n"), false)
    );
    // HTTP/1.0 with keep-alive: said so, and then a Content-Length is needed.
    for value in ["keep-alive", "Keep-Alive", "KEEP-ALIVE"] {
        assert_eq!(
            reply_to(
                format!("GET / HTTP/1.0\nConnection: {value}\n\n").as_bytes(),
                ok,
                3
            ),
            (
                format!("HTTP/1.0 200 OK\r\nConnection: keep-alive\r\n{length}{HTML}\r\n"),
                true
            )
        );
    }
    assert_eq!(
        reply_to(b"GET / HTTP/1.0\nConnection: close\n\n", ok, 3),
        (
            format!("HTTP/1.0 200 OK\r\n{HTML}Connection: close\r\n\r\n"),
            false
        )
    );
    // The value is compared whole, and only the first Connection header is looked at.
    for (connection, close, keep_alive_10) in [
        ("Connection: keep-alive, Upgrade\n", false, false),
        ("Connection: close, TE\n", false, false),
        ("Connection: keep-alive\nConnection: close\n", false, true),
        ("Connection: close\nConnection: keep-alive\n", true, false),
        ("Connection:\n", false, false),
        ("Proxy-Connection: close\n", false, false),
    ] {
        let (head, keep_alive) =
            reply_to(format!("GET / HTTP/1.1\n{connection}\n").as_bytes(), ok, 3);
        assert_eq!(keep_alive, !close, "{connection:?}");
        assert_eq!(
            head.contains("Connection: close\r\n"),
            close,
            "{connection:?}"
        );
        let (head, keep_alive) =
            reply_to(format!("GET / HTTP/1.0\n{connection}\n").as_bytes(), ok, 3);
        assert_eq!(keep_alive, keep_alive_10, "{connection:?}");
        assert_eq!(
            head.contains("Connection: keep-alive\r\n"),
            keep_alive_10,
            "{connection:?}"
        );
        assert_eq!(
            head.contains("Content-Length"),
            keep_alive_10,
            "{connection:?}"
        );
    }

    // A status without a body: 204 and 1xx. No Content-Length, no type.
    assert_eq!(
        reply_to(b"GET / HTTP/1.1\n\n", StatusCode::NO_CONTENT, 0),
        (format!("HTTP/1.1 204 No Content\r\n{DATE}\r\n"), true)
    );
    assert_eq!(
        reply_to(b"GET / HTTP/1.1\n\n", StatusCode(100), 0),
        (format!("HTTP/1.1 100 \r\n{DATE}\r\n"), true)
    );
    assert_eq!(
        reply_to(
            b"GET / HTTP/1.0\nConnection: keep-alive\n\n",
            StatusCode::NO_CONTENT,
            0
        ),
        (
            "HTTP/1.0 204 No Content\r\nConnection: keep-alive\r\n\r\n".to_owned(),
            true
        )
    );
    assert_eq!(
        reply_to(b"GET / HTTP/1.0\n\n", StatusCode::NO_CONTENT, 0),
        ("HTTP/1.0 204 No Content\r\n\r\n".to_owned(), false)
    );
    // An empty body still has a length where a body is allowed, also for a HEAD request.
    assert_eq!(
        reply_to(b"HEAD / HTTP/1.1\n\n", StatusCode::NOT_FOUND, 0),
        (
            format!("HTTP/1.1 404 Not Found\r\n{DATE}Content-Length: 0\r\n{HTML}\r\n"),
            true
        )
    );
    // The time is the caller's. Outside years 0 to 9999 Core's formatter gives an empty string.
    let reply = load(b"GET / HTTP/1.1\n\n").write_reply(ok, 0, 0);
    assert_eq!(
        text(&reply.head()),
        format!(
            "HTTP/1.1 200 OK\r\nDate: Thu, 01 Jan 1970 00:00:00 GMT\r\nContent-Length: 0\r\n{HTML}\r\n"
        )
    );
    let reply = load(b"GET / HTTP/1.1\n\n").write_reply(ok, 0, 253_402_300_800);
    assert_eq!(
        text(&reply.head()),
        format!("HTTP/1.1 200 OK\r\nDate: \r\nContent-Length: 0\r\n{HTML}\r\n")
    );

    // Headers set by the handler come first, in the order set, and a Content-Type among them (in any
    // case) keeps the default away.
    let mut req = load(b"POST / HTTP/1.1\n\n");
    req.write_header("X-First", "1");
    req.write_header("content-type", "application/json");
    req.write_header("X-First", "2");
    let reply = req.write_reply(ok, 3, NOW);
    assert_eq!(
        text(&reply.head()),
        format!(
            "HTTP/1.1 200 OK\r\nX-First: 1\r\ncontent-type: application/json\r\nX-First: 2\r\n{DATE}{length}\r\n"
        )
    );
    assert_eq!(
        reply.to_bytes(b"{}\n"),
        [&reply.head()[..], b"{}\n"].concat()
    );
    // The call took them: a second reply from the same request has none.
    let again = req.write_reply(ok, 3, NOW);
    assert_eq!(
        text(&again.head()),
        format!("HTTP/1.1 200 OK\r\n{DATE}{length}{HTML}\r\n")
    );

    // Core's 401 (core:src/httprpc.cpp:206-207).
    let mut req = load(b"POST / HTTP/1.1\n\n");
    req.write_header("WWW-Authenticate", "Basic realm=\"jsonrpc\"");
    assert_eq!(
        text(&req.write_reply(StatusCode::UNAUTHORIZED, 0, NOW).head()),
        format!(
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"jsonrpc\"\r\n{DATE}Content-Length: 0\r\n{HTML}\r\n"
        )
    );

    // Core's 500 (core:src/httpserver.cpp:185-187): the handler's `Connection: close` is sent, and the
    // connection stays open, because only the request decides.
    let mut req = load(b"POST / HTTP/1.1\n\n");
    req.write_header("Connection", "close");
    let reply = req.write_no_store_error_reply(StatusCode::INTERNAL_SERVER_ERROR, 5, NOW);
    assert_eq!(
        text(&reply.head()),
        format!(
            "HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\nCache-Control: no-store\r\n{DATE}Content-Length: 5\r\n{HTML}\r\n"
        )
    );
    assert!(reply.keep_alive);
    // When the request says close, the handler's Connection headers are replaced by one.
    let mut req = load(b"POST / HTTP/1.1\nConnection: close\n\n");
    req.write_header("Connection", "close");
    req.write_header("X", "y");
    req.write_header("connection", "whatever");
    let reply = req.write_reply(ok, 3, NOW);
    assert_eq!(
        text(&reply.head()),
        format!("HTTP/1.1 200 OK\r\nX: y\r\n{DATE}{length}{HTML}Connection: close\r\n\r\n")
    );
    assert!(!reply.keep_alive);

    // The replies of Core's own making (core:src/httpserver.cpp:142, :168, :198, :205).
    for (status, body, line) in [
        (StatusCode::BAD_METHOD, "", "405 Method Not Allowed"),
        (StatusCode::NOT_FOUND, "", "404 Not Found"),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "",
            "503 Service Unavailable",
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "Work queue depth exceeded",
            "503 Service Unavailable",
        ),
    ] {
        let reply =
            load(b"BREW /pot HTTP/1.1\n\n").write_no_store_error_reply(status, body.len(), NOW);
        assert_eq!(
            text(&reply.to_bytes(body.as_bytes())),
            format!(
                "HTTP/1.1 {line}\r\nCache-Control: no-store\r\n{DATE}Content-Length: {}\r\n{HTML}\r\n{body}",
                body.len()
            )
        );
        assert!(reply.keep_alive);
    }

    // A reply is plain data.
    let reply: Reply = load(b"GET / HTTP/1.1\n\n").write_reply(ok, 0, NOW);
    assert_eq!(reply.response.version, Version { major: 1, minor: 1 });
    assert_eq!(reply.response.status, ok);
    assert_eq!(reply.response.headers.len(), 3);
    assert_eq!(reply.head(), reply.response.stringify_headers());
}

#[test]
fn request_accessors() {
    let mut conn = Connection::new();
    conn.receive(b"POST /wallet/w%20x?a=1&b=%32#f HTTP/1.1\r\nHost: h\r\nX-Bin: \xff\r\nContent-Length: 4\r\n\r\nbody");
    let mut req = complete(try_read(&mut conn));
    assert_eq!(req.uri(), b"/wallet/w%20x?a=1&b=%32#f");
    assert_eq!(req.uri_str(), Some("/wallet/w%20x?a=1&b=%32#f"));
    assert_eq!(req.query_parameter(b"a"), Some(b"1".to_vec()));
    assert_eq!(req.query_parameter(b"b"), Some(b"2".to_vec()));
    assert_eq!(req.query_parameter(b"f"), None);
    assert_eq!(req.header(b"host"), Some(&b"h"[..]));
    assert_eq!(req.header(b"x-bin"), Some(&b"\xff"[..]));
    assert_eq!(req.headers().find_first_str(b"x-bin"), None);
    assert_eq!(req.header(b"absent"), None);
    assert_eq!(req.headers().len(), 3);
    assert_eq!(req.chunk_size(), None);
    assert_eq!(req.chunk_progress(), 0);
    assert_eq!(req.state(), RequestState::Complete);
    // Taking the body leaves the request able to answer.
    assert_eq!(req.take_body(), b"body");
    assert_eq!(req.body(), b"");
    assert!(req.write_reply(StatusCode::OK, 0, NOW).keep_alive);

    // The loaders work on a bare request and leave its state alone.
    let mut req = Request::new();
    assert_eq!(req.state(), RequestState::Init);
    assert_eq!(req.version(), Version { major: 1, minor: 1 });
    assert_eq!(req.method(), RequestMethod::Unknown);
    let mut partial = reader(b"GET / HTT");
    assert_eq!(req.load_control_data(&mut partial), Ok(false));
    assert_eq!(partial.consumed(), 0);
    let mut whole = reader(b"GET / HTTP/1.1\nA: 1\n\n");
    assert_eq!(req.load_control_data(&mut whole), Ok(true));
    assert_eq!(req.load_headers(&mut whole), Ok(true));
    assert_eq!(req.load_body(&mut whole), Ok(true));
    assert_eq!(req.state(), RequestState::Init);
}

#[test]
fn query_parameter_edges() {
    let get = |uri: &[u8], key: &[u8]| get_query_parameter_from_uri(uri, key);
    let some = |value: &[u8]| Some(value.to_vec());

    // The query runs from the first `?` to the first `#` after it.
    assert_eq!(get(b"/p?a=1#b=2", b"a"), some(b"1"));
    assert_eq!(get(b"/p?a=1#b=2", b"b"), None);
    assert_eq!(get(b"/p#frag?a=1", b"a"), some(b"1"));
    assert_eq!(get(b"/p?a=1?b=2&c=3", b"a"), some(b"1?b=2"));
    assert_eq!(get(b"/p?a=1?b=2&c=3", b"c"), some(b"3"));
    assert_eq!(get(b"?a=1", b"a"), some(b"1"));
    assert_eq!(get(b"", b"a"), None);
    // A name without `=` has the empty value; a value keeps further `=`.
    assert_eq!(get(b"/p?flag&a=1=2", b"flag"), some(b""));
    assert_eq!(get(b"/p?flag&a=1=2", b"a"), some(b"1=2"));
    assert_eq!(get(b"/p?a=", b"a"), some(b""));
    // The empty name exists wherever a piece is empty or starts with `=`.
    assert_eq!(get(b"/p?", b""), some(b""));
    assert_eq!(get(b"/p?a=1&&b=2", b""), some(b""));
    assert_eq!(get(b"/p?=v", b""), some(b"v"));
    assert_eq!(get(b"/p", b""), None);
    // Names are decoded before they are compared; the key is not.
    assert_eq!(get(b"/p?%61=1", b"a"), some(b"1"));
    assert_eq!(get(b"/p?a=1", b"%61"), None);
    assert_eq!(get(b"/p?a%3Db=1", b"a=b"), some(b"1"));
    // Values: `+` stays, `%00` and bytes above 0x7f are bytes, a bad escape stays as written.
    assert_eq!(
        get(b"/p?a=x+y%2B%00%ff%zz%4", b"a"),
        some(b"x+y+\0\xff%zz%4")
    );
    // Names compare by case.
    assert_eq!(get(b"/p?A=1", b"a"), None);
}
