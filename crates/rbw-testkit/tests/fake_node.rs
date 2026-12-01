//! The self-test of `FakeNode`, `FakeHealth` and `TempDir`: plain socket clients that read every reply
//! with `rbw_http::ReplyParser`, as the edge will.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rbw_http::{BodyFraming, ReceivedReply, ReplyError, ReplyParser, ReplyProgress, RequestMethod};
use rbw_testkit::{
    Answer, FakeHealth, FakeNode, Fault, ReplyStyle, TempDir, publish_listener_addr,
};

/// A read that takes this long means the fake hangs where it should not.
const PATIENCE: Duration = Duration::from_secs(30);
const MAX_BODY: u64 = 1 << 20;

enum Client {
    Unix(UnixStream),
    Tcp(TcpStream),
}

/// One reply as it came off the socket.
#[derive(Debug)]
struct Exchange {
    reply: ReceivedReply,
    /// The bytes of the reply, head and body.
    raw: Vec<u8>,
    /// How many bytes each `read` returned.
    reads: Vec<usize>,
}

impl Exchange {
    /// The head with the date's value cut out, since it changes.
    fn head(&self) -> String {
        let text = String::from_utf8_lossy(&self.raw);
        let head = text.split("\r\n\r\n").next().unwrap();
        head.lines()
            .map(|line| match line.split_once(": ") {
                Some((name, value)) if name.eq_ignore_ascii_case("date") => {
                    assert_eq!(value.len(), 29, "{value}");
                    assert!(value.ends_with(" GMT"), "{value}");
                    format!("{name}: <date>")
                }
                _ => line.to_owned(),
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn body(&self) -> &str {
        std::str::from_utf8(&self.reply.body).unwrap()
    }
}

impl Client {
    fn unix(path: &Path) -> Self {
        let stream = UnixStream::connect(path).unwrap();
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        Self::Unix(stream)
    }

    fn tcp(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        Self::Tcp(stream)
    }

    fn to(node: &FakeNode) -> Self {
        match (node.socket_path(), node.tcp_addr()) {
            (Some(path), _) => Self::unix(path),
            (None, Some(addr)) => Self::tcp(addr),
            (None, None) => panic!("the fake listens nowhere"),
        }
    }

    fn set_read_timeout(&self, timeout: Duration) {
        match self {
            Self::Unix(stream) => stream.set_read_timeout(Some(timeout)).unwrap(),
            Self::Tcp(stream) => stream.set_read_timeout(Some(timeout)).unwrap(),
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        match self {
            Self::Unix(stream) => stream.write_all(bytes).unwrap(),
            Self::Tcp(stream) => stream.write_all(bytes).unwrap(),
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Unix(stream) => stream.read(buf),
            Self::Tcp(stream) => stream.read(buf),
        }
    }

    /// Reads one reply with a `ReplyParser`, feeding it each read as it comes.
    fn read_reply(&mut self) -> Result<Exchange, ReplyError> {
        let mut parser = ReplyParser::new(MAX_BODY, false);
        let mut raw = Vec::new();
        let mut reads = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = self.read(&mut buf).expect("the fake stopped answering");
            if n == 0 {
                let reply = parser.finish()?;
                return Ok(Exchange { reply, raw, reads });
            }
            reads.push(n);
            match parser.feed(&buf[..n])? {
                ReplyProgress::NeedMore => raw.extend_from_slice(&buf[..n]),
                ReplyProgress::Complete { reply, consumed } => {
                    assert_eq!(consumed, n, "bytes after the reply");
                    raw.extend_from_slice(&buf[..n]);
                    return Ok(Exchange { reply, raw, reads });
                }
            }
        }
    }

    /// Whether the fake closed the connection: the next read is the end of the stream.
    fn is_closed(&mut self) -> bool {
        let mut buf = [0u8; 16];
        matches!(self.read(&mut buf), Ok(0))
    }

    fn call(&mut self, body: &str) -> Result<Exchange, ReplyError> {
        self.send(&post("/", body.as_bytes(), None));
        self.read_reply()
    }

    fn call_with_token(&mut self, body: &str, authorization: &str) -> Result<Exchange, ReplyError> {
        self.send(&post("/", body.as_bytes(), Some(authorization)));
        self.read_reply()
    }
}

fn post(target: &str, body: &[u8], authorization: Option<&str>) -> Vec<u8> {
    let mut out = format!(
        "POST {target} HTTP/1.1\r\nHost: node\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(value) = authorization {
        out.push_str(&format!("Authorization: {value}\r\n"));
    }
    out.push_str("\r\n");
    let mut out = out.into_bytes();
    out.extend_from_slice(body);
    out
}

fn v2(id: u32, method: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":[]}}"#)
}

/// Polls until `done`, and fails the test if that takes longer than [`PATIENCE`].
#[track_caller]
fn wait_until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// A fake on a unix socket in a directory of its own.
fn unix_node() -> (TempDir, FakeNode) {
    let dir = TempDir::short().unwrap();
    let node = FakeNode::unix(dir.join("rpc.sock")).unwrap();
    (dir, node)
}

const NOT_FOUND: &str = r#"{"code":-32601,"message":"Method not found"}"#;

#[test]
fn an_unscripted_fake_answers_as_the_node_does() {
    let (_dir, node) = unix_node();
    let mut client = Client::to(&node);

    // Version 2: always HTTP 200, the error in the body, and the node's own header spelling.
    let exchange = client.call(&v2(7, "getblockcount")).unwrap();
    let body = format!("{{\"jsonrpc\":\"2.0\",\"error\":{NOT_FOUND},\"id\":7}}\n");
    assert_eq!(exchange.body(), body);
    assert_eq!(
        exchange.head(),
        format!(
            "HTTP/1.1 200 OK\ncontent-type: application/json\ncontent-length: {}\ndate: <date>",
            body.len()
        )
    );
    assert_eq!(exchange.reply.status, 200);
    assert_eq!(
        exchange.reply.framing,
        BodyFraming::ContentLength(u64::try_from(body.len()).unwrap())
    );
    assert!(exchange.reply.keep_alive());

    // Version 1: the status follows the error code, and `id` is there only if the request had one.
    let exchange = client.call(r#"{"id":"a","method":"nope"}"#).unwrap();
    assert_eq!(exchange.reply.status, 404);
    assert_eq!(
        exchange.body(),
        format!("{{\"result\":null,\"error\":{NOT_FOUND},\"id\":\"a\"}}\n")
    );
    assert!(exchange.head().starts_with("HTTP/1.1 404 Not Found\n"));
    let exchange = client.call(r#"{"method":"nope","jsonrpc":"1.0"}"#).unwrap();
    assert_eq!(exchange.reply.status, 404);
    assert_eq!(
        exchange.body(),
        format!("{{\"result\":null,\"error\":{NOT_FOUND}}}\n")
    );

    // `stop` is the one method the fake has: the node's text, and a flag for whoever runs the fake.
    assert!(!node.stop_requested());
    let exchange = client.call(&v2(8, "stop")).unwrap();
    assert_eq!(
        exchange.body(),
        "{\"jsonrpc\":\"2.0\",\"result\":\"rbitcoin stopping\",\"id\":8}\n"
    );
    assert!(node.stop_requested());

    // All of it on one connection.
    assert_eq!(node.connections(), 1);
}

#[test]
fn the_envelope_follows_the_node() {
    let (_dir, node) = unix_node();
    node.on("ok", Answer::result("1"));
    let mut client = Client::to(&node);
    let cases = [
        // (request body, status, reply body)
        (
            "not json",
            500,
            r#"{"result":null,"error":{"code":-32700,"message":"Parse error"},"id":null}"#,
        ),
        (
            "17",
            500,
            r#"{"result":null,"error":{"code":-32700,"message":"Parse error"},"id":null}"#,
        ),
        (
            r#"{"jsonrpc":"3.0","id":1,"method":"ok"}"#,
            400,
            r#"{"result":null,"error":{"code":-32600,"message":"JSON-RPC version not supported"},"id":1}"#,
        ),
        (
            r#"{"jsonrpc":2,"method":"ok"}"#,
            400,
            r#"{"result":null,"error":{"code":-32600,"message":"jsonrpc field must be a string"}}"#,
        ),
        (
            r#"{"jsonrpc":"2.0","id":2}"#,
            200,
            r#"{"jsonrpc":"2.0","error":{"code":-32600,"message":"Missing method"},"id":2}"#,
        ),
        (
            r#"{"id":3,"method":7}"#,
            400,
            r#"{"result":null,"error":{"code":-32600,"message":"Missing method"},"id":3}"#,
        ),
        (
            r#"{"id":4,"method":"ok","params":"x"}"#,
            500,
            r#"{"result":null,"error":{"code":-32602,"message":"params must be array or object"},"id":4}"#,
        ),
        (
            r#"{"id":5,"method":"ok","params":null}"#,
            200,
            r#"{"result":1,"error":null,"id":5}"#,
        ),
        (
            r#"{"id":null,"method":"ok","params":{"a":1}}"#,
            200,
            r#"{"result":1,"error":null,"id":null}"#,
        ),
        ("[]", 200, "[]"),
        (
            r#"[{"jsonrpc":"2.0","id":1,"method":"ok"},5,{"jsonrpc":"2.0","method":"ok"},{"id":2,"method":"nope"},{"jsonrpc":"9","id":3}]"#,
            200,
            concat!(
                r#"[{"jsonrpc":"2.0","result":1,"id":1},"#,
                r#"{"result":null,"error":{"code":-32600,"message":"Invalid Request object"},"id":null},"#,
                r#"{"result":null,"error":{"code":-32601,"message":"Method not found"},"id":2},"#,
                r#"{"result":null,"error":{"code":-32600,"message":"JSON-RPC version not supported"},"id":3}]"#
            ),
        ),
    ];
    for (request, status, body) in cases {
        let exchange = client.call(request).unwrap();
        assert_eq!(exchange.reply.status, status, "{request}");
        assert_eq!(exchange.body(), format!("{body}\n"), "{request}");
    }

    // A notification runs and has no reply: 204, no body, no content-length.
    let calls = Arc::new(AtomicU64::new(0));
    let seen = Arc::clone(&calls);
    node.on_call("note", move |_| {
        seen.fetch_add(1, Ordering::SeqCst);
        Answer::result("null")
    });
    for request in [
        r#"{"jsonrpc":"2.0","method":"note"}"#,
        r#"[{"jsonrpc":"2.0","method":"note"},{"jsonrpc":"2.0","method":"note"}]"#,
    ] {
        let exchange = client.call(request).unwrap();
        assert_eq!(
            exchange.head(),
            "HTTP/1.1 204 No Content\ndate: <date>",
            "{request}"
        );
        assert_eq!(exchange.reply.framing, BodyFraming::None);
        assert!(exchange.reply.body.is_empty());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(node.connections(), 1);
}

#[test]
fn canned_bytes_come_back_unchanged() {
    let (_dir, node) = unix_node();
    // Bytes that a JSON library would not write this way: spaces, a newline, number spellings,
    // escapes, key order.
    let odd_result = "{ \"z\" : 1.50,\n\"a\":[ 1e3 ,-0, \"\\u00e9\\/\" ] }";
    let odd_error = "{\"message\":\"m\" , \"code\":-5}";
    node.on("result", Answer::result(odd_result))
        .on("error", Answer::Error(odd_error.as_bytes().to_vec()))
        .on("quoted", Answer::error(-8, "a \"quote\" and a \\ and a \n"))
        .on("body", Answer::Body(b"[1,2,3]".to_vec()))
        .on_call("echo", |call| Answer::result(call.params))
        .on_call("count", |call| Answer::result(call.count.to_string()))
        .on_unknown(|call| Answer::result(format!("\"unknown {}\"", call.method)));
    let mut client = Client::to(&node);

    let exchange = client.call(&v2(1, "result")).unwrap();
    assert_eq!(
        exchange.body(),
        format!("{{\"jsonrpc\":\"2.0\",\"result\":{odd_result},\"id\":1}}\n")
    );
    let exchange = client.call(r#"{"id":1,"method":"result"}"#).unwrap();
    assert_eq!(
        exchange.body(),
        format!("{{\"result\":{odd_result},\"error\":null,\"id\":1}}\n")
    );

    let exchange = client.call(&v2(2, "error")).unwrap();
    assert_eq!(exchange.reply.status, 200);
    assert_eq!(
        exchange.body(),
        format!("{{\"jsonrpc\":\"2.0\",\"error\":{odd_error},\"id\":2}}\n")
    );
    // Version 1 takes its status from the error's code: -5 is 500.
    let exchange = client.call(r#"{"id":2,"method":"error"}"#).unwrap();
    assert_eq!(exchange.reply.status, 500);
    assert_eq!(
        exchange.body(),
        format!("{{\"result\":null,\"error\":{odd_error},\"id\":2}}\n")
    );

    let exchange = client.call(&v2(3, "quoted")).unwrap();
    assert_eq!(
        exchange.body(),
        "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-8,\"message\":\"a \\\"quote\\\" and a \\\\ and a \\n\"},\"id\":3}\n"
    );

    // A whole body is sent as it is, without the newline the node adds to its own.
    let exchange = client.call(&v2(4, "body")).unwrap();
    assert_eq!(exchange.reply.body, b"[1,2,3]");
    assert_eq!(exchange.reply.status, 200);

    // A closure sees the bytes of `params` and of `id` as sent, and how often it was called.
    let request =
        r#"{"jsonrpc":"2.0","id": "x\u0041" ,"method":"echo","params": [ 1.0,{"k" :null} ]}"#;
    let exchange = client.call(request).unwrap();
    assert_eq!(
        exchange.body(),
        "{\"jsonrpc\":\"2.0\",\"result\":[ 1.0,{\"k\" :null} ],\"id\":\"x\\u0041\"}\n"
    );
    for expected in 1..=3 {
        let exchange = client.call(&v2(9, "count")).unwrap();
        assert_eq!(
            exchange.body(),
            format!("{{\"jsonrpc\":\"2.0\",\"result\":{expected},\"id\":9}}\n")
        );
    }
    let exchange = client.call(&v2(5, "getblockcount")).unwrap();
    assert_eq!(
        exchange.body(),
        "{\"jsonrpc\":\"2.0\",\"result\":\"unknown getblockcount\",\"id\":5}\n"
    );
}

#[test]
fn every_request_is_recorded_exactly() {
    let (_dir, node) = unix_node();
    let mut first = Client::to(&node);
    let mut second = Client::to(&node);

    let odd = "{\"params\" : [ \"a\\u0062\" , 1.0 ],\n \"id\":  [7] , \"method\":\"m\\u0065thod\", \"jsonrpc\":\"2.0\"}";
    first.send(&post("/", odd.as_bytes(), Some("Bearer not-asked-for")));
    first.read_reply().unwrap();
    second.call(r#"{"method":"plain"}"#).unwrap();
    second.call("[1,2]").unwrap();
    first.send(b"GET /wallet/w?x=1 HTTP/1.1\r\nX-Probe: yes\r\n\r\n");
    first.read_reply().unwrap();

    let recorded = node.requests();
    assert_eq!(recorded.len(), 4);

    assert_eq!(recorded[0].connection, 1);
    assert_eq!(recorded[0].http_method, RequestMethod::Post);
    assert_eq!(recorded[0].target, b"/");
    assert_eq!(recorded[0].body, odd.as_bytes());
    // The method name is decoded; `params` and `id` are the bytes as sent.
    assert_eq!(recorded[0].method.as_deref(), Some("method"));
    assert_eq!(
        recorded[0].params.as_deref(),
        Some(&b"[ \"a\\u0062\" , 1.0 ]"[..])
    );
    assert_eq!(recorded[0].id.as_deref(), Some(&b"[7]"[..]));
    assert_eq!(
        recorded[0].headers.find_first(b"authorization"),
        Some(&b"Bearer not-asked-for"[..])
    );
    assert_eq!(
        recorded[0].headers.find_first(b"content-type"),
        Some(&b"application/json"[..])
    );

    assert_eq!(recorded[1].connection, 2);
    assert_eq!(recorded[1].method.as_deref(), Some("plain"));
    assert_eq!(recorded[1].params, None);
    assert_eq!(recorded[1].id, None);
    assert_eq!(recorded[1].headers.find_first(b"Authorization"), None);

    // A batch is recorded whole; it has no one method.
    assert_eq!(recorded[2].connection, 2);
    assert_eq!(recorded[2].body, b"[1,2]");
    assert_eq!(recorded[2].method, None);

    assert_eq!(recorded[3].connection, 1);
    assert_eq!(recorded[3].http_method, RequestMethod::Get);
    assert_eq!(recorded[3].target, b"/wallet/w?x=1");
    assert_eq!(
        recorded[3].headers.find_first(b"x-probe"),
        Some(&b"yes"[..])
    );
    assert!(recorded[3].body.is_empty());

    assert_eq!(node.take_requests(), recorded);
    assert!(node.requests().is_empty());
    second.call(r#"{"method":"again"}"#).unwrap();
    assert_eq!(node.requests().len(), 1);
    assert_eq!(node.connections(), 2);
}

#[test]
fn other_paths_and_methods_get_the_routers_answers() {
    let (_dir, node) = unix_node();
    node.on("ok", Answer::result("1"));
    let mut client = Client::to(&node);

    client.send(b"GET / HTTP/1.1\r\n\r\n");
    let exchange = client.read_reply().unwrap();
    assert_eq!(
        exchange.head(),
        "HTTP/1.1 405 Method Not Allowed\nallow: POST\ncontent-length: 0\ndate: <date>"
    );
    assert!(exchange.reply.body.is_empty());

    client.send(&post("/wallet/w", v2(1, "ok").as_bytes(), None));
    let exchange = client.read_reply().unwrap();
    assert_eq!(
        exchange.head(),
        "HTTP/1.1 404 Not Found\ncontent-length: 0\ndate: <date>"
    );

    // A query does not change the path.
    client.send(&post("/?wallet=w", v2(1, "ok").as_bytes(), None));
    assert_eq!(client.read_reply().unwrap().reply.status, 200);

    // Two requests in one write are answered in order.
    let mut two = post("/", v2(1, "ok").as_bytes(), None);
    two.extend_from_slice(&post("/", v2(2, "ok").as_bytes(), None));
    client.send(&two);
    let mut bytes = Vec::new();
    let mut buf = [0u8; 4096];
    let mut replies = Vec::new();
    while replies.len() < 2 {
        let n = client.read(&mut buf).unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
        while let Ok(ReplyProgress::Complete { reply, consumed }) =
            ReplyParser::new(MAX_BODY, false).feed(&bytes)
        {
            replies.push(reply);
            bytes.drain(..consumed);
        }
    }
    assert_eq!(
        replies[0].body,
        b"{\"jsonrpc\":\"2.0\",\"result\":1,\"id\":1}\n"
    );
    assert_eq!(
        replies[1].body,
        b"{\"jsonrpc\":\"2.0\",\"result\":1,\"id\":2}\n"
    );

    // A request that says `Connection: close` is answered and the connection closed.
    let body = r#"{"id":1,"method":"ok"}"#;
    let request = format!(
        "POST / HTTP/1.1\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    client.send(request.as_bytes());
    assert_eq!(client.read_reply().unwrap().reply.status, 200);
    assert!(client.is_closed());

    // A request that cannot be read gets hyper's bare 400 and the connection is closed.
    let mut client = Client::to(&node);
    client.send(b"BROKEN\r\n\r\n");
    let exchange = client.read_reply().unwrap();
    assert_eq!(
        exchange.head(),
        "HTTP/1.1 400 Bad Request\ncontent-length: 0\ndate: <date>"
    );
    assert!(client.is_closed());
}

#[test]
fn the_bearer_token_is_enforced_on_tcp() {
    let node = FakeNode::tcp("t0ken").unwrap();
    node.on("ok", Answer::result("1"));
    let addr = node.tcp_addr().unwrap();
    assert!(addr.ip().is_loopback());
    assert_ne!(addr.port(), 0);
    assert_eq!(node.socket_path(), None);

    let unauthorized = "HTTP/1.1 401 Unauthorized\n\
                        content-type: text/plain; charset=utf-8\n\
                        www-authenticate: Bearer realm=\"jsonrpc\"\n\
                        connection: close\n\
                        content-length: 13\n\
                        date: <date>";
    // A fault is queued throughout: a refused request must not use it up.
    node.inject(Fault::Status(418, b"teapot".to_vec()), 1);
    for authorization in [
        None,
        Some("Bearer wrong"),
        Some("Bearer t0ken2"),
        Some("Bearer"),
        Some("Basic dDBrZW4="),
        Some("t0ken"),
    ] {
        let mut client = Client::tcp(addr);
        client.send(&post("/", v2(1, "ok").as_bytes(), authorization));
        let exchange = client.read_reply().unwrap();
        assert_eq!(exchange.head(), unauthorized, "{authorization:?}");
        assert_eq!(exchange.reply.body, b"Unauthorized\n");
        assert!(!exchange.reply.keep_alive());
        assert!(client.is_closed(), "{authorization:?}");
    }
    // Refused at any path and for any method, before the router.
    let mut client = Client::tcp(addr);
    client.send(b"GET /nowhere HTTP/1.1\r\n\r\n");
    assert_eq!(client.read_reply().unwrap().reply.status, 401);

    let mut client = Client::tcp(addr);
    let exchange = client
        .call_with_token(&v2(1, "ok"), "Bearer t0ken")
        .unwrap();
    assert_eq!(exchange.reply.status, 418);
    // The scheme in any case, the credentials trimmed, as the node reads them.
    for authorization in ["Bearer t0ken", "bearer t0ken", "BEARER   t0ken  "] {
        let exchange = client.call_with_token(&v2(1, "ok"), authorization).unwrap();
        assert_eq!(exchange.reply.status, 200, "{authorization}");
        assert_eq!(
            exchange.body(),
            "{\"jsonrpc\":\"2.0\",\"result\":1,\"id\":1}\n"
        );
    }

    // A node that restarted with a new token.
    node.set_token("n3w");
    assert_eq!(
        client
            .call_with_token(&v2(1, "ok"), "Bearer t0ken")
            .unwrap()
            .reply
            .status,
        401
    );
    let mut client = Client::tcp(addr);
    assert_eq!(
        client
            .call_with_token(&v2(1, "ok"), "Bearer n3w")
            .unwrap()
            .reply
            .status,
        200
    );

    // Every request was recorded, refused or not, with the header it came with.
    let recorded = node.requests();
    assert_eq!(recorded.len(), 13);
    assert_eq!(
        recorded[1].headers.find_first(b"Authorization"),
        Some(&b"Bearer wrong"[..])
    );

    // The unix socket asks for nothing.
    let (_dir, node) = unix_node();
    node.on("ok", Answer::result("1"));
    let mut client = Client::to(&node);
    assert_eq!(client.call(&v2(1, "ok")).unwrap().reply.status, 200);
    assert_eq!(
        client
            .call_with_token(&v2(1, "ok"), "Bearer anything")
            .unwrap()
            .reply
            .status,
        200
    );
}

#[test]
fn a_cookie_is_taken_beside_the_token() {
    let node = FakeNode::tcp("t0ken").unwrap();
    node.on("ok", Answer::result("1"));
    node.set_cookie("user:pass word");
    let addr = node.tcp_addr().unwrap();

    // "user:pass word"; the scheme in any case, the credentials trimmed; the token still works.
    let mut client = Client::tcp(addr);
    for authorization in [
        "Basic dXNlcjpwYXNzIHdvcmQ=",
        "basic  dXNlcjpwYXNzIHdvcmQ= ",
        "Bearer t0ken",
    ] {
        let exchange = client.call_with_token(&v2(1, "ok"), authorization).unwrap();
        assert_eq!(exchange.reply.status, 200, "{authorization}");
    }
    // "user:passwork", no base64, the cookie as a token, the token as a cookie, nothing: refused, and
    // the challenge names the scheme the node then wants.
    for authorization in [
        Some("Basic dXNlcjpwYXNzd29yaw=="),
        Some("Basic !!"),
        Some("Bearer user:pass word"),
        Some("Basic dDBrZW4="),
        None,
    ] {
        let mut client = Client::tcp(addr);
        client.send(&post("/", v2(1, "ok").as_bytes(), authorization));
        let exchange = client.read_reply().unwrap();
        assert_eq!(
            exchange.head(),
            "HTTP/1.1 401 Unauthorized\n\
             content-type: text/plain; charset=utf-8\n\
             www-authenticate: Basic realm=\"jsonrpc\"\n\
             connection: close\n\
             content-length: 13\n\
             date: <date>",
            "{authorization:?}"
        );
        assert!(client.is_closed(), "{authorization:?}");
    }
}

/// The reply every fault test scripts: `ok` answers 1 and counts its calls.
fn counting_node() -> (TempDir, FakeNode, Arc<AtomicU64>) {
    let (dir, node) = unix_node();
    let calls = Arc::new(AtomicU64::new(0));
    let seen = Arc::clone(&calls);
    node.on_call("ok", move |_| {
        seen.fetch_add(1, Ordering::SeqCst);
        Answer::result("1")
    });
    (dir, node, calls)
}

const OK_BODY: &str = "{\"jsonrpc\":\"2.0\",\"result\":1,\"id\":1}\n";

#[test]
fn fault_the_node_is_busy_or_refuses() {
    let (_dir, node, calls) = counting_node();
    let mut client = Client::to(&node);

    // 503 for the next two requests, on a connection that stays open; the call does not run.
    node.inject(Fault::WorkQueueFull, 2);
    for _ in 0..2 {
        let exchange = client.call(&v2(1, "ok")).unwrap();
        assert_eq!(
            exchange.head(),
            "HTTP/1.1 503 Service Unavailable\n\
             content-type: text/plain; charset=utf-8\n\
             content-length: 26\n\
             date: <date>"
        );
        assert_eq!(exchange.reply.body, b"Work queue depth exceeded\n");
        assert!(exchange.reply.keep_alive());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(client.call(&v2(1, "ok")).unwrap().body(), OK_BODY);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(node.connections(), 1);

    // Faults queue up in the order they were injected.
    node.inject(Fault::Status(413, b"too large".to_vec()), 1)
        .inject(Fault::WorkQueueFull, 1)
        .inject(Fault::NotJson, 1);
    let exchange = client.call(&v2(1, "ok")).unwrap();
    assert_eq!(exchange.reply.status, 413);
    assert!(
        exchange
            .head()
            .starts_with("HTTP/1.1 413 Payload Too Large\n")
    );
    assert_eq!(exchange.reply.body, b"too large");
    assert_eq!(client.call(&v2(1, "ok")).unwrap().reply.status, 503);

    // 200, the JSON type, and a body that is not JSON.
    let exchange = client.call(&v2(1, "ok")).unwrap();
    assert_eq!(exchange.reply.status, 200);
    assert_eq!(
        exchange.reply.headers.find_first(b"Content-Type"),
        Some(&b"application/json"[..])
    );
    assert!(rbw_json::Value::read(&exchange.reply.body).is_err());
    assert_eq!(client.call(&v2(1, "ok")).unwrap().body(), OK_BODY);

    // Queued faults can be dropped.
    node.inject(Fault::WorkQueueFull, 100).clear_faults();
    assert_eq!(client.call(&v2(1, "ok")).unwrap().body(), OK_BODY);
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    // 401 on a socket that asks for no token: the node's bytes, and the connection closed.
    node.inject(Fault::Unauthorized, 1);
    let exchange = client.call(&v2(1, "ok")).unwrap();
    assert_eq!(exchange.reply.status, 401);
    assert_eq!(exchange.reply.body, b"Unauthorized\n");
    assert_eq!(
        exchange.reply.headers.find_first(b"WWW-Authenticate"),
        Some(&b"Bearer realm=\"jsonrpc\""[..])
    );
    assert!(!exchange.reply.keep_alive());
    assert!(client.is_closed());

    // The same faults named by a script, for one method and every call of it.
    node.on("busy", Answer::Fault(Fault::WorkQueueFull))
        .on("denied", Answer::Fault(Fault::Unauthorized));
    let mut client = Client::to(&node);
    assert_eq!(client.call(&v2(1, "busy")).unwrap().reply.status, 503);
    assert_eq!(client.call(&v2(1, "busy")).unwrap().reply.status, 503);
    assert_eq!(client.call(&v2(1, "ok")).unwrap().body(), OK_BODY);
    assert_eq!(client.call(&v2(1, "denied")).unwrap().reply.status, 401);
    assert!(client.is_closed());
}

#[test]
fn fault_a_delayed_reply() {
    let (_dir, node, calls) = counting_node();
    let mut client = Client::to(&node);
    let delay = Duration::from_millis(250);

    node.inject(Fault::Delay(delay), 1);
    let start = Instant::now();
    let exchange = client.call(&v2(1, "ok")).unwrap();
    assert!(start.elapsed() >= delay, "after {:?}", start.elapsed());
    assert_eq!(exchange.body(), OK_BODY);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    node.on("slow", Answer::Fault(Fault::Delay(delay)));
    let start = Instant::now();
    let exchange = client.call(&v2(4, "slow")).unwrap();
    assert!(start.elapsed() >= delay, "after {:?}", start.elapsed());
    assert_eq!(
        exchange.body(),
        "{\"jsonrpc\":\"2.0\",\"result\":null,\"id\":4}\n"
    );
}

#[test]
fn fault_the_connection_closes_around_the_reply() {
    let (_dir, node, calls) = counting_node();

    // Before the reply: not a byte, and the call did not run.
    node.inject(Fault::CloseBeforeReply, 1);
    let mut client = Client::to(&node);
    assert_eq!(
        client.call(&v2(1, "ok")).unwrap_err(),
        ReplyError::ClosedBeforeReply
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(node.requests().len(), 1);

    // In the middle: the call ran and half of its reply came.
    node.inject(Fault::CloseMidReply, 1);
    let mut client = Client::to(&node);
    client.send(&post("/", v2(1, "ok").as_bytes(), None));
    let mut parser = ReplyParser::new(MAX_BODY, false);
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = client.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
        assert_eq!(parser.feed(&buf[..n]), Ok(ReplyProgress::NeedMore));
    }
    assert_eq!(parser.finish().unwrap_err(), ReplyError::Truncated);
    assert!(got.starts_with(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n"));
    assert!(!got.ends_with(OK_BODY.as_bytes()));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // After the reply: a whole reply that promises nothing of the kind, then the end.
    node.inject(Fault::CloseAfterReply, 1);
    let mut client = Client::to(&node);
    let exchange = client.call(&v2(1, "ok")).unwrap();
    assert_eq!(exchange.body(), OK_BODY);
    assert!(exchange.reply.keep_alive());
    assert_eq!(exchange.reply.headers.find_first(b"Connection"), None);
    assert!(client.is_closed());

    // Named by a script.
    node.on("gone", Answer::Fault(Fault::CloseBeforeReply))
        .on("half", Answer::Fault(Fault::CloseMidReply))
        .on("last", Answer::Fault(Fault::CloseAfterReply));
    let mut client = Client::to(&node);
    assert_eq!(
        client.call(&v2(1, "gone")).unwrap_err(),
        ReplyError::ClosedBeforeReply
    );
    let mut client = Client::to(&node);
    assert_eq!(
        client.call(&v2(1, "half")).unwrap_err(),
        ReplyError::Truncated
    );
    let mut client = Client::to(&node);
    assert_eq!(client.call(&v2(1, "last")).unwrap().reply.status, 200);
    assert!(client.is_closed());

    // The fake is none the worse for any of it.
    let mut client = Client::to(&node);
    assert_eq!(client.call(&v2(1, "ok")).unwrap().body(), OK_BODY);
}

#[test]
fn fault_no_answer_at_all() {
    let (_dir, node, calls) = counting_node();
    node.inject(Fault::Hang, 1);
    let mut client = Client::to(&node);
    client.set_read_timeout(Duration::from_millis(300));
    client.send(&post("/", v2(1, "ok").as_bytes(), None));
    let mut buf = [0u8; 64];
    let error = client.read(&mut buf).unwrap_err();
    assert!(
        matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
        "{error:?}"
    );
    // The request arrived; the call did not run; the connection is still open.
    assert_eq!(node.requests().len(), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // Meanwhile other connections are served.
    let mut other = Client::to(&node);
    assert_eq!(other.call(&v2(1, "ok")).unwrap().body(), OK_BODY);

    node.on("silent", Answer::Fault(Fault::Hang));
    let mut third = Client::to(&node);
    third.set_read_timeout(Duration::from_millis(300));
    third.send(&post("/", v2(1, "silent").as_bytes(), None));
    assert!(third.read(&mut buf).is_err());

    // Stopping the fake does not wait for the two silent connections, and ends them.
    let start = Instant::now();
    node.shutdown();
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "{:?}",
        start.elapsed()
    );
    client.set_read_timeout(PATIENCE);
    assert!(client.is_closed());
    third.set_read_timeout(PATIENCE);
    assert!(third.is_closed());
}

#[test]
fn fault_bytes_that_are_not_http() {
    let (_dir, node, calls) = counting_node();
    node.inject(Fault::NotHttp, 1);
    let mut client = Client::to(&node);
    assert_eq!(
        client.call(&v2(1, "ok")).unwrap_err(),
        ReplyError::BadStatusLine
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    node.on("noise", Answer::Fault(Fault::NotHttp))
        .on("html", Answer::Fault(Fault::NotJson));
    let mut client = Client::to(&node);
    assert_eq!(
        client.call(&v2(1, "noise")).unwrap_err(),
        ReplyError::BadStatusLine
    );
    let mut client = Client::to(&node);
    let exchange = client.call(&v2(1, "html")).unwrap();
    assert_eq!(exchange.reply.status, 200);
    assert!(rbw_json::Value::read(&exchange.reply.body).is_err());
}

#[test]
fn fault_a_reply_one_byte_at_a_time() {
    let (_dir, node, _calls) = counting_node();
    let mut client = Client::to(&node);
    let whole = client.call(&v2(1, "ok")).unwrap();
    assert_eq!(whole.reads.len(), 1, "{:?}", whole.reads);

    node.inject(Fault::Drip, 1);
    let dripped = client.call(&v2(1, "ok")).unwrap();
    // The same reply, and the parser put it together from many pieces. How many is the scheduler's
    // business; a byte per read is the usual.
    assert_eq!(dripped.reply.body, whole.reply.body);
    assert_eq!(dripped.reply.status, 200);
    assert_eq!(dripped.raw.len(), whole.raw.len());
    assert!(
        dripped.reads.len() >= 8,
        "{} bytes in {} reads",
        dripped.raw.len(),
        dripped.reads.len()
    );
    assert_eq!(dripped.reads.iter().sum::<usize>(), whole.raw.len());

    // On TCP too, where the fake turns off Nagle's algorithm for it.
    let node = FakeNode::tcp("t").unwrap();
    node.on("drip", Answer::Fault(Fault::Drip));
    let mut client = Client::to(&node);
    let dripped = client.call_with_token(&v2(3, "drip"), "Bearer t").unwrap();
    assert_eq!(
        dripped.body(),
        "{\"jsonrpc\":\"2.0\",\"result\":null,\"id\":3}\n"
    );
    assert!(dripped.reads.len() >= 8, "{:?}", dripped.reads);
}

#[test]
fn fault_connections_are_refused() {
    // Unix: the listener closes and the socket's file stays, as after a node that died.
    let (_dir, node, _calls) = counting_node();
    let path = node.socket_path().unwrap().to_path_buf();
    let mut open = Client::to(&node);
    assert_eq!(open.call(&v2(1, "ok")).unwrap().body(), OK_BODY);

    node.close_listener();
    assert!(path.exists());
    let error = UnixStream::connect(&path).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionRefused, "{error:?}");
    // A connection that was open goes on.
    assert_eq!(open.call(&v2(1, "ok")).unwrap().body(), OK_BODY);
    // Without the file it is "no such file", the other thing a client of a stopped node sees.
    fs::remove_file(&path).unwrap();
    let error = UnixStream::connect(&path).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotFound, "{error:?}");

    node.reopen_listener().unwrap();
    node.reopen_listener().unwrap();
    let mut client = Client::to(&node);
    assert_eq!(client.call(&v2(1, "ok")).unwrap().body(), OK_BODY);
    assert_eq!(open.call(&v2(1, "ok")).unwrap().body(), OK_BODY);

    // TCP: refused, then the same port again.
    let node = FakeNode::tcp("t").unwrap();
    node.on("ok", Answer::result("1"));
    let addr = node.tcp_addr().unwrap();
    let mut open = Client::tcp(addr);
    assert_eq!(
        open.call_with_token(&v2(1, "ok"), "Bearer t")
            .unwrap()
            .body(),
        OK_BODY
    );
    node.close_listener();
    let error = TcpStream::connect(addr).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionRefused, "{error:?}");
    assert_eq!(
        open.call_with_token(&v2(1, "ok"), "Bearer t")
            .unwrap()
            .body(),
        OK_BODY
    );
    node.reopen_listener().unwrap();
    assert_eq!(node.tcp_addr(), Some(addr));
    let mut client = Client::tcp(addr);
    assert_eq!(
        client
            .call_with_token(&v2(1, "ok"), "Bearer t")
            .unwrap()
            .body(),
        OK_BODY
    );
}

#[test]
fn open_connections_can_be_closed() {
    let (_dir, node, _calls) = counting_node();
    let mut idle = Client::to(&node);
    assert_eq!(idle.call(&v2(1, "ok")).unwrap().body(), OK_BODY);
    // One that hangs and one whose reply is due in an hour.
    node.inject(Fault::Hang, 1);
    let mut hanging = Client::to(&node);
    hanging.send(&post("/", v2(1, "ok").as_bytes(), None));
    wait_until("the hanging call is there", || node.requests().len() == 2);
    node.inject(Fault::Delay(Duration::from_secs(3600)), 1);
    let mut waiting = Client::to(&node);
    waiting.send(&post("/", v2(1, "ok").as_bytes(), None));
    wait_until("the delayed call is there", || node.requests().len() == 3);

    node.close_connections();
    for client in [&mut idle, &mut hanging, &mut waiting] {
        assert!(client.is_closed());
    }
    // The listener stayed: a new connection is served, and a second round has only that one to close.
    let mut client = Client::to(&node);
    assert_eq!(client.call(&v2(1, "ok")).unwrap().body(), OK_BODY);
    node.close_connections();
    assert!(client.is_closed());
    node.close_connections();
}

#[test]
fn the_other_reply_styles_read_the_same() {
    let (_dir, node, _calls) = counting_node();
    let mut client = Client::to(&node);

    node.set_reply_style(ReplyStyle::TitleCase);
    let exchange = client.call(&v2(1, "ok")).unwrap();
    assert_eq!(exchange.body(), OK_BODY);
    assert_eq!(
        exchange.head(),
        "HTTP/1.1 200 OK\nContent-Type: application/json\nDate: <date>\nContent-Length: 36"
    );
    node.inject(Fault::Unauthorized, 1);
    let exchange = client.call(&v2(1, "ok")).unwrap();
    assert!(
        exchange
            .head()
            .contains("\nWWW-Authenticate: Bearer realm=\"jsonrpc\"\n")
    );
    assert!(client.is_closed());

    node.set_reply_style(ReplyStyle::Chunked);
    let mut client = Client::to(&node);
    let exchange = client.call(&v2(1, "ok")).unwrap();
    assert_eq!(exchange.body(), OK_BODY);
    assert_eq!(exchange.reply.framing, BodyFraming::Chunked);
    assert_eq!(
        exchange.head(),
        "HTTP/1.1 200 OK\ncontent-type: application/json\ntransfer-encoding: chunked\ndate: <date>"
    );
    // A notification's 204 has no body in any style.
    let exchange = client.call(r#"{"jsonrpc":"2.0","method":"ok"}"#).unwrap();
    assert_eq!(exchange.head(), "HTTP/1.1 204 No Content\ndate: <date>");

    node.set_reply_style(ReplyStyle::Node);
    let exchange = client.call(&v2(1, "ok")).unwrap();
    assert_eq!(exchange.reply.framing, BodyFraming::ContentLength(36));
}

fn get(addr: SocketAddr, request: &str) -> Exchange {
    let mut client = Client::tcp(addr);
    client.send(request.as_bytes());
    client.read_reply().unwrap()
}

#[test]
fn the_health_side_answers_what_it_is_set_to() {
    let dir = TempDir::new("health").unwrap();
    let health = FakeHealth::start().unwrap();
    let addr = health.addr();
    assert!(addr.ip().is_loopback());
    assert_ne!(addr.port(), 0);

    // Published the way the node publishes it.
    let file = health.publish(dir.path()).unwrap();
    assert_eq!(file, dir.join("run/health.addr"));
    assert_eq!(fs::read_to_string(&file).unwrap(), format!("{addr}\n"));
    assert!(!dir.join("run/health.addr.tmp").exists());
    let other =
        publish_listener_addr(dir.path(), "rpc", "127.0.0.1:18443".parse().unwrap()).unwrap();
    assert_eq!(fs::read_to_string(other).unwrap(), "127.0.0.1:18443\n");

    // A node that follows the tip.
    let exchange = get(addr, "GET /healthz HTTP/1.1\r\n\r\n");
    assert_eq!(
        exchange.head(),
        "HTTP/1.1 200 OK\ncontent-type: text/plain; charset=utf-8\ncontent-length: 3\ndate: <date>"
    );
    assert_eq!(exchange.reply.body, b"ok\n");
    assert_eq!(
        get(addr, "GET /readyz HTTP/1.1\r\n\r\n").reply.body,
        b"ok\n"
    );
    let exchange = get(addr, "GET /progress HTTP/1.1\r\n\r\n");
    assert_eq!(
        exchange.reply.headers.find_first(b"content-type"),
        Some(&b"application/json"[..])
    );
    assert_eq!(
        exchange.body(),
        r#"{"finished":null,"phase":"following","stage":null}"#
    );

    // A node that catches up.
    health.set_not_ready("catch-up").set_progress(
        br#"{"done":5,"elapsed_secs":1,"eta_secs":9,"finished":null,"percent":50.0,"phase":"catch-up","stage":"blocks","total":10}"#,
    );
    let exchange = get(addr, "GET /readyz HTTP/1.1\r\n\r\n");
    assert_eq!(exchange.reply.status, 503);
    assert_eq!(exchange.reply.body, b"not ready: catch-up\n");
    assert!(
        get(addr, "GET /progress?x HTTP/1.1\r\n\r\n")
            .body()
            .contains("\"percent\":50.0")
    );
    assert_eq!(get(addr, "GET /healthz HTTP/1.1\r\n\r\n").reply.status, 200);
    health.set_ready();
    assert_eq!(get(addr, "GET /readyz HTTP/1.1\r\n\r\n").reply.status, 200);

    // Anything a test wants, the liveness route included.
    health.set_route("/healthz", 500, "text/plain", b"dead");
    let exchange = get(addr, "GET /healthz HTTP/1.1\r\n\r\n");
    assert_eq!((exchange.reply.status, exchange.body()), (500, "dead"));
    health.set_route("/metrics", 200, "text/plain; version=0.0.4", b"up 1\n");
    assert_eq!(
        get(addr, "GET /metrics HTTP/1.1\r\n\r\n").reply.body,
        b"up 1\n"
    );

    // The router's answers for the rest.
    let exchange = get(addr, "GET /nothing HTTP/1.1\r\n\r\n");
    assert_eq!(
        exchange.head(),
        "HTTP/1.1 404 Not Found\ncontent-length: 0\ndate: <date>"
    );
    let exchange = get(addr, "POST /healthz HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
    assert_eq!(
        exchange.head(),
        "HTTP/1.1 405 Method Not Allowed\nallow: GET,HEAD\ncontent-length: 0\ndate: <date>"
    );

    // Which routes were asked for: a launcher must judge liveness by `/healthz` alone.
    let asked = health.requests();
    assert_eq!(asked.len(), 11);
    assert_eq!(&asked[..3], ["/healthz", "/readyz", "/progress"]);
    assert_eq!(asked[4], "/progress?x");

    health.shutdown();
    let error = TcpStream::connect(addr).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionRefused, "{error:?}");
}

#[test]
fn stopping_leaves_nothing_behind() {
    // Unix: the socket's file is removed, idle connections end, and the path can be used again.
    let dir = TempDir::short().unwrap();
    let path = dir.join("rpc.sock");
    let node = FakeNode::unix(&path).unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let mut idle = Client::to(&node);
    assert_eq!(idle.call(&v2(1, "x")).unwrap().reply.status, 200);
    let mut never_spoke = Client::to(&node);
    wait_until("the second connection is accepted", || {
        node.connections() == 2
    });
    node.shutdown();
    assert!(!path.exists());
    assert!(idle.is_closed());
    assert!(never_spoke.is_closed());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);

    // Dropping is stopping, and a stale file at the path is no obstacle to the next fake.
    fs::write(&path, b"stale").unwrap();
    {
        let node = FakeNode::unix_with_mode(&path, 0o660).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o660
        );
        let mut client = Client::to(&node);
        assert_eq!(client.call(&v2(1, "x")).unwrap().reply.status, 200);
    }
    assert!(!path.exists());

    // The node itself leaves its socket file; a fake told to do so does too.
    let node = FakeNode::unix(&path).unwrap();
    node.keep_socket_file();
    drop(node);
    assert!(path.exists());
    let error = UnixStream::connect(&path).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionRefused, "{error:?}");

    // TCP: the port is closed.
    let node = FakeNode::tcp("t").unwrap();
    let addr = node.tcp_addr().unwrap();
    let mut idle = Client::tcp(addr);
    wait_until("the connection is accepted", || node.connections() == 1);
    node.shutdown();
    assert!(idle.is_closed());
    let error = TcpStream::connect(addr).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionRefused, "{error:?}");

    // Many fakes one after another, each with its threads joined: nothing accumulates.
    for round in 0..50 {
        let node = FakeNode::unix(&path).unwrap();
        let mut client = Client::to(&node);
        assert_eq!(client.call(&v2(round, "x")).unwrap().reply.status, 200);
    }
}

#[test]
fn temporary_directories_are_private_distinct_and_removed() {
    let a = TempDir::new("self-test").unwrap();
    let b = TempDir::new("self-test").unwrap();
    assert_ne!(a.path(), b.path());
    for dir in [&a, &b] {
        let meta = fs::metadata(dir.path()).unwrap();
        assert!(meta.is_dir());
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        assert!(dir.path().starts_with(std::env::temp_dir()));
        assert!(
            dir.path()
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("rbw-self-test-")
        );
    }
    let kept = a.path().to_path_buf();
    fs::create_dir_all(a.join("deep/er")).unwrap();
    fs::write(a.join("deep/er/file"), b"x").unwrap();
    drop(a);
    assert!(!kept.exists());
    assert!(b.path().exists());

    // The short kind leaves room for a socket name in the 107 bytes a unix socket path may have.
    let short = TempDir::short().unwrap();
    assert!(short.path().starts_with("/tmp"));
    assert!(short.path().as_os_str().len() <= 24, "{:?}", short.path());
    let deep = short.join("regtest/rbitcoin/rpc.sock");
    assert!(deep.as_os_str().len() < 60);
    fs::create_dir_all(deep.parent().unwrap()).unwrap();
    let node = FakeNode::unix(&deep).unwrap();
    assert_eq!(node.socket_path(), Some(deep.as_path()));
    let kept = short.path().to_path_buf();
    drop(node);
    drop(short);
    assert!(!kept.exists());
}
