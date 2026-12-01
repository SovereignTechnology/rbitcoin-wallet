//! `FakeNode`: the node's JSON-RPC endpoint, scripted.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rbw_coreutil::decode_base64;
use rbw_http::{Headers, Request, RequestMethod};
use rbw_json::{Member, Top, VType, Value, scan_members, scan_top};

use crate::net::{Endpoint, Handler, Plan, Server, Then, lock, unix_now};
use crate::reply::{self, ReplyStyle};

/// The node's text for a method it does not have (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:830`).
const METHOD_NOT_FOUND: &str = "Method not found";
/// Headers of the node's JSON replies (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1059-1066`).
const JSON: &[(&str, &str)] = &[("content-type", "application/json")];
/// Headers of the node's text replies: axum's type for a `&str` body.
const TEXT: &[(&str, &str)] = &[("content-type", "text/plain; charset=utf-8")];
/// Bytes that are no HTTP reply.
const NOT_HTTP: &[u8] = b"\x00\x01\x02 this is not HTTP\r\n\r\n";
/// A body that is no JSON.
const NOT_JSON: &[u8] = b"<html>this is not JSON</html>\n";

/// A way for the fake to misbehave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// The node's answer to a full work queue: 503, `Work queue depth exceeded\n`, connection kept
    /// (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1014-1023`).
    WorkQueueFull,
    /// The node's answer to a missing or wrong token: 401, `Unauthorized\n`, `www-authenticate:
    /// Bearer realm="jsonrpc"` (`Basic` when a cookie is set, [`FakeNode::set_cookie`]),
    /// `connection: close`, and the connection closed
    /// (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:620-648`).
    Unauthorized,
    /// Any status with a `text/plain` body, connection kept: the node's 404, 405, 413.
    Status(u16, Vec<u8>),
    /// Wait this long, then answer as scripted.
    Delay(Duration),
    /// Read the request and close without writing a byte.
    CloseBeforeReply,
    /// Write the first half of the scripted reply and close.
    CloseMidReply,
    /// Write the whole scripted reply, with nothing in it that says so, and close.
    CloseAfterReply,
    /// Never answer: the connection stays open and silent until the client closes it or the fake
    /// stops.
    Hang,
    /// Answer with bytes that are not HTTP, and close.
    NotHttp,
    /// Answer 200 `application/json` with a body that is not JSON.
    NotJson,
    /// Write the scripted reply one byte at a time.
    Drip,
}

/// What a scripted method answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// `result` is exactly these bytes, which should be one JSON value: they are spliced into the
    /// reply and nothing reads them.
    Result(Vec<u8>),
    /// `error` is exactly these bytes, which should be a JSON object with a numeric `code`: a
    /// version 1 reply takes its HTTP status from it.
    Error(Vec<u8>),
    /// The whole body of a 200 `application/json` reply is exactly these bytes: a wrong `id`, a
    /// missing member, anything.
    Body(Vec<u8>),
    /// Misbehave. Where the fault needs a reply to spoil, the reply is `"result":null`.
    Fault(Fault),
}

impl Answer {
    /// A result of these raw JSON bytes.
    pub fn result(raw: impl Into<Vec<u8>>) -> Self {
        Self::Result(raw.into())
    }

    /// An error object as the node writes one: `{"code":<code>,"message":"<message>"}`, the keys in
    /// that order because the node's JSON maps are sorted
    /// (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1057-1058`).
    pub fn error(code: i64, message: &str) -> Self {
        let mut bytes = format!("{{\"code\":{code},\"message\":").into_bytes();
        Value::str(message).write_into(&mut bytes);
        bytes.push(b'}');
        Self::Error(bytes)
    }
}

/// One JSON-RPC call, as a scripted closure sees it.
#[derive(Debug, Clone, Copy)]
pub struct Call<'a> {
    /// The method name.
    pub method: &'a str,
    /// The bytes of the `params` value as sent; empty when the request has none.
    pub params: &'a [u8],
    /// The bytes of the `id` value as sent, if the request has one.
    pub id: Option<&'a [u8]>,
    /// How many calls of this method the fake has seen, this one included.
    pub count: u64,
}

/// One HTTP request the fake received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedRequest {
    /// Which connection it came on: the fake numbers the connections it accepts from 1.
    pub connection: u64,
    /// The HTTP method.
    pub http_method: RequestMethod,
    /// The request-target.
    pub target: Vec<u8>,
    /// The request's headers.
    pub headers: Headers,
    /// The whole body.
    pub body: Vec<u8>,
    /// The JSON-RPC method, when the body is an object with a string `method`.
    pub method: Option<String>,
    /// The bytes of `params` as sent, when the body is an object that has it.
    pub params: Option<Vec<u8>>,
    /// The bytes of `id` as sent, when the body is an object that has it.
    pub id: Option<Vec<u8>>,
}

type MethodFn = Arc<dyn Fn(&Call<'_>) -> Answer + Send + Sync>;

struct State {
    methods: HashMap<String, MethodFn>,
    unknown: Option<MethodFn>,
    faults: VecDeque<(Fault, u32)>,
    style: ReplyStyle,
    /// The Bearer token a request must carry; `None` on a unix socket.
    token: Option<String>,
    /// The cookie, `username:password`, a TCP request may carry instead.
    cookie: Option<String>,
    counts: HashMap<String, u64>,
    recorded: Vec<RecordedRequest>,
}

struct Core {
    state: Mutex<State>,
    stop_requested: AtomicBool,
}

/// Status, the handler's headers and the body of one reply.
struct Parts {
    status: u16,
    headers: Vec<(&'static str, &'static str)>,
    body: Vec<u8>,
}

impl Parts {
    fn json(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            headers: JSON.to_vec(),
            body,
        }
    }

    fn text(status: u16, body: &[u8]) -> Self {
        Self {
            status,
            headers: TEXT.to_vec(),
            body: body.to_vec(),
        }
    }

    fn empty(status: u16, headers: &[(&'static str, &'static str)]) -> Self {
        Self {
            status,
            headers: headers.to_vec(),
            body: Vec::new(),
        }
    }
}

/// The members of a request object the node looks at.
struct Envelope<'a> {
    /// `Err` holds the node's text for a `jsonrpc` it refuses.
    version_2: Result<bool, &'static str>,
    id: Option<&'a [u8]>,
    method: Option<String>,
    params: Option<(&'a [u8], VType)>,
}

fn first<'a>(members: &'a [Member], key: &str) -> Option<&'a Member> {
    members.iter().find(|member| member.key == key.as_bytes())
}

fn text_of(json: &[u8], member: &Member) -> Option<String> {
    if member.vtype != VType::Str {
        return None;
    }
    let value = Value::read(member.value.get(json)?).ok()?;
    value.get_str().ok().map(str::to_owned)
}

impl<'a> Envelope<'a> {
    /// Reads the members as `parse_jsonrpc_ver` and `parse_envelope` do
    /// (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1135-1143`, `:1476-1491`).
    fn read(json: &'a [u8], members: &[Member]) -> Self {
        let version_2 = match first(members, "jsonrpc") {
            None => Ok(false),
            Some(member) => match text_of(json, member).as_deref() {
                Some("1.0" | "1.1") => Ok(false),
                Some("2.0") => Ok(true),
                Some(_) => Err("JSON-RPC version not supported"),
                None => Err("jsonrpc field must be a string"),
            },
        };
        Self {
            version_2,
            id: first(members, "id").and_then(|member| member.value.get(json)),
            method: first(members, "method").and_then(|member| text_of(json, member)),
            params: first(members, "params")
                .and_then(|member| Some((member.value.get(json)?, member.vtype))),
        }
    }
}

/// `reply_v1` (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1146-1158`) in the node's wire order
/// (`:1057-1058`): `result`, `error`, `id`; the `id` member only when there is one.
fn reply_v1(result: &[u8], error: &[u8], id: Option<&[u8]>) -> Vec<u8> {
    let mut out = b"{\"result\":".to_vec();
    out.extend_from_slice(result);
    out.extend_from_slice(b",\"error\":");
    out.extend_from_slice(error);
    if let Some(id) = id {
        out.extend_from_slice(b",\"id\":");
        out.extend_from_slice(id);
    }
    out.push(b'}');
    out
}

/// `reply_v2` (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1161-1175`) in the node's wire order:
/// `jsonrpc`, then `result` or `error`, then `id`.
fn reply_v2(member: &str, value: &[u8], id: &[u8]) -> Vec<u8> {
    let mut out = format!("{{\"jsonrpc\":\"2.0\",\"{member}\":").into_bytes();
    out.extend_from_slice(value);
    out.extend_from_slice(b",\"id\":");
    out.extend_from_slice(id);
    out.push(b'}');
    out
}

fn error_object(code: i64, message: &str) -> Vec<u8> {
    match Answer::error(code, message) {
        Answer::Error(bytes) => bytes,
        _ => Vec::new(),
    }
}

/// `v1_http_status` (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1178-1184`).
fn v1_status(error: &[u8]) -> u16 {
    let code = Value::read(error)
        .ok()
        .and_then(|value| value.find_value("code").get_int::<i64>().ok());
    match code {
        Some(-32600) => 400,
        Some(-32601) => 404,
        _ => 500,
    }
}

/// What one call contributes to the HTTP reply.
enum One {
    /// A reply object and its HTTP status were it the only call.
    Reply(Vec<u8>, u16),
    /// Nothing: a version 2 request without `id`.
    Notification,
    /// The `jsonrpc` member was refused; the value is the error object.
    BadVersion(Vec<u8>),
    /// The script gave the whole body.
    Body(Vec<u8>),
}

impl Core {
    /// Runs the scripted method.
    fn dispatch(&self, method: &str, params: &[u8], id: Option<&[u8]>) -> Answer {
        if method == "stop" {
            self.stop_requested.store(true, Ordering::SeqCst);
        }
        let (scripted, count) = {
            let mut state = lock(&self.state);
            let count = state.counts.entry(method.to_owned()).or_insert(0);
            *count = count.saturating_add(1);
            let count = *count;
            let scripted = state
                .methods
                .get(method)
                .or(state.unknown.as_ref())
                .cloned();
            (scripted, count)
        };
        // The lock is released: a closure may ask the fake for its record.
        match scripted {
            Some(f) => f(&Call {
                method,
                params,
                id,
                count,
            }),
            // `rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:716-721`
            None if method == "stop" => Answer::result("\"rbitcoin stopping\""),
            None => Answer::error(-32601, METHOD_NOT_FOUND),
        }
    }

    /// `exec_one` (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1644-1690`). A fault the script names
    /// goes to `fault`, and the call then answers `"result":null`.
    fn one(&self, json: &[u8], members: &[Member], fault: &mut Option<Fault>) -> One {
        let envelope = Envelope::read(json, members);
        let version_2 = match envelope.version_2 {
            Ok(version_2) => version_2,
            Err(message) => return One::BadVersion(error_object(-32600, message)),
        };
        let answer = match (&envelope.method, envelope.params) {
            (None, _) => Answer::error(-32600, "Missing method"),
            (Some(_), Some((_, vtype)))
                if !matches!(vtype, VType::Null | VType::Arr | VType::Obj) =>
            {
                Answer::error(-32602, "params must be array or object")
            }
            (Some(method), params) => {
                self.dispatch(method, params.map_or(b"", |(bytes, _)| bytes), envelope.id)
            }
        };
        let (is_error, value) = match answer {
            Answer::Result(bytes) => (false, bytes),
            Answer::Error(bytes) => (true, bytes),
            Answer::Body(bytes) => return One::Body(bytes),
            Answer::Fault(named) => {
                fault.get_or_insert(named);
                (false, b"null".to_vec())
            }
        };
        match (version_2, envelope.id, is_error) {
            (true, None, _) => One::Notification,
            (true, Some(id), true) => One::Reply(reply_v2("error", &value, id), 200),
            (true, Some(id), false) => One::Reply(reply_v2("result", &value, id), 200),
            (false, id, true) => One::Reply(reply_v1(b"null", &value, id), v1_status(&value)),
            (false, id, false) => One::Reply(reply_v1(&value, b"null", id), 200),
        }
    }

    /// `exec_http_rpc` (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1569-1634`) and the parse error
    /// of `rpc_post` (`:982-987`, `:1046-1055`). A JSON body ends with a newline (`:1068-1073`).
    fn rpc(&self, json: &[u8], fault: &mut Option<Fault>) -> Parts {
        let json_reply = |status: u16, mut body: Vec<u8>| {
            body.push(b'\n');
            Parts::json(status, body)
        };
        let id_of = |members: &[Member]| first(members, "id").and_then(|m| m.value.get(json));
        match scan_top(json) {
            Err(_) | Ok(Top::Scalar(_)) => {
                let error = error_object(-32700, "Parse error");
                json_reply(500, reply_v1(b"null", &error, Some(b"null")))
            }
            Ok(Top::Object(members)) => match self.one(json, &members, fault) {
                One::Reply(body, status) => json_reply(status, body),
                One::Notification => Parts::empty(204, &[]),
                One::BadVersion(error) => {
                    json_reply(400, reply_v1(b"null", &error, id_of(&members)))
                }
                One::Body(body) => Parts::json(200, body),
            },
            Ok(Top::Array(items)) => {
                let mut replies: Vec<Vec<u8>> = Vec::new();
                for (span, vtype) in &items {
                    if *vtype != VType::Obj {
                        let error = error_object(-32600, "Invalid Request object");
                        replies.push(reply_v1(b"null", &error, Some(b"null")));
                        continue;
                    }
                    let members = scan_members(json, *span).unwrap_or_default();
                    match self.one(json, &members, fault) {
                        One::Reply(body, _) => replies.push(body),
                        One::Notification => {}
                        One::BadVersion(error) => {
                            let id = id_of(&members).unwrap_or(b"null");
                            replies.push(reply_v1(b"null", &error, Some(id)));
                        }
                        One::Body(body) => return Parts::json(200, body),
                    }
                }
                if replies.is_empty() && !items.is_empty() {
                    return Parts::empty(204, &[]);
                }
                let mut body = vec![b'['];
                body.extend_from_slice(&replies.join(&b','));
                body.push(b']');
                json_reply(200, body)
            }
        }
    }

    /// The reply of the node's router: 404 off `/`, 405 for anything but POST
    /// (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:500-515`; the `allow` header is axum's), else the
    /// JSON-RPC answer.
    fn routed(&self, request: &Request, fault: &mut Option<Fault>) -> Parts {
        let path = request
            .uri()
            .split(|&c| c == b'?')
            .next()
            .unwrap_or_default();
        if path != b"/" {
            return Parts::empty(404, &[]);
        }
        if request.method() != RequestMethod::Post {
            return Parts::empty(405, &[("allow", "POST")]);
        }
        self.rpc(request.body(), fault)
    }

    fn record(&self, connection: u64, request: &Request) {
        let body = request.body();
        let members = match scan_top(body) {
            Ok(Top::Object(members)) => members,
            _ => Vec::new(),
        };
        let envelope = Envelope::read(body, &members);
        lock(&self.state).recorded.push(RecordedRequest {
            connection,
            http_method: request.method(),
            target: request.uri().to_vec(),
            headers: request.headers().clone(),
            body: body.to_vec(),
            method: envelope.method,
            params: envelope.params.map(|(bytes, _)| bytes.to_vec()),
            id: envelope.id.map(<[u8]>::to_vec),
        });
    }

    /// The next queued fault, if any, with its count taken down by one.
    fn next_fault(&self) -> Option<Fault> {
        let mut state = lock(&self.state);
        let (fault, left) = state.faults.front_mut()?;
        let fault = fault.clone();
        *left = left.saturating_sub(1);
        if *left == 0 {
            state.faults.pop_front();
        }
        Some(fault)
    }
}

/// Whether the request carries the token, or the cookie if there is one, by the node's rule: scheme in
/// any case, one space, the credentials trimmed; a Bearer header is judged by the token alone
/// (`rbitcoin:crates/rbitcoin-rpc/src/auth.rs:268-289`,
/// `rbitcoin:crates/rbitcoin-rpc/src/server.rs:1702-1716`).
fn authorized(request: &Request, token: &str, cookie: Option<&str>) -> bool {
    let Some(header) = request
        .header(b"Authorization")
        .and_then(|value| std::str::from_utf8(value).ok())
    else {
        return false;
    };
    let Some((scheme, credentials)) = header.trim().split_once(' ') else {
        return false;
    };
    if scheme.eq_ignore_ascii_case("Bearer") {
        return !token.is_empty() && credentials.trim() == token;
    }
    scheme.eq_ignore_ascii_case("Basic")
        && cookie.is_some_and(|cookie| {
            decode_base64(credentials.trim()).is_some_and(|sent| sent == cookie.as_bytes())
        })
}

/// The reply that a fault is, for the faults that are one: the node's 503 and 401, any other status,
/// a body that is not JSON. `cookie` says whether one is set, which decides the 401's challenge.
fn own_reply(fault: &Fault, cookie: bool) -> Option<(Parts, Then)> {
    match fault {
        Fault::WorkQueueFull => Some((
            Parts::text(503, b"Work queue depth exceeded\n"),
            Then::KeepAlive,
        )),
        Fault::Unauthorized => {
            let mut parts = Parts::text(401, b"Unauthorized\n");
            let challenge = if cookie {
                "Basic realm=\"jsonrpc\""
            } else {
                "Bearer realm=\"jsonrpc\""
            };
            parts.headers.push(("www-authenticate", challenge));
            parts.headers.push(("connection", "close"));
            Some((parts, Then::Close))
        }
        Fault::Status(status, body) => Some((Parts::text(*status, body), Then::KeepAlive)),
        Fault::NotJson => Some((Parts::json(200, NOT_JSON.to_vec()), Then::KeepAlive)),
        _ => None,
    }
}

impl Handler for Core {
    fn handle(&self, connection: u64, mut request: Request) -> Plan {
        self.record(connection, &request);
        let (style, token, cookie) = {
            let state = lock(&self.state);
            (state.style, state.token.clone(), state.cookie.clone())
        };
        let now = unix_now();
        let render = |parts: &Parts, request: &mut Request| {
            reply::styled(
                style,
                request,
                parts.status,
                &parts.headers,
                &parts.body,
                now,
            )
        };

        // The node checks the token before anything else, and a request refused there uses up no
        // fault.
        if token.is_some_and(|token| !authorized(&request, &token, cookie.as_deref()))
            && let Some((parts, then)) = own_reply(&Fault::Unauthorized, cookie.is_some())
        {
            return Plan::send_then(render(&parts, &mut request), then);
        }

        // A queued fault comes first. One that is a reply of its own, or no reply at all, stands in
        // for the call, which then does not run; one that spoils a reply needs the call's reply.
        // Without a queued fault the script may name one.
        let queued = self.next_fault();
        let call_runs = matches!(
            queued,
            None | Some(
                Fault::Delay(_) | Fault::Drip | Fault::CloseMidReply | Fault::CloseAfterReply
            )
        );
        let mut named = None;
        let reply = if call_runs {
            let parts = self.routed(&request, &mut named);
            render(&parts, &mut request)
        } else {
            Vec::new()
        };
        let Some(fault) = queued.or(named) else {
            return Plan::send(reply);
        };
        if let Some((parts, then)) = own_reply(&fault, cookie.is_some()) {
            return Plan::send_then(render(&parts, &mut request), then);
        }
        let mut plan = Plan::send(reply);
        match fault {
            Fault::Delay(wait) => plan.wait = wait,
            Fault::Drip => plan.drip = true,
            Fault::CloseAfterReply => plan.then = Then::Close,
            Fault::CloseMidReply => {
                plan.bytes.truncate(plan.bytes.len() / 2);
                plan.then = Then::Close;
            }
            Fault::Hang => plan = Plan::send_then(Vec::new(), Then::Hang),
            Fault::NotHttp => plan = Plan::send_then(NOT_HTTP.to_vec(), Then::Close),
            // `CloseBeforeReply`; the faults with a reply of their own returned above.
            _ => plan = Plan::send_then(Vec::new(), Then::Close),
        }
        plan
    }
}

/// An in-process stand-in for the RPC of `rbitcoin-node`, on a unix socket or on TCP with a Bearer
/// token. Plain threads and blocking I/O; see the crate documentation for what it reproduces.
///
/// Unscripted, it answers every method with the node's `-32601 Method not found`, except `stop`,
/// which answers `"rbitcoin stopping"`. Every `stop` call, scripted or not, sets
/// [`FakeNode::stop_requested`].
pub struct FakeNode {
    core: Arc<Core>,
    server: Server,
    keep_socket_file: AtomicBool,
}

impl FakeNode {
    fn start(endpoint: &Endpoint, token: Option<&str>, held: bool) -> io::Result<Self> {
        let core = Arc::new(Core {
            state: Mutex::new(State {
                methods: HashMap::new(),
                unknown: None,
                faults: VecDeque::new(),
                style: ReplyStyle::default(),
                token: token.map(str::to_owned),
                cookie: None,
                counts: HashMap::new(),
                recorded: Vec::new(),
            }),
            stop_requested: AtomicBool::new(false),
        });
        let server = Server::start(endpoint, Arc::clone(&core) as Arc<dyn Handler>, held)?;
        Ok(Self {
            core,
            server,
            keep_socket_file: AtomicBool::new(false),
        })
    }

    /// Listens on a unix socket at `path`, mode 0600 as the node's default socket
    /// (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:415`). No token is asked for there, as on the
    /// node's socket. A file already at `path` is removed first.
    pub fn unix(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::unix_with_mode(path, 0o600)
    }

    /// [`FakeNode::unix`] with other permission bits: the node gives a socket at a custom
    /// `rpc_socket` path 0660.
    pub fn unix_with_mode(path: impl AsRef<Path>, mode: u32) -> io::Result<Self> {
        Self::start(
            &Endpoint::Unix(path.as_ref().to_path_buf(), mode),
            None,
            false,
        )
    }

    /// [`FakeNode::unix_with_mode`], bound and not serving yet: connections wait until
    /// [`FakeNode::release`]. The binary scripts its fakes in between, so that the first request
    /// already meets the script.
    pub(crate) fn held_unix(path: &Path, mode: u32) -> io::Result<Self> {
        Self::start(&Endpoint::Unix(path.to_path_buf(), mode), None, true)
    }

    /// [`FakeNode::tcp_at`], bound and not serving yet.
    pub(crate) fn held_tcp(addr: SocketAddr, token: &str) -> io::Result<Self> {
        Self::start(&Endpoint::Tcp(addr), Some(token), true)
    }

    /// Starts serving a held fake.
    pub(crate) fn release(&self) {
        self.server.release();
    }

    /// Listens on `127.0.0.1`, on a port the kernel picks, and asks every request for
    /// `Authorization: Bearer <token>`.
    pub fn tcp(token: &str) -> io::Result<Self> {
        Self::tcp_at(SocketAddr::from(([127, 0, 0, 1], 0)), token)
    }

    /// [`FakeNode::tcp`] on a given address.
    pub fn tcp_at(addr: SocketAddr, token: &str) -> io::Result<Self> {
        Self::start(&Endpoint::Tcp(addr), Some(token), false)
    }

    /// The socket's path, when it listens on one.
    pub fn socket_path(&self) -> Option<&Path> {
        match self.server.endpoint() {
            Endpoint::Unix(path, _) => Some(path),
            Endpoint::Tcp(_) => None,
        }
    }

    /// The bound TCP address, when it listens on TCP.
    pub fn tcp_addr(&self) -> Option<SocketAddr> {
        match self.server.endpoint() {
            Endpoint::Tcp(addr) => Some(*addr),
            Endpoint::Unix(..) => None,
        }
    }

    /// Scripts `method` to answer `answer` every time.
    pub fn on(&self, method: &str, answer: Answer) -> &Self {
        self.on_call(method, move |_| answer.clone())
    }

    /// Scripts `method` with a closure, called once per call on the connection's thread.
    pub fn on_call(
        &self,
        method: &str,
        f: impl Fn(&Call<'_>) -> Answer + Send + Sync + 'static,
    ) -> &Self {
        lock(&self.core.state)
            .methods
            .insert(method.to_owned(), Arc::new(f));
        self
    }

    /// Scripts every method that has no script of its own. Without this they answer `-32601 Method
    /// not found`.
    pub fn on_unknown(&self, f: impl Fn(&Call<'_>) -> Answer + Send + Sync + 'static) -> &Self {
        lock(&self.core.state).unknown = Some(Arc::new(f));
        self
    }

    /// Makes the next `requests` HTTP requests meet `fault`, whatever they ask; after them the
    /// script answers again. Several injections queue up in order. A request that fails the token
    /// check gets the 401 and uses up none.
    pub fn inject(&self, fault: Fault, requests: u32) -> &Self {
        if requests > 0 {
            lock(&self.core.state).faults.push_back((fault, requests));
        }
        self
    }

    /// Drops the faults still queued.
    pub fn clear_faults(&self) -> &Self {
        lock(&self.core.state).faults.clear();
        self
    }

    /// How replies are spelled from now on.
    pub fn set_reply_style(&self, style: ReplyStyle) -> &Self {
        lock(&self.core.state).style = style;
        self
    }

    /// Changes the token a TCP request must carry, as a node restart with a new `rpc.token` does.
    pub fn set_token(&self, token: &str) -> &Self {
        lock(&self.core.state).token = Some(token.to_owned());
        self
    }

    /// Takes this cookie, `username:password`, as HTTP Basic on TCP beside the token, as a node started
    /// with a cookie file does (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1702-1716`). Without this call
    /// there is none. Nothing changes on a unix socket, which asks for no credential.
    pub fn set_cookie(&self, cookie: &str) -> &Self {
        lock(&self.core.state).cookie = Some(cookie.to_owned());
        self
    }

    /// Every request received so far, in order of arrival.
    pub fn requests(&self) -> Vec<RecordedRequest> {
        lock(&self.core.state).recorded.clone()
    }

    /// [`FakeNode::requests`], and the record starts over.
    pub fn take_requests(&self) -> Vec<RecordedRequest> {
        std::mem::take(&mut lock(&self.core.state).recorded)
    }

    /// How many connections were accepted so far.
    pub fn connections(&self) -> u64 {
        self.server.accepted()
    }

    /// Whether `stop` was called.
    pub fn stop_requested(&self) -> bool {
        self.core.stop_requested.load(Ordering::SeqCst)
    }

    /// Closes the listening socket, so that a connect is refused from the moment this returns.
    /// Connections that are open stay open. A unix socket's file stays where it is, as after a node
    /// that died; remove it to get "no such file" instead.
    pub fn close_listener(&self) {
        self.server.close_listener();
    }

    /// Ends every connection that is open, whatever it is doing: a call being answered gets no reply, or
    /// no more of one. When this returns they are closed. With [`FakeNode::close_listener`] before it, this
    /// is a node that went away. A scripted closure that is running is waited for, so it must not be the
    /// caller.
    pub fn close_connections(&self) {
        self.server.close_connections();
    }

    /// Listens again, at the same path or on the same port.
    pub fn reopen_listener(&self) -> io::Result<()> {
        self.server.reopen_listener()
    }

    /// Leaves the unix socket's file in place when the fake stops, as the node leaves its own.
    pub fn keep_socket_file(&self) {
        self.keep_socket_file.store(true, Ordering::SeqCst);
    }

    /// Stops: closes the listener, ends every connection, joins every thread, and removes the unix
    /// socket's file unless [`FakeNode::keep_socket_file`] was called. Dropping the value does the
    /// same.
    pub fn shutdown(self) {
        drop(self);
    }
}

impl Drop for FakeNode {
    fn drop(&mut self) {
        self.server.stop();
        if !self.keep_socket_file.load(Ordering::SeqCst)
            && let Endpoint::Unix(path, _) = self.server.endpoint()
        {
            let _ = fs::remove_file(path);
        }
    }
}

/// Writes `<datadir>/run/<name>.addr` as the node does when a listener is bound: the address and a
/// newline, through a temporary file and a rename
/// (`rbitcoin:crates/rbitcoin-node/src/run.rs:2726-2753`). Gives the file's path.
pub fn publish_listener_addr(datadir: &Path, name: &str, addr: SocketAddr) -> io::Result<PathBuf> {
    let dir = datadir.join("run");
    fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{name}.addr"));
    let tmp = dir.join(format!("{name}.addr.tmp"));
    fs::write(&tmp, format!("{addr}\n"))?;
    fs::rename(&tmp, &path)?;
    Ok(path)
}
