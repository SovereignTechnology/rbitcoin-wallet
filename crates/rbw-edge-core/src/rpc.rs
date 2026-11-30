//! The JSON-RPC server behind the HTTP server: Core's `HTTPReq_JSONRPC`, `ExecuteHTTPRPC` and
//! `StartHTTPRPC` (`core:src/httprpc.cpp:103-246`, `:339-351`), `JSONRPCExec`, `CRPCTable::execute`
//! and `ExecuteCommand` (`core:src/rpc/server.cpp:723-739`, `:859-894`), and the edge's routing
//! table over them (`spec/01-transport.md` section 6.1).
//!
//! # The path of a request
//!
//! 1. Anything but POST is 405 (`core:src/httprpc.cpp:198-202`, TR-006).
//! 2. No `Authorization` header is 401 at once; one that does not authorize is logged, slept on for
//!    250 ms on this worker and answered 401 (`:203-226`, TR-020, TR-021).
//! 3. The body is scanned. Not JSON is `Parse error` (`:232-236`, TR-030).
//! 4. A user who has no whitelist while the default is on gets 403 (`:107-112`, TR-027).
//! 5. An object is one request (`:113-133`): the envelope, the whitelist, the call. A version 1 error
//!    takes its HTTP status from its code; a version 2 error is HTTP 200; a version 2 request
//!    without `id` is answered 204 (TR-034).
//! 6. An array is a batch (`:134-185`): for a user with a whitelist every method is checked before
//!    anything runs; then the items run in order, one at a time, each answered whatever happens to
//!    it (TR-035, TR-085).
//! 7. Anything else is `Top-level object parse error` (`:187-188`, TR-031).
//!
//! # A call
//!
//! Warmup first, then the method table (`core:src/rpc/server.cpp:861-876`, TR-037, TR-038). The
//! table is `rbw_rpc_model`'s; [`route`] says who answers. For a method the edge answers or
//! forwards, `Method::prepare` applies Core's rules for named arguments, count and types (TR-040 to
//! TR-042, TR-083) before anything else happens. A forwarded call goes to the [`NodeLink`] as the
//! method's name and a positional array in which every parameter is the client's own bytes.
//!
//! # What a request can cost
//!
//! The body is at most 32 MiB (`rbw_http::MAX_BODY_SIZE`) and nests at most 512 deep
//! (`rbw_json::MAX_JSON_DEPTH`). The scan of its top level keeps a span per member or element. Of
//! one request the `id`, and for a method the edge answers or forwards the `params`, are read into
//! a tree as Core reads the whole body. One item is in progress at a time, and what it held is
//! dropped before the next. A batch's reply is cut at [`BATCH_REPLY_MAX`].

use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use rbw_coreutil::url_decode;
use rbw_http::{RequestMethod, StatusCode};
use rbw_ipc::{EdgeConfig, Message};
use rbw_json::{Member, Span, Top, VType, Value, scan_members, scan_top};
use rbw_rpc_model::{Method, Owner, RpcError, RpcErrorCode, Slot, plan_named_arguments};

use crate::Control;
use crate::auth::{Credentials, Whitelist};
use crate::dispatch::{HandlerError, Handlers, HttpRequest};
use crate::envelope::{Caller, ErrorObject, JsonRequest, Outcome, Params, Version, error_status};
use crate::local::{self, ActiveCommands, Local, LocalContext, Warmup};
use crate::log::{Category, Log};

/// WWW-Authenticate to present with 401 Unauthorized response (`core:src/httprpc.cpp:33`).
const WWW_AUTH_HEADER_DATA: &str = "Basic realm=\"jsonrpc\"";

/// How long a worker sleeps before it answers a failed login (`core:src/httprpc.cpp:221`).
const BAD_PASSWORD_DELAY: Duration = Duration::from_millis(250);

/// Core's `WALLET_ENDPOINT_BASE` (`core:src/wallet/rpc/util.cpp:21`).
const WALLET_ENDPOINT_BASE: &[u8] = b"/wallet/";

/// The most bytes the replies of one batch may come to. Core has no such bound: it builds any
/// batch's reply in memory. Here a batch whose entries pass this size ends there, and the whole
/// request is answered `-32603 Batch reply too large` with HTTP 500, as a request that failed while
/// some of its calls may have run. The number is the bound on one reply of the node, so that a
/// batch may carry whatever a single call may.
pub(crate) const BATCH_REPLY_MAX: usize = 256 * 1024 * 1024;

/// The methods whose result is their parameters (`core:src/rpc/node.cpp:226-254`): a trailing null
/// is part of their answer, so none is dropped when they are forwarded
/// (`core:test/functional/rpc_named_arguments.py:31` expects ten nulls back).
const ECHO_METHODS: [&str; 2] = ["echo", "echojson"];

/// Why the node gave no answer to a forwarded call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkFault {
    /// The node is not serving (`spec/01-transport.md` TR-071, TR-104).
    NotServing,
}

/// The link to the node, as the JSON-RPC layer uses it (`spec/01-transport.md` TR-082).
pub(crate) trait NodeLink: Send + Sync {
    /// Sends one call to the node and waits for its answer: `method` is a name of the method table
    /// and `params` the JSON text of the positional parameters, an array. The answer is the node's
    /// `result` bytes or its error object, unchanged (TR-084). May block its worker.
    fn call(&self, method: &'static str, params: &[u8]) -> Result<Outcome, LinkFault>;
}

/// The link of a node that never serves: every forwarded call is answered as TR-071 says. It stands
/// in until the node link is built.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NoNode;

impl NodeLink for NoNode {
    fn call(&self, _method: &'static str, _params: &[u8]) -> Result<Outcome, LinkFault> {
        Err(LinkFault::NotServing)
    }
}

/// Who answers a method (`spec/01-transport.md` TR-080).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    /// The edge, from its own state.
    Local(Local),
    /// The node: owner `proxy` or `proxy-observed`. Nothing observes yet (no wallet exists).
    Forward,
    /// A wallet process, of which none exists before M1.
    Wallet,
    /// Nobody: the node lacks it, or the process that will answer it is not built
    /// (`rbw-util` for the other `gapfill` methods and for `validateaddress`).
    NotFound,
}

/// The routing table: the owner column of `spec/02-rpc-overlay.toml`, and by name the methods the
/// edge answers from its own state. Those are the overlay's `local` methods but `validateaddress`,
/// which needs address decoding the edge does not do, and the four `gapfill` methods that need
/// nothing but the edge.
pub(crate) fn route(method: &Method) -> Route {
    match method.name {
        "help" => Route::Local(Local::Help),
        "stop" => Route::Local(Local::Stop),
        "getrpcinfo" => Route::Local(Local::GetRpcInfo),
        "getopenrpcinfo" => Route::Local(Local::GetOpenRpcInfo),
        "rpc.discover" => Route::Local(Local::RpcDiscover),
        "getzmqnotifications" => Route::Local(Local::GetZmqNotifications),
        "syncwithvalidationinterfacequeue" => Route::Local(Local::SyncWithValidationInterfaceQueue),
        _ => match method.owner {
            Owner::Proxy | Owner::ProxyObserved => Route::Forward,
            Owner::Wallet => Route::Wallet,
            // A `rewrite` method must not be forwarded without its rewrite, and none exists.
            Owner::Gapfill | Owner::Local | Owner::Rewrite | Owner::NodeAbsent => Route::NotFound,
        },
    }
}

/// Whether this listener answers a method with anything but `Method not found`: the set `help`
/// lists and knows (TR-073) and the OpenRPC document holds (TR-075).
pub(crate) fn served(method: &Method) -> bool {
    matches!(route(method), Route::Local(_) | Route::Forward)
}

/// `JSONRPCError(RPC_METHOD_NOT_FOUND, "Method not found")` (`core:src/rpc/server.cpp:876`).
fn method_not_found() -> RpcError {
    RpcError::new(RpcErrorCode::MethodNotFound, "Method not found")
}

/// What a wallet method answers while no wallet process exists: what a Core built without a wallet
/// answers, whose table does not have the method (`core:src/rpc/server.cpp:869-876`). `_wallet` is
/// the name the path gave (TR-050); from M1 it is resolved here (TR-051).
fn wallet_not_built(_wallet: Option<&[u8]>) -> RpcError {
    method_not_found()
}

/// The answer to a call that needs the node while the node is not serving (TR-071). The health
/// listener's `/progress` text is appended here once the edge reads it (step S24).
fn node_not_serving() -> RpcError {
    RpcError::new(RpcErrorCode::InWarmup, "Waiting for the node")
}

/// The wallet a request-target names: Core's `GetWalletNameFromJSONRPCRequest`
/// (`core:src/wallet/rpc/util.cpp:53-60`), TR-050. Everything after `/wallet/`, a query string
/// included, with `%XX` decoded by Core's rule.
fn wallet_name(uri: &[u8]) -> Option<Vec<u8>> {
    uri.strip_prefix(WALLET_ENDPOINT_BASE).map(url_decode)
}

/// What the HTTP layer writes for a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HttpAnswer {
    /// `req->WriteReply(status)` (`core:src/httprpc.cpp:241`): no body.
    Empty(StatusCode),
    /// `Content-Type: application/json` and the reply's text with its newline (`:243-244`).
    Json(StatusCode, Vec<u8>),
}

/// The value at a span of the body, which the scanner found valid; an empty array for no span.
fn params_value(body: &[u8], params: Params) -> Value {
    match params {
        Params::Empty => Value::array(),
        Params::Array(span) | Params::Object(span) => span
            .get(body)
            .and_then(|bytes| Value::read(bytes).ok())
            .unwrap_or_else(Value::array),
    }
}

/// The elements of the array at `span` of `body`: their bytes and whether each is `null`.
fn elements(body: &[u8], span: Span) -> Vec<(&[u8], bool)> {
    let Some(bytes) = span.get(body) else {
        return Vec::new();
    };
    let Ok(Top::Array(items)) = scan_top(bytes) else {
        return Vec::new();
    };
    items
        .into_iter()
        .filter_map(|(item, vtype)| Some((item.get(bytes)?, vtype == VType::Null)))
        .collect()
}

/// The positional parameters of a forwarded call as the JSON text of an array (TR-083): each value
/// is copied from the request's bytes, so a number keeps its text and a string its escapes
/// (TR-063). A `params` object is laid out by `plan_named_arguments`, which is Core's
/// `transformNamedArguments` (`core:src/rpc/server.cpp:745-847`): gaps are `null`, the `args` array
/// supplies the leading values, and named-only parameters are gathered into their options object
/// under the keys the request used. Trailing nulls are then dropped, except for the methods that
/// answer with their parameters.
///
/// `parsed` is the same `params` as a value; the caller has run `Method::prepare` on it, so the
/// plan cannot fail here.
fn forward_params(
    method: &Method,
    body: &[u8],
    params: Params,
    parsed: &Value,
) -> Result<Vec<u8>, RpcError> {
    const NULL: &[u8] = b"null";
    let mut values: Vec<(Cow<'_, [u8]>, bool)> = Vec::new();
    match params {
        Params::Empty => {}
        Params::Array(span) => {
            values.extend(
                elements(body, span)
                    .into_iter()
                    .map(|(bytes, is_null)| (Cow::Borrowed(bytes), is_null)),
            );
        }
        Params::Object(span) => {
            let members: Vec<Member> = scan_members(body, span).unwrap_or_default();
            let member = |i: usize| members.get(i).and_then(|m| Some((m, m.value.get(body)?)));
            // The `args` member is the first of that name, as in `transform_named_arguments`.
            let args = members
                .iter()
                .find(|m| m.key == b"args" && m.vtype == VType::Arr)
                .map_or_else(Vec::new, |m| elements(body, m.value));
            for slot in plan_named_arguments(parsed, &method.arg_names())? {
                values.push(match slot {
                    Slot::Null => (Cow::Borrowed(NULL), true),
                    Slot::Member(i) => member(i)
                        .map_or((Cow::Borrowed(NULL), true), |(m, bytes)| {
                            (Cow::Borrowed(bytes), m.vtype == VType::Null)
                        }),
                    Slot::Positional(i) => args
                        .get(i)
                        .map_or((Cow::Borrowed(NULL), true), |&(bytes, is_null)| {
                            (Cow::Borrowed(bytes), is_null)
                        }),
                    Slot::Options(indexes) => {
                        let mut options = vec![b'{'];
                        for (m, bytes) in indexes.into_iter().filter_map(member) {
                            if options.len() > 1 {
                                options.push(b',');
                            }
                            Value::str(m.key.clone()).write_into(&mut options);
                            options.push(b':');
                            options.extend_from_slice(bytes);
                        }
                        options.push(b'}');
                        (Cow::Owned(options), false)
                    }
                });
            }
        }
    }
    if !ECHO_METHODS.contains(&method.name) {
        while values.last().is_some_and(|&(_, is_null)| is_null) {
            values.pop();
        }
    }
    let mut out = vec![b'['];
    for (i, (bytes, _)) in values.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(bytes);
    }
    out.push(b']');
    Ok(out)
}

/// The JSON-RPC server's state: Core's globals of `httprpc.cpp` and `rpc/server.cpp`, and the
/// edge's link to the node.
pub(crate) struct Rpc {
    /// `g_rpcauth`.
    credentials: Credentials,
    /// `g_rpc_whitelist` and its default.
    whitelist: Whitelist,
    /// `CLIENT_NAME`.
    client_name: String,
    /// `LogInstance().m_file_path`, for `getrpcinfo`.
    log_path: Vec<u8>,
    /// `fLogIPs`.
    log_ips: bool,
    /// `fRPCInWarmup` and `rpcWarmupStatus`.
    warmup: Warmup,
    /// `g_rpc_server_info`.
    active: ActiveCommands,
    /// The OpenRPC document of the served methods, once asked for.
    openrpc: OnceLock<Vec<u8>>,
    /// [`BATCH_REPLY_MAX`]; a field so that a test can reach it with a small batch.
    batch_reply_max: usize,
    link: Box<dyn NodeLink>,
    control: Control,
    /// Whether `stop_requested` went to the launcher: it is sent once.
    stop_sent: AtomicBool,
}

impl Rpc {
    /// Takes what the JSON-RPC server needs out of the configuration: Core's
    /// `InitRPCAuthentication` (`core:src/httprpc.cpp:248-337`) as far as the launcher left it to
    /// the edge. After this nothing of the credentials is anywhere but in [`Credentials`].
    pub(crate) fn new(config: &EdgeConfig, link: Box<dyn NodeLink>, control: Control) -> Self {
        Self {
            credentials: Credentials::new(&config.auth, config.cookie.as_ref()),
            whitelist: Whitelist::new(&config.whitelist, config.whitelist_default),
            client_name: config.client_name.clone(),
            log_path: config.log_path.as_os_str().as_encoded_bytes().to_vec(),
            log_ips: config.log_ips,
            warmup: Warmup::new(),
            active: ActiveCommands::default(),
            openrpc: OnceLock::new(),
            batch_reply_max: BATCH_REPLY_MAX,
            link,
            control,
            stop_sent: AtomicBool::new(false),
        }
    }

    /// Port of `SetRPCWarmupFinished` (`core:src/rpc/server.cpp:701-706`). The edge has nothing to
    /// load before M1, so its warmup ends when its listeners are reported (TR-070).
    pub(crate) fn warmup_finished(&self) {
        self.warmup.finish();
    }

    /// The log lines of Core's `InterruptHTTPRPC` and `InterruptRPC` (`core:src/httprpc.cpp:353-356`,
    /// `core:src/rpc/server.cpp:656-665`), which Core runs after `InterruptHTTPServer`
    /// (`core:src/init.cpp:294-296`). Requests in flight are finished, as Core finishes them.
    pub(crate) fn interrupt(&self, log: &Log) {
        log.debug(Category::Rpc, || "Interrupting HTTP RPC server");
        log.debug(Category::Rpc, || "Interrupting RPC");
    }

    /// The log lines of Core's `StopHTTPRPC` and `StopRPC` (`core:src/httprpc.cpp:358-365`,
    /// `core:src/rpc/server.cpp:667-677`), which Core runs before `StopHTTPServer`
    /// (`core:src/init.cpp:324-327`). The cookie file is the launcher's to delete.
    pub(crate) fn stop(&self, log: &Log) {
        log.debug(Category::Rpc, || "Stopping HTTP RPC server");
        log.debug(Category::Rpc, || "Stopping RPC");
        log.debug(Category::Rpc, || "RPC stopped.");
    }

    /// Port of `HTTPReq_JSONRPC` (`core:src/httprpc.cpp:196-246`): steps 1 to 3 of the module
    /// documentation, the reply, and after the reply the word to the launcher when `stop` was
    /// called.
    fn http_req_jsonrpc(&self, req: &mut HttpRequest) {
        // JSONRPC handles only POST
        if req.method() != RequestMethod::Post {
            req.write_reply(
                StatusCode::BAD_METHOD,
                b"JSONRPC server handles only POST requests",
            );
            return;
        }
        // Check authorization
        let Some(auth_header) = req.header(b"authorization") else {
            req.write_header("WWW-Authenticate", WWW_AUTH_HEADER_DATA);
            req.write_reply(StatusCode::UNAUTHORIZED, b"");
            return;
        };
        let peer = req.peer();
        let Some(user) = self.credentials.rpc_authorized(auth_header) else {
            req.log().warning(format!(
                "ThreadRPCServer incorrect password attempt from {peer}"
            ));
            // Deter brute-forcing
            // If this results in a DoS the user really
            // shouldn't have their RPC port exposed.
            thread::sleep(BAD_PASSWORD_DELAY);
            req.write_header("WWW-Authenticate", WWW_AUTH_HEADER_DATA);
            req.write_reply(StatusCode::UNAUTHORIZED, b"");
            return;
        };

        // Generate reply
        let wallet = wallet_name(req.uri());
        let body = req.take_body();
        let (answer, stop) = self.execute_http_rpc(
            &body,
            &Caller {
                log: req.log(),
                user: &user,
                peer: self.log_ips.then_some(peer.as_str()),
                wallet: wallet.as_deref(),
            },
        );
        drop(body);

        // Write reply
        match answer {
            // Error case or no-content notification reply.
            HttpAnswer::Empty(status) => req.write_reply(status, b""),
            HttpAnswer::Json(status, reply) => {
                req.write_header("Content-Type", "application/json");
                req.write_reply(status, &reply);
            }
        }
        if stop && !self.stop_sent.swap(true, Ordering::AcqRel) {
            // A launcher that is gone needs no word; the main thread sees the channel end.
            let _ = self.control.send(&Message::StopRequested);
        }
    }

    /// Port of `JSONErrorReply` (`core:src/httprpc.cpp:41-58`): the error in the request's version
    /// with the request's id, as they stand, and the status its code gives. Core guards this
    /// against version 2 with an `Assume`, which a release build does not act on, so an envelope
    /// error of a version 2 request is answered here too (TR-034).
    fn json_error_reply(error: impl Into<ErrorObject>, jreq: &JsonRequest) -> HttpAnswer {
        let error = error.into();
        let status = error_status(error.code);
        let mut reply = Vec::new();
        jreq.reply_obj(&Outcome::Error(error), &mut reply);
        reply.push(b'\n');
        HttpAnswer::Json(status, reply)
    }

    /// Core's two refusals of the whitelist (`core:src/httprpc.cpp:109-111`, `:117-119`,
    /// `:146-148`): a warning, and 403 with no body.
    fn forbidden(caller: &Caller<'_>, method: Option<&[u8]>) -> HttpAnswer {
        let mut line = [b"RPC User ".as_slice(), caller.user].concat();
        match method {
            None => line.extend_from_slice(b" not allowed to call any methods"),
            Some(method) => {
                line.extend_from_slice(b" not allowed to call method ");
                line.extend_from_slice(method);
            }
        }
        caller.log.warning(line);
        HttpAnswer::Empty(StatusCode::FORBIDDEN)
    }

    /// The body of the handler after authentication (`core:src/httprpc.cpp:228-236`) and
    /// `ExecuteHTTPRPC` (`:103-194`): steps 3 to 7 of the module documentation. The second value
    /// says that `stop` ran.
    pub(crate) fn execute_http_rpc(&self, body: &[u8], caller: &Caller<'_>) -> (HttpAnswer, bool) {
        let mut jreq = JsonRequest::new();
        let mut stop = false;
        let parse_error = |message: &str| RpcError::new(RpcErrorCode::ParseError, message);
        let Ok(top) = scan_top(body) else {
            return (
                Self::json_error_reply(parse_error("Parse error"), &jreq),
                stop,
            );
        };

        let user_has_whitelist = self.whitelist.has_user(caller.user);
        let answer = if !user_has_whitelist && self.whitelist.default_deny() {
            Self::forbidden(caller, None)
        } else {
            match top {
                // singleton request
                Top::Object(members) => self.singleton(
                    body,
                    &members,
                    &mut jreq,
                    caller,
                    user_has_whitelist,
                    &mut stop,
                ),
                // array of requests
                Top::Array(items) => self.batch(
                    body,
                    &items,
                    &mut jreq,
                    caller,
                    user_has_whitelist,
                    &mut stop,
                ),
                Top::Scalar(_) => {
                    Self::json_error_reply(parse_error("Top-level object parse error"), &jreq)
                }
            }
        };
        (answer, stop)
    }

    /// One request object (`core:src/httprpc.cpp:113-133`).
    fn singleton(
        &self,
        body: &[u8],
        members: &[Member],
        jreq: &mut JsonRequest,
        caller: &Caller<'_>,
        user_has_whitelist: bool,
        stop: &mut bool,
    ) -> HttpAnswer {
        if let Err(error) = jreq.parse(body, members, caller) {
            return Self::json_error_reply(error, jreq);
        }
        if user_has_whitelist && !self.whitelist.allows(caller.user, &jreq.method) {
            return Self::forbidden(caller, Some(&jreq.method));
        }

        // Legacy 1.0/1.1 behavior is for failed requests to throw
        // exceptions which return HTTP errors and RPC errors to the client.
        // 2.0 behavior is to catch exceptions and return HTTP success with
        // RPC errors, as long as there is not an actual HTTP server error.
        let catch_errors = jreq.version == Version::V2;
        let outcome = match self.execute(jreq, body, caller, stop) {
            Outcome::Error(error) if !catch_errors => {
                return Self::json_error_reply(error, jreq);
            }
            outcome => outcome,
        };
        if jreq.is_notification() {
            // Even though we do execute notifications, we do not respond to them
            return HttpAnswer::Empty(StatusCode::NO_CONTENT);
        }
        let mut reply = Vec::new();
        jreq.reply_obj(&outcome, &mut reply);
        reply.push(b'\n');
        HttpAnswer::Json(StatusCode::OK, reply)
    }

    /// An array of requests (`core:src/httprpc.cpp:134-185`).
    fn batch(
        &self,
        body: &[u8],
        items: &[(Span, VType)],
        jreq: &mut JsonRequest,
        caller: &Caller<'_>,
        user_has_whitelist: bool,
        stop: &mut bool,
    ) -> HttpAnswer {
        // Check authorization for each request's method
        if user_has_whitelist {
            for &(item, vtype) in items {
                if vtype != VType::Obj {
                    let error =
                        RpcError::new(RpcErrorCode::InvalidRequest, "Invalid Request object");
                    return Self::json_error_reply(error, jreq);
                }
                // Parse method
                let members = scan_members(body, item).unwrap_or_default();
                let method = members
                    .iter()
                    .find(|member| member.key == b"method")
                    .and_then(|member| member.value.get(body))
                    .and_then(|bytes| Value::read(bytes).ok())
                    .unwrap_or_default();
                let method = match method.get_str_bytes() {
                    Ok(method) => method,
                    // `get_str` throws a `std::exception`, which `ExecuteHTTPRPC` answers as a
                    // parse error with its text (`core:src/httprpc.cpp:191-192`).
                    Err(type_error) => {
                        let error = RpcError::new(RpcErrorCode::ParseError, type_error.to_string());
                        return Self::json_error_reply(error, jreq);
                    }
                };
                if !self.whitelist.allows(caller.user, method) {
                    return Self::forbidden(caller, Some(method));
                }
            }
        }

        // Execute each request
        let mut reply = vec![b'['];
        for &(item, vtype) in items {
            // Batches never throw HTTP errors, they are always just included
            // in "HTTP OK" responses. Notifications never get any response.
            let outcome = match jreq.parse_item(body, item, vtype, caller) {
                Ok(()) => self.execute(jreq, body, caller, stop),
                Err(error) => error.into(),
            };
            if !jreq.is_notification() {
                if reply.len() > 1 {
                    reply.push(b',');
                }
                jreq.reply_obj(&outcome, &mut reply);
            }
            if reply.len() > self.batch_reply_max {
                let error = RpcError::new(RpcErrorCode::InternalError, "Batch reply too large");
                return Self::json_error_reply(error, &JsonRequest::new());
            }
        }
        // Return no response for an all-notification batch, but only if the
        // batch request is non-empty. Technically according to the JSON-RPC
        // 2.0 spec, an empty batch request should also return no response,
        // However, if the batch request is empty, it means the request did
        // not contain any JSON-RPC version numbers, so returning an empty
        // response could break backwards compatibility with old RPC clients
        // relying on previous behavior. Return an empty array instead of an
        // empty response in this case to favor being backwards compatible
        // over complying with the JSON-RPC 2.0 spec in this case.
        if reply.len() == 1 && !items.is_empty() {
            return HttpAnswer::Empty(StatusCode::NO_CONTENT);
        }
        reply.extend_from_slice(b"]\n");
        HttpAnswer::Json(StatusCode::OK, reply)
    }

    /// Port of `CRPCTable::execute` and `ExecuteCommand` (`core:src/rpc/server.cpp:859-894`), with
    /// the routing table in the place of Core's `mapCommands`: warmup, lookup, then for a method
    /// the edge answers or forwards the entry in the list of running commands and Core's checks of
    /// the parameters. Every failure is the error Core would throw; `JSONRPCExec`'s part
    /// (`:723-739`), putting the outcome into a reply, is the caller's.
    fn execute(
        &self,
        jreq: &JsonRequest,
        body: &[u8],
        caller: &Caller<'_>,
        stop: &mut bool,
    ) -> Outcome {
        // Return immediately if in warmup
        if let Err(error) = self.warmup.check() {
            return error.into();
        }
        // Find method
        let Some(method) = rbw_rpc_model::method(&jreq.method) else {
            return method_not_found().into();
        };
        let which = match route(method) {
            Route::NotFound => return method_not_found().into(),
            Route::Wallet => return wallet_not_built(caller.wallet).into(),
            Route::Local(which) => Some(which),
            Route::Forward => None,
        };

        let _execution = self.active.enter(method.name);
        // Execute, convert arguments to array if necessary
        let params = params_value(body, jreq.params);
        let positional = match method.prepare(&params) {
            Ok(positional) => positional,
            Err(error) => return error.into(),
        };
        match which {
            Some(which) => {
                let context = LocalContext {
                    client_name: &self.client_name,
                    log_path: &self.log_path,
                    active: &self.active,
                    openrpc: &self.openrpc,
                };
                match local::run(which, &positional, &context, served) {
                    Ok((result, stopping)) => {
                        *stop |= stopping;
                        Outcome::Result(result)
                    }
                    Err(error) => error.into(),
                }
            }
            None => {
                let forwarded = match forward_params(method, body, jreq.params, &params) {
                    Ok(forwarded) => forwarded,
                    Err(error) => return error.into(),
                };
                drop(positional);
                drop(params);
                match self.link.call(method.name, &forwarded) {
                    Ok(outcome) => outcome,
                    Err(LinkFault::NotServing) => node_not_serving().into(),
                }
            }
        }
    }
}

/// Port of `StartHTTPRPC` (`core:src/httprpc.cpp:339-351`): the handler for `/`, exactly, and for
/// every target under `/wallet/`. Core registers the second only when built with a wallet; the
/// edge always does (TR-007), and a wallet method there answers as [`wallet_not_built`] says.
pub(crate) fn start_http_rpc(handlers: &mut Handlers, rpc: &Arc<Rpc>, log: &Log) {
    // `StartRPC` (`core:src/rpc/server.cpp:650-654`), which Core runs just before.
    log.debug(Category::Rpc, || "Starting RPC");
    log.debug(Category::Rpc, || "Starting HTTP RPC server");
    for (prefix, exact_match) in [("/", true), ("/wallet/", false)] {
        let rpc = Arc::clone(rpc);
        handlers.register(
            prefix,
            exact_match,
            move |req: &mut HttpRequest, _path: &[u8]| -> Result<(), HandlerError> {
                rpc.http_req_jsonrpc(req);
                Ok(())
            },
        );
    }
}

#[cfg(test)]
mod tests;
