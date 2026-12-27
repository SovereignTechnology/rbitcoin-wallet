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
//! method's name and a positional array in which every parameter is the client's own bytes, and the
//! node's `result` or `error` bytes go into the client's reply unchanged, under the client's own id
//! and version (TR-082, TR-084). Only the `code` of a node's error is read, for the status of a
//! version 1 reply. What the link cannot deliver is answered as section 6.3 says ([`LinkFault`]).
//!
//! A call for `rbw-util` goes to it as the client wrote it: its parameters can be private keys, and nothing
//! here reads them (TR-080, `spec/06-security.md` SE-013). That process applies the rules for arguments. A wallet's calls
//! are the module [`wallets`]'s.
//!
//! # What a request can cost
//!
//! The body is at most 32 MiB (`rbw_http::MAX_BODY_SIZE`) and nests at most 512 deep
//! (`rbw_json::MAX_JSON_DEPTH`). The scan of its top level keeps a span per member or element. Of
//! one request the `id`, and for a method the edge answers or forwards the `params`, are read into
//! a tree as Core reads the whole body; for `rbw-util` the `params` are copied. One item is in progress at a time, and what it held is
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
use rbw_worker::{Call, CallError, Client, Reply, UTIL_METHODS};

use crate::auth::{Credentials, GUI_USER, Whitelist};
use crate::dispatch::{HandlerError, Handlers, HttpRequest};
use crate::envelope::{Caller, ErrorObject, JsonRequest, Outcome, Params, Version, error_status};
use crate::local::{self, ActiveCommands, Local, LocalContext, Warmup};
use crate::log::{Category, Log};
use crate::wallets::{self, WalletCall, Wallets};
use crate::{Control, ResultCheck};

/// WWW-Authenticate to present with 401 Unauthorized response (`core:src/httprpc.cpp:33`).
const WWW_AUTH_HEADER_DATA: &str = "Basic realm=\"jsonrpc\"";

/// How long a worker sleeps before it answers a failed login (`core:src/httprpc.cpp:221`).
const BAD_PASSWORD_DELAY: Duration = Duration::from_millis(250);

/// Core's text for a full work queue (`core:src/httpserver.cpp:169`), which is also the answer
/// to a call the node did not admit in time (TR-102).
const WORK_QUEUE_EXCEEDED: &str = "Work queue depth exceeded";

/// Core's `WALLET_ENDPOINT_BASE` (`core:src/wallet/rpc/util.cpp:19`).
const WALLET_ENDPOINT_BASE: &[u8] = b"/wallet/";

/// The most bytes the replies of one batch may come to. Core has no such bound: it builds any
/// batch's reply in memory. Here a batch whose entries pass this size ends there, and the whole
/// request is answered `-32603 Batch reply too large` with HTTP 500, as a request that failed while
/// some of its calls may have run. The number is the bound on one reply of the node, so that a
/// batch may carry whatever a single call may.
pub(crate) const BATCH_REPLY_MAX: usize = 256 * 1024 * 1024;

/// The methods whose result is their parameters (`core:src/rpc/node.cpp:286-320`): a trailing null
/// is part of their answer, so none is dropped when they are forwarded
/// (`core:test/functional/rpc_named_arguments.py:31` expects ten nulls back).
const ECHO_METHODS: [&str; 2] = ["echo", "echojson"];

/// The forwarded methods that change nothing at the node: after a reply that was lost they are
/// sent again, once (`spec/01-transport.md` TR-103). The matrix has no column for this yet, so the
/// list is here and closed: a method is on it only when running it twice is the same as running it
/// once. The wait calls and `getblocktemplate` are left out because a second run waits again.
const READ_ONLY: [&str; 39] = [
    "decoderawtransaction",
    "decodescript",
    "echo",
    "echojson",
    "estimaterawfee",
    "estimatesmartfee",
    "getbestblockhash",
    "getblock",
    "getblockchaininfo",
    "getblockcount",
    "getblockfilter",
    "getblockhash",
    "getblockheader",
    "getblockstats",
    "getchaintips",
    "getconnectioncount",
    "getdeploymentinfo",
    "getdifficulty",
    "getindexinfo",
    "getmempoolancestors",
    "getmempoolcluster",
    "getmempooldescendants",
    "getmempoolentry",
    "getmempoolfeeratediagram",
    "getmempoolinfo",
    "getmininginfo",
    "getnettotals",
    "getnetworkhashps",
    "getnetworkinfo",
    "getnodeaddresses",
    "getorphantxs",
    "getpeerinfo",
    "getprioritisedtransactions",
    "getrawmempool",
    "getrawtransaction",
    "gettxout",
    "gettxspendingprevout",
    "testmempoolaccept",
    "uptime",
];

/// Whether a forwarded call is one the node parks without a work-queue slot until something
/// happens (`rbitcoin:docs/rpc.md:64`), so that it stops counting against the link's budget once
/// it is sent (TR-101): the three wait calls, and `getblocktemplate` with a `longpollid`.
fn is_long_poll(method: &Method, positional: &Value) -> bool {
    match method.name {
        "waitforblock" | "waitforblockheight" | "waitfornewblock" => true,
        "getblocktemplate" => !positional.at(0).find_value("longpollid").is_null(),
        _ => false,
    }
}

/// Whether a call that would be forwarded carries a descriptor, which `rbw-util` turns into its script first (TR-081):
/// `generateblock` takes an address or a descriptor as its `output`
/// (`core:src/rpc/mining.cpp:336-342`), and every descriptor has a `(`, which no address has.
fn carries_descriptor(method: &Method, positional: &Value) -> bool {
    method.name == "generateblock" && positional.at(0).val_bytes().contains(&b'(')
}

/// One forwarded call, as the link gets it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NodeCall<'a> {
    /// The method's name, from the method table.
    pub(crate) method: &'static str,
    /// The JSON text of the positional parameters, an array (TR-083).
    pub(crate) params: &'a [u8],
    /// See [`is_long_poll`].
    pub(crate) long_poll: bool,
    /// See [`READ_ONLY`].
    pub(crate) read_only: bool,
}

/// Why the node gave no answer to a forwarded call (`spec/01-transport.md` section 6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkFault {
    /// The node is not serving (TR-071, TR-104).
    NotServing,
    /// The node refused the call for a full work queue until the deadline (TR-102). It did not run.
    Overloaded,
    /// The request was written and no reply came: the call may have run (TR-103).
    Lost,
    /// The node refused the edge's credentials twice (TR-105).
    Credentials,
    /// The node's answer is not the JSON-RPC reply to the call; the HTTP status when it had one
    /// (TR-106).
    Unexpected(Option<u16>),
    /// The node's reply is larger than the link reads.
    TooLarge,
    /// The edge is stopping and the call was a long poll (TR-016).
    ShuttingDown,
}

impl LinkFault {
    /// The error a client gets for the fault. `Overloaded` is the text of the partial-batch case
    /// (TR-102); a request that had run nothing is answered Core's 503 instead.
    fn error(self) -> RpcError {
        let misc = |message: String| RpcError::new(RpcErrorCode::MiscError, message);
        match self {
            // The health listener's `/progress` text is appended here once the edge reads it
            // (step S24).
            Self::NotServing => RpcError::new(RpcErrorCode::InWarmup, "Waiting for the node"),
            Self::Overloaded => RpcError::new(RpcErrorCode::InternalError, WORK_QUEUE_EXCEEDED),
            Self::Lost => misc("Node RPC connection lost; the call may have run".to_owned()),
            Self::Credentials => misc("Node RPC rejected the edge's credentials".to_owned()),
            Self::Unexpected(Some(status)) => {
                misc(format!("Unexpected reply from node RPC (HTTP {status})"))
            }
            Self::Unexpected(None) => misc("Unexpected reply from node RPC (not HTTP)".to_owned()),
            Self::TooLarge => misc("Node RPC reply too large".to_owned()),
            // `RpcInterruptionPoint` (`core:src/rpc/server.cpp:684-687`), as Core's long poll
            // answers it (`core:src/rpc/mining.cpp:874`).
            Self::ShuttingDown => RpcError::new(RpcErrorCode::ClientNotConnected, "Shutting down"),
        }
    }
}

/// The link to the node, as the JSON-RPC layer uses it (`spec/01-transport.md` TR-082).
pub(crate) trait NodeLink: Send + Sync {
    /// Sends one call to the node and waits for its answer: the node's `result` bytes or its
    /// error object, unchanged (TR-084). May block its worker.
    fn call(&self, call: &NodeCall<'_>) -> Result<Outcome, LinkFault>;

    /// The edge is stopping: long polls in flight are ended (TR-016).
    fn interrupt(&self) {}
}

/// Who answers a method (`spec/01-transport.md` TR-080).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    /// The edge, from its own state.
    Local(Local),
    /// The node: owner `proxy` or `proxy-observed`. Nothing observes yet (no wallet exists).
    Forward,
    /// `rbw-util`, with the parameters unread.
    Util,
    /// The node, with the parameters that `rbw-util` makes of the client's, which are unread here.
    Convert,
    /// A wallet's process, or the table of wallets.
    Wallet,
    /// Nobody: the node lacks it, or what will answer it is not built (the other `gapfill` methods,
    /// `rbw-util`'s or `rbw-chain`'s).
    NotFound,
}

/// The routing table: the owner column of `spec/02-rpc-overlay.toml`, and by name the methods the
/// edge answers from its own state and those of `rbw-util` ([`UTIL_METHODS`]). The first are the
/// overlay's `local` methods but `validateaddress`, which needs address decoding the edge does not do,
/// and the four `gapfill` methods that need nothing but the edge.
pub(crate) fn route(method: &Method) -> Route {
    match method.name {
        "help" => Route::Local(Local::Help),
        "stop" => Route::Local(Local::Stop),
        "getrpcinfo" => Route::Local(Local::GetRpcInfo),
        "getopenrpcinfo" => Route::Local(Local::GetOpenRpcInfo),
        "rpc.discover" => Route::Local(Local::RpcDiscover),
        "getzmqnotifications" => Route::Local(Local::GetZmqNotifications),
        "syncwithvalidationinterfacequeue" => Route::Local(Local::SyncWithValidationInterfaceQueue),
        "logging" => Route::Local(Local::Logging),
        // Its parameter is a descriptor, and a descriptor is never forwarded (TR-081): the node
        // can log every call with its parameters. It gets the script (`spec/04-chain-sync.md` CS-084).
        "generatetodescriptor" => Route::Convert,
        name if UTIL_METHODS.contains(&name) => Route::Util,
        _ => match method.owner {
            Owner::Proxy | Owner::ProxyObserved => Route::Forward,
            Owner::Wallet if wallets::built(method) => Route::Wallet,
            // A `rewrite` method must not be forwarded without its rewrite, and none exists.
            Owner::Wallet | Owner::Gapfill | Owner::Local | Owner::Rewrite | Owner::NodeAbsent => {
                Route::NotFound
            }
        },
    }
}

/// Whether this listener answers a method with anything but `Method not found`: the set `help`
/// lists and knows (TR-073) and the OpenRPC document holds (TR-075). `util`: whether `rbw-util` runs; `wallets`: whether
/// there are wallet processes.
pub(crate) fn served(method: &Method, util: bool, wallets: bool) -> bool {
    match route(method) {
        Route::Local(_) | Route::Forward => true,
        Route::Util | Route::Convert => util,
        Route::Wallet => wallets,
        Route::NotFound => false,
    }
}

/// `JSONRPCError(RPC_METHOD_NOT_FOUND, "Method not found")` (`core:src/rpc/server.cpp:876`).
fn method_not_found() -> RpcError {
    RpcError::new(RpcErrorCode::MethodNotFound, "Method not found")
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
    /// The node admitted nothing of the request until the deadline: Core's own answer to
    /// overload, 503 `Work queue depth exceeded` (`core:src/httpserver.cpp:164-170`; TR-102).
    Overloaded,
}

/// What the items of one HTTP request did so far.
#[derive(Debug, Default)]
struct Run {
    /// `stop` ran: the launcher is told after the reply.
    stop: bool,
    /// A method ran, here or at the node.
    ran: bool,
    /// The node did not admit a call in time (TR-102): nothing more of this request runs.
    overloaded: bool,
}

/// The JSON text of a call's parameters, as the client wrote it; an empty array for none.
fn params_bytes(body: &[u8], params: Params) -> Vec<u8> {
    match params {
        Params::Empty => b"[]".to_vec(),
        Params::Array(span) | Params::Object(span) => span.get(body).unwrap_or(b"[]").to_vec(),
    }
}

/// A call to `rbw-util` and its outcome. The result is put into the client's reply as it is: that process
/// writes it with the writer the edge would use.
fn call_util(util: &Client, method: &Method, params: Vec<u8>, caller: &Caller<'_>) -> Outcome {
    let call = Call {
        method: method.name.into(),
        user: caller.user.to_vec(),
        peer: caller.peer.map(Into::into),
        wallet: caller.wallet.map(Into::into),
        file: None,
        params,
    };
    match util.call(&call) {
        Ok(Reply::Result(json)) => Outcome::Result(json),
        Ok(Reply::Error { code, message }) => Outcome::Error(ErrorObject::new(code, message)),
        // The edge's own texts. A body is never too long for a call; a process that is gone is the end of
        // the launcher too (`spec/07-launcher.md` LA-008).
        Err(CallError::TooLong) => {
            RpcError::new(RpcErrorCode::MiscError, "The parameters are too long").into()
        }
        Err(CallError::Gone) => {
            RpcError::new(RpcErrorCode::MiscError, "rbw-util has stopped").into()
        }
    }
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
    /// The link to `rbw-util`; `None` when the launcher runs none.
    util: Option<Client>,
    /// The wallets; `None` with `-disablewallet`, when the table of methods has none of theirs
    /// (`core:src/rpc/server.cpp:869-876`).
    wallets: Option<Arc<Wallets>>,
    control: Control,
    /// Whether `stop_requested` went to the launcher: it is sent once.
    stop_sent: AtomicBool,
    /// [`crate::Hooks::result_check`]; `None` in the product.
    result_check: Option<ResultCheck>,
}

impl Rpc {
    /// Takes what the JSON-RPC server needs out of the configuration: Core's
    /// `InitRPCAuthentication` (`core:src/httprpc.cpp:248-337`) as far as the launcher left it to
    /// the edge. After this nothing of the credentials is anywhere but in [`Credentials`].
    pub(crate) fn new(
        config: &EdgeConfig,
        link: Box<dyn NodeLink>,
        util: Option<Client>,
        wallets: Option<Arc<Wallets>>,
        control: Control,
        result_check: Option<ResultCheck>,
    ) -> Self {
        Self {
            credentials: Credentials::new(&config.auth, config.cookie.as_ref())
                .with_gui(config.gui.as_ref()),
            whitelist: Whitelist::new(&config.whitelist, config.whitelist_default),
            client_name: config.client_name.clone(),
            log_path: config.log_path.as_os_str().as_encoded_bytes().to_vec(),
            log_ips: config.log_ips,
            warmup: Warmup::new(),
            active: ActiveCommands::default(),
            openrpc: OnceLock::new(),
            batch_reply_max: BATCH_REPLY_MAX,
            link,
            util,
            wallets,
            control,
            stop_sent: AtomicBool::new(false),
            result_check,
        }
    }

    /// Port of `SetRPCWarmupFinished` (`core:src/rpc/server.cpp:701-706`), TR-070.
    pub(crate) fn warmup_finished(&self) {
        self.warmup.finish();
    }

    /// The log lines of Core's `InterruptHTTPRPC` and `InterruptRPC` (`core:src/httprpc.cpp:353-356`,
    /// `core:src/rpc/server.cpp:656-665`), which Core runs after `InterruptHTTPServer`
    /// (`core:src/init.cpp:294-296`). Requests in flight are finished, as Core finishes them; a long
    /// poll at the node is ended and answered (TR-016), and so is a call of `rbw-util` or of a wallet that takes long.
    pub(crate) fn interrupt(&self, log: &Log) {
        log.debug(Category::Rpc, || "Interrupting HTTP RPC server");
        log.debug(Category::Rpc, || "Interrupting RPC");
        // Interrupt e.g. running longpolls
        self.interrupt_link();
        if let Some(util) = &self.util {
            util.interrupt();
        }
        if let Some(wallets) = &self.wallets {
            wallets.interrupt();
        }
    }

    /// Ends what the link has running: its long polls and its probe.
    pub(crate) fn interrupt_link(&self) {
        self.link.interrupt();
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
        let mut gui = false;
        let user = self.credentials.rpc_authorized(auth_header).or_else(|| {
            gui = self.credentials.is_gui(auth_header);
            gui.then(|| GUI_USER.to_vec())
        });
        let Some(user) = user else {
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
                gui,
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
            HttpAnswer::Overloaded => req.write_no_store_error_reply(
                StatusCode::SERVICE_UNAVAILABLE,
                WORK_QUEUE_EXCEEDED.as_bytes(),
            ),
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
        let mut run = Run::default();
        let parse_error = |message: &str| RpcError::new(RpcErrorCode::ParseError, message);
        let Ok(top) = scan_top(body) else {
            return (
                Self::json_error_reply(parse_error("Parse error"), &jreq),
                false,
            );
        };

        // The whitelists are for those who come over HTTP; Core's own interface calls inside the node (TR-029).
        let user_has_whitelist = !caller.gui && self.whitelist.has_user(caller.user);
        let answer = if !caller.gui && !user_has_whitelist && self.whitelist.default_deny() {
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
                    &mut run,
                ),
                // array of requests
                Top::Array(items) => self.batch(
                    body,
                    &items,
                    &mut jreq,
                    caller,
                    user_has_whitelist,
                    &mut run,
                ),
                Top::Scalar(_) => {
                    Self::json_error_reply(parse_error("Top-level object parse error"), &jreq)
                }
            }
        };
        (answer, run.stop)
    }

    /// One request object (`core:src/httprpc.cpp:113-133`).
    fn singleton(
        &self,
        body: &[u8],
        members: &[Member],
        jreq: &mut JsonRequest,
        caller: &Caller<'_>,
        user_has_whitelist: bool,
        run: &mut Run,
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
        let outcome = match self.execute(jreq, body, caller, run) {
            // The node admitted nothing: Core's own answer to overload (TR-102).
            _ if run.overloaded => return HttpAnswer::Overloaded,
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
        run: &mut Run,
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
                // TR-102: once the node did not admit an item in time, that item and every
                // later one answer the overload and do not run.
                Ok(()) if run.overloaded => LinkFault::Overloaded.error().into(),
                Ok(()) => {
                    let ran_before = run.ran;
                    let outcome = self.execute(jreq, body, caller, run);
                    if run.overloaded && !ran_before {
                        // Nothing of the batch has run: it is refused whole, as a singleton is.
                        return HttpAnswer::Overloaded;
                    }
                    outcome
                }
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
    /// (`:723-739`), putting the outcome into a reply, is the caller's. `run` is told what ran.
    fn execute(
        &self,
        jreq: &JsonRequest,
        body: &[u8],
        caller: &Caller<'_>,
        run: &mut Run,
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
            Route::Wallet => {
                let Some(wallets) = &self.wallets else {
                    return method_not_found().into();
                };
                let _execution = self.active.enter(method.name);
                run.ran = true;
                let outcome = wallets.call(WalletCall {
                    method,
                    params: params_bytes(body, jreq.params),
                    caller,
                });
                return self.checked(method, outcome);
            }
            Route::Util => {
                let Some(util) = &self.util else {
                    return method_not_found().into();
                };
                let _execution = self.active.enter(method.name);
                run.ran = true;
                let outcome = call_util(util, method, params_bytes(body, jreq.params), caller);
                return self.checked(method, outcome);
            }
            Route::Convert => {
                let Some(util) = &self.util else {
                    return method_not_found().into();
                };
                let _execution = self.active.enter(method.name);
                let params = params_bytes(body, jreq.params);
                let outcome = self.forward_converted(util, method, params, caller, run);
                self.observed(method, &Value::array(), &outcome);
                return outcome;
            }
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
                    log: caller.log,
                    wallets: self.wallets.is_some(),
                };
                run.ran = true;
                let (util, wallets) = (self.util.is_some(), self.wallets.is_some());
                match local::run(which, &positional, &context, |m| served(m, util, wallets)) {
                    Ok((result, stopping)) => {
                        run.stop |= stopping;
                        if which == Local::SyncWithValidationInterfaceQueue
                            && let Some(wallets) = &self.wallets
                            && let Err(error) = wallets.observe(method.name, &positional, &result)
                        {
                            return Outcome::Error(error);
                        }
                        self.checked(method, Outcome::Result(result))
                    }
                    Err(error) => error.into(),
                }
            }
            None => {
                let forwarded = match forward_params(method, body, jreq.params, &params) {
                    Ok(forwarded) => forwarded,
                    Err(error) => return error.into(),
                };
                if carries_descriptor(method, &positional) {
                    let Some(util) = &self.util else {
                        // The edge's own text.
                        return RpcError::new(
                            RpcErrorCode::MiscError,
                            "generateblock: a descriptor as output needs rbw-util",
                        )
                        .into();
                    };
                    let params = params_bytes(body, jreq.params);
                    let outcome = self.forward_converted(util, method, params, caller, run);
                    self.observed(method, &positional, &outcome);
                    return outcome;
                }
                let call = NodeCall {
                    method: method.name,
                    params: &forwarded,
                    long_poll: is_long_poll(method, &positional),
                    read_only: READ_ONLY.contains(&method.name),
                };
                if method.owner == Owner::ProxyObserved {
                    let outcome = self.forward(&call, run);
                    self.observed(method, &positional, &outcome);
                    return outcome;
                }
                drop(positional);
                drop(params);
                self.forward(&call, run)
            }
        }
    }

    /// The answer of the front's own, or in its place the error of a result that is not what its method's description
    /// says ([`crate::Hooks::result_check`]). Core throws a `std::runtime_error` there, which its RPC server answers with
    /// the code of any other exception (`core:src/rpc/server.cpp:891-893`). The node's results are the node's.
    fn checked(&self, method: &Method, outcome: Outcome) -> Outcome {
        if let (Some(check), Outcome::Result(result)) = (&self.result_check, &outcome)
            && let Some(error) = check(method.name, result)
        {
            return RpcError::new(RpcErrorCode::MiscError, error).into();
        }
        outcome
    }

    /// Holds the answer of the node's until every wallet has seen what the call did (`spec/04-chain-sync.md` CS-061, CS-090). The
    /// answer stays what it is when a wallet cannot: its next call says so.
    fn observed(&self, method: &Method, positional: &Value, outcome: &Outcome) {
        if let (Some(wallets), Outcome::Result(result)) = (&self.wallets, outcome)
            && method.owner == Owner::ProxyObserved
        {
            let _ = wallets.observe(method.name, positional, result);
        }
    }

    /// Sends a call to the node.
    fn forward(&self, call: &NodeCall<'_>, run: &mut Run) -> Outcome {
        match self.link.call(call) {
            Ok(outcome) => {
                run.ran = true;
                outcome
            }
            Err(fault) => {
                // A call the node never took did not run; any other may have.
                match fault {
                    LinkFault::Overloaded => run.overloaded = true,
                    LinkFault::NotServing => {}
                    _ => run.ran = true,
                }
                fault.error().into()
            }
        }
    }

    /// Sends a call to the node with the parameters that `rbw-util` makes of the client's: one of
    /// [`rbw_worker::CONVERTED_METHODS`] (TR-081).
    fn forward_converted(
        &self,
        util: &Client,
        method: &Method,
        params: Vec<u8>,
        caller: &Caller<'_>,
        run: &mut Run,
    ) -> Outcome {
        let converted = match call_util(util, method, params, caller) {
            Outcome::Result(converted) => converted,
            refused @ Outcome::Error(_) => {
                run.ran = true;
                return refused;
            }
        };
        // They become a part of the request as they are, so they have to be what they are said to be.
        if !matches!(scan_top(&converted), Ok(Top::Array(_))) {
            run.ran = true;
            return RpcError::new(
                RpcErrorCode::InternalError,
                "Unexpected answer from rbw-util",
            )
            .into();
        }
        let call = NodeCall {
            method: method.name,
            params: &converted,
            long_poll: false,
            read_only: false,
        };
        self.forward(&call, run)
    }
}

/// Port of `StartHTTPRPC` (`core:src/httprpc.cpp:339-351`): the handler for `/`, exactly, and for
/// every target under `/wallet/`. Core registers the second only when built with a wallet; the
/// edge always does (TR-007).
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
