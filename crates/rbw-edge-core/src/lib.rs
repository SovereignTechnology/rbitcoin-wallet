//! The edge's logic: listeners, connections and the work queue, as Bitcoin Core's HTTP server has them, and
//! behind them Core's JSON-RPC server. Built from step S11 of `docs/m0-plan.md` on. The product binary and the
//! conformance binary are thin `main`s over this library.
//!
//! Step S11 is the socket half of Core v32.1's own HTTP server (`core:src/httpserver.cpp`: `HTTPServer`,
//! `HTTPRemoteClient`, the dispatch to workers and the thread pool), ported function by function around the
//! protocol half in `rbw-http`. Doc comments cite Core as `core:src/httpserver.cpp:1059`.
//!
//! Step S12 is the handler behind it, a port of `core:src/httprpc.cpp` and of the request and reply halves
//! of `core:src/rpc/request.cpp` and `core:src/rpc/server.cpp`: Basic authentication against the entries the
//! launcher sends (`auth`), the JSON-RPC envelope (`envelope`), singletons, batches, the whitelist and the
//! routing table (`rpc`), and the methods the edge answers itself (`local`). `rpc`'s module documentation
//! walks a request from the handler to its reply.
//!
//! Step S13 is the link to the node (`link`), which is not Core's: a blocking JSON-RPC client on the node's
//! unix socket, or on TCP with the node's token, with a small pool of connections, a budget of calls in
//! flight, and the answers of `spec/01-transport.md` section 6.3 for everything a node can do wrong. A
//! probe on the same link says when the node serves; until then, and whenever the node is gone, a call
//! for it is answered `-28`.
//!
//! # Start and stop
//!
//! [`run`] is the whole process. Its standard input is the control channel (`spec/06-security.md` section
//! 3.1): the launcher's `hello` is checked and answered, `edge_config` is read, then a `listener` for each
//! address in it, with the socket the launcher bound there (`spec/01-transport.md` TR-001: the launcher
//! binds, logs Core's lines about it and keeps its own copy; the edge never binds or listens, and its
//! seccomp filter denies both), then the link to `rbw-util`. The server is set up on those sockets
//! (`InitHTTPServer`), the workers and the socket thread are started (`StartHTTPServer`), and
//! `listeners_bound` reports the addresses. If a thread cannot be started the answer is `init_error` with
//! Core's text and the exit status is 1. Then the main thread waits on the channel: `shutdown`, or the end
//! of the channel (the launcher is gone), runs `InterruptHTTPServer` and `StopHTTPServer` and ends the
//! process with status 0. Nothing is read from argv, the environment or any file.
//!
//! After its `hello` the edge writes to the channel: `listeners_bound` or `init_error` at start;
//! `node_serving` each time the node starts to answer on the link for the launcher's chain
//! (`spec/07-launcher.md` LA-067), or `init_error` in the place of the first when the node does not take the
//! time that the start gives it (LA-057); and `stop_requested`, once, after the reply to the first `stop`
//! call is written (LA-009). The credentials of `edge_config` are taken into `auth::Credentials` before the
//! server starts; the configuration is dropped right after and nothing else keeps them. The one file the
//! edge ever reads is the node's token file, when the link is TCP ([`rbw_sandbox::token_rule`]); Landlock
//! denies everything else on the filesystem
//! (`spec/06-security.md` §7).
//!
//! # Threads and locks
//!
//! Core's shape, with no runtime under it:
//!
//! * **The socket thread** (`ThreadSocketHandler`) owns the listeners and the list of clients. Each turn it
//!   waits with `poll` for at most 50 ms (Core's `SELECT_TIMEOUT`), then for every client writes queued
//!   reply bytes, reads at most 64 KiB, and tries once to take a request out of what was read; then it
//!   accepts, then it drops the clients that are finished, failed or idle.
//! * **`-rpcthreads` workers** run the handlers. A reply is put in the client's send buffer by the thread
//!   that made it and, if nothing was waiting there, written at once by that same thread (Core's
//!   "optimistic send"). Core has no way to wake its socket thread: what a reply leaves to it (the rest
//!   of a large reply, the next pipelined request, closing the connection) it finds at its next turn, at
//!   most 50 ms later. This port keeps that.
//! * **The main thread** reads the control channel and runs the stop sequence.
//! * **The probe** (`nodeprobe`) asks the node for its chain once a second while the node does not
//!   serve, and sleeps while it does. The first time that the node serves it makes the calls that belong to
//!   the node's start (LA-057).
//!
//! Locks: per client `conn` (the receive side) and `send` (the send buffer and its flag); the pool's queue
//! lock; and the server's `rejecting` (Core's dispatcher mutex), which the socket thread holds while it
//! dispatches one request. The order is `rejecting` first, then any one of the other three: no two of
//! those three are ever held together, and none is held while `rejecting` is taken.
//!
//! # Handlers
//!
//! [`Handlers::register`] is Core's `RegisterHTTPHandler`; a [`Handler`] gets an [`HttpRequest`] on a worker
//! thread and answers with [`HttpRequest::write_reply`]. The server itself answers 405 for an unknown
//! method, 404 for an unregistered path, 503 for a full work queue or during shutdown, 400 and 413 for a
//! request that cannot be read, and 500 for a handler that failed. The product registers the JSON-RPC
//! handler for `/`, exactly, and for everything under `/wallet/`, as Core does
//! (`core:src/httprpc.cpp:345-349`); every other well-formed request is answered 404.
//!
//! # The log lines on standard error
//!
//! The edge has no log file. It writes one line per message to its standard error, which the launcher
//! copies into `debug.log` (`spec/07-launcher.md` LA-007). This is the whole contract, and nothing else is
//! ever written there (a panic's report included, see below):
//!
//! ```text
//! <category> SP <level> SP <message> LF
//! ```
//!
//! * `category`: Core's name for the logging category, `http` or `rpc` ([`Category::name`]), or `all` for
//!   a line Core writes whatever `-debug` says.
//! * `level`: Core's level name, `debug`, `info`, `warning` or `error`
//!   (`core:src/logging.cpp:243-258`). A category's `debug` lines are written only when the launcher named
//!   the category in `EdgeConfig::log`.
//! * `message`: the rest of the line, Core's text for the event, already passed through Core's
//!   `LogEscapeMessage` (`core:src/logging.cpp:338-349`: a byte below 32 or equal to 127 is `\xNN`) with
//!   the line feed escaped as well. It is bytes, not UTF-8: a request-target is logged as received. The
//!   launcher adds its timestamp and Core's prefix (`[http] `, `[warning] `, ...,
//!   `core:src/logging.cpp:352-376`) and writes the message unchanged.
//!
//! A line whose message starts with `rbw-edge: ` reports a fault of the edge itself, for which Core has no
//! text. Peer addresses and request-targets appear as in Core's lines; request bodies, header values,
//! passwords and parameters never do. Core's `rpc` lines name what Core names: the method, the `id` and
//! the user name of an authorized request (`core:src/rpc/request.cpp:241-247`), and the user and method of
//! a whitelist refusal (`core:src/httprpc.cpp:109`, `:117`). A failed login is logged with the peer only
//! (`:216`).
//!
//! # Limits
//!
//! Before authentication a connection can hold: a receive buffer of about 72 KiB (one read of 64 KiB on
//! top of an unfinished line), a request body of up to 32 MiB, and a send buffer that stops taking new
//! replies once more than 32 MiB wait in it. One case goes beyond the 72 KiB, as in Core: a peer that
//! reset its connection while its request was with a worker is read from until the kernel has nothing
//! left for it, which is at most the socket's receive buffer. At most `-rpcmaxconnections` connections
//! exist; further ones wait in the kernel. At most one request per connection is with the workers, and
//! at most `-rpcworkqueue` wait for one.
//!
//! After authentication a worker holds its request's body and what `rpc`'s module documentation lists for
//! one call at a time; a failed login holds its worker for 250 ms, as in Core.
//!
//! # Panics
//!
//! No input makes this crate panic. A handler's panic is caught on its worker and answered 500; the hook
//! [`run`] installs reports any panic as one log line, without the panic's message unless it is a
//! constant of the program.

mod allow;
mod auth;
mod client;
mod dispatch;
mod envelope;
mod link;
mod listen;
mod local;
mod log;
mod pool;
mod rpc;
mod sendbuf;
mod server;
mod wallets;

use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rbw_ipc::child::{control_channel, install_panic_hook};
use rbw_ipc::{
    Hello, LinkReader, MAX_FRAME_LEN, Message, RecvError, Role, SendError, write_to_launcher,
};
use rbw_worker::Client;

pub use dispatch::{Handler, HandlerError, Handlers, HttpRequest};
pub use link::LinkLimits;
pub use log::{Category, Log};
pub use rbw_http::{RequestMethod, StatusCode};

use crate::link::{Link, StartCalls};
use crate::listen::take_listener;
use crate::log::{PROGRAM, own_error};
use crate::pool::lock;
use crate::rpc::{Rpc, start_http_rpc};
use crate::server::Server;
use crate::wallets::Wallets;

/// The build identity the edge puts in its `hello` and expects in the launcher's
/// (`spec/06-security.md` SE-018): the one constant of `rbw-ipc`, which the launcher takes too
/// (`spec/07-launcher.md` LA-217).
pub const BUILD_IDENTITY: &str = rbw_ipc::BUILD_IDENTITY;

/// What Core tells the user when its HTTP server cannot be started (`core:src/init.cpp:1635-1636`): the
/// text of the edge's `init_error`, when it cannot start a thread. The reason is in the log.
const INIT_ERROR: &str = "Unable to start HTTP server. See debug log for details.";

/// What differs between the product and the conformance or test builds of the edge
/// (`docs/m0-plan.md` D14). The product's implementation is [`ProductHooks`], which changes nothing.
pub trait Hooks: Send + Sync + 'static {
    /// The time for the `Date` header of a reply, in unix seconds: Core's `NodeClock`, which its tests
    /// mock (`core:src/httpserver.cpp:572`, `core:src/test/httpserver_tests.cpp:784`).
    fn unix_time(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|since| i64::try_from(since.as_secs()).ok())
            .unwrap_or(0)
    }

    /// Registers handlers before the server starts: Core's `RegisterHTTPHandler` calls between
    /// `InitHTTPServer` and `StartHTTPServer` (`core:src/init.cpp:781-789`). The product registers
    /// its own in the library; this is where a test build adds more.
    fn register_handlers(&self, _handlers: &mut Handlers) {}

    /// How long the stop waits for clients that still have a reply coming: Core's 30 s
    /// (`core:src/httpserver.cpp:1432`).
    fn graceful_shutdown(&self) -> Duration {
        Duration::from_secs(30)
    }

    /// The numbers of the node link (`spec/01-transport.md` TR-101 to TR-103). A test build makes
    /// them small enough to reach.
    fn link_limits(&self) -> LinkLimits {
        LinkLimits::default()
    }

    /// Core's `-rpcdoccheck` (`core:src/rpc/util.cpp:671-690`): what every result of the front's own is held against
    /// before it is answered (`spec/09-conformance.md` CF-050). The product holds it against nothing.
    fn result_check(&self) -> Option<ResultCheck> {
        None
    }
}

/// Holds a result against the description of its method: given the method's name and the JSON text of the result, the
/// text of the error to answer in its place, or `None` when the result is what is described.
pub type ResultCheck = Box<dyn Fn(&str, &[u8]) -> Option<String> + Send + Sync>;

/// The product's hooks: none.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProductHooks;

impl Hooks for ProductHooks {}

/// What every part of the server shares: the log, the hooks and the steady clock's origin.
pub(crate) struct Ctx {
    pub(crate) log: Log,
    pub(crate) hooks: Box<dyn Hooks>,
    start: Instant,
}

impl Ctx {
    fn unix_time(&self) -> i64 {
        self.hooks.unix_time()
    }

    /// Core's `Now<SteadySeconds>()` (`core:src/httpserver.cpp:959`, `:1152`, `:1345`): the steady
    /// clock in whole seconds. The origin is the start of the process, where Core's is the system's.
    fn steady_seconds(&self) -> u64 {
        self.start.elapsed().as_secs()
    }
}

/// The edge's end of the control channel for writing, shared by the threads that have something to
/// tell the launcher: one message at a time, each written whole.
#[derive(Clone)]
pub(crate) struct Control {
    channel: Arc<Mutex<UnixStream>>,
}

impl Control {
    pub(crate) fn new(channel: UnixStream) -> Self {
        Self {
            channel: Arc::new(Mutex::new(channel)),
        }
    }

    /// Sends one message to the launcher (`spec/06-security.md` section 3.1).
    pub(crate) fn send(&self, message: &Message) -> Result<(), SendError> {
        write_to_launcher(&lock(&self.channel), message)
    }
}

/// Runs the edge: the control channel on standard input, Core's HTTP server on the addresses the
/// launcher names, until the launcher says `shutdown` or goes away. Returns the process's exit status:
/// success after an orderly stop, failure when start-up failed or the control channel broke.
///
/// `build` is this build's identity for the `hello` exchange ([`BUILD_IDENTITY`]).
pub fn run(hooks: impl Hooks, build: &str) -> ExitCode {
    install_panic_hook(PROGRAM);
    let ctx = Arc::new(Ctx {
        log: Log::new(),
        hooks: Box::new(hooks),
        start: Instant::now(),
    });
    match serve(&ctx, build) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            if !message.is_empty() {
                own_error(&message);
            }
            ExitCode::FAILURE
        }
    }
}

/// Gives up what the edge does not need (`spec/06-security.md` §7), before any thread is started and before
/// it takes its listeners: no exec, no bind, no listen, no access to any other process, and, of the
/// filesystem, only the node's token file (TCP links only; [`rbw_sandbox::token_rule`]). A kernel without
/// Landlock is logged and the process goes on; anything else fails.
fn confine(ctx: &Arc<Ctx>, config: &rbw_ipc::EdgeConfig) -> Result<(), String> {
    let token = match &config.node {
        rbw_ipc::NodeLink::Tcp { token_file, .. } => {
            let rule = rbw_sandbox::token_rule(token_file);
            match rule {
                rbw_sandbox::TokenRule::Directory(_) => {}
                rbw_sandbox::TokenRule::File(_) => ctx.log.info(format!(
                    "The edge may read the node's token file {} and nothing else of its directory, which holds other files: a token that a new file replaces is read once the edge starts again",
                    token_file.display()
                )),
                rbw_sandbox::TokenRule::Nothing => ctx.log.warning(format!(
                    "The node's token file {} is not there, and no directory of its own for it either: the edge reads no token until it starts again",
                    token_file.display()
                )),
            }
            rule
        }
        rbw_ipc::NodeLink::Unix { .. } => rbw_sandbox::TokenRule::Nothing,
    };
    let confinement = rbw_sandbox::confine_edge(token).map_err(|e| format!("confinement: {e}"))?;
    for outcome in [confinement.calls, confinement.domain]
        .into_iter()
        .chain(confinement.paths)
    {
        if let rbw_sandbox::Outcome::Unavailable(why) = outcome {
            ctx.log
                .warning(format!("The edge is not fully confined: {why}"));
        }
    }
    Ok(())
}

/// The listeners that come after `edge_config`, one `listener` with its socket for each address of
/// `binds`, in that order (`spec/01-transport.md` TR-001).
fn take_listeners(
    reader: &mut LinkReader,
    binds: &[std::net::SocketAddr],
) -> Result<Vec<TcpListener>, String> {
    let mut listeners = Vec::with_capacity(binds.len());
    for &addr in binds {
        match reader.read_message(None).map_err(|e| e.to_string())? {
            (Message::Listener { addr: named }, Some(socket)) if named == addr => {
                let listener =
                    take_listener(socket, addr).map_err(|e| format!("control channel: {e}"))?;
                listeners.push(listener);
            }
            (other, _) => {
                return Err(format!(
                    "control channel: unexpected {}, not the listener for {addr}",
                    other.tag()
                ));
            }
        }
    }
    Ok(listeners)
}

/// The steps of [`run`]. An error is the text of an `rbw-edge: ` log line, or empty when the failure
/// was reported already.
fn serve(ctx: &Arc<Ctx>, build: &str) -> Result<(), String> {
    let fault = |what: &str, error: &dyn std::fmt::Display| format!("{what}: {error}");
    let channel = control_channel().map_err(|e| fault("control channel", &e))?;
    let reading = channel
        .try_clone()
        .map_err(|e| fault("control channel", &e))?;
    let mut reader = LinkReader::new(reading, MAX_FRAME_LEN);
    let unexpected = |message: &Message| format!("control channel: unexpected {}", message.tag());

    // The launcher speaks first (SE-018); its hello is checked before anything is sent.
    match reader.read_message(None).map_err(|e| e.to_string())?.0 {
        Message::Hello(hello) => hello
            .check(Role::Launcher, build)
            .map_err(|e| fault("control channel", &e))?,
        other => return Err(unexpected(&other)),
    }
    let control = Control::new(channel);
    control
        .send(&Message::Hello(Hello::new(Role::Edge, build)))
        .map_err(|e| e.to_string())?;
    let config = match reader.read_message(None).map_err(|e| e.to_string())?.0 {
        Message::EdgeConfig(config) => config,
        other => return Err(unexpected(&other)),
    };
    confine(ctx, &config)?;
    let listeners = take_listeners(&mut reader, &config.binds)?;
    // The socket to `rbw-util` (SE-023), before the server is set up.
    let mut util = None;
    if config.util {
        let stream = match reader.read_message(None).map_err(|e| e.to_string())? {
            (Message::WorkerLink { peer: Role::Util }, Some(stream)) => UnixStream::from(stream),
            (other, _) => return Err(unexpected(&other)),
        };
        util = Some(Client::new(stream).map_err(|e| fault("link to rbw-util", &e))?);
    }
    let wallets = config
        .wallets
        .then(|| Arc::new(Wallets::new(control.clone())));
    ctx.log.set_categories(&config.log);
    let link = Link::new(
        &config,
        ctx.hooks.link_limits(),
        Arc::clone(ctx),
        control.clone(),
    );
    // Core's `InitRPCAuthentication` (`core:src/httprpc.cpp:248-337`): from here on the credentials
    // are in `rpc` only.
    let rpc = Arc::new(Rpc::new(
        &config,
        Box::new(link.clone()),
        util,
        wallets.clone(),
        control.clone(),
        ctx.hooks.result_check(),
    ));

    // With `-server=0` the launcher names no address (`rbw_ipc::EdgeConfig::binds`), and Core starts
    // no HTTP server (`core:src/init.cpp:1633-1637`).
    let mut server = None;
    let mut addrs = Vec::new();
    if !listeners.is_empty() {
        let register = |handlers: &mut Handlers| start_http_rpc(handlers, &rpc, &ctx.log);
        let (mut started, bound) = Server::init(&config, ctx, listeners, register);
        if let Err(error) = started.start() {
            own_error(&fault("cannot start a thread", &error));
            started.interrupt();
            started.stop(Duration::ZERO);
            let text = INIT_ERROR.to_owned();
            let _ = control.send(&Message::InitError { text });
            return Err(String::new());
        }
        server = Some(started);
        addrs = bound;
    }
    let start_calls = StartCalls::new(&config);
    drop(config);

    // Without wallets nothing is loaded before the edge serves (`spec/01-transport.md` TR-070), and its
    // warmup ends here, before its listeners are reported: a launcher that has read `listeners_bound`
    // never meets the edge's own `-28`. With wallets the launcher says when those of the startup are open.
    if wallets.is_none() {
        rpc.warmup_finished();
    }
    let mut outcome = control
        .send(&Message::ListenersBound { addrs })
        .map_err(|e| e.to_string());
    // The probe that tells the launcher when the node serves (`spec/07-launcher.md` LA-067),
    // whether or not this edge listens. It starts here, so that `node_serving` never comes before
    // `listeners_bound`.
    if outcome.is_ok() {
        outcome = link
            .start_probe(start_calls)
            .map_err(|e| fault("cannot start a thread", &e));
    }
    if outcome.is_ok() {
        // The launcher takes questions once it has `listeners_bound`, and the answers are read here only.
        ctx.log.sync_with(control.clone());
        outcome = until_shutdown(&mut reader, &rpc, &control, wallets.as_deref(), &ctx.log);
        ctx.log.end_sync();
    }
    match server {
        Some(server) => {
            // `Interrupt` and `Shutdown` of `core:src/init.cpp:294-296`, `:324-327`.
            server.interrupt();
            rpc.interrupt(&ctx.log);
            rpc.stop(&ctx.log);
            server.stop(ctx.hooks.graceful_shutdown());
        }
        // With no server there is the probe to end.
        None => rpc.interrupt_link(),
    }
    outcome
}

/// Reads what the launcher says until it says `shutdown`: what there is to say is about the wallets, and that it has
/// written our log lines.
fn until_shutdown(
    reader: &mut LinkReader,
    rpc: &Rpc,
    control: &Control,
    wallets: Option<&Wallets>,
    log: &Log,
) -> Result<(), String> {
    let unexpected =
        |message: &Message| Err(format!("control channel: unexpected {}", message.tag()));
    loop {
        let message = match reader.read_message(None) {
            Ok((message, None)) => message,
            Ok((message, Some(_))) => return unexpected(&message),
            // The end of the channel means the launcher is gone, and is handled as `shutdown`.
            Err(RecvError::Closed) => return Ok(()),
            Err(error) => return Err(error.to_string()),
        };
        match (message, wallets) {
            (Message::Shutdown, _) => return Ok(()),
            (Message::LogSynced { seq }, _) => log.synced(seq),
            (Message::WarmupFinished, Some(_)) => {
                rpc.warmup_finished();
                // The launcher logs `Done loading` only after this answer (LA-211): warmup is over before it.
                let _ = control.send(&Message::WarmupEnded);
            }
            (Message::WalletStarted { id, wallet }, Some(wallets)) => {
                // The socket to the process is the next message (SE-023).
                let stream = match reader.read_message(None) {
                    Ok((Message::WorkerLink { peer: Role::Wallet }, Some(stream))) => {
                        UnixStream::from(stream)
                    }
                    Ok((other, _)) => return unexpected(&other),
                    Err(error) => return Err(error.to_string()),
                };
                match Client::new(stream) {
                    Ok(client) => wallets.started(id, wallet, client),
                    Err(error) => {
                        wallets.start_failed(id, format!("link to rbw-walletd: {error}"));
                    }
                }
            }
            (Message::WalletStartFailed { id, text }, Some(wallets)) => {
                wallets.start_failed(id, text);
            }
            (Message::WalletGone { wallet }, Some(wallets)) => wallets.gone(&wallet),
            (Message::FileReady { id }, Some(wallets)) => wallets.file_ready(id),
            (
                Message::WalletDirAnswer {
                    id,
                    wallets: entries,
                },
                Some(wallets),
            ) => {
                wallets.dir_answer(id, entries);
            }
            (other, _) => return unexpected(&other),
        }
    }
}
