//! The product's children: the node and the edge in front of it (`spec/07-launcher.md` section 10b,
//! LA-209 to LA-217; LA-008 to LA-010, LA-067; step S14 of `docs/m0-plan.md`). [`ManagedChildren`] is
//! the [`Children`] of the product binary and of the conformance binary.
//!
//! # Bring-up (LA-211)
//!
//! 1. The RPC server options ([`rpc_options`]), before anything is started, as Core checks them in
//!    `AppInitServers` before it loads anything (`core:src/init.cpp:1633-1637`). An error stops the
//!    start with Core's text; Core's warnings about `-rpcbind` and `-rpcallowip` are logged.
//! 2. The node, as [`ManagedNode::start`] does it, up to its health listener (LA-064, LA-067).
//! 3. The edge: `-rbwedgebin`, else [`Hooks::edge_binary_name`](crate::Hooks::edge_binary_name) beside
//!    the launcher's own executable; a socket pair, the edge started with its end as its standard
//!    input and a pipe as its standard error (LA-209), in a process group of its own (LA-215).
//! 4. The launcher's `hello`, then the edge's, checked for the protocol, the role and this build's
//!    identity, `rbw_ipc::BUILD_IDENTITY` (LA-210, LA-217).
//! 5. `edge_config`, with the node's socket and health address (LA-067).
//! 6. `listeners_bound` or `init_error`. On `init_error` the edge's text is the init error (LA-011).
//! 7. The cookie file (LA-212) and Core's lines about the credentials (`core:src/httprpc.cpp:248-337`).
//!
//! A request to shut down that arrives at step 1 or 2 ends the start there (`Shutdown requested.
//! Exiting.`, LA-008). One that arrives during steps 3 to 6, a signal or the edge's `stop_requested`
//! (a client may call `stop` once the edge's warmup is over, just before `listeners_bound`), is acted
//! on when the edge has answered step 6, as Core acts on its own only between the steps of its
//! start: the edge then has its configuration and is told `shutdown`, the one way it stops cleanly
//! (LA-213, LA-216). No cookie is written then. The wait for the edge has a deadline of
//! [`BRING_UP_TIMEOUT`].
//!
//! # Running
//!
//! Every [`ManagedNode::POLL`] the launcher logs what the edge wrote to its standard error (LA-214),
//! looks at the signals and the node ([`ManagedNode::watch`]), at the edge's exit, and reads the control
//! channel for that long: `node_serving` is logged and ends the relay of the node's `Error:` lines
//! (LA-066, LA-067); `stop_requested` is a request to shut down like SIGTERM (LA-009); `warning` is
//! one `debug.log` line (LA-007). The end of the edge or of its channel, a frame that cannot be decoded
//! and a message out of place are an unexpected child exit (LA-008, LA-210, LA-213).
//!
//! The first `node_serving` is followed by the line Core logs when its start is done, `init message: Done
//! loading` (`core:src/init.cpp:2411`, `core:src/noui.cpp:52-55`). Core logs it once no call answers `-28`
//! any more (`core:src/init.cpp:2409`); here a call that needs the node answers `-28` until the node
//! serves (TR-071), and a client that waits for the line calls at once
//! (`core:test/functional/rpc_users.py:125-132`).
//!
//! # Stopping (LA-010)
//!
//! [`Children::stop`]: (2) the edge is sent `shutdown` and waited for; (4) the node is stopped
//! ([`ManagedNode::stop_with`], LA-069); (5) the cookie file is deleted if this run wrote it and it is
//! still that file (`core:src/rpc/request.cpp:169-179`); then the socket directory. The edge is waited
//! for without a deadline, as the node is: after `shutdown` it runs Core's stop, which waits for the
//! calls its workers have and then up to 30 s for its clients (LA-216, `core:src/httpserver.cpp:1432`);
//! killing it would cut a reply a client is owed, and a supervisor's own timeout is the supervisor's
//! business (LA-069). The wait is logged every ten seconds. The edge's exit status after `shutdown`
//! decides whether its stop completed (LA-008, LA-216).
//!
//! # Threads
//!
//! Two. The main thread, the one the node was started from (its parent-death signal follows that
//! thread, LA-070), owns everything: the node, the edge's process and control channel, the log, the
//! cookie. The thread `rbw-edge-stderr` owns the read end of the edge's standard error and nothing
//! else: it reads lines without pause for as long as the edge lives (LA-214) and hands each to the main
//! thread over a channel; it ends at the end of the pipe, which is the edge's exit, and is joined in
//! [`Children::stop`], or as soon as the edge is found gone. No lock is held anywhere.

use std::io::{self, BufRead, BufReader, Read};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ExitStatus};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rbw_args::ArgsManager;
use rbw_ipc::{
    BUILD_IDENTITY, CHILD_FRAME_LIMIT, Hello, Message, MessageReader, RecvError, Role, SendError,
    write_message,
};

use crate::cookie::WrittenCookie;
use crate::edge_config::{EdgeSetup, Entropy, HTTP_SERVER_ERROR, RpcOptionsError, rpc_options};
use crate::exec;
use crate::files::sys_error_string;
use crate::log::Level;
use crate::managed::{ManagedNode, describe};
use crate::start::{Children, StartContext};

/// The edge's name in the launcher's lines and in `debug.log` (LA-214).
const EDGE: &str = "rbw-edge";

/// How long the edge may take from its start to `listeners_bound` or `init_error` (LA-210: "within a
/// bounded time"). The edge loads nothing; a minute is for a loaded machine.
pub const BRING_UP_TIMEOUT: Duration = Duration::from_secs(60);

/// How long an edge whose control channel has ended may take to exit before it is killed.
const EXIT_AFTER_CLOSE: Duration = Duration::from_secs(10);

/// How often a stop that takes its time is logged (as LA-069 has it for the node).
const REPORT_INTERVAL: Duration = Duration::from_secs(10);

/// The longest line of the edge's standard error that is logged as one: a longer one is cut there,
/// and the rest is logged as lines of their own.
const MAX_LINE: u64 = 64 * 1024;

/// The line logged for `node_serving` (LA-067).
const SERVING_LINE: &[u8] = b"The edge reports that the node serves";

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_bytes()
}

/// Whether a failed read or write of the control channel means that the edge closed its end: `EPIPE`,
/// or `ECONNRESET` when it closed with bytes of the launcher's unread.
fn peer_gone(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
    )
}

/// The edge binary (`spec/07-launcher.md` section 2.4): `-rbwedgebin`, made absolute against the current
/// directory as `-rbwnodebin` is, else `name` in the directory of the launcher's own executable, every
/// link resolved. `PATH` is never searched.
fn edge_binary(args: &ArgsManager, name: &str) -> Result<PathBuf, Vec<u8>> {
    if args.is_arg_set("-rbwedgebin") {
        let given = args
            .get_path_arg("-rbwedgebin", Path::new(""))
            .map_err(|error| error.as_bytes().to_vec())?;
        return match std::path::absolute(&given) {
            Ok(path) if !given.as_os_str().is_empty() => Ok(path),
            _ => Err(format!("-rbwedgebin must be the path of the {name} binary").into_bytes()),
        };
    }
    let beside = std::env::current_exe()
        .ok()
        .and_then(|own| Some(own.parent()?.join(name)));
    beside.ok_or_else(|| {
        format!("Cannot tell where the launcher's own executable is, to find {name} beside it. Specify -rbwedgebin.")
            .into_bytes()
    })
}

/// The thread `rbw-edge-stderr`: every line of the edge's standard error, without its line feed, to
/// `lines`, until the pipe ends (LA-214). It never waits for the main thread.
fn read_lines(stderr: ChildStderr, lines: &Sender<Vec<u8>>) {
    let mut reader = BufReader::new(stderr);
    loop {
        let mut line = Vec::new();
        match (&mut reader).take(MAX_LINE).read_until(b'\n', &mut line) {
            Ok(0) => return,
            Ok(_) => {
                if line.last() == Some(&b'\n') {
                    line.pop();
                }
                // A receiver that is gone (the launcher is stopping) still has the pipe read empty.
                let _ = lines.send(line);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

/// The edge process and its control channel.
#[derive(Debug)]
struct Edge {
    child: Child,
    /// The exit status, once the edge has been waited for.
    exited: Option<ExitStatus>,
    /// The launcher's end of the channel, for writing; [`Edge::reader`] reads a clone.
    channel: UnixStream,
    reader: MessageReader,
    /// Whether the channel can still be read: not after its end or a broken frame.
    readable: bool,
    /// Whether `edge_config` was sent: from then on `shutdown` is how the edge is stopped.
    configured: bool,
    /// Whether a failure of the edge has been reported: its end is then not judged again.
    failed: bool,
    lines: Receiver<Vec<u8>>,
    stderr: Option<JoinHandle<()>>,
}

impl Edge {
    /// Step 3 of the bring-up (LA-209): the socket pair, the edge, the reader of its standard error.
    fn start(program: &Path) -> Result<Edge, Vec<u8>> {
        let failed = |what: &str, error: &io::Error| {
            let reason = sys_error_string(error);
            cat(&[
                b"Unable to start rbw-edge '",
                bytes(program),
                b"': ",
                what.as_bytes(),
                reason.as_bytes(),
            ])
        };
        let (channel, theirs) =
            UnixStream::pair().map_err(|error| failed("socket pair: ", &error))?;
        let reading = channel
            .try_clone()
            .map_err(|error| failed("socket pair: ", &error))?;
        let mut child = exec::spawn_child(program, OwnedFd::from(theirs))
            .map_err(|error| failed("", &error))?;
        let (sender, lines) = mpsc::channel();
        let thread = child.stderr.take().map(|stderr| {
            std::thread::Builder::new()
                .name("rbw-edge-stderr".to_owned())
                .spawn(move || read_lines(stderr, &sender))
        });
        let stderr = match thread {
            Some(Ok(handle)) => Some(handle),
            Some(Err(error)) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(failed("cannot start a thread: ", &error));
            }
            None => None,
        };
        Ok(Edge {
            child,
            exited: None,
            channel,
            reader: MessageReader::new(reading, CHILD_FRAME_LIMIT),
            readable: true,
            configured: false,
            failed: false,
            lines,
            stderr,
        })
    }

    /// Writes what the edge wrote to its standard error into `debug.log` (LA-214).
    fn log_lines(&self, context: &mut StartContext<'_>) {
        while let Ok(line) = self.lines.try_recv() {
            context.log_child(EDGE, &line);
        }
    }

    fn send(&self, message: &Message) -> Result<(), Vec<u8>> {
        write_message(&self.channel, message).map_err(|error| {
            format!("Cannot write to the control channel of rbw-edge: {error}").into_bytes()
        })
    }

    /// [`Edge::send`] in the bring-up. A write that finds the edge gone is the edge's end, reported with
    /// its exit status as a read would report it (LA-213).
    fn deliver(
        &mut self,
        context: &mut StartContext<'_>,
        message: &Message,
    ) -> Result<(), Vec<u8>> {
        match write_message(&self.channel, message) {
            Ok(()) => Ok(()),
            Err(SendError::Io(error)) if peer_gone(&error) => Err(self.unexpected_end(context)),
            Err(error) => {
                self.failed = true;
                let text = format!("Cannot write to the control channel of rbw-edge: {error}");
                Err(text.into_bytes())
            }
        }
    }

    /// The edge's exit status, if it has exited.
    fn try_exit(&mut self) -> Result<Option<ExitStatus>, Vec<u8>> {
        if self.exited.is_none() {
            self.exited = self.child.try_wait().map_err(|error| {
                let reason = sys_error_string(&error);
                format!("Cannot wait for rbw-edge: {reason}").into_bytes()
            })?;
        }
        Ok(self.exited)
    }

    /// Kills the edge, if it still runs, and waits for it. Only an edge whose channel is gone, or that
    /// failed to start, is killed.
    fn kill(&mut self) {
        if self.exited.is_none() {
            let _ = self.child.kill();
            self.exited = self.child.wait().ok();
        }
    }

    /// Reads one message for at most `timeout`; `None` when none came. A channel that cannot be read
    /// any more is waited on for `timeout` all the same, so that this paces a loop.
    fn read(&mut self, timeout: Duration) -> Result<Option<Message>, RecvError> {
        if !self.readable {
            std::thread::sleep(timeout);
            return Ok(None);
        }
        match self.reader.read_message(Some(timeout)) {
            Ok(message) => Ok(Some(message)),
            Err(RecvError::TimedOut) => Ok(None),
            // A peer that exits with the launcher's bytes unread resets the socket: that is its end too.
            Err(RecvError::Io(error)) if peer_gone(&error) => {
                self.readable = false;
                Err(RecvError::Closed)
            }
            Err(error) => {
                self.readable = false;
                Err(error)
            }
        }
    }

    /// Once the edge is gone: its last lines, the reader thread joined.
    fn finish(&mut self, context: &mut StartContext<'_>) {
        if let Some(handle) = self.stderr.take() {
            // The thread ends at the end of the pipe, which the edge's exit closes.
            let _ = handle.join();
        }
        self.log_lines(context);
    }

    /// The edge ended, or ended its channel, while it was not asked to (LA-008, LA-213, LA-216). An
    /// edge that is still running after its channel ended is killed. Gives the text of the error.
    fn unexpected_end(&mut self, context: &mut StartContext<'_>) -> Vec<u8> {
        self.failed = true;
        let deadline = Instant::now() + EXIT_AFTER_CLOSE;
        let status = loop {
            match self.try_exit() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if Instant::now() < deadline => std::thread::sleep(ManagedNode::POLL),
                Ok(None) | Err(_) => break None,
            }
        };
        let text = match status {
            Some(status) => format!("rbw-edge exited unexpectedly ({}).", describe(status)),
            None => {
                self.kill();
                "rbw-edge ended its control channel and did not exit; it was killed.".to_owned()
            }
        };
        self.finish(context);
        text.into_bytes()
    }

    /// A failure of the channel itself (LA-210): its text. The edge is ended with the channel.
    fn broken(&mut self, error: &RecvError) -> Vec<u8> {
        self.failed = true;
        let _ = self.channel.shutdown(Shutdown::Both);
        format!("rbw-edge broke its control channel: {error}").into_bytes()
    }

    fn unexpected(&mut self, message: &Message) -> Vec<u8> {
        self.failed = true;
        let _ = self.channel.shutdown(Shutdown::Both);
        format!(
            "rbw-edge sent the control message {} where it has no place",
            message.tag()
        )
        .into_bytes()
    }

    /// LA-010 step (2), LA-213, LA-216: `shutdown` to an edge that has its configuration, and the wait
    /// for its exit without a deadline. An edge that has no configuration yet, or whose failure has
    /// been reported, gets the end of its channel instead, which it takes as `shutdown` (`06` SE-018),
    /// and [`EXIT_AFTER_CLOSE`] before it is killed. `Err` when an edge that was told `shutdown` did
    /// not exit with status 0.
    fn stop(&mut self, context: &mut StartContext<'_>) -> Result<(), Vec<u8>> {
        let mut judged = false;
        if self.try_exit().ok().flatten().is_none() {
            judged = self.configured && !self.failed && self.send(&Message::Shutdown).is_ok();
            if !judged {
                let _ = self.channel.shutdown(Shutdown::Both);
            }
            let begun = Instant::now();
            let mut reported = Instant::now();
            loop {
                self.log_lines(context);
                match self.try_exit() {
                    Ok(Some(_)) => break,
                    Ok(None) if !judged && begun.elapsed() >= EXIT_AFTER_CLOSE => {
                        self.kill();
                        break;
                    }
                    Ok(None) => {}
                    Err(error) => {
                        self.kill();
                        self.finish(context);
                        return Err(error);
                    }
                }
                if context.signals.take_reopen() {
                    context.reopen_log();
                }
                if reported.elapsed() >= REPORT_INTERVAL {
                    reported = Instant::now();
                    let waited = begun.elapsed().as_secs();
                    let line = format!("Still waiting for rbw-edge to stop ({waited} s)");
                    context.log(Level::Info, line.as_bytes());
                }
                // What the edge says while it stops: a warning is logged, the rest is moot now.
                if let Ok(Some(Message::Warning { text })) = self.read(ManagedNode::POLL) {
                    context.log(Level::Warning, text.as_bytes());
                }
            }
        }
        self.finish(context);
        match self.exited {
            Some(status) if judged && !status.success() => {
                let how = format!("rbw-edge did not stop cleanly ({}).", describe(status));
                Err(how.into_bytes())
            }
            _ => Ok(()),
        }
    }
}

/// The product's children: the node and the edge (the module documentation). Built empty; the launcher
/// calls [`Children::run`] once and [`Children::stop`] once.
#[derive(Debug, Default)]
pub struct ManagedChildren {
    node: ManagedNode,
    edge: Option<Edge>,
    cookie: Option<WrittenCookie>,
    /// Whether Core's `Done loading` line is logged.
    done_loading: bool,
}

/// What one wait during the bring-up gave.
enum Waited {
    Message(Message),
    Error(Vec<u8>),
}

impl ManagedChildren {
    /// Nothing started yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Step 1 of the bring-up: the options, Core's lines about them, and the errors with Core's texts.
    fn options(context: &mut StartContext<'_>) -> Result<EdgeSetup, Vec<u8>> {
        let entropy = Entropy::draw()?;
        match rpc_options(context.args, context.chain, context.client_name, &entropy) {
            Ok(setup) => {
                for (level, line) in &setup.bind_log {
                    context.log(*level, line);
                }
                Ok(setup)
            }
            Err(RpcOptionsError::Init(text)) => Err(text),
            Err(RpcOptionsError::HttpServer { log, shown }) => {
                for (level, line) in &log {
                    context.log(*level, line);
                }
                // core:src/httpserver.cpp:101-105: the message box, then the failure of the server.
                if let Some(shown) = shown {
                    context.init_error(&shown);
                }
                Err(HTTP_SERVER_ERROR.as_bytes().to_vec())
            }
        }
    }

    /// Waits for the edge's next message during the bring-up, looking at the node and the signals as
    /// [`ManagedNode::watch`] does. A request to shut down, by a signal or by `stop_requested`, is noted
    /// in `stop` and waited out: a client can call `stop` from the moment the edge's warmup is over,
    /// which is just before it sends `listeners_bound` (LA-009). A `warning` is logged (LA-007).
    fn wait_message(
        node: &mut ManagedNode,
        edge: &mut Edge,
        context: &mut StartContext<'_>,
        deadline: Instant,
        stop: &mut bool,
        what: &str,
    ) -> Result<Waited, Vec<u8>> {
        loop {
            edge.log_lines(context);
            if !*stop && !node.watch(context)? {
                *stop = true;
            }
            // Seen before the channel is read: what an edge said before it exited, such as its
            // `init_error`, is read before its end is judged.
            let gone = edge.try_exit()?.is_some();
            match edge.read(ManagedNode::POLL) {
                Ok(None) if gone => return Ok(Waited::Error(edge.unexpected_end(context))),
                Ok(Some(Message::StopRequested)) => *stop = true,
                Ok(Some(Message::Warning { text })) => context.log(Level::Warning, text.as_bytes()),
                Ok(Some(message)) => return Ok(Waited::Message(message)),
                Ok(None) => {}
                Err(RecvError::Closed) => return Ok(Waited::Error(edge.unexpected_end(context))),
                Err(error) => return Ok(Waited::Error(edge.broken(&error))),
            }
            if Instant::now() >= deadline {
                edge.failed = true;
                let text = format!("rbw-edge did not send {what} in time.");
                return Ok(Waited::Error(text.into_bytes()));
            }
        }
    }

    /// Steps 3 to 7 of the bring-up. `Ok(true)` when the edge serves, `Ok(false)` when shutdown was
    /// asked for meanwhile.
    fn bring_up(
        &mut self,
        context: &mut StartContext<'_>,
        setup: EdgeSetup,
    ) -> Result<bool, Vec<u8>> {
        let program = edge_binary(context.args, context.hooks.edge_binary_name())?;
        let edge = self.edge.insert(Edge::start(&program)?);
        let started = format!("Started rbw-edge (pid {}).", edge.child.id());
        context.log(Level::Info, started.as_bytes());

        // LA-210: the launcher's hello first, then the edge's, checked.
        let deadline = Instant::now() + BRING_UP_TIMEOUT;
        let mut stop = false;
        edge.deliver(
            context,
            &Message::Hello(Hello::new(Role::Launcher, BUILD_IDENTITY)),
        )?;
        let wait = Self::wait_message;
        match wait(
            &mut self.node,
            edge,
            context,
            deadline,
            &mut stop,
            "its hello",
        )? {
            Waited::Message(Message::Hello(hello)) => {
                if let Err(mismatch) = hello.check(Role::Edge, BUILD_IDENTITY) {
                    edge.failed = true;
                    return Err(cat(&[
                        b"Cannot use rbw-edge '",
                        bytes(&program),
                        format!("': {mismatch}").as_bytes(),
                    ]));
                }
            }
            Waited::Message(other) => return Err(edge.unexpected(&other)),
            Waited::Error(text) => return Err(text),
        }

        // LA-211 (3): the configuration, with the node's place in it.
        let EdgeSetup {
            config,
            cookie_file,
            auth_log,
            ..
        } = setup;
        edge.deliver(context, &Message::EdgeConfig(Box::new(config)))?;
        edge.configured = true;
        let what = "listeners_bound or init_error";
        match wait(&mut self.node, edge, context, deadline, &mut stop, what)? {
            Waited::Message(Message::ListenersBound { .. }) => {}
            Waited::Message(Message::InitError { text }) => {
                // The edge exits after it: its reasons are logged before the launcher's error.
                edge.failed = true;
                let _ = edge.unexpected_end(context);
                return Err(text.into_bytes());
            }
            Waited::Message(other) => return Err(edge.unexpected(&other)),
            Waited::Error(text) => return Err(text),
        }
        if stop {
            context.log(Level::Info, b"Shutdown requested. Exiting.");
            return Ok(false);
        }

        // LA-212: the cookie, now that the edge listens; then Core's lines in Core's order.
        if let Some(file) = cookie_file {
            match file.write() {
                Ok((written, lines)) => {
                    self.cookie = Some(written);
                    for line in &lines {
                        context.log(Level::Info, line);
                    }
                }
                Err(warning) => {
                    context.log(Level::Warning, &warning);
                    return Err(HTTP_SERVER_ERROR.as_bytes().to_vec());
                }
            }
        }
        for (level, line) in &auth_log {
            context.log(*level, line);
        }
        Ok(true)
    }

    /// The running state: until shutdown is asked for, by a signal or by `stop` (`Ok`), or a child
    /// ends (`Err`).
    fn serve(&mut self, context: &mut StartContext<'_>) -> Result<(), Vec<u8>> {
        let Some(edge) = self.edge.as_mut() else {
            return Ok(());
        };
        loop {
            edge.log_lines(context);
            if !self.node.watch(context)? {
                return Ok(());
            }
            if edge.try_exit()?.is_some() {
                return Err(edge.unexpected_end(context));
            }
            match edge.read(ManagedNode::POLL) {
                Ok(None) => {}
                Ok(Some(Message::NodeServing)) => {
                    context.log(Level::Info, SERVING_LINE);
                    self.node.node_serving();
                    // Once: the node may stop serving and serve again (LA-067).
                    if !std::mem::replace(&mut self.done_loading, true) {
                        context.log(Level::Info, b"init message: Done loading");
                    }
                }
                // LA-009: as SIGTERM; the edge has written its reply.
                Ok(Some(Message::StopRequested)) => return Ok(()),
                Ok(Some(Message::Warning { text })) => {
                    context.log(Level::Warning, text.as_bytes());
                }
                Ok(Some(other)) => return Err(edge.unexpected(&other)),
                Err(RecvError::Closed) => return Err(edge.unexpected_end(context)),
                Err(error) => return Err(edge.broken(&error)),
            }
        }
    }
}

impl Children for ManagedChildren {
    fn run(&mut self, context: &mut StartContext<'_>) -> Result<(), Vec<u8>> {
        if context.signals.stop_requested() {
            context.log(Level::Info, b"Shutdown requested. Exiting.");
            return Ok(());
        }
        let setup = Self::options(context)?;
        if !self.node.start(context)? {
            return Ok(());
        }
        if context.signals.stop_requested() {
            context.log(Level::Info, b"Shutdown requested. Exiting.");
            return Ok(());
        }
        let Some(link) = self.node.link() else {
            return Err(b"rbitcoin-node is up but its place is not known".to_vec());
        };
        let setup = setup.with_node(link);
        if !self.bring_up(context, setup)? {
            return Ok(());
        }
        self.serve(context)
    }

    fn stop(&mut self, context: &mut StartContext<'_>) -> Result<(), Vec<u8>> {
        // LA-010 (2).
        let edge = match self.edge.as_mut() {
            Some(edge) => edge.stop(context),
            None => Ok(()),
        };
        // LA-010 (4) and (5).
        let cookie = self.cookie.take();
        let node = self.node.stop_with(context, move |context| {
            if let Some(cookie) = cookie
                && let Err(warning) = cookie.delete()
            {
                context.log(Level::Warning, &warning);
            }
        });
        match (edge, node) {
            (Err(edge), Err(node)) => {
                context.init_error(&edge);
                Err(node)
            }
            (edge, node) => edge.and(node),
        }
    }
}
