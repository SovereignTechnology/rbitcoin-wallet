//! The product's children: the node, the edge in front of it, `rbw-util`, which answers the RPCs the edge
//! hands it, `rbw-chain`, which follows the node for the others, and a process for each wallet (`wallets.rs`; `spec/07-launcher.md` section 10b, LA-209
//! to LA-218; LA-008 to LA-010, LA-067; steps S14, S18 and S21 of `docs/m0-plan.md`). [`ManagedChildren`] is the [`Children`] of the product binary and of the
//! conformance binary.
//!
//! # Bring-up (LA-211)
//!
//! 1. The RPC server options ([`rpc_options`]) and the RPC server's listening sockets, before anything is
//!    started, as Core checks the options and binds in `AppInitServers` before it loads anything
//!    (`core:src/init.cpp:1633-1637`). The launcher binds each address itself ([`RpcListeners`]) and keeps the
//!    sockets for the edge (`01` TR-001). An error stops the start with Core's text; Core's lines about
//!    `-rpcbind`, `-rpcallowip` and each address are logged in Core's order. Then the wallets the start is to open
//!    are looked at (LA-201).
//! 2. The node, as [`ManagedNode::start`] does it, up to its health listener (LA-064, LA-067).
//! 3. `rbw-chain`, `rbw-util` and then the edge, each before the one that asks it. The binaries: `-rbwchainbin`
//!    and `-rbwutilbin`, else `rbw-chain` and `rbw-util` beside the launcher's own executable; `-rbwedgebin`,
//!    else [`Hooks::edge_binary_name`](crate::Hooks::edge_binary_name) there.
//!    For each a socket pair, the child started with its end as its standard input and a pipe as its
//!    standard error (LA-209), in a process group of its own (LA-215).
//! 4. To each, when it is started: the launcher's `hello`, then the child's, checked for the protocol, the
//!    role and this build's identity, `rbw_ipc::BUILD_IDENTITY` (LA-210, LA-217).
//! 5. `chain_config`, with the node's socket; `util_config`; `edge_config`, with the node's socket and health
//!    address (LA-067), what is to be asked of the node when it starts to serve (LA-057) and the addresses bound at
//!    step 1. The edge then gets a `listener` for each of them, with
//!    the socket: the launcher keeps its own copy and never accepts on it (`01` TR-001). To each a `worker_link`
//!    after that, with its end of a socket pair: the one between the edge and `rbw-util`, and the one between that
//!    and `rbw-chain` (`06` SE-023). The launcher keeps no copy of any end. With `-signer`, `rbw-util` gets one more,
//!    whose other end is the launcher's (LA-121).
//! 6. `listeners_bound` or `init_error` from the edge. On `init_error` its text is the init error (LA-011).
//! 7. The cookie file (LA-212) and Core's lines about the credentials (`core:src/httprpc.cpp:248-337`).
//! 8. In the loop below: the wallets of the startup, one after the other, and `warmup_finished` after the last one.
//!    Without wallets the edge's warmup is over at step 6; with them the edge's answer `warmup_ended` (`06` §3.1) is
//!    the moment it is over. `-startupnotify` then (decision D16, LA-124): the command is looked at again in the loop
//!    and is never waited for (LA-123). When the edge gives the node the time of `-mocktime`, all of this waits until
//!    the node serves (LA-057): a wallet that is opened gives the node its transactions, and their time is to be that.
//!
//! A request to shut down that arrives at step 1 or 2 ends the start there (`Shutdown requested.
//! Exiting.`, LA-008). One that arrives during steps 3 to 6, a signal or the edge's `stop_requested`
//! (a client may call `stop` once the edge's warmup is over, just before `listeners_bound`), is acted
//! on when the edge has answered step 6, as Core acts on its own only between the steps of its
//! start: the edge then has its configuration and is told `shutdown`, the one way it stops cleanly
//! (LA-213, LA-216). No cookie is written then. The wait for the edge has a deadline of
//! [`BRING_UP_TIMEOUT`]. A SIGINT or SIGTERM that is sent to the launcher's process group while a child is being
//! started can end that child too, before it is in a group of its own: its end is then part of the shutdown the
//! signal asked for, which goes on from there, and not an unexpected exit (LA-215, [`OwnChild::went_with_stop`]).
//!
//! # Running
//!
//! The loop waits for what its own children say, [`ManagedNode::POLL`] at most. In each turn the launcher logs what its
//! own children wrote to their standard errors (LA-214), looks at the signals and the node ([`ManagedNode::watch`]), at
//! the exits of the others, and reads their control channels: `node_serving` is logged and ends the relay of the node's
//! `Error:` lines (LA-066, LA-067); an `init_error` in its place, for a node that does not take the time of the start,
//! ends the launcher (LA-057); `stop_requested` is a request to shut down like SIGTERM (LA-009); `warning` is one
//! `debug.log` line (LA-007). `chain_tip` and `chain_warning` from `rbw-chain` start `-blocknotify` and `-alertnotify`
//! (LA-124). The end of one of the three or of its channel, a frame that cannot be decoded and a message out of place
//! are an unexpected child exit (LA-008, LA-210, LA-213). `rbw-util` has nothing to send but a `warning`. The edge's
//! `wallet_start` and `wallet_dir_query` and all that a wallet process says are for `wallets.rs`; the end of a wallet
//! process ends nothing else (LA-206). What `rbw-util` and the wallet processes ask of the external signer is run in
//! the same loop (`signer.rs`).
//!
//! The line Core logs when its start is done, `init message: Done loading`, is logged once the edge has answered
//! `warmup_ended` and the node has served, whichever is later (`core:src/init.cpp:2411`, `core:src/noui.cpp:52-55`).
//! Core logs it once no call answers `-28` any more (`core:src/init.cpp:2409`); here a call that needs the node
//! answers `-28` until the node serves (TR-071), and a client that waits for the line calls at once
//! (`core:test/functional/rpc_users.py:125-132`).
//!
//! # Stopping (LA-010)
//!
//! [`Children::stop`]: (2) the edge is sent `shutdown` and waited for, and the launcher's copies of the listening
//! sockets are closed, so that the port is closed from then on as Core's is after `StopHTTPServer`
//! (`core:src/httpserver.cpp:1446-1447`); then `rbw-util`, which the calls the
//! edge still finishes may need, then the wallets, all at once, then `rbw-chain`, which all of those may need. While the
//! edge stops, the wallet processes are still answered: a call the edge waits for can wait for the launcher. A call of the external
//! signer goes on while those stop that may wait for it, for [`STOP_GRACE`] at most (`signer.rs`). (4) the node is stopped
//! ([`ManagedNode::stop_with`], LA-069); (5) the cookie file is deleted if this run wrote it and it is
//! still that file (`core:src/rpc/request.cpp:169-179`); then the socket directory. The edge is waited
//! for without a deadline, as the node is: after `shutdown` it runs Core's stop, which waits for the
//! calls its workers have and then up to 30 s for its clients (LA-216, `core:src/httpserver.cpp:1432`);
//! killing it would cut a reply a client is owed, and a supervisor's own timeout is the supervisor's
//! business (LA-069). `rbw-util` finishes the calls it runs and is waited for in the same way; `rbw-chain` ends
//! those it has at the node. A wait is logged every ten seconds. A child's exit status after `shutdown` decides whether its stop completed (LA-008,
//! LA-216).
//!
//! # Threads
//!
//! Four, and one for each wallet process. The main thread, the one the node was started from (its parent-death signal follows that
//! thread, LA-070), owns everything: the node, the processes and control channels of the others, the log, the
//! cookie. The threads `rbw-chain-stderr`, `rbw-util-stderr` and `rbw-edge-stderr` own the read end of their
//! child's standard error and nothing else: each reads lines without pause for as long as the child lives (LA-214) and hands
//! them to the main thread over a channel; it ends at the end of the pipe, which is the child's exit, and is
//! joined in [`Children::stop`], or as soon as the child is found gone. No lock is held anywhere.

use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use rbw_ipc::{BUILD_IDENTITY, ChainConfig, Hello, Message, RecvError, Role, UtilConfig};

use crate::cookie::WrittenCookie;
use crate::edge_config::{
    EdgeSetup, Entropy, HTTP_SERVER_ERROR, RpcOptionsError, draw_credential, rpc_options,
};
use crate::files::sys_error_string;
use crate::gui;
use crate::listeners::{Binder, RpcListeners};
use crate::log::Level;
use crate::managed::ManagedNode;
use crate::notify::{Commands, alert_command, block_command};
use crate::own_child::{OwnChild, own_binary, wait_for_any};
use crate::signer::{self, Broker, STOP_GRACE};
use crate::start::{Children, StartContext};
use crate::wallets::Wallets;

/// The edge's name in the launcher's lines and in `debug.log` (LA-214).
const EDGE: &str = "rbw-edge";

/// The same for the process that answers the RPCs which need keys or addresses and no wallet; its binary has
/// this name too.
const UTIL: &str = "rbw-util";

/// The same for the process that follows the node.
const CHAIN: &str = "rbw-chain";

/// How long the children may take from its start to `listeners_bound` or `init_error` (LA-210: "within a
/// bounded time"). The edge loads nothing; a minute is for a loaded machine.
pub const BRING_UP_TIMEOUT: Duration = Duration::from_secs(60);

/// How many messages of `rbw-chain` are read in one turn of the loop, so that a node that connects blocks faster
/// than commands are started keeps nothing else waiting.
const CHAIN_MESSAGES: usize = 64;

/// The line logged for `node_serving` (LA-067).
const SERVING_LINE: &[u8] = b"The edge reports that the node serves";

/// The product's children (the module documentation). Built empty; the launcher calls [`Children::run`] once
/// and [`Children::stop`] once.
#[derive(Debug, Default)]
pub struct ManagedChildren {
    node: ManagedNode,
    chain: Option<OwnChild>,
    util: Option<OwnChild>,
    edge: Option<OwnChild>,
    /// The RPC server's listening sockets: the launcher's copies, held from step 1 until the edge has stopped and
    /// never accepted on (`01` TR-001).
    listeners: RpcListeners,
    /// The wallets; `None` with `-disablewallet`.
    wallets: Option<Wallets>,
    cookie: Option<WrittenCookie>,
    /// The operator's commands that run and are not waited for.
    commands: Commands,
    /// The external signer; `None` without `-signer`.
    signer: Option<Broker>,
    /// Whether the node has served.
    served: bool,
    /// Whether the edge gives the node the time of `-mocktime` before it reports it (LA-057).
    sets_clock: bool,
    /// Whether the wallets of the startup are open, if there are wallets.
    warm: bool,
    /// Whether Core's `Done loading` line is logged.
    done_loading: bool,
}

/// One bring-up: until when it may take, and whether shutdown was asked for meanwhile.
struct BringUp {
    deadline: Instant,
    stop: bool,
}

/// The commands that `rbw-chain`'s messages start.
struct NotifyOptions {
    block: Vec<u8>,
    alert: Vec<u8>,
}

impl NotifyOptions {
    fn read(context: &StartContext<'_>) -> Result<Self, Vec<u8>> {
        let option = |name: &str| {
            context
                .args
                .get_arg_or(name, "")
                .map_err(|error| error.as_bytes().to_vec())
        };
        Ok(Self {
            block: option("-blocknotify")?,
            alert: option("-alertnotify")?,
        })
    }
}

/// One turn for the external signer, with the links of the wallet processes that are new.
fn turn_signer(broker: &mut Broker, wallets: Option<&mut Wallets>) {
    if let Some(wallets) = wallets {
        for link in wallets.signer_links() {
            broker.serve(link);
        }
    }
    broker.turn();
}

/// The line for a child that was started.
fn log_started(context: &mut StartContext<'_>, name: &str, child: &OwnChild) {
    let line = format!(
        "Started {name} (pid {}, environment: {}).",
        child.pid(),
        crate::exec::child_environment_names(&[])
    );
    context.log(Level::Info, line.as_bytes());
}

/// What lets the graphical interface that has started the launcher call the RPC endpoint (`spec/01-transport.md`
/// TR-029): one more listener, the last one, on loopback at a port that the kernel picks, and a password of its own.
/// Core's own interface calls inside the node, whatever `-server`, `-rpcbind` and the credentials say, and so must
/// ours.
fn admit_gui(
    setup: &mut EdgeSetup,
    listeners: &mut RpcListeners,
    client_name: &str,
) -> Result<(), Vec<u8>> {
    let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let addr = listeners.bind(loopback, client_name)?;
    let (password, entry) = draw_credential(gui::USER)?;
    setup.config.binds.push(addr);
    setup.config.gui = Some(entry);
    setup.gui_password = Some(password);
    Ok(())
}

impl ManagedChildren {
    /// Nothing started yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Step 1 of the bring-up: the options, the listening sockets, Core's lines about them, and the errors with
    /// Core's texts. On an error the sockets bound so far are closed, as Core's are when it exits.
    fn options(context: &mut StartContext<'_>) -> Result<(EdgeSetup, RpcListeners), Vec<u8>> {
        let entropy = Entropy::draw()?;
        let mut listeners = RpcListeners::new();
        let options = rpc_options(
            context.args,
            context.chain,
            context.client_name,
            &entropy,
            &mut listeners,
        );
        match options {
            Ok(mut setup) => {
                for (level, line) in &setup.bind_log {
                    context.log(*level, line);
                }
                if context.has_gui() {
                    admit_gui(&mut setup, &mut listeners, context.client_name)?;
                }
                Ok((setup, listeners))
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

    /// Waits for a child's next message during the bring-up, looking at the node and the signals as
    /// [`ManagedNode::watch`] does, and at `others`, the children that were brought up before. A request to shut
    /// down, by a signal or by `stop_requested`, is noted and waited out: a client can call `stop` from the
    /// moment the edge's warmup is over, which is just before it sends `listeners_bound` (LA-009). A `warning`
    /// is logged (LA-007).
    fn wait_message(
        node: &mut ManagedNode,
        child: &mut OwnChild,
        others: &mut [&mut OwnChild],
        context: &mut StartContext<'_>,
        bring_up: &mut BringUp,
        what: &str,
    ) -> Result<Message, Vec<u8>> {
        loop {
            child.log_lines(context);
            if !bring_up.stop && !node.watch(context)? {
                bring_up.stop = true;
            }
            for other in others.iter_mut() {
                other.log_lines(context);
                if other.try_exit()?.is_some() {
                    return Err(other.unexpected_end(context));
                }
            }
            // Seen before the channel is read: what a child said before it exited, such as the edge's
            // `init_error`, is read before its end is judged.
            let gone = child.try_exit()?.is_some();
            match child.read(context, ManagedNode::POLL) {
                Ok(None) if gone => return Err(child.unexpected_end(context)),
                Ok(Some(Message::StopRequested)) => bring_up.stop = true,
                Ok(Some(Message::Warning { text })) => context.log(Level::Warning, text.as_bytes()),
                Ok(Some(message)) => return Ok(message),
                Ok(None) => {}
                Err(RecvError::Closed) => return Err(child.unexpected_end(context)),
                Err(error) => return Err(child.broken(&error)),
            }
            if Instant::now() >= bring_up.deadline {
                return Err(child.late(what));
            }
        }
    }

    /// LA-210: the launcher's hello first, then the child's, checked.
    fn greet(
        node: &mut ManagedNode,
        child: &mut OwnChild,
        others: &mut [&mut OwnChild],
        context: &mut StartContext<'_>,
        bring_up: &mut BringUp,
        role: Role,
    ) -> Result<(), Vec<u8>> {
        child.deliver(
            context,
            &Message::Hello(Hello::new(Role::Launcher, BUILD_IDENTITY)),
        )?;
        match Self::wait_message(node, child, others, context, bring_up, "its hello")? {
            Message::Hello(hello) => hello
                .check(role, BUILD_IDENTITY)
                .map_err(|mismatch| child.mismatch(&mismatch)),
            message => Err(child.unexpected(&message)),
        }
    }

    /// Steps 3 to 7 of the bring-up. `Ok(true)` when the edge serves, `Ok(false)` when shutdown was
    /// asked for meanwhile.
    fn bring_up(
        &mut self,
        context: &mut StartContext<'_>,
        setup: EdgeSetup,
    ) -> Result<bool, Vec<u8>> {
        let EdgeSetup { mut config, .. } = setup;
        config.util = true;
        config.wallets = self.wallets.is_some();
        self.sets_clock = config.mock_time.is_some();
        let tx_index = context
            .args
            .get_bool_arg_or("-txindex", false)
            .map_err(|error| error.as_bytes().to_vec())?;
        let chain_program = own_binary(context.args, "-rbwchainbin", CHAIN)?;
        let util_program = own_binary(context.args, "-rbwutilbin", UTIL)?;
        let edge_program = own_binary(
            context.args,
            "-rbwedgebin",
            context.hooks.edge_binary_name(),
        )?;
        let pair = |of: &str| {
            UnixStream::pair().map_err(|error| {
                let reason = sys_error_string(&error);
                format!("Unable to start {of}: socket pair: {reason}").into_bytes()
            })
        };
        let (chain_end, util_chain_end) = pair(CHAIN)?;
        let (edge_end, util_end) = pair(UTIL)?;
        let util_signer_end = match &mut self.signer {
            None => None,
            Some(broker) => {
                let (ours, theirs) = signer::link().map_err(|error| {
                    let reason = sys_error_string(&error);
                    format!("Unable to start {UTIL}: socket pair: {reason}").into_bytes()
                })?;
                broker.serve(ours);
                Some(theirs)
            }
        };
        let mut bring_up = BringUp {
            deadline: Instant::now() + BRING_UP_TIMEOUT,
            stop: false,
        };
        let node = &mut self.node;

        // LA-218: first the one the others ask, and the one the edge's calls go to before the edge.
        let chain = self.chain.insert(OwnChild::start(CHAIN, chain_program)?);
        log_started(context, CHAIN, chain);
        Self::greet(node, chain, &mut [], context, &mut bring_up, Role::Chain)?;
        chain.deliver(
            context,
            &Message::ChainConfig(ChainConfig {
                chain: config.chain,
                node: config.node.clone(),
            }),
        )?;
        chain.deliver_link(context, Role::Util, chain_end)?;
        chain.configured = true;

        let util = self.util.insert(OwnChild::start(UTIL, util_program)?);
        log_started(context, UTIL, util);
        Self::greet(
            node,
            util,
            &mut [&mut *chain],
            context,
            &mut bring_up,
            Role::Util,
        )?;
        util.deliver(
            context,
            &Message::UtilConfig(UtilConfig {
                chain: config.chain,
                threads: config.limits.rpc_threads,
                tx_index,
                signer: util_signer_end.is_some(),
            }),
        )?;
        util.deliver_link(context, Role::Edge, util_end)?;
        util.deliver_link(context, Role::Chain, util_chain_end)?;
        if let Some(theirs) = util_signer_end {
            util.deliver_link(context, Role::Launcher, theirs)?;
        }
        util.configured = true;

        let edge = self.edge.insert(OwnChild::start(EDGE, edge_program)?);
        log_started(context, EDGE, edge);
        Self::greet(
            node,
            edge,
            &mut [&mut *chain, &mut *util],
            context,
            &mut bring_up,
            Role::Edge,
        )?;
        // LA-211 (4): the configuration, with the node's place in it, and the sockets bound at step 1 (TR-001).
        edge.deliver(context, &Message::EdgeConfig(Box::new(config)))?;
        for (addr, listener) in self.listeners.to_hand() {
            edge.deliver_listener(context, addr, listener)?;
        }
        edge.deliver_link(context, Role::Util, edge_end)?;
        edge.configured = true;
        let what = "listeners_bound or init_error";
        let others = &mut [chain, util];
        match Self::wait_message(node, edge, others, context, &mut bring_up, what)? {
            Message::ListenersBound { .. } => {}
            Message::InitError { text } => {
                // The edge exits after it: its reasons are logged before the launcher's error.
                let _ = edge.unexpected_end(context);
                return Err(text.into_bytes());
            }
            message => return Err(edge.unexpected(&message)),
        }
        if bring_up.stop {
            context.log(Level::Info, b"Shutdown requested. Exiting.");
            return Ok(false);
        }
        Ok(true)
    }

    /// The end of step 1 (LA-212): the cookie, right after the sockets are bound and before anything is
    /// started, as Core's `StartHTTPRPC` writes it right after `InitHTTPServer` has bound
    /// (`core:src/init.cpp:778-790`), then Core's lines about the credentials. A client that reads the cookie
    /// and connects before the edge is up waits in the socket's queue and is answered once the edge is.
    /// Written later, a client that read the file in between found none, and `bitcoin-cli -rpcwait` does not
    /// retry the HTTP 401 that follows (`core:src/bitcoin-cli.cpp:1210-1214`, `:1237-1255`, `:1300-1321`).
    /// Every exit after this one deletes the file ([`Children::stop`]).
    fn write_cookie(
        &mut self,
        context: &mut StartContext<'_>,
        setup: &mut EdgeSetup,
    ) -> Result<(), Vec<u8>> {
        if let Some(file) = setup.cookie_file.take() {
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
        for (level, line) in &std::mem::take(&mut setup.auth_log) {
            context.log(*level, line);
        }
        Ok(())
    }

    /// `StartupNotify` (`core:src/init.cpp:768-776`, `:2425`): the first value only (LA-124).
    fn startup_notify(&mut self, context: &mut StartContext<'_>) -> Result<(), Vec<u8>> {
        let command = context
            .args
            .get_arg_or("-startupnotify", "")
            .map_err(|error| error.as_bytes().to_vec())?;
        if let Some(line) = self.commands.start(command) {
            context.log(Level::Warning, &line);
        }
        Ok(())
    }

    /// One turn of the loop for what `rbw-chain` has to say: `-blocknotify` for each block that came outside the
    /// initial download (`core:src/init.cpp:2085-2094`), `-alertnotify` for each new warning
    /// (`core:src/node/kernel_notifications.cpp:30-47`, `:79-84`).
    fn hear_chain(
        chain: &mut OwnChild,
        commands: &mut Commands,
        hooks: &NotifyOptions,
        context: &mut StartContext<'_>,
    ) -> Result<(), Vec<u8>> {
        for _ in 0..CHAIN_MESSAGES {
            let command = match chain.read_ready(context) {
                Ok(None) => return Ok(()),
                Ok(Some(Message::ChainTip {
                    hash,
                    initial_download,
                    ..
                })) => {
                    if initial_download {
                        continue;
                    }
                    block_command(&hooks.block, &hash)
                }
                Ok(Some(Message::ChainWarning { text })) => alert_command(&hooks.alert, &text),
                Ok(Some(Message::Warning { text })) => {
                    context.log(Level::Warning, text.as_bytes());
                    continue;
                }
                Ok(Some(other)) => return Err(chain.unexpected(&other)),
                Err(RecvError::Closed) => return Err(chain.unexpected_end(context)),
                Err(error) => return Err(chain.broken(&error)),
            };
            if let Some(line) = commands.start(command) {
                context.log(Level::Warning, &line);
            }
        }
        Ok(())
    }

    /// The line for the child whose end ended the bring-up, if the signal that asked for shutdown ended it while it was
    /// being started ([`OwnChild::went_with_stop`]).
    fn stop_end_text(&self, context: &StartContext<'_>) -> Option<Vec<u8>> {
        [&self.chain, &self.util, &self.edge]
            .into_iter()
            .flatten()
            .filter(|child| child.went_with_stop)
            .find_map(|child| child.stop_end_text(context.signals))
    }

    /// The end of the warmup, with wallets or without: `-startupnotify`, and then the process that the operator started
    /// can go if it waits for this (`-daemonwait`, LA-003).
    fn warmed_up(&mut self, context: &mut StartContext<'_>) -> Result<(), Vec<u8>> {
        self.warm = true;
        self.startup_notify(context)?;
        context.start_complete();
        self.started(context);
        Ok(())
    }

    /// The line Core logs when its start is done, once: when the edge's warmup is over (`warmup_ended`) and the node
    /// has served. `-startupnotify`, run when the warmup ends, is before it if the node serves by then.
    fn started(&mut self, context: &mut StartContext<'_>) {
        if self.warm && self.served && !std::mem::replace(&mut self.done_loading, true) {
            context.log(Level::Info, b"init message: Done loading");
        }
    }

    /// What the edge has to say. `false` when shutdown was asked for with `stop`.
    fn hear_edge(
        &mut self,
        edge: &mut OwnChild,
        chain: &mut OwnChild,
        context: &mut StartContext<'_>,
    ) -> Result<bool, Vec<u8>> {
        loop {
            match edge.read_ready(context) {
                Ok(None) => return Ok(true),
                Ok(Some(Message::NodeServing)) => {
                    context.log(Level::Info, SERVING_LINE);
                    self.node.node_serving();
                    // The node may stop serving and serve again (LA-067).
                    self.served = true;
                    self.started(context);
                }
                Ok(Some(Message::WarmupEnded)) => {
                    let sent = self.wallets.as_ref().is_some_and(|wallets| wallets.warm);
                    if !sent || self.warm {
                        return Err(edge.unexpected(&Message::WarmupEnded));
                    }
                    self.warmed_up(context)?;
                }
                // LA-057: the node does not take what the start gives it.
                Ok(Some(Message::InitError { text })) => return Err(text.into_bytes()),
                // LA-009: as SIGTERM; the edge has written its reply.
                Ok(Some(Message::StopRequested)) => return Ok(false),
                Ok(Some(Message::Warning { text })) => {
                    context.log(Level::Warning, text.as_bytes());
                }
                // Its lines before it are in `debug.log` already: a message is taken only after them (LA-214).
                Ok(Some(Message::LogSync { seq })) => {
                    edge.answer(context, &Message::LogSynced { seq })?;
                }
                Ok(Some(message)) => {
                    let Some(wallets) = self.wallets.as_mut() else {
                        return Err(edge.unexpected(&message));
                    };
                    match message {
                        Message::WalletStart {
                            id,
                            wallet,
                            purpose,
                            file,
                        } => {
                            wallets.requested(context, edge, chain, (id, wallet, purpose), file)?
                        }
                        Message::WalletDirQuery { id } => wallets.list_dir(context, edge, id)?,
                        // LA-205: a path the edge vouches for, for the process of a wallet.
                        Message::FileOpen {
                            id,
                            wallet,
                            path,
                            access,
                        } => wallets.file_open(context, edge, (id, wallet, path, access))?,
                        Message::FileClose { id, remove } => {
                            wallets.file_close(context, edge, id, remove)?
                        }
                        other => return Err(edge.unexpected(&other)),
                    }
                }
                Err(RecvError::Closed) => return Err(edge.unexpected_end(context)),
                Err(error) => return Err(edge.broken(&error)),
            }
        }
    }

    /// The running state: until shutdown is asked for, by a signal or by `stop` (`Ok`), or a child
    /// ends (`Err`).
    fn serve(&mut self, context: &mut StartContext<'_>) -> Result<(), Vec<u8>> {
        let hooks = NotifyOptions::read(context)?;
        // Taken out for the loop, so that each can be had beside the others, and put back for the stop.
        let (Some(mut edge), Some(mut util), Some(mut chain)) =
            (self.edge.take(), self.util.take(), self.chain.take())
        else {
            return Ok(());
        };
        let outcome = self.serve_with(context, &hooks, &mut edge, &mut util, &mut chain);
        self.edge = Some(edge);
        self.util = Some(util);
        self.chain = Some(chain);
        outcome
    }

    fn serve_with(
        &mut self,
        context: &mut StartContext<'_>,
        hooks: &NotifyOptions,
        edge: &mut OwnChild,
        util: &mut OwnChild,
        chain: &mut OwnChild,
    ) -> Result<(), Vec<u8>> {
        loop {
            edge.log_lines(context);
            util.log_lines(context);
            chain.log_lines(context);
            for line in self.commands.reap() {
                context.log(Level::Warning, &line);
            }
            if !self.node.watch(context)? {
                return Ok(());
            }
            for child in [&mut *chain, &mut *util, &mut *edge] {
                if child.try_exit()?.is_some() {
                    return Err(child.unexpected_end(context));
                }
            }
            Self::hear_chain(chain, &mut self.commands, hooks, context)?;
            match util.read_ready(context) {
                Ok(None) => {}
                Ok(Some(Message::Warning { text })) => {
                    context.log(Level::Warning, text.as_bytes());
                }
                Ok(Some(other)) => return Err(util.unexpected(&other)),
                Err(RecvError::Closed) => return Err(util.unexpected_end(context)),
                Err(error) => return Err(util.broken(&error)),
            }
            // LA-057: what is in the node before its clocks have the time of the start keeps the real one.
            let may_load = self.served || !self.sets_clock;
            if let Some(wallets) = self.wallets.as_mut() {
                wallets.turn(context, edge, chain)?;
                // `warmup_finished` goes out at this turn; the edge's `warmup_ended` (hear_edge) ends the warmup.
                if may_load {
                    wallets.startup_turn(context, edge)?;
                }
            } else if may_load && !self.warm {
                self.warmed_up(context)?;
            }
            if !self.hear_edge(edge, chain, context)? {
                return Ok(());
            }
            let mut others: Vec<_> = self.node.log_wake().into_iter().collect();
            others.extend(context.gui_wake());
            let mut timeout = ManagedNode::POLL;
            if let Some(broker) = &mut self.signer {
                turn_signer(broker, self.wallets.as_mut());
                others.extend(broker.descriptors());
                timeout = broker.timeout(timeout);
            }
            let wallets = self.wallets.iter().flat_map(Wallets::children);
            let all = [&*edge, &*util, &*chain].into_iter().chain(wallets);
            wait_for_any(all, others, timeout);
        }
    }
}

impl Children for ManagedChildren {
    fn run(&mut self, context: &mut StartContext<'_>) -> Result<(), Vec<u8>> {
        if context.signals.stop_requested() {
            context.log(Level::Info, b"Shutdown requested. Exiting.");
            return Ok(());
        }
        let (mut setup, listeners) = Self::options(context)?;
        self.listeners = listeners;
        self.write_cookie(context, &mut setup)?;
        // As Core does, before it loads anything (`core:src/init.cpp`, step 5).
        self.wallets = Wallets::verify(context, &setup.config)?;
        let command = context
            .args
            .get_arg_or("-signer", "")
            .map_err(|error| error.as_bytes().to_vec())?;
        self.signer = (!command.is_empty()).then(|| Broker::new(command, context.chain.as_str()));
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
        let setup = setup.with_node(link).with_start_calls(context.findings);
        // The last of the addresses is the interface's ([`admit_gui`]).
        let endpoint = setup.gui_password.clone().zip(setup.config.binds.last());
        let endpoint = endpoint.map(|(password, addr)| gui::endpoint(*addr, password));
        match self.bring_up(context, setup) {
            Ok(true) => {
                if let Some(endpoint) = endpoint {
                    context.tell_gui(&endpoint);
                }
                self.serve(context)
            }
            Ok(false) => Ok(()),
            // LA-215: the signal that asked for shutdown ended the child that was being started. That shutdown goes on.
            Err(text) => match self.stop_end_text(context) {
                Some(line) => {
                    context.log(Level::Info, &line);
                    context.log(Level::Info, b"Shutdown requested. Exiting.");
                    Ok(())
                }
                None => Err(text),
            },
        }
    }

    fn stop(&mut self, context: &mut StartContext<'_>) -> Result<(), Vec<u8>> {
        // LA-010 (2), LA-207: the edge, and then what its last calls may have needed.
        let Self {
            edge,
            listeners,
            util,
            wallets,
            chain,
            signer,
            ..
        } = self;
        if let Some(broker) = signer {
            broker.stop(STOP_GRACE);
        }
        // The edge finishes the calls it has, and a wallet's can be waiting for the launcher.
        let edge = edge.as_mut().map_or(Ok(()), |edge| {
            edge.stop_with(context, |context| {
                if let Some(wallets) = wallets {
                    wallets.settle(context);
                }
                if let Some(broker) = signer {
                    turn_signer(broker, wallets.as_mut());
                }
            })
        });
        // The edge has closed its copies of the listening sockets; with the launcher's the port is closed, as Core's
        // is from the end of `StopHTTPServer` on (`core:src/httpserver.cpp:1446-1447`).
        *listeners = RpcListeners::new();
        if let (Some(broker), Some(wallets)) = (&mut *signer, &mut *wallets) {
            turn_signer(broker, Some(wallets));
        }
        // What one of these is still in the middle of may have to do with the signer.
        let mut meanwhile = |_: &mut StartContext<'_>| {
            if let Some(broker) = signer {
                broker.turn();
            }
        };
        let util = util
            .as_mut()
            .map_or(Ok(()), |util| util.stop_with(context, &mut meanwhile));
        let wallets = wallets
            .as_mut()
            .map_or(Ok(()), |wallets| wallets.stop(context, &mut meanwhile));
        if let Some(broker) = signer {
            broker.close();
        }
        let chain = chain.as_mut().map_or(Ok(()), |chain| chain.stop(context));
        // LA-010 (4) and (5).
        let cookie = self.cookie.take();
        let node = self.node.stop_with(context, move |context| {
            if let Some(cookie) = cookie
                && let Err(warning) = cookie.delete()
            {
                context.log(Level::Warning, &warning);
            }
        });
        // The last failure is the launcher's; those before it are shown here.
        let mut failures = [edge, util, wallets, chain, node]
            .into_iter()
            .filter_map(Result::err);
        let Some(mut last) = failures.next() else {
            return Ok(());
        };
        for failure in failures {
            context.init_error(&last);
            last = failure;
        }
        Err(last)
    }
}
