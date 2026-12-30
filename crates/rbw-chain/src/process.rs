//! The life of the process: hello, configuration, the watcher, and the links of the processes that ask, until it is
//! told to stop.

use std::fmt::Display;
use std::net::Shutdown;
use std::num::NonZeroUsize;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use rbw_chainlink::{serve_queries, serve_wallet_queries};
use rbw_ipc::child::{
    CATEGORY_ALL, control_channel, install_panic_hook, own_error, write_log_line,
};
use rbw_ipc::{
    BlockHashText, Hello, LinkReader, MAX_FRAME_LEN, Message, RecvError, Role, write_to_launcher,
};
use rbw_nodelink::{Credential, Limits, NodeLink, Target};

use crate::network::Network;
use crate::query::Chain;
use crate::source::Questions;
use crate::watch::{ChainEvent, WatchLimits, Watcher};

/// The name this process's own log lines carry.
const PROGRAM: &str = "rbw-chain";

/// How many questions of one process are answered at once. The node gets no more than the link's budget whatever this
/// is (`spec/04` CS-080), and a question that is in the cache needs none of it.
const THREADS: NonZeroUsize = NonZeroUsize::MIN.saturating_add(3);

/// Runs the process with standard input as its control channel, and gives its exit status: success after
/// `shutdown` or the end of the channel, failure otherwise.
///
/// `build` is this build's identity for the `hello` exchange (`rbw_ipc::BUILD_IDENTITY`).
pub fn run(build: &str) -> ExitCode {
    install_panic_hook(PROGRAM);
    match run_until_told(build) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            own_error(PROGRAM, &message);
            ExitCode::FAILURE
        }
    }
}

fn channel_fault(error: &dyn Display) -> String {
    format!("control channel: {error}")
}

fn unexpected(message: &Message) -> String {
    channel_fault(&format_args!("unexpected {}", message.tag()))
}

fn no_thread(error: &dyn Display) -> String {
    format!("cannot start a thread: {error}")
}

/// The end of the control channel means that the launcher is gone, and is handled as `shutdown` (SE-018).
fn told_to_stop(read: Result<Message, RecvError>) -> Result<(), String> {
    match read {
        Ok(Message::Shutdown) | Err(RecvError::Closed) => Ok(()),
        Ok(other) => Err(unexpected(&other)),
        Err(error) => Err(error.to_string()),
    }
}

fn target(node: rbw_ipc::NodeLink) -> Target {
    match node {
        rbw_ipc::NodeLink::Unix { path } => Target::Unix(path),
        rbw_ipc::NodeLink::Tcp { addr, token_file } => Target::Tcp {
            addr,
            credential: Credential::TokenFile(token_file),
        },
    }
}

/// What the launcher is told of an event; nothing when it is of no use to it.
fn report(event: ChainEvent) -> Option<Message> {
    match event {
        // The edge tells the launcher about these (`spec/07` LA-067).
        ChainEvent::NodeServing | ChainEvent::NodeGone => None,
        // For the wallet processes.
        ChainEvent::Moved(_) => None,
        ChainEvent::WrongNetwork => Some(Message::Warning {
            text: "rbw-chain: the node on the link is of another network: not followed".to_owned(),
        }),
        ChainEvent::Tip {
            hash,
            height,
            initial_download,
        } => Some(Message::ChainTip {
            hash: BlockHashText::new(&hash.to_hex())?,
            height,
            initial_download,
        }),
        ChainEvent::Warning(text) => Some(Message::ChainWarning { text }),
    }
}

/// A process that asks.
struct Asker {
    stream: UnixStream,
    thread: JoinHandle<()>,
}

/// Answers the questions of `peer` on threads of their own. A link that breaks is the end of that link: the others
/// go on, and what became of `peer` the launcher sees.
fn serve(stream: UnixStream, peer: Role, questions: &Arc<Questions>) -> Result<Asker, String> {
    let served = stream.try_clone().map_err(|e| channel_fault(&e))?;
    let questions = Arc::clone(questions);
    let thread = thread::Builder::new()
        .name(format!("rbw-chain-{}", peer.name()))
        .spawn(move || {
            // Only a wallet process may ask what is a wallet's (`spec/04` CS-086).
            let end = if peer == Role::Wallet {
                serve_wallet_queries(&served, THREADS, &*questions)
            } else {
                serve_queries(&served, THREADS, &*questions)
            };
            if let Err(error) = end {
                own_error(PROGRAM, &format!("link to {}: {error}", peer.name()));
            }
        })
        .map_err(|e| no_thread(&e))?;
    Ok(Asker { stream, thread })
}

/// Gives up what the chain does not need (`spec/06-security.md` §7), before any thread is started: no exec, no
/// access to any other process, and, of the filesystem and the network, only the node
/// ([`rbw_sandbox::NodeAccess`]). A kernel without Landlock is said so and the process goes on; anything else
/// fails.
fn confine(node: rbw_sandbox::NodeAccess<'_>) -> Result<(), String> {
    let confinement = rbw_sandbox::confine_chain(node).map_err(|e| format!("confinement: {e}"))?;
    for outcome in [confinement.calls, confinement.domain]
        .into_iter()
        .chain(confinement.paths)
    {
        if let rbw_sandbox::Outcome::Unavailable(why) = outcome {
            write_log_line(
                CATEGORY_ALL,
                "warning",
                format!("rbw-chain: the chain process is not fully confined: {why}").as_bytes(),
            );
        }
    }
    Ok(())
}

fn run_until_told(build: &str) -> Result<(), String> {
    let channel = control_channel().map_err(|e| channel_fault(&e))?;
    let reading = channel.try_clone().map_err(|e| channel_fault(&e))?;
    let mut reader = LinkReader::new(reading, MAX_FRAME_LEN);
    let mut next = || reader.read_message(None);

    // The launcher speaks first (SE-018); its hello is checked before anything is sent.
    match next().map_err(|e| e.to_string())?.0 {
        Message::Hello(hello) => hello
            .check(Role::Launcher, build)
            .map_err(|e| channel_fault(&e))?,
        other => return Err(unexpected(&other)),
    }
    write_to_launcher(&channel, &Message::Hello(Hello::new(Role::Chain, build)))
        .map_err(|e| e.to_string())?;
    let config = match next() {
        Ok((Message::ChainConfig(config), _)) => config,
        other => return told_to_stop(other.map(|(message, _)| message)),
    };
    let node = match &config.node {
        rbw_ipc::NodeLink::Tcp { addr, token_file } => {
            let rule = rbw_sandbox::token_rule(token_file);
            let said = match rule {
                rbw_sandbox::TokenRule::Directory(_) => None,
                rbw_sandbox::TokenRule::File(_) => Some((
                    "info",
                    format!(
                        "rbw-chain: the chain process may read the node's token file {} and nothing else of its directory, which holds other files: a token that a new file replaces is read once the process starts again",
                        token_file.display()
                    ),
                )),
                rbw_sandbox::TokenRule::Nothing => Some((
                    "warning",
                    format!(
                        "rbw-chain: the node's token file {} is not there, and no directory of its own for it either: the chain process reads no token until it starts again",
                        token_file.display()
                    ),
                )),
            };
            if let Some((level, line)) = said {
                write_log_line(CATEGORY_ALL, level, line.as_bytes());
            }
            rbw_sandbox::NodeAccess::Tcp {
                addr: *addr,
                token: rule,
            }
        }
        rbw_ipc::NodeLink::Unix { .. } => rbw_sandbox::NodeAccess::Unix,
    };
    confine(node)?;
    let network = Network::by_chain_name(config.chain.name())
        .ok_or_else(|| channel_fault(&"a chain without a genesis block"))?;
    let chain = Chain::new(NodeLink::new(target(config.node), Limits::default()));
    let questions = Arc::new(Questions::new(chain.clone(), network.clone()));

    let watcher = {
        let questions = Arc::clone(&questions);
        let mut watcher = Watcher::new(
            chain.clone(),
            network,
            WatchLimits::default(),
            move |event| {
                match event {
                    ChainEvent::NodeServing => questions.set_verified(true),
                    ChainEvent::NodeGone | ChainEvent::WrongNetwork => {
                        questions.set_verified(false);
                    }
                    ChainEvent::Moved(tip) => questions.set_tip(tip),
                    ChainEvent::Tip { .. } | ChainEvent::Warning(_) => {}
                }
                // One that cannot be sent: the launcher is gone, which the reading finds out, or a warning of the
                // node's is longer than a frame.
                if let Some(message) = report(event) {
                    let _ = write_to_launcher(&channel, &message);
                }
            },
        );
        thread::Builder::new()
            .name("rbw-chain-watch".into())
            .spawn(move || watcher.run())
            .map_err(|e| no_thread(&e))?
    };

    let mut askers: Vec<Asker> = Vec::new();
    let told = loop {
        match next() {
            Ok((
                Message::WorkerLink {
                    peer: peer @ (Role::Util | Role::Wallet),
                },
                Some(stream),
            )) => {
                // Those that are gone (a wallet that was unloaded) are let go.
                askers.retain(|asker| !asker.thread.is_finished());
                match serve(UnixStream::from(stream), peer, &questions) {
                    Ok(asker) => askers.push(asker),
                    Err(error) => break Err(error),
                }
            }
            other => break told_to_stop(other.map(|(message, _)| message)),
        }
    };

    // Calls at the node end, questions that wait for one are answered that this process stops, and no more are read.
    chain.link().interrupt();
    questions.close();
    for asker in &askers {
        let _ = asker.stream.shutdown(Shutdown::Read);
    }
    for asker in askers {
        let _ = asker.thread.join();
    }
    let _ = watcher.join();
    told
}
