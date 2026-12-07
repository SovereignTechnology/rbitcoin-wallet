//! See the crate's documentation.

use std::fmt::Display;
use std::net::Shutdown;
use std::num::NonZeroUsize;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

use rbw_chainlink::ChainClient;
use rbw_ipc::child::{control_channel, install_panic_hook, own_error};
use rbw_ipc::{
    BlockHashText, Hello, LinkReader, MAX_FRAME_LEN, Message, RecvError, Role, TxidText,
    WalletConfig, WalletPurpose, write_message,
};
use rbw_rpc_model::RpcError;
use rbw_signerlink::SignerClient;
use rbw_worker::{Call, Handler, serve};

/// The name this process's own log lines carry.
const PROGRAM: &str = "rbw-walletd";

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Where the wallet is in its life, as the launcher was told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Told {
    /// Nothing yet.
    Nothing,
    Opened,
    Closed,
}

/// The way to the launcher.
#[derive(Debug)]
pub struct Launcher {
    channel: Mutex<UnixStream>,
    /// Answers to `wallet_opened` and `wallet_closed`.
    settings: Mutex<Receiver<bool>>,
    /// Answers to `log_sync`, with the number of the question.
    synced: Mutex<Receiver<u64>>,
    /// How many of this process's lines are known to be in `debug.log`.
    logged: AtomicU64,
    /// The number of the last `log_sync`.
    asked_sync: AtomicU64,
    told: Mutex<Told>,
}

impl Launcher {
    fn say(&self, message: &Message) {
        // One that cannot be sent: the launcher is gone, which the reading finds out.
        let _ = write_message(&lock(&self.channel), message);
    }

    /// Says a message that `settings_updated` answers: its word, and `false` when the launcher is gone.
    fn ask(&self, told: Told, message: &Message) -> bool {
        let mut now = lock(&self.told);
        // Held, so that the answer is this question's.
        let settings = lock(&self.settings);
        self.say(message);
        *now = told;
        settings.recv().unwrap_or(false)
    }

    /// The wallet is open. `load_on_startup` is the call's word about the next start. Gives whether `settings.json` is as
    /// the call wants it.
    pub fn opened(&self, load_on_startup: Option<bool>) -> bool {
        self.ask(Told::Opened, &Message::WalletOpened { load_on_startup })
    }

    /// Nothing of the wallet is open any more, and the process ends. As [`Launcher::opened`].
    pub fn closed(&self, load_on_startup: Option<bool>) -> bool {
        self.ask(Told::Closed, &Message::WalletClosed { load_on_startup })
    }

    /// A warning of the load, as `initWarning` shows it while a wallet of the startup is being opened, and one line of
    /// `debug.log` at any other time.
    pub fn warning(&self, text: &str) {
        self.say(&Message::Warning {
            text: text.to_owned(),
        });
    }

    /// `-walletnotify`: a transaction came in or changed, and the block it is in with its height. Both are text as users see
    /// it; what is none is not said.
    pub fn transaction(&self, txid: &str, block: Option<(&str, u32)>) {
        let Some(txid) = TxidText::new(txid) else {
            return;
        };
        let block = match block {
            None => None,
            Some((hash, height)) => match BlockHashText::new(hash) {
                Some(hash) => Some((hash, height)),
                None => return,
            },
        };
        self.say(&Message::WalletTransaction { txid, block });
    }

    fn told(&self) -> Told {
        *lock(&self.told)
    }

    /// Waits until every line this process wrote before now is in `debug.log`, as Core's are before its reply
    /// (`spec/07-launcher.md` LA-214): the launcher answers `log_sync` once it has written the lines that came before
    /// it. Nothing is asked when no line was written since the last answer; nothing is waited for once the launcher
    /// is gone or has asked the process to stop.
    pub fn sync_log(&self) {
        let written = crate::log::lines_written();
        if written <= self.logged.load(Ordering::SeqCst) {
            return;
        }
        let synced = lock(&self.synced);
        // Another call's question, answered while this one waited for the lock, may have covered these lines.
        if written <= self.logged.load(Ordering::SeqCst) {
            return;
        }
        let seq = self
            .asked_sync
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_add(1);
        self.say(&Message::LogSync { seq });
        while let Ok(answer) = synced.recv() {
            if answer == seq {
                self.logged.fetch_max(written, Ordering::SeqCst);
                return;
            }
        }
    }
}

/// What an [`Engine`] is made of.
#[derive(Debug)]
pub struct Setup {
    /// What the launcher said.
    pub config: WalletConfig,
    /// The chain.
    pub chain: ChainClient,
    /// The launcher.
    pub launcher: Arc<Launcher>,
    /// The external signer; `None` without `-signer`.
    pub signer: Option<SignerClient>,
}

/// One wallet, or none yet.
pub trait Engine: Send + Sync + 'static {
    /// Opens the wallet of the startup and says [`Launcher::opened`]. The error is Core's `initError`.
    fn open(&self) -> Result<(), String>;

    /// Answers a call. See the crate's documentation for what it says to the launcher.
    fn call(&self, call: &Call) -> Result<Vec<u8>, RpcError>;

    /// The edge asks that calls which take long end.
    fn interrupt(&self);

    /// No call runs any more and none will come: the wallet is closed, if it is open.
    fn stop(&self);
}

/// Runs the process with standard input as its control channel, and gives its exit status: success after `shutdown`, the
/// end of the channel or the end of its wallet, failure otherwise. `make` makes the engine.
///
/// `build` is this build's identity for the `hello` exchange (`rbw_ipc::BUILD_IDENTITY`).
pub fn run<E: Engine>(build: &str, make: impl FnOnce(Setup) -> Result<E, String>) -> ExitCode {
    install_panic_hook(PROGRAM);
    match run_until_told(build, make) {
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

/// The calls of the edge.
struct Calls<E> {
    engine: Arc<E>,
    launcher: Arc<Launcher>,
}

impl<E: Engine> Handler for Calls<E> {
    fn call(&self, call: &Call) -> Result<Vec<u8>, RpcError> {
        let answer = self.engine.call(call);
        if answer.is_err() && self.launcher.told() == Told::Nothing {
            self.launcher.closed(None);
        }
        // The lines of the call are in `debug.log` before the reply leaves: Core's tests read it at once.
        self.launcher.sync_log();
        answer
    }

    fn interrupt(&self) {
        self.engine.interrupt();
    }
}

/// What the process gives up (`spec/06-security.md` §7), once it holds its links and before it makes a thread or reads a
/// byte of its wallet: no new privileges, not dumpable, no core file, and the calls of
/// [`rbw_sandbox::WALLET_DENIED`]. A kernel without seccomp filters is said in the log, and the process goes on
/// (`docs/m0-plan.md` E8); any other failure ends it.
fn confine() -> Result<(), String> {
    let fault = |e: &dyn Display| format!("confinement: {e}");
    if !rbw_sandbox::single_threaded().map_err(|e| fault(&e))? {
        return Err(fault(&"the process has more than one thread"));
    }
    rbw_sandbox::harden().map_err(|e| fault(&e))?;
    match rbw_sandbox::deny_calls(rbw_sandbox::WALLET_DENIED).map_err(|e| fault(&e))? {
        rbw_sandbox::Outcome::Applied(_) => {}
        rbw_sandbox::Outcome::Unavailable(why) => crate::log::log_line(
            "all",
            crate::log::Level::Warning,
            &format!("The wallet process is not confined: {why}"),
        ),
    }
    Ok(())
}

fn run_until_told<E: Engine>(
    build: &str,
    make: impl FnOnce(Setup) -> Result<E, String>,
) -> Result<(), String> {
    let channel = control_channel().map_err(|e| channel_fault(&e))?;
    let reading = channel.try_clone().map_err(|e| channel_fault(&e))?;
    let ending = channel.try_clone().map_err(|e| channel_fault(&e))?;
    let mut reader = LinkReader::new(reading, MAX_FRAME_LEN);
    let mut next = || reader.read_message(None);

    // The launcher speaks first (SE-018); its hello is checked before anything is sent.
    match next().map_err(|e| e.to_string())?.0 {
        Message::Hello(hello) => hello
            .check(Role::Launcher, build)
            .map_err(|e| channel_fault(&e))?,
        other => return Err(unexpected(&other)),
    }
    write_message(&channel, &Message::Hello(Hello::new(Role::Wallet, build)))
        .map_err(|e| e.to_string())?;
    let config = match next() {
        Ok((Message::WalletConfig(config), _)) => *config,
        other => return told_to_stop(other.map(|(message, _)| message)),
    };
    let mut link_to = |role: Role| -> Result<Option<UnixStream>, String> {
        match next() {
            Ok((Message::WorkerLink { peer }, Some(link))) if peer == role => Ok(Some(link)),
            other => told_to_stop(other.map(|(message, _)| message)).map(|()| None),
        }
    };
    let Some(edge) = link_to(Role::Edge)? else {
        return Ok(());
    };
    let Some(chain) = link_to(Role::Chain)? else {
        return Ok(());
    };
    let signer = if config.signer {
        let Some(signer) = link_to(Role::Launcher)? else {
            return Ok(());
        };
        Some(signer)
    } else {
        None
    };
    // Every link is here, and no client of one has started its thread yet.
    confine()?;
    let chain = ChainClient::new(chain).map_err(|e| format!("link to rbw-chain: {e}"))?;
    let signer = signer.map(SignerClient::new);
    let threads = usize::try_from(config.threads)
        .ok()
        .and_then(NonZeroUsize::new)
        .unwrap_or(NonZeroUsize::MIN);
    let at_startup = config.purpose == WalletPurpose::Startup;
    // At most one question is open (`Launcher::ask`), so that the reading never waits here.
    let (answers, settings): (SyncSender<bool>, _) = sync_channel(1);
    // As many `log_sync` as are open: one (`Launcher::sync_log`).
    let (syncs, synced): (SyncSender<u64>, _) = sync_channel(1);
    let launcher = Arc::new(Launcher {
        channel: Mutex::new(channel),
        settings: Mutex::new(settings),
        synced: Mutex::new(synced),
        logged: AtomicU64::new(0),
        asked_sync: AtomicU64::new(0),
        told: Mutex::new(Told::Nothing),
    });
    let engine = Arc::new(make(Setup {
        config,
        chain,
        launcher: Arc::clone(&launcher),
        signer,
    })?);

    let stopping = edge.try_clone().map_err(|e| e.to_string())?;
    let calls = {
        let calls = Calls {
            engine: Arc::clone(&engine),
            launcher: Arc::clone(&launcher),
        };
        let ending = ending.try_clone().map_err(|e| channel_fault(&e))?;
        thread::Builder::new()
            .name("rbw-walletd-calls".into())
            .spawn(move || {
                let served = serve(&edge, threads, &calls);
                // The edge is gone, or has let this process go. What is open stays so until the launcher says
                // `shutdown`; a process without a wallet has nothing to wait for.
                if calls.launcher.told() != Told::Opened {
                    let _ = ending.shutdown(Shutdown::Read);
                }
                served.map_err(|e| format!("link to the edge: {e}"))
            })
            .map_err(|e| no_thread(&e))?
    };
    let opening = if at_startup {
        let (engine, launcher) = (Arc::clone(&engine), Arc::clone(&launcher));
        let ending = ending.try_clone().map_err(|e| channel_fault(&e))?;
        let thread = thread::Builder::new()
            .name("rbw-walletd-open".into())
            .spawn(move || {
                if let Err(text) = engine.open() {
                    launcher.say(&Message::InitError { text });
                    let _ = ending.shutdown(Shutdown::Read);
                }
            })
            .map_err(|e| no_thread(&e))?;
        Some(thread)
    } else {
        None
    };

    let told = loop {
        match next().map(|(message, _)| message) {
            Ok(Message::SettingsUpdated { ok }) => {
                if answers.try_send(ok).is_err() {
                    break Err(channel_fault(&"settings_updated where nothing was asked"));
                }
            }
            Ok(Message::LogSynced { seq }) => {
                if syncs.try_send(seq).is_err() {
                    break Err(channel_fault(&"log_synced where nothing was asked"));
                }
            }
            other => break told_to_stop(other),
        }
    };
    // Who waits for the launcher's word waits no more.
    drop(answers);
    drop(syncs);
    // Calls that take long end; those that run are finished and answered, and no more are read.
    engine.interrupt();
    let _ = stopping.shutdown(Shutdown::Read);
    let served = calls
        .join()
        .unwrap_or_else(|_| Err("the thread of the calls failed".into()));
    if let Some(opening) = opening {
        let _ = opening.join();
    }
    engine.stop();
    told.and(served)
}
