//! See the crate's documentation.

use std::fmt::Display;
use std::net::Shutdown;
use std::num::NonZeroUsize;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

use rbw_chainlink::ChainClient;
use rbw_ipc::child::{control_channel, install_panic_hook, own_error};
use rbw_ipc::{
    BlockHashText, FileStage, Hello, LinkReader, MAX_FRAME_LEN, Message, RecvError, Role, TxidText,
    WalletConfig, WalletPurpose, write_to_launcher,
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
        // One that cannot be sent: the launcher is gone, which the reading finds out, or a warning is longer than a frame.
        let _ = write_to_launcher(&lock(&self.channel), message);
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

    /// The launcher handed the file of the call of request `id`, or the system's error and where it came (`file_handle`,
    /// `file_refused`; `spec/06-security.md` SE-053). The call names `id` and may come before or after it. An engine that
    /// takes no files lets it go.
    fn file(&self, id: u64, file: Result<OwnedFd, (u32, FileStage)>) {
        let _ = (id, file);
    }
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

/// Makes the folder of a wallet that is to be created or restored ([`private_dir`]): `None`, or the line that says why
/// it could not be made, without its path, which is the operator's (the call that follows reports the failure).
fn made_folder(folder: &std::path::Path) -> Option<String> {
    private_dir(folder).err().map(|error| {
        format!(
            "Unable to make the wallet's folder before the wallet process is confined, so its call fails: {error}"
        )
    })
}

/// A directory for its owner alone. It is made when it is not there.
fn private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    // Only when it is another one: a full ZFS dataset refuses every `chmod`, and a wallet must open there all the same.
    if std::fs::metadata(dir)?.mode() & 0o7777 == 0o700 {
        return Ok(());
    }
    std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
}

/// The path rules the wallet process takes (`spec/06-security.md` §7), making what must exist for them to work: the
/// wallet's folder read-write, its copies and state directories read-write, and `/proc` read-only (the open marker
/// reads `/proc/<pid>/stat` and the boot id). Everything else of the filesystem is denied. The wallet's own
/// encrypt-then-delete copies and the sidecars stay inside them; another wallet's files are unreachable. Empty when
/// the operator passed `-rbwallowfs`, which leaves the filesystem as it was. Public for the test that confines a
/// process with them and tries the filesystem from inside it (`rbw-sandbox` `tests/wallet_paths.rs`).
pub fn path_rules(
    config: &WalletConfig,
) -> Result<Vec<(std::path::PathBuf, rbw_sandbox::Access)>, String> {
    if config.allow_fs {
        return Ok(Vec::new());
    }
    let net = std::path::Path::new(&config.net_datadir);
    let mut rules = Vec::new();
    // The wallet folder. Created here for a wallet that is about to be made or restored (Core creates it
    // before the file), left alone otherwise. Leaf directories carry 0700. Core makes it later in the call, once
    // its checks have passed; the launcher removes what was made here, while it is empty, when the call opens no
    // wallet (`spec/07-launcher.md` LA-205), since this process cannot once it is confined.
    if let rbw_ipc::WalletPlace::Folder(folder) = &config.place {
        let making = matches!(
            config.purpose,
            WalletPurpose::Create | WalletPurpose::Restore
        );
        if making && !folder.exists() {
            // Core attempts this in its database layer and reports the failure through the call, which is how
            // `createwallet("w8/bad")` gets -4 when `w8` is a file. Refusing to start the process here would
            // replace that answer with "The wallet process has stopped", so a failure only means no rule: the
            // attempt is then denied in the wallet and its RPC reports it. The log says why.
            if let Some(line) = made_folder(folder) {
                crate::log::log_line("all", crate::log::Level::Warning, &line);
            }
        }
        // A wallet whose folder is missing cannot open (the launcher said so, or it is not there any more):
        // no rules and no directories.
        if folder.exists() {
            let real = std::fs::canonicalize(folder).unwrap_or_else(|_| folder.clone());
            rules.push((real, rbw_sandbox::Access::ReadWrite));
            let (copies, state) = crate::wallet_area(net, &folder.join("wallet.dat"));
            for dir in [&copies, &state] {
                // The shared parent too (`05` WF-170: both directories 0700), then the per-wallet one.
                if let Some(parent) = dir.parent() {
                    private_dir(parent)
                        .map_err(|e| format!("cannot make {}: {e}", parent.display()))?;
                }
                private_dir(dir).map_err(|e| format!("cannot make {}: {e}", dir.display()))?;
            }
            rules.push((copies, rbw_sandbox::Access::ReadWrite));
            rules.push((state, rbw_sandbox::Access::ReadWrite));
        }
    }
    // Read-only `/proc`: the open marker reads /proc/<pid>/stat and /proc/sys/kernel/random/boot_id. The
    // evidence (another process's memory, environment, descriptors) is behind Landlock's scope instead.
    rules.push((std::path::PathBuf::from("/proc"), rbw_sandbox::Access::Read));
    Ok(rules)
}

/// What the process gives up (`spec/06-security.md` §7), once it holds its links and before it makes a thread or reads a
/// byte of its wallet: [`rbw_sandbox::confine_wallet_process`], with [`path_rules`]. A kernel without seccomp, or
/// without Landlock, is said in the log, and the process goes on (`docs/m0-plan.md` E8); any other failure ends it.
fn confine(config: &WalletConfig) -> Result<(), String> {
    let rules_owned = path_rules(config)?;
    let rules: Vec<rbw_sandbox::PathRule<'_>> = rules_owned
        .iter()
        .map(|(path, access)| rbw_sandbox::PathRule {
            path: path.as_path(),
            access: *access,
        })
        .collect();
    let confinement = rbw_sandbox::confine_wallet_process(if config.allow_fs {
        None
    } else {
        Some(rules.as_slice())
    })
    .map_err(|e| format!("confinement: {e}"))?;
    for line in not_confined(confinement, config.allow_fs) {
        crate::log::log_line("all", crate::log::Level::Warning, &line);
    }
    Ok(())
}

/// The lines [`confine`] logs: one for each mechanism the kernel does not have, and one when `-rbwallowfs` leaves the
/// filesystem to the process, so that an unconfined run is in `debug.log` either way.
fn not_confined(confinement: rbw_sandbox::Confinement, allow_fs: bool) -> Vec<String> {
    let mut lines: Vec<String> = [confinement.calls, confinement.domain]
        .into_iter()
        .chain(confinement.paths)
        .filter_map(|outcome| match outcome {
            rbw_sandbox::Outcome::Unavailable(why) => Some(why),
            rbw_sandbox::Outcome::Applied(_) => None,
        })
        .map(|why| format!("The wallet process is not fully confined: {why}"))
        .collect();
    if allow_fs {
        lines.push(
            "The wallet process is not fully confined: -rbwallowfs leaves it the filesystem, with no path rules"
                .to_owned(),
        );
    }
    lines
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
    write_to_launcher(&channel, &Message::Hello(Hello::new(Role::Wallet, build)))
        .map_err(|e| e.to_string())?;
    let config = match next() {
        Ok((Message::WalletConfig(config), _)) => *config,
        other => return told_to_stop(other.map(|(message, _)| message)),
    };
    let mut link_to = |role: Role| -> Result<Option<UnixStream>, String> {
        match next() {
            Ok((Message::WorkerLink { peer }, Some(link))) if peer == role => {
                Ok(Some(UnixStream::from(link)))
            }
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
    // The wallet is confined before a link client starts a thread and before anything of the wallet is read.
    // The links arrive as descriptors the launcher made; no filesystem is needed for them.
    confine(&config)?;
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
        let (message, file) = match next() {
            Ok(read) => read,
            Err(error) => break told_to_stop(Err(error)),
        };
        match message {
            // The reader refuses a file handle without its file, and a file on any other message.
            Message::FileHandle { id } => match file {
                Some(file) => engine.file(id, Ok(file)),
                None => break Err(channel_fault(&"file_handle without its file")),
            },
            Message::FileRefused { id, errno, stage } => engine.file(id, Err((errno, stage))),
            Message::SettingsUpdated { ok } => {
                if answers.try_send(ok).is_err() {
                    break Err(channel_fault(&"settings_updated where nothing was asked"));
                }
            }
            Message::LogSynced { seq } => {
                if syncs.try_send(seq).is_err() {
                    break Err(channel_fault(&"log_synced where nothing was asked"));
                }
            }
            other => break told_to_stop(Ok(other)),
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

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;
    use rbw_ipc::WalletPlace;

    /// A directory that removes itself. Flat unique name: the tests may run in parallel.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let unique = std::env::temp_dir().join(format!(
                "rbw-walletproc-{name}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            std::fs::create_dir_all(&unique).expect("temp dir");
            Self(unique)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn config(temp: &TempDir, place: WalletPlace, purpose: WalletPurpose) -> WalletConfig {
        WalletConfig {
            chain: rbw_ipc::Chain::Regtest,
            magic: [0; 4],
            client_name: "test".to_owned(),
            wallet: b"w".to_vec(),
            purpose,
            place,
            restore_to: None,
            net_datadir: temp.0.clone(),
            allow_network_fs: true,
            allow_fs: false,
            force_journal: false,
            threads: 1,
            signer: false,
            signer_any_transaction: false,
            options: Vec::new(),
            deprecated_rpc: Vec::new(),
            log: Vec::new(),
        }
    }

    fn rules_for(config: &WalletConfig) -> Vec<(PathBuf, rbw_sandbox::Access)> {
        path_rules(config).expect("rules")
    }

    #[test]
    fn allow_fs_grants_nothing_and_makes_nothing() {
        let temp = TempDir::new("allowfs");
        let mut config = config(
            &temp,
            WalletPlace::Folder(temp.0.join("w")),
            WalletPurpose::Create,
        );
        config.allow_fs = true;
        assert!(rules_for(&config).is_empty());
        assert!(!temp.0.join("w").exists(), "nothing may be made");
    }

    #[test]
    fn a_new_wallet_gets_its_folder_and_the_two_per_wallet_dirs() {
        let temp = TempDir::new("create");
        let folder = temp.0.join("wallets").join("mine");
        let config = config(
            &temp,
            WalletPlace::Folder(folder.clone()),
            WalletPurpose::Create,
        );
        let rules = rules_for(&config);
        // The folder, the two per-wallet directories, /proc.
        assert_eq!(rules.len(), 4);
        let folder = std::fs::canonicalize(&folder).expect("folder made");
        assert!(rules[0] == (folder.clone(), rbw_sandbox::Access::ReadWrite));
        // The per-wallet directories are named for the canonical wallet.dat path.
        let (copies, state) = crate::wallet_area(&temp.0, &folder.join("wallet.dat"));
        assert!(rules[1] == (copies, rbw_sandbox::Access::ReadWrite));
        assert!(rules[2] == (state, rbw_sandbox::Access::ReadWrite));
        assert!(rules[3] == (PathBuf::from("/proc"), rbw_sandbox::Access::Read));
        for dir in [&rules[1].0, &rules[2].0] {
            let mode = std::os::unix::fs::PermissionsExt::mode(
                &std::fs::metadata(dir).expect("dir").permissions(),
            );
            assert_eq!(mode & 0o777, 0o700, "{dir:?} is not private");
            assert_eq!(
                std::os::unix::fs::PermissionsExt::mode(
                    &std::fs::metadata(dir.parent().unwrap())
                        .unwrap()
                        .permissions()
                ) & 0o777,
                0o700,
                "{dir:?}'s parent is not private"
            );
        }
    }

    #[test]
    fn an_existing_wallet_is_not_recreated() {
        let temp = TempDir::new("open");
        let folder = temp.0.join("mine");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("wallet.dat"), b"db").unwrap();
        let config = config(
            &temp,
            WalletPlace::Folder(folder.clone()),
            WalletPurpose::Load,
        );
        let rules = rules_for(&config);
        assert_eq!(rules.len(), 4);
        assert_eq!(std::fs::read(folder.join("wallet.dat")).unwrap(), b"db");
    }

    /// A full ZFS dataset refuses to set a mode, the one that is there already too: the directories of a wallet that was
    /// opened before are left as they are, and one that others can read is closed to them.
    #[test]
    fn a_directory_that_is_private_is_left_alone() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let temp = TempDir::new("private");
        let folder = temp.0.join("mine");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("wallet.dat"), b"db").unwrap();
        let config = config(&temp, WalletPlace::Folder(folder), WalletPurpose::Load);
        let made = rules_for(&config);
        let dirs: Vec<&PathBuf> = made[1..3].iter().map(|(dir, _)| dir).collect();
        let changed = || -> Vec<(i64, i64)> {
            let of = |dir: &Path| {
                let there = std::fs::metadata(dir).expect("dir");
                (there.ctime(), there.ctime_nsec())
            };
            dirs.iter()
                .flat_map(|dir| [of(dir), of(dir.parent().expect("parent"))])
                .collect()
        };
        let before = changed();
        // Longer than the steps of a file system's clock.
        std::thread::sleep(std::time::Duration::from_millis(50));
        rules_for(&config);
        assert_eq!(changed(), before, "a mode was set again");

        std::fs::set_permissions(dirs[0], std::fs::Permissions::from_mode(0o755)).unwrap();
        rules_for(&config);
        let mode = std::fs::metadata(dirs[0]).expect("dir").mode();
        assert_eq!(mode & 0o7777, 0o700);
    }

    #[test]
    fn a_missing_folder_of_an_existing_wallet_is_not_invented() {
        let temp = TempDir::new("missing");
        let folder = temp.0.join("nope");
        let config = config(
            &temp,
            WalletPlace::Folder(folder.clone()),
            WalletPurpose::Load,
        );
        let rules = rules_for(&config);
        assert!(!folder.exists(), "loading does not create the folder");
        // Only /proc: nothing to write to.
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].1, rbw_sandbox::Access::Read);
    }

    #[test]
    fn an_uncreatable_folder_leaves_the_answer_to_the_call() {
        let temp = TempDir::new("uncreatable");
        // `w8/bad`: a part of the name is a file, so no folder can be made (`createwallet("w8/bad")`).
        std::fs::write(temp.0.join("w8"), b"db").unwrap();
        let folder = temp.0.join("w8").join("bad");
        let config = config(
            &temp,
            WalletPlace::Folder(folder.clone()),
            WalletPurpose::Create,
        );
        let rules = rules_for(&config);
        assert!(!folder.exists());
        // Only /proc: the process starts without a rule for the folder, so that the call reports the failure.
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].0, PathBuf::from("/proc"));
        // And the log says why, without the path.
        let line = made_folder(&folder).expect("a line");
        assert!(
            line.starts_with("Unable to make the wallet's folder"),
            "{line}"
        );
        assert!(!line.contains("w8"), "the path is the operator's: {line}");
        assert!(made_folder(&temp.0.join("fine")).is_none());
    }

    #[test]
    fn an_unconfined_run_says_so() {
        let applied = || rbw_sandbox::Outcome::Applied("yes".to_owned());
        let all = |paths| rbw_sandbox::Confinement {
            calls: applied(),
            domain: applied(),
            paths,
        };
        assert!(not_confined(all(Some(applied())), false).is_empty());
        // `-rbwallowfs`: no path domain, and a line for it.
        let lines = not_confined(all(None), true);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("-rbwallowfs"), "{lines:?}");
        // A kernel without Landlock: a line for each domain it could not make.
        let none = || rbw_sandbox::Outcome::Unavailable("no Landlock".to_owned());
        let lines = not_confined(
            rbw_sandbox::Confinement {
                calls: applied(),
                domain: none(),
                paths: Some(none()),
            },
            false,
        );
        assert_eq!(
            lines,
            vec!["The wallet process is not fully confined: no Landlock"; 2]
        );
    }

    #[test]
    fn a_refused_place_gets_no_folder_rules() {
        let temp = TempDir::new("refused");
        let config = config(
            &temp,
            WalletPlace::Refused {
                status: rbw_ipc::WalletStatus::BadPath,
                text: "nope".to_owned(),
            },
            WalletPurpose::Load,
        );
        let rules = rules_for(&config);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].0, PathBuf::from("/proc"));
    }
}
