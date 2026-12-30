//! The wallet processes (`docs/m1-plan.md` section 1; `spec/07-launcher.md` LA-201 to LA-208): names to folders, the
//! table of the processes, the wallets of the startup, `listwalletdir`, and the `wallet` list of `settings.json`.
//!
//! # A process
//!
//! [`Wallets::start`] makes a process and greets it. When its `hello` has come it gets `wallet_config` and its ends of
//! the pairs with the edge and with `rbw-chain`, and the edge gets its own with `wallet_started`. A name that Core
//! would not open has a process too: what is wrong with it travels in `wallet_config`, so that Core's other checks,
//! which are the process's, come first (section 1.2 of the plan).
//!
//! The process says `wallet_opened` when its wallet is open and `wallet_closed` when nothing of it is open any more,
//! the latter before it answers a call that ends it: `unloadwallet`, and a `createwallet` or `loadwallet` that failed.
//! From then on its name is free, so that the client's next call finds it free. `settings.json` is brought up to date
//! at both, and both are answered with `settings_updated`. The folder a process made for a `createwallet` or
//! `restorewallet` that opened no wallet goes before that answer ([`MadeDirs`]).
//!
//! The end of a process that has closed its wallet, or never opened one and exits with 0, is how it ends. Any other end
//! is logged, and the edge is told with `wallet_gone` if the wallet was open (LA-206). The launcher goes on.
//!
//! # Files a client names
//!
//! The path of `backupwallet` and `exportwatchonlywallet` comes with `file_open`, and the backup of `restorewallet` with
//! the request's `wallet_start`: the launcher opens it ([`crate::handoff`]) and hands the process the descriptor with
//! `file_handle`, or the error with `file_refused`, before the edge is answered (`file_ready`, `wallet_started`). The
//! edge's word alone opens a path, never a process's (LA-205).
//!
//! # The startup
//!
//! [`Wallets::verify`] is Core's `VerifyWallets` (`core:src/wallet/load.cpp:27-116`) without the integrity checks of SQLite,
//! which the processes make when they open. It runs before anything is started. [`Wallets::startup_turn`] is
//! `LoadWallets` (`core:src/wallet/load.cpp:118-165`): one process after the other, in the loop. A wallet that cannot be opened
//! is an init error. What a process says with `warning` before its wallet is open is shown as Core's `initWarning`.

use std::collections::VecDeque;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rbw_args::{ChainType, SettingsAction, SettingsValue};
use rbw_ipc::{
    BUILD_IDENTITY, BlockHashText, EdgeConfig, FileAccess, FileStage, Hello, Message, RecvError,
    Role, TxidText, WalletConfig, WalletDirEntry, WalletOption, WalletPlace, WalletPurpose,
    WalletStatus,
};
use rbw_walletdir::dir::{
    DatabaseOptions, Format, examine, get_wallet_dir, get_wallet_path, is_same_path,
    list_databases, verify_wallet_dir,
};
use rbw_walletdir::error::{DatabaseError, DatabaseStatus};
use rbw_walletdir::network::MessageStart;
use rbw_walletdir::path::{abs_path_join, path_bytes, path_of, path_text};
use rbw_walletdir::{log as walletdir_log, log::LogLine};
use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::files::sys_error_string;
use crate::handoff::{self, MadeFiles};
use crate::log::Level;
use crate::notify::{Commands, wallet_command};
use crate::own_child::{OwnChild, own_binary};
use crate::signer;
use crate::start::StartContext;

/// The wallet process's name in the launcher's lines and in `debug.log` (LA-214), and that of its binary.
const WALLETD: &str = "rbw-walletd";

/// How many wallets can be open at once (LA-208). Each has two descriptors here, a third one with `-signer`, and 1024 is the usual
/// limit of them.
const MAX_WALLETS: usize = 256;

/// How long a process may take for its hello (LA-210).
const HELLO_TIMEOUT: Duration = Duration::from_secs(60);

/// How many messages of one process are read in one turn: a rescan can have more to say than commands are started.
const MESSAGES: usize = 64;

/// How long a process whose control channel has ended may take to exit before it is killed.
const EXIT_AFTER_CLOSE: Duration = Duration::from_secs(10);

/// How long a write to a wallet process's channel may wait for the process to read: a process can ask for answers
/// as often as it likes (`log_sync`), and one that does not read them would otherwise fill its channel and hold the
/// launcher's loop, which serves every process (`06` SE-024).
const WRITE_AT_MOST: Duration = Duration::from_secs(10);

/// Core's text about a setting that is no name (`core:src/wallet/load.cpp:80-83`).
const INVALID_SETTING: &str = "Invalid value detected for '-wallet' or '-nowallet'. '-wallet' requires a string value, while '-nowallet' accepts only '1' to disable all wallets";

/// The options a wallet process is told of, if they are set: those of `core:src/wallet/init.cpp:44-85` that are not the
/// launcher's, and those of the node that Core's wallet reads through `interfaces::Chain`. `-signer` and
/// `-walletnotify` are commands, which the launcher runs: the process learns that they are set.
const OPTIONS: [&str; 25] = [
    "-addresstype",
    "-avoidpartialspends",
    "-changetype",
    "-consolidatefeerate",
    "-discardfee",
    "-fallbackfee",
    "-keypool",
    "-maxapsfee",
    "-maxtxfee",
    "-mintxfee",
    "-spendzeroconfchange",
    "-txconfirmtarget",
    "-walletbroadcast",
    "-walletrbf",
    "-unsafesqlitesync",
    "-walletrejectlongchains",
    "-walletcrosschain",
    "-blockfilterindex",
    "-dustrelayfee",
    "-incrementalrelayfee",
    "-limitancestorcount",
    "-limitdescendantcount",
    "-minrelaytxfee",
    "-mocktime",
    "-rbwmaxfeerate",
];

/// The options whose value is a command: the process is told `1`, and nothing of the command.
const COMMANDS: [&str; 2] = ["-signer", "-walletnotify"];

/// What became of a request.
type Refusal = (WalletStatus, String);

fn status_of(status: DatabaseStatus) -> WalletStatus {
    match status {
        DatabaseStatus::FailedBadPath => WalletStatus::BadPath,
        DatabaseStatus::FailedBadFormat => WalletStatus::BadFormat,
        DatabaseStatus::FailedLegacyDisabled => WalletStatus::LegacyDisabled,
        DatabaseStatus::FailedAlreadyLoaded => WalletStatus::AlreadyLoaded,
        DatabaseStatus::FailedAlreadyExists => WalletStatus::AlreadyExists,
        DatabaseStatus::FailedNotFound => WalletStatus::NotFound,
        _ => WalletStatus::Load,
    }
}

/// What every process is told.
#[derive(Debug, Clone)]
struct Common {
    /// `signer_any_transaction` of the configuration.
    signer_any_transaction: bool,
    chain: rbw_ipc::Chain,
    client_name: String,
    threads: u32,
    options: Vec<WalletOption>,
    deprecated_rpc: Vec<Vec<u8>>,
    allow_network_fs: bool,
    /// `-rbwallowfs`: the wallet process is not confined to its folders (a development escape hatch, see spec/06 §7). The
    /// files of `backupwallet`, `exportwatchonlywallet` and `restorewallet` are handed to it all the same (LA-205).
    allow_fs: bool,
    /// The wallets `-rbwforcejournal` names.
    force_journal: Vec<Vec<u8>>,
    log: Vec<rbw_ipc::LogCategory>,
}

/// Where a process is in its life.
#[derive(Debug)]
enum Stage {
    /// Its hello is awaited; what it is told then.
    Greeted {
        deadline: Instant,
        place: WalletPlace,
    },
    /// It has its configuration. A wallet of the startup whose end of the pair the edge does not have yet.
    Configured { edge_end: Option<UnixStream> },
    /// Its wallet is open.
    Open,
    /// It has closed its wallet, or failed to open it, and exits. Its name is free.
    Closed,
}

/// One process.
#[derive(Debug)]
struct WalletChild {
    child: OwnChild,
    /// The edge's number; 0 for a wallet of the startup.
    id: u64,
    name: Vec<u8>,
    purpose: WalletPurpose,
    stage: Stage,
    /// When its channel was seen to end.
    channel_ended: Option<Instant>,
    /// For a restore, the backup the client named, which the process is handed when it is configured.
    backup: Option<Vec<u8>>,
    /// Its wallet's folder, whose files are never handed to it ([`crate::handoff`]).
    folder: Option<PathBuf>,
    /// What it makes for a call that creates or restores a wallet, and the launcher removes if the call opens none.
    made: MadeDirs,
}

/// The directories a process makes for a call that creates or restores a wallet: the wallet's folder and those of its
/// parents that are missing. The process makes them before it is confined (`rbw-walletproc`), so that its confinement
/// can name the folder, and once confined it cannot remove them. Core makes them only once its checks have passed: those
/// of the parameters, and for a restore that the backup is there (`core:src/wallet/sqlite.cpp:262`,
/// `core:src/wallet/wallet.cpp:480-509`). When the call opens no wallet the launcher therefore takes them away again
/// (`spec/07-launcher.md` LA-205), as Core has never made them, or as a restore that fails removes the folder it made
/// (`core:src/wallet/wallet.cpp:523-532`).
///
/// Only a directory that was not there when the process was told its folder is listed, and only an empty one is removed:
/// never a file, nothing that was there before the call, nothing that holds a wallet. They are reached from the directory they
/// were made in, which must still be the one that was there, one by one and never through a link (`O_NOFOLLOW`), and
/// removed through the descriptor of their parent (`unlinkat`): a path that is changed meanwhile leads nowhere else.
#[derive(Debug, Default)]
struct MadeDirs {
    /// The directories, innermost first.
    dirs: Vec<PathBuf>,
    /// How many of them, innermost first, go when the call opens no wallet.
    removed: usize,
    /// The device and inode of the directory they are made in, as the process sees it (links followed).
    base: Option<(u64, u64)>,
}

impl MadeDirs {
    /// What a process makes for a wallet in `folder`: the folder, and each of its parents up to the first one that is there,
    /// as `std::filesystem::create_directories` makes them. `symlink_metadata`: a link is there, whatever it leads to. A
    /// path that cannot be looked at, or below which nothing can be made, makes nothing to remove.
    fn missing(folder: &Path) -> Self {
        let mut dirs = Vec::new();
        let mut at = Some(folder);
        while let Some(dir) = at.filter(|dir| !dir.as_os_str().is_empty()) {
            match std::fs::symlink_metadata(dir) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    dirs.push(dir.to_path_buf());
                }
                Ok(_) => {
                    return match rustix::fs::stat(dir) {
                        Ok(stat)
                            if FileType::from_raw_mode(stat.st_mode) == FileType::Directory =>
                        {
                            Self {
                                removed: dirs.len(),
                                dirs,
                                base: Some((stat.st_dev, stat.st_ino)),
                            }
                        }
                        _ => Self::default(),
                    };
                }
                Err(_) => break,
            }
            at = dir.parent();
        }
        Self::default()
    }

    /// Whether there is anything to remove.
    fn is_empty(&self) -> bool {
        self.removed == 0
    }

    /// The folder alone: a restore whose backup Core found has made the folder and its parents, and a restore that
    /// fails then removes the folder and leaves the parents (`core:src/wallet/wallet.cpp:504-509`, `:525-532`).
    fn folder_only(&mut self) {
        self.removed = self.removed.min(1);
    }

    /// Removes the directories, innermost first, and forgets them. The removal stops at the first directory that stays:
    /// one that holds anything (a wallet that was made before the call failed stays with its parents, as Core leaves
    /// it), one that holds the folder of another process (`others`), which may be making its wallet there or have it
    /// open, and one that is not there as it was made. `rmdir` removes only an empty directory.
    fn remove(&mut self, others: &[PathBuf]) -> std::io::Result<()> {
        let made = std::mem::take(self);
        let (Some(base), Some(outermost)) = (made.base, made.dirs.last()) else {
            return Ok(());
        };
        let Some(within) = outermost.parent() else {
            return Ok(());
        };
        // Outermost first, each with the name it has in the one before it.
        let Some(names) = made
            .dirs
            .iter()
            .rev()
            .map(|dir| dir.file_name())
            .collect::<Option<Vec<_>>>()
        else {
            return Ok(());
        };
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let within = match rustix::fs::open(within, flags, Mode::empty()) {
            Ok(within) => within,
            Err(Errno::NOENT | Errno::NOTDIR) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let stat = rustix::fs::fstat(&within)?;
        if (stat.st_dev, stat.st_ino) != base {
            return Ok(());
        }
        let mut opened = vec![within];
        for name in &names {
            let Some(parent) = opened.last() else {
                break;
            };
            match rustix::fs::openat(parent, *name, flags | OFlags::NOFOLLOW, Mode::empty()) {
                Ok(dir) => opened.push(dir),
                // Not made, or gone: nothing is below it.
                Err(Errno::NOENT) => break,
                // Not a directory, or a link: nothing goes.
                Err(Errno::NOTDIR | Errno::LOOP) => return Ok(()),
                Err(error) => return Err(error.into()),
            }
        }
        // `opened[depth]` holds the directory `names[depth]`, which is `dirs[dirs.len() - 1 - depth]`.
        let reached = opened.len() - 1;
        for depth in (0..reached).rev() {
            let innermost_first = made.dirs.len() - 1 - depth;
            let (Some(parent), Some(name), Some(dir)) = (
                opened.get(depth),
                names.get(depth),
                made.dirs.get(innermost_first),
            ) else {
                break;
            };
            if innermost_first >= made.removed || others.iter().any(|other| other.starts_with(dir))
            {
                break;
            }
            match rustix::fs::unlinkat(parent, *name, AtFlags::REMOVEDIR) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(Errno::NOTEMPTY | Errno::EXIST | Errno::NOTDIR | Errno::BUSY) => break,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
}

/// The folders of the processes in `children` that are not closed, for [`MadeDirs::remove`].
fn folders_in_use<'a>(children: impl Iterator<Item = &'a WalletChild>) -> Vec<PathBuf> {
    children
        .filter(|one| !matches!(one.stage, Stage::Closed))
        .filter_map(|one| one.folder.clone())
        .collect()
}

/// [`folders_in_use`] of all but the process at `index`, if that one has anything made for its call.
fn others_of(children: &[WalletChild], index: usize) -> Vec<PathBuf> {
    match children.get(index) {
        Some(one) if !one.made.is_empty() => folders_in_use(
            children
                .iter()
                .enumerate()
                .filter(|(other, _)| *other != index)
                .map(|(_, other)| other),
        ),
        _ => Vec::new(),
    }
}

/// What [`Wallets::verify`] leaves to be done.
#[derive(Debug)]
pub(crate) struct Wallets {
    program: PathBuf,
    /// `-walletdir`, canonical.
    walletdir: Option<PathBuf>,
    network: MessageStart,
    common: Common,
    children: Vec<WalletChild>,
    /// `-walletnotify`.
    notify: Vec<u8>,
    /// The commands of `-walletnotify` that run and are not waited for.
    commands: Commands,
    /// The wallets of the startup that are not started yet.
    queue: VecDeque<Vec<u8>>,
    /// Whether `warmup_finished` was sent.
    pub(crate) warm: bool,
    /// With `-signer`, the launcher's ends of the links that were made since [`Wallets::signer_links`] was called last.
    signer: Option<Vec<UnixStream>>,
    /// The files made for exports whose calls have not ended.
    made: MadeFiles,
}

/// The message start of the chain (`core:src/kernel/chainparams.cpp`).
fn network(context: &StartContext<'_>) -> Result<MessageStart, Vec<u8>> {
    Ok(match context.chain {
        ChainType::Main => MessageStart::MAIN,
        ChainType::Testnet => MessageStart::TESTNET3,
        ChainType::Testnet4 => MessageStart::TESTNET4,
        ChainType::Regtest => MessageStart::REGTEST,
        ChainType::Signet => {
            let given = context
                .args
                .get_args("-signetchallenge")
                .map_err(|error| error.as_bytes().to_vec())?;
            // The start has checked that it is hex (`core:src/chainparams.cpp:99-113`).
            let bytes = given
                .first()
                .map_or(Some(DEFAULT_SIGNET), |given| {
                    std::str::from_utf8(given).ok()
                })
                .and_then(rbw_coreutil::try_parse_hex)
                .ok_or_else(|| b"-signetchallenge must be hex".to_vec())?;
            MessageStart::signet(&bytes)
        }
    })
}

/// The challenge of the default signet (`core:src/kernel/chainparams.cpp:470`).
const DEFAULT_SIGNET: &str = "512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae";

/// Runs `call` with a log, and writes into `debug.log` what it logged.
fn with_log<T>(context: &mut StartContext<'_>, call: impl FnOnce(&walletdir_log::Log) -> T) -> T {
    let lines: Arc<Mutex<Vec<LogLine>>> = Arc::default();
    let sink = Arc::clone(&lines);
    let log = walletdir_log::Log::new(move |line| {
        sink.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(line);
    });
    let result = call(&log);
    let lines = std::mem::take(&mut *lines.lock().unwrap_or_else(PoisonError::into_inner));
    for line in lines {
        // Nothing here reads a record, so that no line is private (SE-001).
        if !line.private {
            let level = match line.level {
                walletdir_log::Level::Info => Level::Info,
                walletdir_log::Level::Warning => Level::Warning,
            };
            context.log(level, line.text.as_bytes());
        }
    }
    result
}

/// A setting's value as a name, or Core's error for one that is none.
fn setting_name(value: &SettingsValue) -> Result<&[u8], Vec<u8>> {
    if value.is_str() {
        Ok(value.val_bytes())
    } else {
        Err(INVALID_SETTING.as_bytes().to_vec())
    }
}

/// Core joins a path of bytes; ours are text, and a name that is not UTF-8 is no name.
fn text_of(name: &[u8]) -> Result<&str, DatabaseError> {
    std::str::from_utf8(name).map_err(|_| {
        DatabaseError::core(
            DatabaseStatus::FailedBadPath,
            "Wallet name is not valid UTF-8",
        )
    })
}

impl Wallets {
    /// Core's `VerifyWallets`. `None` when wallets are disabled (`core:src/wallet/init.cpp:120-124`), and when the
    /// build has no wallet ([`Hooks::wallet_compiled`](crate::Hooks::wallet_compiled); `core:src/dummywallet.cpp:24`).
    pub(crate) fn verify(
        context: &mut StartContext<'_>,
        config: &EdgeConfig,
    ) -> Result<Option<Self>, Vec<u8>> {
        let fail = |error: rbw_args::ArgsError| error.as_bytes().to_vec();
        if !context.hooks.wallet_compiled() {
            context.log(Level::Info, b"No wallet support compiled in!");
            return Ok(None);
        }
        if context
            .args
            .get_bool_arg_or("-disablewallet", false)
            .map_err(fail)?
        {
            context.log(Level::Info, b"Wallet disabled!");
            return Ok(None);
        }
        let mut walletdir = None;
        if context.args.is_arg_set("-walletdir") {
            let given = context
                .args
                .get_path_arg("-walletdir", Path::new(""))
                .map_err(fail)?;
            let canonical = verify_wallet_dir(&given).map_err(String::into_bytes)?;
            context
                .args
                .force_set_arg("-walletdir", path_bytes(&canonical).to_vec());
            walletdir = Some(canonical);
        }
        let mut wallets = Self {
            program: own_binary(context.args, "-rbwwalletdbin", WALLETD)?,
            walletdir,
            network: network(context)?,
            common: Common::read(context, config)?,
            children: Vec::new(),
            notify: context.args.get_arg_or("-walletnotify", "").map_err(fail)?,
            commands: Commands::default(),
            queue: VecDeque::new(),
            warm: false,
            signer: is_set(context, "-signer")?.then(Vec::new),
            made: MadeFiles::default(),
        };
        let dir = wallets.dir(context);
        let line = format!("Using wallet directory {}", path_text(&dir));
        context.log(Level::Info, line.as_bytes());
        context.log(Level::Info, "init message: Verifying wallet(s)…".as_bytes());
        wallets.default_wallet(context)?;
        wallets.verify_list(context)?;
        Ok(Some(wallets))
    }

    /// `GetWalletDir` (`core:src/wallet/walletutil.cpp:11-30`), looked at anew every time as Core does.
    fn dir(&self, context: &StartContext<'_>) -> PathBuf {
        get_wallet_dir(self.walletdir.as_deref(), context.datadir_net)
    }

    /// The part of `MakeWalletDatabase` before the file is opened (`core:src/wallet/wallet.cpp:2995-3004`).
    fn look(
        &self,
        context: &mut StartContext<'_>,
        name: &[u8],
        options: &DatabaseOptions,
    ) -> Result<PathBuf, DatabaseError> {
        let dir = self.dir(context);
        let path = get_wallet_path(&dir, text_of(name)?)?;
        with_log(context, |log| examine(&path, options, self.network, log))?;
        Ok(path)
    }

    /// An unnamed wallet at the top of the wallet directory is opened although nothing names it
    /// (`core:src/wallet/load.cpp:57-73`).
    fn default_wallet(&self, context: &mut StartContext<'_>) -> Result<(), Vec<u8>> {
        if context.args.is_arg_set("-wallet") {
            return Ok(());
        }
        let options = DatabaseOptions {
            require_existing: true,
            require_create: false,
            verify: false,
        };
        if self.look(context, b"", &options).is_err() {
            return Ok(());
        }
        let client_name = context.client_name;
        context
            .args
            .update_rw_setting("wallet", client_name, |value| {
                *value = SettingsValue::array();
                value.push(SettingsValue::str("")).ok()?;
                Some(SettingsAction::SkipWrite)
            })
            .map_err(|error| error.as_bytes().to_vec())?;
        Ok(())
    }

    fn verify_list(&mut self, context: &mut StartContext<'_>) -> Result<(), Vec<u8>> {
        let dir = self.dir(context);
        let mut paths: Vec<PathBuf> = Vec::new();
        for value in context.args.get_settings_list("-wallet") {
            let name = setting_name(&value)?.to_vec();
            let path = abs_path_join(&dir, &path_of(&name));
            if paths.iter().any(|seen| is_same_path(seen, &path)) {
                context.init_warning(
                    &[b"Ignoring duplicate -wallet ", name.as_slice(), b"."].concat(),
                );
                continue;
            }
            paths.push(path);
            let options = DatabaseOptions {
                require_existing: true,
                require_create: false,
                verify: true,
            };
            match self.look(context, &name, &options) {
                Ok(_) => self.queue.push_back(name),
                Err(error) if error.status == DatabaseStatus::FailedNotFound => {
                    let text = format!("Skipping -wallet path that doesn't exist. {}", error.text);
                    context.init_warning(text.as_bytes());
                }
                // Its warning comes when it is loaded.
                Err(error) if error.status == DatabaseStatus::FailedLegacyDisabled => {
                    self.queue.push_back(name);
                }
                Err(error) => return Err(error.text.into_bytes()),
            }
        }
        Ok(())
    }

    /// Where the wallet of a call is, or what Core finds wrong with it.
    fn place(
        &self,
        context: &mut StartContext<'_>,
        name: &[u8],
        purpose: WalletPurpose,
    ) -> WalletPlace {
        let found = match purpose {
            WalletPurpose::Create => self
                .look(
                    context,
                    name,
                    &DatabaseOptions {
                        require_existing: false,
                        require_create: true,
                        verify: true,
                    },
                )
                .map_err(|error| (status_of(error.status), error.text)),
            WalletPurpose::Load | WalletPurpose::Startup => {
                self.place_to_load(context, name, /* there */ true)
            }
            WalletPurpose::Restore => self.place_to_load(context, name, /* there */ false),
        };
        match found {
            Ok(path) => WalletPlace::Folder(path),
            Err((status, text)) => WalletPlace::Refused { status, text },
        }
    }

    /// `LoadWallet` (`core:src/wallet/wallet.cpp:374-385`) up to the file. A wallet that is open has been found by the edge, but
    /// for one whose `loadwallet` is not answered yet. A wallet that is restored is not `there` yet: only the rules for names
    /// are applied.
    fn place_to_load(
        &self,
        context: &mut StartContext<'_>,
        name: &[u8],
        there: bool,
    ) -> Result<PathBuf, Refusal> {
        for one in &self.children {
            if one.name == name && !matches!(one.stage, Stage::Closed) {
                return Err(if matches!(one.stage, Stage::Open) {
                    let name = String::from_utf8_lossy(name);
                    (
                        WalletStatus::AlreadyLoaded,
                        format!("Wallet \"{name}\" is already loaded."),
                    )
                } else {
                    (WalletStatus::Load, "Wallet already loading.".to_owned())
                });
            }
        }
        let options = DatabaseOptions {
            require_existing: true,
            require_create: false,
            verify: true,
        };
        let found = if there {
            self.look(context, name, &options)
        } else {
            text_of(name).and_then(|name| get_wallet_path(&self.dir(context), name))
        };
        found.map_err(|error| (status_of(error.status), error.text))
    }

    /// Starts a process and greets it.
    fn start(
        &mut self,
        context: &mut StartContext<'_>,
        (id, name, purpose): (u64, Vec<u8>, WalletPurpose),
        place: WalletPlace,
        backup: Option<Vec<u8>>,
    ) -> Result<(), Vec<u8>> {
        let open = self
            .children
            .iter()
            .filter(|one| !matches!(one.stage, Stage::Closed))
            .count();
        if open >= MAX_WALLETS {
            return Err(
                format!("Too many wallets are loaded (at most {MAX_WALLETS}).").into_bytes(),
            );
        }
        let mut child = OwnChild::start(WALLETD, self.program.clone())?;
        if let Err(error) = child.bound_writes(WRITE_AT_MOST) {
            child.kill();
            let reason = sys_error_string(&error);
            return Err(format!("Unable to start {WALLETD}: {reason}").into_bytes());
        }
        // The name is not in the line: what a wallet is called is the operator's.
        let line = format!(
            "Started {WALLETD} (pid {}, environment: {}).",
            child.pid(),
            crate::exec::child_environment_names(&[])
        );
        context.log(Level::Info, line.as_bytes());
        let hello = Message::Hello(Hello::new(Role::Launcher, BUILD_IDENTITY));
        if let Err(text) = child.deliver(context, &hello) {
            // LA-215: the signal that asked for shutdown ended the process while it was being started. A wallet of the
            // startup is not loaded then and the shutdown goes on; a start that the edge asked for is answered as
            // failed, with the line.
            let Some(line) = child
                .stop_end_text(context.signals)
                .filter(|_| child.went_with_stop)
            else {
                return Err(text);
            };
            context.log(Level::Info, &line);
            return if purpose == WalletPurpose::Startup {
                Ok(())
            } else {
                Err(line)
            };
        }
        let folder = match &place {
            WalletPlace::Folder(folder) => Some(folder.clone()),
            WalletPlace::Refused { .. } => None,
        };
        self.children.push(WalletChild {
            child,
            id,
            name,
            purpose,
            stage: Stage::Greeted {
                deadline: Instant::now() + HELLO_TIMEOUT,
                place,
            },
            channel_ended: None,
            backup,
            folder,
            made: MadeDirs::default(),
        });
        Ok(())
    }

    /// The edge asks for a process (`wallet_start`), with the backup a restore reads.
    pub(crate) fn requested(
        &mut self,
        context: &mut StartContext<'_>,
        edge: &mut OwnChild,
        chain: &mut OwnChild,
        (id, name, purpose): (u64, Vec<u8>, WalletPurpose),
        backup: Option<Vec<u8>>,
    ) -> Result<(), Vec<u8>> {
        // A process that has ended is none, also if its end is not yet seen.
        self.turn(context, edge, chain)?;
        let place = self.place(context, &name, purpose);
        let backup = backup.filter(|_| purpose == WalletPurpose::Restore);
        match self.start(context, (id, name, purpose), place, backup) {
            Ok(()) => Ok(()),
            Err(text) => start_failed(context, edge, id, &text),
        }
    }

    /// The edge asks for a file for the process of a wallet that is open (`file_open`, LA-205): it is opened and handed to
    /// the process, or the process is told why there is none, and then the edge is told that it can make the call. A
    /// wallet that has no process gets nothing: the call finds it gone.
    pub(crate) fn file_open(
        &mut self,
        context: &mut StartContext<'_>,
        edge: &mut OwnChild,
        (id, wallet, path, access): (u64, Vec<u8>, Vec<u8>, FileAccess),
    ) -> Result<(), Vec<u8>> {
        let one = self.children.iter_mut().find(|one| {
            one.name == wallet
                && one.child.configured
                && matches!(one.stage, Stage::Configured { .. } | Stage::Open)
        });
        if let Some(one) = one {
            let opened = handoff::open(&path, access, one.folder.as_deref());
            let file = opened.map(|(file, made)| {
                if made && access == FileAccess::Create {
                    self.made.add(id, &path, &file);
                }
                file
            });
            if let Err(text) = one.child.deliver_file(context, id, file) {
                one.failed(context, edge, &text)?;
            }
        }
        edge.deliver(context, &Message::FileReady { id })
    }

    /// The edge says that the call of a `file_open` for an export has ended, and whether it failed: then the file made for
    /// it goes, as Core's export removes it (`core:src/wallet/export.cpp:60-62`). The edge is answered once it is gone, so
    /// that the client finds the path as Core leaves it.
    pub(crate) fn file_close(
        &mut self,
        context: &mut StartContext<'_>,
        edge: &mut OwnChild,
        id: u64,
        remove: bool,
    ) -> Result<(), Vec<u8>> {
        if let Err(error) = self.made.close(id, remove) {
            let reason = sys_error_string(&error);
            let line = format!("Unable to remove the file of an export that failed: {reason}");
            context.log(Level::Warning, line.as_bytes());
        }
        edge.deliver(context, &Message::FileReady { id })
    }

    /// `listwalletdir` (`wallet_dir_query`, LA-202): `core:src/wallet/rpc/wallet.cpp:163-179`.
    pub(crate) fn list_dir(
        &self,
        context: &mut StartContext<'_>,
        edge: &mut OwnChild,
        id: u64,
    ) -> Result<(), Vec<u8>> {
        let dir = self.dir(context);
        let wallets = with_log(context, |log| list_databases(&dir, self.network, log))
            .into_iter()
            .map(|(path, format)| WalletDirEntry {
                name: path_bytes(&path).to_vec(),
                legacy: format == Format::Bdb,
            })
            .collect();
        let answer = Message::WalletDirAnswer { id, wallets };
        if answer.encode().is_err() {
            return start_failed(
                context,
                edge,
                id,
                b"There are too many wallets in the wallet directory to list them",
            );
        }
        edge.deliver(context, &answer)
    }

    /// One step of `LoadWallets`. `true` once, when the last wallet of the startup is open and `warmup_finished` was
    /// sent to the edge.
    pub(crate) fn startup_turn(
        &mut self,
        context: &mut StartContext<'_>,
        edge: &mut OwnChild,
    ) -> Result<bool, Vec<u8>> {
        if self.warm {
            return Ok(false);
        }
        let opening = self.children.iter().any(|one| {
            one.purpose == WalletPurpose::Startup
                && matches!(one.stage, Stage::Greeted { .. } | Stage::Configured { .. })
        });
        if opening {
            return Ok(false);
        }
        while let Some(name) = self.queue.pop_front() {
            let options = DatabaseOptions {
                require_existing: true,
                require_create: false,
                verify: false,
            };
            let path = match self.look(context, &name, &options) {
                Ok(path) => path,
                Err(error) if error.status == DatabaseStatus::FailedNotFound => continue,
                Err(error) if error.status == DatabaseStatus::FailedLegacyDisabled => {
                    context.init_warning(error.text.as_bytes());
                    continue;
                }
                Err(error) => return Err(error.text.into_bytes()),
            };
            context.log(Level::Info, "init message: Loading wallet…".as_bytes());
            let place = WalletPlace::Folder(path);
            self.start(context, (0, name, WalletPurpose::Startup), place, None)?;
            return Ok(false);
        }
        edge.deliver(context, &Message::WarmupFinished)?;
        self.warm = true;
        Ok(true)
    }

    /// One turn for what the processes say and for those that have ended.
    pub(crate) fn turn(
        &mut self,
        context: &mut StartContext<'_>,
        edge: &mut OwnChild,
        chain: &mut OwnChild,
    ) -> Result<(), Vec<u8>> {
        let mut kept = Vec::with_capacity(self.children.len());
        let mut outcome = Ok(());
        for line in self.commands.reap() {
            context.log(Level::Warning, &line);
        }
        let mut pending: VecDeque<WalletChild> = std::mem::take(&mut self.children).into();
        while let Some(mut one) = pending.pop_front() {
            one.child.log_lines(context);
            if outcome.is_ok() {
                // Only a process with something made for its call needs to know the others.
                let others = if one.made.is_empty() {
                    Vec::new()
                } else {
                    folders_in_use(kept.iter().chain(&pending))
                };
                match self.hear(context, edge, chain, &mut one, &others) {
                    Ok(true) => {}
                    // A process that ended in its call, without an answer: once it is gone, what was made for it goes.
                    Ok(false) => {
                        one.remove_made(context, &others);
                        continue;
                    }
                    Err(text) => outcome = Err(text),
                }
            }
            kept.push(one);
        }
        self.children = kept;
        outcome
    }

    /// What one process says. `false` when it is gone and needs no more. `others` are the folders of the other processes
    /// ([`MadeDirs::remove`]).
    fn hear(
        &mut self,
        context: &mut StartContext<'_>,
        edge: &mut OwnChild,
        chain: &mut OwnChild,
        one: &mut WalletChild,
        others: &[PathBuf],
    ) -> Result<bool, Vec<u8>> {
        // Seen before the channel is read: what a process said before it exited is read before its end is judged.
        let gone = match one.child.try_exit() {
            Ok(status) => status.is_some(),
            Err(text) => return one.failed(context, edge, &text).map(|()| false),
        };
        let at_most = if gone { usize::MAX } else { MESSAGES };
        for _ in 0..at_most {
            match one.child.read_ready(context) {
                Ok(None) => break,
                Ok(Some(message)) => {
                    if let Err(text) = self.said(context, edge, chain, one, others, message)? {
                        one.failed(context, edge, &text)?;
                        return Ok(true);
                    }
                }
                Err(RecvError::Closed) => {
                    one.channel_ended.get_or_insert_with(Instant::now);
                    break;
                }
                Err(error) => {
                    let text = one.child.broken(&error);
                    one.failed(context, edge, &text)?;
                    one.channel_ended.get_or_insert_with(Instant::now);
                    break;
                }
            }
        }
        if gone {
            return one.ended(context, edge).map(|()| false);
        }
        if one
            .channel_ended
            .is_some_and(|at| at.elapsed() >= EXIT_AFTER_CLOSE)
        {
            one.child.kill();
            return one.ended(context, edge).map(|()| false);
        }
        if let Stage::Greeted { deadline, .. } = one.stage
            && Instant::now() >= deadline
        {
            let text = one.child.late("its hello");
            one.failed(context, edge, &text)?;
            one.child.kill();
        }
        Ok(true)
    }

    /// One message of a process. The outer error ends the launcher, the inner one the process.
    fn said(
        &mut self,
        context: &mut StartContext<'_>,
        edge: &mut OwnChild,
        chain: &mut OwnChild,
        one: &mut WalletChild,
        others: &[PathBuf],
        message: Message,
    ) -> Result<Result<(), Vec<u8>>, Vec<u8>> {
        match (message, &one.stage) {
            (Message::Hello(hello), Stage::Greeted { .. }) => {
                if let Err(mismatch) = hello.check(Role::Wallet, BUILD_IDENTITY) {
                    return Ok(Err(one.child.mismatch(&mismatch)));
                }
                self.configure(context, edge, chain, one)
            }
            // `initWarning` of `LoadWallets` (`core:src/wallet/load.cpp:149`), else one line (LA-007).
            (Message::Warning { text }, stage) => {
                if one.purpose == WalletPurpose::Startup
                    && matches!(stage, Stage::Configured { .. })
                {
                    context.init_warning(text.as_bytes());
                } else {
                    context.log(Level::Warning, text.as_bytes());
                }
                Ok(Ok(()))
            }
            (Message::InitError { text }, Stage::Configured { .. })
                if one.purpose == WalletPurpose::Startup =>
            {
                // This is the failure: how the process ends is not judged beside it.
                one.child.failed = true;
                one.stage = Stage::Closed;
                Err(text.into_bytes())
            }
            (Message::WalletOpened { load_on_startup }, Stage::Configured { .. }) => {
                // The wallet is in its folder: nothing of it is ever removed.
                one.made = MadeDirs::default();
                let stage = std::mem::replace(&mut one.stage, Stage::Open);
                if let Stage::Configured {
                    edge_end: Some(edge_end),
                } = stage
                {
                    let wallet = one.name.clone();
                    edge.deliver(context, &Message::WalletStarted { id: 0, wallet })?;
                    edge.deliver_link(context, Role::Wallet, edge_end)?;
                }
                Ok(settings(context, one, load_on_startup))
            }
            (Message::WalletClosed { load_on_startup }, Stage::Configured { .. } | Stage::Open) => {
                // A call that opened no wallet: what was made for it goes before the client has the answer, which the
                // process gives once `settings_updated` is there.
                if matches!(one.stage, Stage::Configured { .. }) {
                    one.remove_made(context, others);
                }
                one.stage = Stage::Closed;
                Ok(settings(context, one, load_on_startup))
            }
            (
                Message::WalletTransaction { txid, block },
                Stage::Configured { .. } | Stage::Open | Stage::Closed,
            ) => {
                self.notified(context, &one.name, &txid, block.as_ref());
                Ok(Ok(()))
            }
            // Its lines before it are in `debug.log` already: a message is taken only after them (LA-214).
            (Message::LogSync { seq }, Stage::Configured { .. } | Stage::Open | Stage::Closed) => {
                Ok(one.child.answer(context, &Message::LogSynced { seq }))
            }
            (other, _) => Ok(Err(one.child.unexpected(&other))),
        }
    }

    /// A transaction of a wallet came in or changed (LA-123).
    fn notified(
        &mut self,
        context: &mut StartContext<'_>,
        wallet: &[u8],
        txid: &TxidText,
        block: Option<&(BlockHashText, u32)>,
    ) {
        let command = wallet_command(&self.notify, txid, block, wallet);
        if let Some(line) = self.commands.start(command) {
            context.log(Level::Warning, &line);
        }
    }

    /// The process has said who it is: what it is told, and the ends of its pairs.
    fn configure(
        &mut self,
        context: &mut StartContext<'_>,
        edge: &mut OwnChild,
        chain: &mut OwnChild,
        one: &mut WalletChild,
    ) -> Result<Result<(), Vec<u8>>, Vec<u8>> {
        let closed = Stage::Configured { edge_end: None };
        let Stage::Greeted { place, .. } = std::mem::replace(&mut one.stage, closed) else {
            return Ok(Err(b"rbw-walletd was greeted twice".to_vec()));
        };
        let pair = || {
            UnixStream::pair().map_err(|error| {
                let reason = sys_error_string(&error);
                format!("Unable to start {WALLETD}: socket pair: {reason}").into_bytes()
            })
        };
        let ((edge_end, wallet_end), (chain_end, wallet_chain_end)) = match (pair(), pair()) {
            (Ok(edge), Ok(chain)) => (edge, chain),
            (Err(text), _) | (_, Err(text)) => return Ok(Err(text)),
        };
        let signer_end = match self.signer.as_mut().map(|_| signer::link()) {
            None => None,
            Some(Ok(link)) => Some(link),
            Some(Err(error)) => {
                let reason = sys_error_string(&error);
                let text = format!("Unable to start {WALLETD}: socket pair: {reason}");
                return Ok(Err(text.into_bytes()));
            }
        };
        let config = WalletConfig {
            chain: self.common.chain,
            magic: self.network.0,
            client_name: self.common.client_name.clone(),
            wallet: one.name.clone(),
            purpose: one.purpose,
            place,
            restore_to: (one.purpose == WalletPurpose::Restore)
                .then(|| abs_path_join(&self.dir(context), &path_of(&one.name))),
            net_datadir: context.datadir_net.to_path_buf(),
            allow_network_fs: self.common.allow_network_fs,
            allow_fs: self.common.allow_fs,
            force_journal: self.common.force_journal.contains(&one.name),
            threads: self.common.threads,
            signer: signer_end.is_some(),
            signer_any_transaction: self.common.signer_any_transaction,
            options: self.common.options.clone(),
            deprecated_rpc: self.common.deprecated_rpc.clone(),
            log: self.common.log.clone(),
        };
        // Looked at as the process is told its folder, before it can make anything: what is missing now is what it makes.
        // With `-rbwallowfs` it makes nothing before its call, and makes and removes in it what Core does.
        if !self.common.allow_fs
            && matches!(one.purpose, WalletPurpose::Create | WalletPurpose::Restore)
            && let Some(folder) = &one.folder
        {
            one.made = MadeDirs::missing(folder);
        }
        let told = one
            .child
            .deliver(context, &Message::WalletConfig(Box::new(config)))
            .and_then(|()| one.child.deliver_link(context, Role::Edge, wallet_end))
            .and_then(|()| {
                one.child
                    .deliver_link(context, Role::Chain, wallet_chain_end)
            })
            .and_then(|()| match signer_end {
                None => Ok(()),
                Some((ours, theirs)) => {
                    self.signer.get_or_insert_default().push(ours);
                    one.child.deliver_link(context, Role::Launcher, theirs)
                }
            });
        if told.is_err() {
            return Ok(told);
        }
        // The backup of a restore, under the edge's number, which its call names (LA-205).
        if let Some(backup) = one.backup.take() {
            let file = handoff::open(&backup, FileAccess::Read, None).map(|(file, _)| file);
            // A backup that Core finds there (`fs::exists`) is copied into the folder made for it (`core:src/wallet/wallet.cpp:480-513`):
            // what Core leaves of a restore that fails from there on is the parents of the folder.
            if !matches!(file, Err((_, FileStage::Status))) {
                one.made.folder_only();
            }
            let handed = one.child.deliver_file(context, one.id, file);
            if handed.is_err() {
                return Ok(handed);
            }
        }
        one.child.configured = true;
        chain.deliver_link(context, Role::Wallet, chain_end)?;
        if one.purpose == WalletPurpose::Startup {
            one.stage = Stage::Configured {
                edge_end: Some(edge_end),
            };
            return Ok(Ok(()));
        }
        let (id, wallet) = (one.id, one.name.clone());
        edge.deliver(context, &Message::WalletStarted { id, wallet })?;
        edge.deliver_link(context, Role::Wallet, edge_end)?;
        // The edge has its answer.
        one.id = 0;
        Ok(Ok(()))
    }

    /// The launcher's ends of the links to processes that were configured since the last call.
    pub(crate) fn signer_links(&mut self) -> Vec<UnixStream> {
        self.signer.as_mut().map(std::mem::take).unwrap_or_default()
    }

    /// The processes, for what is done with all children.
    pub(crate) fn children(&self) -> impl Iterator<Item = &OwnChild> {
        self.children.iter().map(|one| &one.child)
    }

    /// While the edge stops: what a call that is not answered yet waits for.
    pub(crate) fn settle(&mut self, context: &mut StartContext<'_>) {
        let mut children = std::mem::take(&mut self.children);
        for index in 0..children.len() {
            let others = others_of(&children, index);
            let Some(one) = children.get_mut(index) else {
                break;
            };
            one.child.log_lines(context);
            // As many as in a turn: this is called again and again while the edge stops, and a process that says
            // without end would otherwise hold the stop.
            for _ in 0..MESSAGES {
                let Ok(Some(message)) = one.child.read_ready(context) else {
                    break;
                };
                let load_on_startup = match (message, &one.stage) {
                    (Message::WalletTransaction { txid, block }, _) => {
                        self.notified(context, &one.name, &txid, block.as_ref());
                        continue;
                    }
                    (
                        Message::WalletOpened { load_on_startup },
                        Stage::Configured { edge_end: None },
                    ) => {
                        one.made = MadeDirs::default();
                        one.stage = Stage::Open;
                        load_on_startup
                    }
                    (Message::WalletClosed { load_on_startup }, _) => {
                        // As in a turn ([`Wallets::said`]).
                        if matches!(one.stage, Stage::Configured { .. }) {
                            one.remove_made(context, &others);
                        }
                        one.stage = Stage::Closed;
                        load_on_startup
                    }
                    (Message::Warning { text }, _) => {
                        context.log(Level::Warning, text.as_bytes());
                        continue;
                    }
                    (Message::LogSync { seq }, _) => {
                        if one
                            .child
                            .answer(context, &Message::LogSynced { seq })
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                    // Its end is judged when it is stopped.
                    _ => continue,
                };
                // One that does not get it is gone.
                let _ = settings(context, one, load_on_startup);
            }
        }
        self.children = children;
    }

    /// LA-207: they close their wallets and exit. All are asked, and then each is waited for, with `meanwhile` again and again.
    pub(crate) fn stop(
        &mut self,
        context: &mut StartContext<'_>,
        mut meanwhile: impl FnMut(&mut StartContext<'_>),
    ) -> Result<(), Vec<u8>> {
        for one in &mut self.children {
            one.child.ask_to_stop();
        }
        let mut outcome = Ok(());
        for one in &mut self.children {
            let stopped = one.child.stop_with(context, &mut meanwhile);
            // A process that exits after it has closed its wallet has not been told to.
            if outcome.is_ok() && !matches!(one.stage, Stage::Closed) {
                outcome = stopped;
            }
        }
        // A call that was not done when its process ended, as one in a turn: what was made for it goes. A wallet that
        // was opened without the launcher hearing of it is in its folder, which therefore stays.
        for index in 0..self.children.len() {
            let others = others_of(&self.children, index);
            if let Some(one) = self.children.get_mut(index)
                && matches!(one.stage, Stage::Configured { .. })
            {
                one.remove_made(context, &others);
            }
        }
        self.children.clear();
        outcome
    }
}

/// The categories a wallet process is told of: those of the edge's that write debug lines. The wallet process writes
/// the debug lines of every category it is told of, and one at `info` writes none (`core:src/logging.cpp:161-172`);
/// the edge, not the wallet, answers `logging`, which lists that one as active.
fn debug_categories(log: &[rbw_ipc::LogCategory]) -> Vec<rbw_ipc::LogCategory> {
    log.iter()
        .filter(|category| category.level != rbw_ipc::LogLevel::Info)
        .cloned()
        .collect()
}

/// Whether an option that is a command is set to one.
fn is_set(context: &StartContext<'_>, name: &str) -> Result<bool, Vec<u8>> {
    let command = context
        .args
        .get_arg_or(name, "")
        .map_err(|error| error.as_bytes().to_vec())?;
    Ok(!command.is_empty())
}

impl Common {
    fn read(context: &StartContext<'_>, config: &EdgeConfig) -> Result<Self, Vec<u8>> {
        let fail = |error: rbw_args::ArgsError| error.as_bytes().to_vec();
        let mut options = Vec::new();
        for name in OPTIONS {
            if let Some(value) = context.args.get_arg(name).map_err(fail)? {
                options.push(WalletOption {
                    name: name.to_owned(),
                    value,
                });
            }
        }
        for name in COMMANDS {
            if is_set(context, name)? {
                options.push(WalletOption {
                    name: name.to_owned(),
                    value: b"1".to_vec(),
                });
            }
        }
        let deprecated_rpc = context.args.get_args("-deprecatedrpc").map_err(fail)?;
        // Read even when the conformance hook already says yes, so that a value the option cannot take is an error in
        // either build.
        let network_fs = context
            .args
            .get_bool_arg_or("-rbwallownetfs", false)
            .map_err(fail)?;
        Ok(Self {
            signer_any_transaction: context.hooks.signer_any_transaction(),
            chain: config.chain,
            client_name: config.client_name.clone(),
            threads: config.limits.rpc_threads,
            options,
            deprecated_rpc,
            allow_network_fs: network_fs || context.hooks.wallets_on_shared_fs(),
            allow_fs: context
                .args
                .get_bool_arg_or("-rbwallowfs", false)
                .map_err(fail)?,
            force_journal: context.args.get_args("-rbwforcejournal").map_err(fail)?,
            log: debug_categories(&config.log),
        })
    }
}

impl WalletChild {
    /// The call of the process opened no wallet: what was made for it goes ([`MadeDirs::remove`]). A process that was never
    /// told its folder has nothing made for it. A removal that fails is a line of `debug.log`, without the path: what a
    /// wallet is called is the operator's.
    fn remove_made(&mut self, context: &mut StartContext<'_>, others: &[PathBuf]) {
        if let Err(error) = self.made.remove(others) {
            let reason = sys_error_string(&error);
            let line = format!(
                "Unable to remove the folder made for a wallet that was not opened: {reason}"
            );
            context.log(Level::Warning, line.as_bytes());
        }
    }

    /// Something is wrong with the process, which is to end: the edge's request is answered, an open wallet is gone, and
    /// a wallet of the startup ends the launcher.
    fn failed(
        &mut self,
        context: &mut StartContext<'_>,
        edge: &mut OwnChild,
        text: &[u8],
    ) -> Result<(), Vec<u8>> {
        let stage = std::mem::replace(&mut self.stage, Stage::Closed);
        match stage {
            Stage::Closed => {
                context.log(Level::Error, text);
                Ok(())
            }
            Stage::Open => {
                context.log(Level::Error, text);
                let wallet = self.name.clone();
                edge.deliver(context, &Message::WalletGone { wallet })
            }
            _ if self.purpose == WalletPurpose::Startup => Err(text.to_vec()),
            _ => {
                context.log(Level::Error, text);
                if self.id != 0 {
                    start_failed(context, edge, self.id, text)?;
                }
                Ok(())
            }
        }
    }

    /// The process has exited, or was killed.
    fn ended(
        &mut self,
        context: &mut StartContext<'_>,
        edge: &mut OwnChild,
    ) -> Result<(), Vec<u8>> {
        let status = self.child.try_exit().ok().flatten();
        self.child.finish(context);
        let clean = status.is_some_and(|status| status.success());
        let expected = match self.stage {
            Stage::Closed => clean,
            // Before anything was opened, an exit is how a process goes whose call came to nothing: the edge let its
            // link go before it sent one.
            Stage::Configured { .. } => clean && self.purpose != WalletPurpose::Startup,
            Stage::Greeted { .. } | Stage::Open => false,
        };
        if expected {
            return Ok(());
        }
        // LA-215: the signal that asked for shutdown ended the process while it was being started. Its end is part of
        // that shutdown: a wallet of the startup ends nothing, and a start that the edge asked for is answered as
        // failed, with the line.
        if let Stage::Greeted { .. } = self.stage
            && let Some(line) = self.child.stop_end_text(context.signals)
        {
            context.log(Level::Info, &line);
            self.stage = Stage::Closed;
            return if self.id == 0 {
                Ok(())
            } else {
                start_failed(context, edge, self.id, &line)
            };
        }
        let text = self.child.end_text();
        self.failed(context, edge, &text)
    }
}

fn start_failed(
    context: &mut StartContext<'_>,
    edge: &mut OwnChild,
    id: u64,
    text: &[u8],
) -> Result<(), Vec<u8>> {
    let text = String::from_utf8_lossy(text).into_owned();
    edge.deliver(context, &Message::WalletStartFailed { id, text })
}

/// `UpdateWalletSetting` (`core:src/wallet/wallet.cpp:99-145`), and the answer to the process. The warning about an update that
/// failed is the process's to give.
fn settings(
    context: &mut StartContext<'_>,
    one: &mut WalletChild,
    load_on_startup: Option<bool>,
) -> Result<(), Vec<u8>> {
    let name = one.name.clone();
    let client_name = context.client_name;
    let ok = match load_on_startup {
        None => Ok(true),
        Some(true) => context
            .args
            .update_rw_setting("wallet", client_name, |value| add_setting(value, &name)),
        Some(false) => context
            .args
            .update_rw_setting("wallet", client_name, |value| remove_setting(value, &name)),
    };
    context.log_args();
    let ok = match ok {
        Ok(ok) => ok,
        Err(error) => {
            context.log(Level::Warning, error.as_bytes());
            false
        }
    };
    one.child.answer(context, &Message::SettingsUpdated { ok })
}

/// `AddWalletSetting`'s change (`core:src/wallet/wallet.cpp:99-110`).
fn add_setting(value: &mut SettingsValue, name: &[u8]) -> Option<SettingsAction> {
    if !value.is_array() {
        *value = SettingsValue::array();
    }
    if value
        .values()
        .iter()
        .any(|one| one.is_str() && one.val_bytes() == name)
    {
        return Some(SettingsAction::SkipWrite);
    }
    value.push(SettingsValue::str(name)).ok()?;
    Some(SettingsAction::Write)
}

/// `RemoveWalletSetting`'s change (`core:src/wallet/wallet.cpp:112-132`).
fn remove_setting(value: &mut SettingsValue, name: &[u8]) -> Option<SettingsAction> {
    if !value.is_array() {
        if name.is_empty() && value.is_null() {
            // An empty list keeps the unnamed wallet from being opened by itself.
            *value = SettingsValue::array();
            return Some(SettingsAction::Write);
        }
        return Some(SettingsAction::SkipWrite);
    }
    let mut kept = SettingsValue::array();
    for one in value.values() {
        if !one.is_str() || one.val_bytes() != name {
            kept.push(one.clone()).ok()?;
        }
    }
    if kept.len() == value.len() {
        return Some(SettingsAction::SkipWrite);
    }
    *value = kept;
    Some(SettingsAction::Write)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn list(names: &[&str]) -> SettingsValue {
        let mut value = SettingsValue::array();
        for name in names {
            value.push(SettingsValue::str(*name)).unwrap();
        }
        value
    }

    #[test]
    fn a_wallet_process_is_told_of_the_categories_that_write_debug_lines() {
        use rbw_ipc::{LogCategory, LogLevel};
        let category = |name: &str, level| LogCategory {
            name: name.to_owned(),
            level,
        };
        let edge = [
            category("net", LogLevel::Info),
            category("selectcoins", LogLevel::Trace),
            category("walletdb", LogLevel::Debug),
            category("zmq", LogLevel::Info),
        ];
        assert_eq!(
            debug_categories(&edge),
            [
                category("selectcoins", LogLevel::Trace),
                category("walletdb", LogLevel::Debug),
            ]
        );
    }

    #[test]
    fn a_name_is_added_to_the_setting_once() {
        let mut value = SettingsValue::default();
        assert_eq!(add_setting(&mut value, b"a"), Some(SettingsAction::Write));
        assert_eq!(add_setting(&mut value, b""), Some(SettingsAction::Write));
        assert_eq!(value, list(&["a", ""]));
        assert_eq!(
            add_setting(&mut value, b"a"),
            Some(SettingsAction::SkipWrite)
        );
        assert_eq!(value, list(&["a", ""]));
        // What is no list is replaced (`core:src/wallet/wallet.cpp:102`).
        let mut value = SettingsValue::str("b");
        assert_eq!(add_setting(&mut value, b"a"), Some(SettingsAction::Write));
        assert_eq!(value, list(&["a"]));
    }

    #[test]
    fn a_name_is_taken_out_of_the_setting() {
        let mut value = list(&["a", "", "a", "b"]);
        assert_eq!(
            remove_setting(&mut value, b"a"),
            Some(SettingsAction::Write)
        );
        assert_eq!(value, list(&["", "b"]));
        assert_eq!(
            remove_setting(&mut value, b"a"),
            Some(SettingsAction::SkipWrite)
        );
        // The unnamed wallet, which no setting names, and any other.
        let mut value = SettingsValue::default();
        assert_eq!(
            remove_setting(&mut value, b"a"),
            Some(SettingsAction::SkipWrite)
        );
        assert!(value.is_null());
        assert_eq!(remove_setting(&mut value, b""), Some(SettingsAction::Write));
        assert_eq!(value, list(&[]));
        let mut value = SettingsValue::bool(false);
        assert_eq!(
            remove_setting(&mut value, b""),
            Some(SettingsAction::SkipWrite)
        );
        assert_eq!(value, SettingsValue::bool(false));
    }

    #[test]
    fn the_default_signet_is_cores() {
        let challenge = rbw_coreutil::try_parse_hex(DEFAULT_SIGNET).unwrap();
        assert_eq!(
            MessageStart::signet(&challenge),
            MessageStart([0x0a, 0x03, 0xcf, 0x40])
        );
    }

    /// A directory that removes itself.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "rbw-wallets-{name}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// What the process makes before it is confined (`rbw-walletproc`'s `private_dir`).
    fn make(made: &MadeDirs) {
        if let Some(folder) = made.dirs.first() {
            std::fs::create_dir_all(folder).unwrap();
        }
    }

    #[test]
    fn the_folder_and_its_missing_parents_are_made_for_the_call() {
        let temp = TempDir::new("missing");
        let folder = temp.path("a/b/c");
        std::fs::create_dir(temp.path("a")).unwrap();
        let made = MadeDirs::missing(&folder);
        assert_eq!(made.dirs, [folder.clone(), temp.path("a/b")]);
        assert_eq!(made.removed, 2);
        // A folder that is there, and a link where it would be, whatever the link leads to, are not made.
        std::fs::create_dir_all(&folder).unwrap();
        assert!(MadeDirs::missing(&folder).is_empty());
        std::os::unix::fs::symlink(temp.path("nowhere"), temp.path("link")).unwrap();
        assert!(MadeDirs::missing(&temp.path("link")).is_empty());
        // A link on the way is there: what is made through it is the folder alone.
        std::os::unix::fs::symlink(temp.path("a"), temp.path("to-a")).unwrap();
        assert_eq!(
            MadeDirs::missing(&temp.path("to-a/w")).dirs,
            [temp.path("to-a/w")]
        );
        // Below a file nothing can be made.
        std::fs::write(temp.path("file"), b"").unwrap();
        assert!(MadeDirs::missing(&temp.path("file/w")).is_empty());
    }

    #[test]
    fn what_was_made_goes_innermost_first_and_what_was_there_stays() {
        let temp = TempDir::new("removed");
        std::fs::create_dir(temp.path("there")).unwrap();
        let mut made = MadeDirs::missing(&temp.path("there/a/b"));
        make(&made);
        made.remove(&[]).unwrap();
        assert!(!temp.path("there/a").exists());
        assert!(temp.path("there").is_dir());
        assert!(made.is_empty() && made.dirs.is_empty(), "forgotten");
        // What was never made is no error, and a parent made on the way still goes.
        let mut made = MadeDirs::missing(&temp.path("there/a/b"));
        std::fs::create_dir(temp.path("there/a")).unwrap();
        made.remove(&[]).unwrap();
        assert!(!temp.path("there/a").exists());
        // A restore keeps the parents, as Core's.
        let mut made = MadeDirs::missing(&temp.path("there/a/b"));
        make(&made);
        made.folder_only();
        made.remove(&[]).unwrap();
        assert!(!temp.path("there/a/b").exists());
        assert!(temp.path("there/a").is_dir());
    }

    #[test]
    fn a_folder_that_holds_anything_stays_with_its_parents() {
        let temp = TempDir::new("full");
        let mut made = MadeDirs::missing(&temp.path("a/b"));
        make(&made);
        std::fs::write(temp.path("a/b/wallet.dat"), b"a wallet").unwrap();
        made.remove(&[]).unwrap();
        assert_eq!(
            std::fs::read(temp.path("a/b/wallet.dat")).unwrap(),
            b"a wallet"
        );
        // A parent that holds something else than the folder stays too.
        let mut made = MadeDirs::missing(&temp.path("c/d"));
        make(&made);
        std::fs::write(temp.path("c/other"), b"").unwrap();
        made.remove(&[]).unwrap();
        assert!(!temp.path("c/d").exists());
        assert!(temp.path("c/other").is_file());
    }

    #[test]
    fn a_link_in_the_place_of_a_made_directory_removes_nothing() {
        let temp = TempDir::new("links");
        std::fs::create_dir(temp.path("elsewhere")).unwrap();
        std::fs::create_dir(temp.path("elsewhere/b")).unwrap();
        // The folder itself has become a link to an empty directory.
        let mut made = MadeDirs::missing(&temp.path("a/b"));
        std::fs::create_dir(temp.path("a")).unwrap();
        std::os::unix::fs::symlink(temp.path("elsewhere/b"), temp.path("a/b")).unwrap();
        made.remove(&[]).unwrap();
        assert!(temp.path("elsewhere/b").is_dir());
        assert!(
            std::fs::symlink_metadata(temp.path("a/b"))
                .unwrap()
                .is_symlink()
        );
        assert!(temp.path("a").is_dir());
        // A parent has become a link: through it the folder would be another directory.
        std::fs::remove_file(temp.path("a/b")).unwrap();
        std::fs::remove_dir(temp.path("a")).unwrap();
        let mut made = MadeDirs::missing(&temp.path("a/b"));
        std::os::unix::fs::symlink(temp.path("elsewhere"), temp.path("a")).unwrap();
        made.remove(&[]).unwrap();
        assert!(temp.path("elsewhere/b").is_dir());
        assert!(
            std::fs::symlink_metadata(temp.path("a"))
                .unwrap()
                .is_symlink()
        );
    }

    #[test]
    fn nothing_goes_when_what_they_were_made_in_is_another_directory() {
        let temp = TempDir::new("moved");
        std::fs::create_dir(temp.path("base")).unwrap();
        let mut made = MadeDirs::missing(&temp.path("base/a"));
        make(&made);
        std::fs::rename(temp.path("base"), temp.path("moved")).unwrap();
        std::fs::create_dir_all(temp.path("base/a")).unwrap();
        made.remove(&[]).unwrap();
        assert!(temp.path("base/a").is_dir());
        assert!(temp.path("moved/a").is_dir());
    }

    #[test]
    fn a_directory_that_another_process_uses_stays() {
        let temp = TempDir::new("shared");
        // Two calls for wallets in the same new parent; the other's folder is there or still to be made.
        let mut made = MadeDirs::missing(&temp.path("p/mine"));
        make(&made);
        made.remove(&[temp.path("p/theirs")]).unwrap();
        assert!(!temp.path("p/mine").exists());
        assert!(temp.path("p").is_dir());
        // Two calls for the same folder.
        let mut made = MadeDirs::missing(&temp.path("q"));
        make(&made);
        made.remove(&[temp.path("q")]).unwrap();
        assert!(temp.path("q").is_dir());
    }
}
