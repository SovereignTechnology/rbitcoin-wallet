//! The start sequence: everything `bitcoind` does before it would start a child process, in Core's order
//! (`core:src/bitcoind.cpp:263`, `core:src/init.cpp`; `spec/07-launcher.md` sections 1, 2 and 6).
//!
//! The steps, each with the Core line it follows; where the order is ours the reason is given:
//!
//!  1. umask 077 (`core:src/common/system.cpp:86`, LA-103).
//!  2. The command line (`ParseParameters`, `core:src/bitcoind.cpp:120`).
//!  3. `InitConfig` up to `settings.json` (`core:src/common/init.cpp:20-99`): `-datadir`, the configuration
//!     files, the chain, the data directories, the ignored `bitcoin.conf`.
//!  4. `settings.json` is read (`core:src/common/init.cpp:101`). It is not written yet: no lock is held
//!     (LA-002, decision D10).
//!  5. A loose token on the command line (`core:src/bitcoind.cpp:128`).
//!  6. `-help`, `-h`, `-?`, `-help-debug` and `-version` print and exit 0 (`core:src/bitcoind.cpp:137`).
//!  7. OURS: the lock on the chain's data directory (`LockDirectory`, `core:src/init.cpp:1230`). Core takes
//!     it after step 11; the launcher must hold it before it writes any file (LA-004).
//!  8. `settings.json` is read again under the lock and written back (`core:src/common/init.cpp:101-114`).
//!  9. `-server` is soft-set (`core:src/bitcoind.cpp:186`).
//! 10. The logging options and the version line (`InitLogging`, `core:src/init.cpp:883`), then parameter
//!     interaction (`InitParameterInteraction`, `core:src/bitcoind.cpp:189`; LA-026).
//! 11. Of `AppInitParameterInteraction` (`core:src/init.cpp:949`): the warnings for removed options, the
//!     options that only apply in their chain's section, the testnet3 line, the unknown sections, the blocks
//!     directory, then its checks of the values, `-debug` and `-loglevel` in their place among them; the
//!     lock on the blocks directory; the checks that Core makes later, in `AppInitMain`, in Core's order (the
//!     module `order`). OURS: only then what this node cannot do (LA-041).
//!     With `-daemon` or `-daemonwait` the process the operator started ends here, and the one it has
//!     started in its place has come through steps 1 to 11 too (LA-003; the module `daemon`).
//! 12. The pid file (`core:src/init.cpp:1507`), then the log is opened and the lines kept so far are
//!     written (`init::StartLogging`, `core:src/init.cpp:1511`).
//! 13. The seam: [`Children::run`] starts the node and the edge (steps S10 and S14 of `docs/m0-plan.md`)
//!     and returns when the launcher is to shut down.
//! 14. Shutdown (`core:src/init.cpp:309-435`, LA-010): `Shutdown in progress...`, [`Children::stop`], the
//!     pid file is removed, `Shutdown done`; the locks go with the process.
//!
//! Where a graphical interface has started the launcher (LA-180; the module `gui`), its control channel is opened
//! between steps 1 and 2, and the start is Bitcoin-Qt's where that differs from bitcoind's: between steps 2 and 3 its
//! user may choose the data directory (`core:src/qt/bitcoin.cpp:580`), a `settings.json` that cannot be read is a
//! question (`:588`), `-resetguisettings` empties it at step 8 (`:652`) and what the user has chosen about pruning goes
//! into it (`:658`), where a data directory that has pruned goes on with it (LA-055). At step 9 `-server` keeps its
//! default and `-printtoconsole` is off (`:311`), and `-daemon`, which Bitcoin-Qt does not look at, does nothing.
//!
//! Signals (`core:src/init.cpp:931-940`, LA-006) are taken from step 10 on, where Core registers its
//! handlers: before the pid file exists, so that a SIGTERM never leaves one behind.

use std::ffi::{OsStr, OsString};
use std::ops::RangeInclusive;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use rbw_args::{
    ArgsError, ArgsManager, ChainType, ConfigError, ConfigStatus, LogKind, SettingsFileError,
    help_requested, init_config_dirs, init_settings,
};
use rbw_coreutil::{format_paragraph, try_parse_hex};
use rbw_ipc::gui::{GuiChoice, GuiNotice, GuiPlace};
use rustix::fs::Mode;

use crate::block_files;
use crate::daemon::{Token, background_arg0, enter_background, run_in_background};
use crate::disk_space;
use crate::disposition::{Finding, Verdict, defaults_not_applied, evaluate_with};
use crate::edge_config::ipc_chain;
use crate::files::{DirLock, LockError, PidFile, lock_directory};
use crate::gui::{self, GuiChannel};
use crate::hooks::{Hooks, Timestamp};
use crate::interaction::init_parameter_interaction;
use crate::log::{
    Categories, ChildLine, DEPRECATED_CATEGORY_TEXT, Entry, Level, LogConfig, Logger, SourceLoc,
    here,
};
use crate::managed::NODE_LOG_NAME;
use crate::node_conf::{NODE_CONF_NAME, NODE_DATADIR_NAME};
use crate::node_options;
use crate::notify::run_all;
use crate::open_files::{OpenFiles, check_open_files, raise_open_file_limit};
use crate::options::{register_launcher_options, register_options};
use crate::order::{CoreStep, check_host_port_options, core_findings};
use crate::output::{Console, Secrets, mask_error, mask_log_line, masked_log_args};
use crate::signals::Signals;

/// The directory of the default data directory under `$HOME/.local/share` (decision D15).
const DATA_DIR_NAME: &str = "rbitcoin-wallet";

/// The process ends now with this exit status: 1 after an init error (LA-008), 0 after help or version.
#[derive(Clone, Copy)]
struct Exit(u8);

type Step<T = ()> = Result<T, Exit>;

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_bytes()
}

/// The three environment variables the launcher reads, and nothing else of its environment (LA-100,
/// LA-063; `spec/06-security.md`: no setting and no secret comes from it). An unset variable and an empty
/// one are the same.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Environment {
    /// `HOME`: the default data directory is under it unless `XDG_DATA_HOME` says where (decision D15).
    pub home: Option<OsString>,
    /// `XDG_DATA_HOME`: the directory the default data directory is in (LA-100).
    pub xdg_data_home: Option<OsString>,
    /// `XDG_RUNTIME_DIR`: where the node's socket goes when the data directory's path is too long for
    /// one (LA-063).
    pub xdg_runtime_dir: Option<OsString>,
}

impl Environment {
    /// Reads the three variables. This is the only place where the launcher reads its environment.
    pub fn from_process() -> Self {
        let read = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty());
        Environment {
            home: read("HOME"),
            xdg_data_home: read("XDG_DATA_HOME"),
            xdg_runtime_dir: read("XDG_RUNTIME_DIR"),
        }
    }

    /// `XDG_RUNTIME_DIR` when it is usable: the XDG base directory specification has a relative path
    /// ignored.
    pub fn runtime_dir(&self) -> Option<&Path> {
        absolute(self.xdg_runtime_dir.as_deref())
    }
}

/// `value` as a path if it is set, not empty and absolute.
fn absolute(value: Option<&OsStr>) -> Option<&Path> {
    let path = Path::new(value.filter(|value| !value.is_empty())?);
    path.is_absolute().then_some(path)
}

/// The default data directory: `${XDG_DATA_HOME:-$HOME/.local/share}/rbitcoin-wallet`, never Core's
/// `~/.bitcoin` (decision D15, LA-100). A relative `XDG_DATA_HOME` is ignored, as the XDG base directory
/// specification has it. `None` with neither variable, which is a start error unless `-datadir` is given.
pub fn default_data_dir(environment: &Environment) -> Option<PathBuf> {
    let base = match absolute(environment.xdg_data_home.as_deref()) {
        Some(data_home) => data_home.to_path_buf(),
        None => {
            let home = environment
                .home
                .as_deref()
                .filter(|home| !home.is_empty())?;
            Path::new(home).join(".local/share")
        }
    };
    Some(base.join(DATA_DIR_NAME))
}

/// What `-help` and `-version` print: Core's text with our client name and version (LA-002, decisions
/// D1 and D2). The first line always ends in `bitcoind`.
///
/// Port of `ProcessInitCommands` (`core:src/bitcoind.cpp:137`). For `-version` Core prints its licence
/// (`LicenseInfo`, `core:src/common/license_info.cpp:26`) where this names the Core release whose interface
/// is implemented, and our licences.
pub fn usage_text<H: Hooks>(hooks: &H, args: &ArgsManager) -> Result<String, ArgsError> {
    let client = hooks.client_name();
    let mut usage = format!("{client} daemon version {} bitcoind\n", hooks.version());
    if args.get_bool_arg_or("-version", false)? {
        let license = format!(
            "Implements the bitcoind interface of Bitcoin Core {} in front of an rbitcoin node.\n\nThis is experimental software, not part of Bitcoin Core or rbitcoin and not endorsed by their developers: do not use it with real funds.\nDistributed under the MIT software license or the Apache License 2.0, see the accompanying files LICENSE-MIT and LICENSE-APACHE.\n",
            hooks.core_version()
        );
        usage.push_str(&format_paragraph(&license, 79, 0));
    } else {
        usage.push_str(&format!(
            "\nThe {client} daemon (bitcoind) is a headless program that connects to the Bitcoin network to validate and relay transactions and blocks, as well as relaying addresses.\n\nIt provides the backbone of the Bitcoin network and its RPC, REST and ZMQ services can provide various transaction, block and address-related services.\n\nThere is an optional wallet component which provides transaction services.\n\nIt can be used in a headless environment or as part of a server setup.\n\nUsage: bitcoind [options]\n\n"
        ));
        usage.push_str(&args.get_help_message()?);
    }
    Ok(usage)
}

/// What Core checks of the chain's parameters where it builds them: on signet, `-signetchallenge` is one
/// hex string; on every chain, the form of `-testactivationheight` and `-vbparams`.
///
/// Port of `ReadSigNetArgs` (`core:src/chainparams.cpp:99`) and `HandleDeploymentArgs`
/// (`core:src/chainparams.cpp:26`; `crate::mappings::check_deployment_args`).
fn check_chain_params(args: &ArgsManager, chain: ChainType) -> Result<(), ArgsError> {
    if chain != ChainType::Signet {
        return crate::mappings::check_deployment_args(args);
    }
    let challenge = args.get_args("-signetchallenge")?;
    match challenge.as_slice() {
        [] => crate::mappings::check_deployment_args(args),
        [one] => {
            let hex = std::str::from_utf8(one).ok().and_then(try_parse_hex);
            hex.map(|_| ()).ok_or_else(|| {
                ArgsError::new(cat(&[b"-signetchallenge must be hex, not '", one, b"'."]))
            })?;
            crate::mappings::check_deployment_args(args)
        }
        _ => Err(ArgsError::new(
            "-signetchallenge cannot be multiple values.",
        )),
    }
}

/// What the launcher has worked out when it is ready to start its child processes: the point where Core's
/// `AppInitMain` goes on to start its services (`core:src/init.cpp:1516`).
pub struct StartContext<'a> {
    /// The arguments, merged from the command line, the configuration files and `settings.json`.
    pub args: &'a mut ArgsManager,
    /// The chain that was selected when the configuration was read.
    pub chain: ChainType,
    /// The chain's data directory, locked for the life of the process.
    pub datadir_net: &'a Path,
    /// What the options mean on this node: the node conf lines and the owners of the emulated options.
    pub findings: &'a [Finding],
    /// Core's `CLIENT_NAME`, for Core's texts that name it ([`Hooks::client_name`]).
    pub client_name: &'static str,
    /// What this build does differently with its children (decision D14): nothing, in the product.
    pub hooks: &'a dyn Hooks,
    /// `XDG_RUNTIME_DIR` when it is set to an absolute path ([`Environment::runtime_dir`]; LA-063).
    pub runtime_dir: Option<&'a Path>,
    /// Whether a log file is cut down before it is opened: `-shrinkdebugfile`, by default on unless a
    /// `-debug` category is enabled (`core:src/init/common.cpp:111`). The node's log follows it (LA-066).
    pub shrink_logs: bool,
    /// The signals that arrived (LA-006).
    pub signals: &'a Signals,
    logger: &'a mut Logger,
    console: &'a Console,
    clock: &'a dyn Fn() -> Timestamp,
    token: &'a mut Option<Token>,
    /// The channel to the graphical interface that has started the launcher.
    pub(crate) gui: &'a mut Option<GuiChannel>,
}

/// What is said to the graphical interface of a message for the user, as it stands on standard error.
fn message_notice(console: &Console, error: bool, message: &[u8]) -> GuiNotice {
    let text = console.secrets.scrub(message);
    GuiNotice::Message {
        error,
        text: String::from_utf8_lossy(&text).into_owned(),
    }
}

/// A message for the terminal as `debug.log` writes it (`log.rs`, `format_entry`): a byte below 32 but the line feed,
/// and 127, as `\xNN`. Core's own messages have none; a child's may, and they would otherwise reach the operator's
/// terminal as its control sequences.
fn console_text(message: &[u8]) -> Vec<u8> {
    let mut shown = Vec::with_capacity(message.len());
    for &byte in message {
        if (byte >= 32 || byte == b'\n') && byte != 0x7f {
            shown.push(byte);
        } else {
            shown.extend_from_slice(format!("\\x{byte:02x}").as_bytes());
        }
    }
    shown
}

impl StartContext<'_> {
    /// “Initialization complete” (decision D16): under `-daemonwait` the process the operator started exits now, with
    /// status 0 (LA-003). [`Children::run`] calls it once the start is through; without `-daemonwait`, or a second
    /// time, it does nothing.
    pub fn start_complete(&mut self) {
        if let Some(token) = self.token.take() {
            token.send();
        }
    }

    /// Writes a line to `debug.log`, and to the console under `-printtoconsole`.
    pub fn log(&mut self, level: Level, message: &[u8]) {
        let entry = Entry {
            time: (self.clock)(),
            level,
            thread: self.logger.thread(),
            loc: here!(),
            message: message.to_vec(),
        };
        self.logger.log(self.console, entry);
    }

    /// Writes a line that a child of the launcher's own wrote to its standard error (LA-214): with the
    /// timestamp and Core's prefix for its category and level if it is `<category> <level> <message>`,
    /// and otherwise whole, as a warning that names the child. The launcher does not filter by `-debug`
    /// a second time: the child was told which categories are on.
    pub fn log_child(&mut self, child: &str, line: &[u8]) {
        match ChildLine::parse(child, line) {
            Some(line) => {
                let time = (self.clock)();
                self.logger.log_child(self.console, time, here!(), &line);
            }
            None => {
                let shown = line.get(..4096).unwrap_or(line);
                let note = [child.as_bytes(), b": unexpected output: ", shown].concat();
                self.log(Level::Warning, &note);
            }
        }
    }

    /// Copies a line of the node's own log into `debug.log` as it is, then the lines the build adds after it
    /// ([`Hooks::copies_node_log`], [`Hooks::node_log_needles`]): conformance mode alone (CM-020).
    pub(crate) fn copy_node_line(&mut self, line: &[u8]) {
        self.logger.write_raw(self.console, line);
        for needle in self.hooks.node_log_needles(line) {
            self.logger.write_raw(self.console, &needle);
        }
    }

    /// `InitError` (`core:src/node/interface_ui.cpp:15`, `core:src/noui.cpp:20`): logs `message` as an
    /// error and prints `Error: <message>` on standard error (LA-011). For an error that is reported
    /// before the one a [`Children`] method returns, such as a line relayed from the node.
    pub fn init_error(&mut self, message: &[u8]) {
        self.log(Level::Error, message);
        let shown = console_text(message);
        self.console.stderr(&cat(&[b"Error: ", &shown, b"\n"]));
        self.tell_gui(&message_notice(self.console, true, &shown));
    }

    /// `InitWarning` (`core:src/node/interface_ui.cpp:14`, `core:src/noui.cpp:20`): logs `message` as a warning and
    /// prints `Warning: <message>` on standard error.
    pub fn init_warning(&mut self, message: &[u8]) {
        self.log(Level::Warning, message);
        let shown = console_text(message);
        self.console.stderr(&cat(&[b"Warning: ", &shown, b"\n"]));
        self.tell_gui(&message_notice(self.console, false, &shown));
    }

    /// Writes into `debug.log` what `rbw-args` would have logged since the last time, masked (LA-027).
    pub fn log_args(&mut self) {
        for line in self.args.take_log() {
            let text = mask_log_line(&line.text);
            match line.kind {
                LogKind::Info => self.log(Level::Info, &text),
                LogKind::Warning => self.log(Level::Warning, &text),
                LogKind::Stderr => self.console.stderr(&cat(&[&text, b"\n"])),
            }
        }
    }

    /// What Core does on SIGHUP (`core:src/init.cpp:450`, `core:src/logging.cpp:506`): the next line that
    /// is logged opens `debug.log` anew, by its name, so that a file an operator has moved away is let go
    /// (LA-006). Nothing is logged for it.
    pub fn reopen_log(&mut self) {
        self.logger.request_reopen();
    }
}

#[cfg(test)]
impl StartContext<'_> {
    /// Runs `call` with a context of the product's on `args`, and gives what it returns and the lines it logged: for
    /// the unit tests of what is done with one.
    pub(crate) fn in_test<T>(
        args: &mut ArgsManager,
        datadir_net: &Path,
        call: impl FnOnce(&mut StartContext<'_>) -> T,
    ) -> (T, Vec<String>) {
        let hooks = crate::ProductHooks;
        let mut logger = Logger::default();
        let mut context = StartContext {
            chain: args.get_chain_type().unwrap_or(ChainType::Main),
            args,
            datadir_net,
            findings: &[],
            client_name: hooks.client_name(),
            hooks: &hooks,
            runtime_dir: None,
            shrink_logs: false,
            signals: &Signals::unset(),
            logger: &mut logger,
            console: &Console::default(),
            clock: &|| hooks.now(),
            token: &mut None,
            gui: &mut None,
        };
        let outcome = call(&mut context);
        (outcome, logger.waiting())
    }
}

/// The seam between the start sequence and shutdown: the child processes.
/// [`ManagedChildren`](crate::ManagedChildren) is the product's: the node and the edge (steps S10 and
/// S14 of `docs/m0-plan.md`).
pub trait Children {
    /// Starts the child processes and returns when the launcher is to shut down: `Ok` when shutdown was
    /// asked for (LA-006, LA-009), `Err` with the text of an init error or of a failure while running,
    /// which the launcher prints as `Error: <text>` on standard error (LA-008, LA-011). The data directory
    /// is locked, the pid file written and `debug.log` open. Whatever was started may still run on
    /// return: [`Children::stop`] is called next, either way.
    fn run(&mut self, context: &mut StartContext<'_>) -> Result<(), Vec<u8>>;

    /// Stops what [`Children::run`] started, in the order of LA-010, and returns when it is gone. It is
    /// called once, after `Shutdown in progress...` is logged and before the pid file is removed
    /// (`core:src/init.cpp:314`, `:432`). `Err` is the text of a stop that did not complete (LA-069),
    /// printed like an init error. The launcher exits with status 0 only if both methods returned `Ok`.
    fn stop(&mut self, context: &mut StartContext<'_>) -> Result<(), Vec<u8>> {
        let _ = context;
        Ok(())
    }
}

/// No child process: the start sequence alone, as the launcher was before step S10. It logs one line and
/// lets the launcher shut down. The tests of the start sequence use it.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoChildren;

impl Children for NoChildren {
    fn run(&mut self, context: &mut StartContext<'_>) -> Result<(), Vec<u8>> {
        context.log(
            Level::Info,
            b"No child process is started by this program; shutting down",
        );
        Ok(())
    }
}

/// What the start sequence hands to the children, as far as it is not the launcher's own state: the
/// fields of the same names in [`StartContext`].
struct Seam<'a> {
    chain: ChainType,
    datadir_net: &'a Path,
    findings: &'a [Finding],
    runtime_dir: Option<&'a Path>,
    shrink_logs: bool,
    signals: &'a Signals,
}

struct Launcher<'a, H: Hooks> {
    hooks: &'a H,
    console: Console,
    logger: Logger,
    args: ArgsManager,
    categories: Categories,
    /// Whether the `-shutdownnotify` commands were run.
    interrupted: bool,
    /// Whether this is the process `-daemon` has started: the module `daemon`.
    background: bool,
    /// What the foreground process waits for, until it is sent; none in any other process.
    token: Option<Token>,
    /// The channel to the graphical interface that has started the launcher.
    gui: Option<GuiChannel>,
}

impl<H: Hooks> Launcher<'_, H> {
    fn log(&mut self, level: Level, loc: SourceLoc, message: &[u8]) {
        let entry = Entry {
            time: self.hooks.now(),
            level,
            thread: self.logger.thread(),
            loc,
            message: message.to_vec(),
        };
        self.logger.log(&self.console, entry);
    }

    /// `InitError` (`core:src/node/interface_ui.cpp:15`, `core:src/noui.cpp:20`): the message is logged as
    /// an error and printed as `Error: <message>` on standard error; the start has failed (LA-008).
    fn init_error<T>(&mut self, loc: SourceLoc, message: &[u8]) -> Step<T> {
        self.tell(|console| message_notice(console, true, &console_text(message)));
        self.init_error_unshown(loc, message)
    }

    /// [`Self::init_error`] for an error that the graphical interface has shown its user already.
    fn init_error_unshown<T>(&mut self, loc: SourceLoc, message: &[u8]) -> Step<T> {
        self.log(Level::Error, loc, message);
        // It may be what a child gave as the reason for its end.
        self.console
            .stderr(&cat(&[b"Error: ", &console_text(message), b"\n"]));
        Err(Exit(1))
    }

    /// Tells the graphical interface, if there is one.
    fn tell(&mut self, notice: impl FnOnce(&Console) -> GuiNotice) {
        if let Some(gui) = &mut self.gui {
            gui.say(&notice(&self.console));
        }
    }

    /// `InitWarning` (`core:src/node/interface_ui.cpp:33`): logged and printed as `Warning: <message>`.
    fn init_warning(&mut self, loc: SourceLoc, message: &[u8]) {
        self.log(Level::Warning, loc, message);
        let shown = console_text(message);
        self.console.stderr(&cat(&[b"Warning: ", &shown, b"\n"]));
        self.tell(|console| message_notice(console, false, &shown));
    }

    /// What a getter throws in Core, for a `settings.json` value of a type it cannot convert, ends the
    /// start as an init error.
    fn check<T>(&mut self, loc: SourceLoc, result: Result<T, ArgsError>) -> Step<T> {
        match result {
            Ok(value) => Ok(value),
            Err(error) => self.init_error(loc, error.as_bytes()),
        }
    }

    /// What the options mean on this node, a conformance build's own rows included.
    fn evaluate(&mut self, chain: ChainType) -> Result<Vec<Finding>, Exit> {
        let hooks = self.hooks;
        let found = evaluate_with(&self.args, chain, &|option, product| {
            hooks.conformance_verdicts(option, &self.args, product)
        });
        self.check(here!(), found)
    }

    /// Gives Core's own warnings about the options at the places `steps` of its start, up to its first error there.
    fn core_checks(&mut self, findings: &[Finding], steps: RangeInclusive<CoreStep>) -> Step {
        for verdict in core_findings(findings, &steps) {
            match verdict {
                Verdict::Invalid(_, text) => return self.init_error(here!(), &text),
                Verdict::CoreWarning(_, text) => self.init_warning(here!(), &text),
                _ => {}
            }
        }
        Ok(())
    }

    /// Takes over what `rbw-args` would have logged or printed, masked (LA-027), and notes the secrets
    /// the arguments now hold.
    fn drain_args_log(&mut self) {
        self.console.secrets = Secrets::collect(&self.args);
        for line in self.args.take_log() {
            let text = mask_log_line(&line.text);
            match line.kind {
                LogKind::Info => self.log(Level::Info, here!(), &text),
                LogKind::Warning => self.log(Level::Warning, here!(), &text),
                LogKind::Stderr => self.console.stderr(&cat(&[&text, b"\n"])),
            }
        }
    }

    fn lock(&mut self, dir: &Path) -> Step<DirLock> {
        match lock_directory(dir) {
            Ok(lock) => Ok(lock),
            Err(LockError::Write) => self.init_error(
                here!(),
                &cat(&[
                    b"Cannot write to directory '",
                    bytes(dir),
                    b"'; check permissions.",
                ]),
            ),
            Err(LockError::Lock(reason)) => {
                let logged = cat(&[
                    b"Error while attempting to lock directory ",
                    bytes(dir),
                    b": ",
                    reason.as_bytes(),
                ]);
                self.log(Level::Error, here!(), &logged);
                let client = self.hooks.client_name().as_bytes();
                self.init_error(
                    here!(),
                    &cat(&[
                        b"Cannot obtain a lock on directory ",
                        bytes(dir),
                        b". ",
                        client,
                        b" is probably already running.",
                    ]),
                )
            }
        }
    }

    /// Opens the control channel to the graphical interface that has started this process, if one has (LA-180). The
    /// background process of `-daemon` has something else on its standard input.
    fn open_gui(&mut self, argv: &[Vec<u8>]) -> Step {
        if self.background {
            return Ok(());
        }
        let opened = GuiChannel::open(argv).and_then(|channel| {
            self.gui = channel;
            self.gui.as_mut().map_or(Ok(()), GuiChannel::greet)
        });
        match opened {
            Ok(()) => Ok(()),
            Err(text) => self.init_error(here!(), &text),
        }
    }

    /// Steps 2 to 12, then the rest with the pid file in hand so that every way out removes it.
    fn start(
        &mut self,
        argv: &[Vec<u8>],
        environment: &Environment,
        children: &mut dyn Children,
    ) -> Step {
        let registered = register_options(&mut self.args)
            .and_then(|()| register_launcher_options(&mut self.args));
        if let Err(error) = registered {
            return self.init_error(here!(), error.to_string().as_bytes());
        }
        let default_datadir = default_data_dir(environment);
        if let Some(dir) = &default_datadir {
            self.args.set_default_data_dir(dir);
        }

        // Step 2 (core:src/bitcoind.cpp:120).
        let parse = self.args.parse_parameters(argv);
        self.drain_args_log();
        if let Err(error) = parse {
            let text = mask_error(error.as_bytes());
            return self.init_error(
                here!(),
                &cat(&[b"Error parsing command line arguments: ", &text]),
            );
        }
        if default_datadir.is_none() && !self.args.is_arg_set("-datadir") {
            return self.init_error(
                here!(),
                b"Cannot determine the default data directory: HOME is not set. Specify -datadir.",
            );
        }

        let prune = self.choose_datadir(default_datadir.as_deref())?;

        // Step 3 (core:src/bitcoind.cpp:124, core:src/common/init.cpp:20-99).
        let mut chain = ChainType::Main;
        let dirs = init_config_dirs(&mut self.args, |args, selected| {
            chain = selected;
            check_chain_params(args, selected)
        });
        self.drain_args_log();
        if let Err(error) = dirs {
            return self.init_error(here!(), &mask_error(&error.full_message()));
        }

        // Step 4: read only, as no lock is held (LA-002, D10).
        let before_settings = self.logger.buffered_len();
        if self.check(here!(), self.args.settings_enabled())? {
            let read = self.args.read_settings_file();
            self.drain_args_log();
            match read {
                Ok(()) => {}
                Err(SettingsFileError::Exception(error)) => {
                    return self.init_error(here!(), error.as_bytes());
                }
                // Asked about under the lock, at step 8.
                Err(SettingsFileError::Failed(_)) if self.gui.is_some() => {}
                Err(SettingsFileError::Failed(details)) => {
                    let error = ConfigError {
                        status: ConfigStatus::Failed,
                        message: ArgsError::new("Settings file could not be read"),
                        details,
                    };
                    return self.init_error(here!(), &error.full_message());
                }
            }
        }

        if let Err(text) = gui::check_option(&self.args, self.gui.is_some()) {
            return self.init_error(here!(), &text);
        }

        // Step 5 (core:src/bitcoind.cpp:128): error out when loose non-argument tokens are encountered.
        for arg in argv.iter().skip(1) {
            if arg.first() != Some(&b'-') {
                return self.init_error(
                    here!(),
                    &cat(&[
                        b"Command line contains unexpected token '",
                        arg,
                        b"', see bitcoind -h for a list of options.",
                    ]),
                );
            }
        }

        // Step 6 (core:src/bitcoind.cpp:140, :283).
        if help_requested(&self.args)
            || self.check(here!(), self.args.get_bool_arg_or("-version", false))?
        {
            let usage = self.check(here!(), usage_text(self.hooks, &self.args))?;
            Console::stdout_constant(usage.as_bytes());
            return Err(Exit(0));
        }

        // Step 7 (core:src/init.cpp:1244; LA-004). Core takes the lock after what is step 9 here, in
        // `AppInit`, whose failures are followed by `Interrupt`.
        let datadir_net = self.check(here!(), self.args.get_data_dir_net())?;
        let datadir_lock = match self.lock(&datadir_net) {
            Ok(lock) => lock,
            Err(exit) => {
                self.interrupt();
                return Err(exit);
            }
        };

        // Step 8 (core:src/common/init.cpp:101-114): what was read without the lock is read again.
        self.logger.truncate_buffer(before_settings);
        self.settings()?;
        // core:src/qt/bitcoin.cpp:656-659. OURS: a data directory that has pruned goes on with it, whatever was chosen
        // or reset, for the node cannot do without from then on (LA-055), and the user of a window knows no `-prune`.
        let on_command_line = &self.args.settings().command_line_options;
        let has_pruned = self.gui.is_some()
            && !on_command_line.contains_key(&b"prune"[..])
            && block_files::has_pruned(&datadir_net.join(NODE_DATADIR_NAME));
        if let Some(prune) = has_pruned.then_some(true).or(prune) {
            let client = self.hooks.client_name();
            let outcome = gui::set_prune(&mut self.args, chain, client, prune);
            self.drain_args_log();
            match outcome {
                Ok(true) if has_pruned => self.log(
                    Level::Info,
                    here!(),
                    b"This data directory was used with -prune: the setting prune is on again",
                ),
                Ok(true) => self.log(
                    Level::Info,
                    here!(),
                    b"The graphical interface has changed the setting prune",
                ),
                Ok(false) => {}
                Err(text) => return self.init_error(here!(), &text),
            }
        }

        let place = Place {
            argv,
            environment,
            chain,
            datadir_net: &datadir_net,
            default_datadir,
        };
        let outcome = self.app_init(&place, datadir_lock, children);
        // core:src/bitcoind.cpp:252-258: a start that failed is told before anything else is done about it.
        self.token = None;
        // core:src/bitcoind.cpp:286-290: whether the start failed or not.
        self.interrupt();
        outcome
    }

    /// Between steps 2 and 3, for the graphical interface alone: its user may choose the data directory, and whether to
    /// prune, which is what this gives (`core:src/qt/bitcoin.cpp:576-580`, `core:src/qt/intro.cpp:125-190`). The
    /// configuration is in that directory and not read yet, so this goes by the command line.
    fn choose_datadir(&mut self, default: Option<&Path>) -> Result<Option<bool>, Exit> {
        let Some(gui) = &mut self.gui else {
            return Ok(None);
        };
        // What is wrong with an option is said at step 3 or later, where it is without an interface.
        let args = &self.args;
        let chain = args.get_chain_type().unwrap_or(ChainType::Main);
        let is_on = |name| args.get_bool_arg_or(name, false).unwrap_or_default();
        let given = args.get_arg_or("-datadir", "").unwrap_or_default();
        let prune = args.get_int_arg("-prune").unwrap_or_default();
        let choice = GuiChoice {
            chain: ipc_chain(chain),
            datadir: default.filter(|_| given.is_empty()).map(gui::absolute),
            asked: is_on("-choosedatadir") || is_on("-resetguisettings"),
            prune: prune.map(|prune| prune >= 1),
            sizes: (chain == ChainType::Main).then(disk_space::main_chain),
        };
        let Some((datadir, prune)) = gui.ask_datadir(choice) else {
            return Err(Exit(0));
        };
        // Only another one than the default, so that `-datadir` in the default's bitcoin.conf counts
        // (core:src/qt/intro.cpp:184-189).
        if let Some(datadir) = datadir.filter(|datadir| Some(datadir.as_path()) != default) {
            let datadir = datadir.into_os_string().into_encoded_bytes();
            self.args.force_set_arg("-datadir", datadir);
        }
        Ok(prune)
    }

    /// Step 8: `settings.json`, and what the graphical interface has to do with it.
    fn settings(&mut self) -> Step {
        let client = self.hooks.client_name();
        let settings = match &mut self.gui {
            None => init_settings(&mut self.args, client, None),
            Some(gui) => {
                let mut abort =
                    |text: &ArgsError, details: &[ArgsError]| !gui.ask_reset(text, details);
                init_settings(&mut self.args, client, Some(&mut abort))
            }
        };
        self.drain_args_log();
        if let Err(error) = settings {
            let text = error.full_message();
            return match error.status {
                ConfigStatus::Failed => self.init_error(here!(), &text),
                // Its user has said so.
                ConfigStatus::Aborted => self.init_error_unshown(here!(), &text),
                ConfigStatus::FailedWrite => {
                    self.tell(|_| gui::settings_error(false, &error.message, &error.details));
                    self.init_error_unshown(here!(), &text)
                }
            };
        }
        // core:src/qt/bitcoin.cpp:652.
        if self.gui.is_some()
            && self.check(
                here!(),
                self.args.get_bool_arg_or("-resetguisettings", false),
            )?
        {
            let mut notes = Vec::new();
            let mut note = |line: &[u8]| notes.push(line.to_vec());
            let outcome = gui::reset(&mut self.args, client, &mut note);
            for line in notes {
                self.log(Level::Warning, here!(), &line);
            }
            if let Err(text) = outcome {
                return self.init_error(here!(), &text);
            }
            self.log(Level::Info, here!(), b"The settings are reset");
        }
        Ok(())
    }

    /// What the graphical interface is told once the data directory is locked and the settings are read.
    fn open_for_gui(
        &mut self,
        place: &Place<'_>,
        blocks_dir: &Path,
        log_config: &LogConfig,
    ) -> Step {
        if self.gui.is_none() {
            return Ok(());
        }
        let net = gui::absolute(place.datadir_net);
        let node = net.join(NODE_DATADIR_NAME);
        let datadir = self.check(here!(), self.args.get_data_dir_base())?;
        let place = GuiPlace {
            chain: ipc_chain(place.chain),
            datadir: gui::absolute(&datadir),
            blocks_dir: gui::absolute(blocks_dir),
            conf: gui::conf_path(&self.args),
            debug_log: log_config
                .print_to_file
                .then(|| gui::absolute(&log_config.file_path)),
            node_conf: net.join(NODE_CONF_NAME),
            node_log: node.join(NODE_LOG_NAME),
            datadir_net: net,
            version: self.hooks.version().to_owned(),
        };
        let notices = self.check(here!(), gui::opening(&self.args, place))?;
        for notice in notices {
            self.tell(|_| notice);
        }
        Ok(())
    }

    /// What `Interrupt` does first, and once: every `-shutdownnotify` command is run, all at the same time, and
    /// waited for (`core:src/init.cpp:275-291`; LA-010, LA-123).
    fn interrupt(&mut self) {
        if std::mem::replace(&mut self.interrupted, true) {
            return;
        }
        let Ok(commands) = self.args.get_args("-shutdownnotify") else {
            return;
        };
        for line in run_all(commands) {
            self.log(Level::Warning, here!(), &line);
        }
    }

    /// The end of the foreground process (LA-003; the module `daemon`): it starts the background process, waits for its
    /// token and exits. `locks` were a probe and are let go of before it runs. `Exit` is the only way back.
    ///
    /// Port of the parent's half of `core:src/bitcoind.cpp:209-237`.
    fn daemonize(&mut self, argv: &[Vec<u8>], locks: [DirLock; 2], log_path: &Path) -> Step {
        if self.args.config_read_once() {
            return self.init_error(
                here!(),
                b"-daemon and -daemonwait read the configuration a second time, which a pipe or the standard input does not allow. Give the path of a file.",
            );
        }
        let client = self.hooks.client_name();
        Console::stdout_constant(format!("{client} starting\n").as_bytes());
        drop(locks);
        let started = match run_in_background(argv) {
            Ok(started) => started,
            Err(error) => {
                let reason = crate::files::sys_error_string(&error);
                return self.init_error(
                    here!(),
                    format!("fork_daemon() failed: {reason}").as_bytes(),
                );
            }
        };
        // Core's parent process calls `exit` here: what follows an end of the start is the background process's.
        self.interrupted = true;
        if started {
            return Err(Exit(0));
        }
        let path = bytes(log_path);
        let name = path.rsplit(|&byte| byte == b'/').next().unwrap_or(path);
        self.console.stderr(&cat(&[
            b"Error during initialization - check ",
            name,
            b" for details\n",
        ]));
        Err(Exit(1))
    }

    /// Steps 9 to 14: what Core does in `AppInit`, while it runs and in `Shutdown`. `datadir_lock` is step 7's.
    fn app_init(
        &mut self,
        place: &Place<'_>,
        datadir_lock: DirLock,
        children: &mut dyn Children,
    ) -> Step {
        let Place {
            argv,
            environment,
            chain,
            datadir_net,
            ref default_datadir,
        } = *place;
        // Step 9 (core:src/bitcoind.cpp:186, core:src/qt/bitcoin.cpp:311): -server defaults to true for bitcoind, and
        // to false for Bitcoin-Qt, which does not write its log to the console either.
        let (option, value) = match self.gui {
            None => ("-server", true),
            Some(_) => ("-printtoconsole", false),
        };
        self.args.soft_set_bool_arg(option, value);

        // Step 10 (core:src/init.cpp:883, core:src/init/common.cpp:150).
        let log_config = self.check(here!(), LogConfig::from_args(&self.args))?;
        let version = format!(
            "{} version {} (release build)",
            self.hooks.client_name(),
            self.hooks.version()
        );
        self.log(Level::Info, here!(), version.as_bytes());

        // core:src/bitcoind.cpp:189 (LA-026): before any option is mapped, with Core's lines.
        let interaction = init_parameter_interaction(&mut self.args);
        for line in self.check(here!(), interaction)? {
            self.log(Level::Info, here!(), line.as_bytes());
        }

        // core:src/init.cpp:931-940 (LA-006): SIGTERM and SIGINT ask for shutdown, SIGHUP for the log to
        // be opened anew. SIGPIPE is ignored already: the Rust runtime sets that before `main`.
        let signals = match Signals::install() {
            Ok(signals) => signals,
            Err(error) => {
                let reason = crate::files::sys_error_string(&error);
                return self.init_error(
                    here!(),
                    format!("Unable to install the signal handlers: {reason}").as_bytes(),
                );
            }
        };

        // Section 8 (LA-143, LA-141): what a conformance build refuses and what it says about itself.
        // The product does neither.
        if let Some(text) = self.hooks.refuse_chain(chain) {
            return self.init_error(here!(), text.as_bytes());
        }
        if let Some(banner) = self.hooks.banner() {
            self.log(Level::Warning, here!(), banner.as_bytes());
        }
        // Step 11 (core:src/init.cpp:957-996).
        for (option, text) in [
            (
                "-checkpoints",
                "Option '-checkpoints' is set but checkpoints were removed. This option has no effect.",
            ),
            (
                "-limitancestorsize",
                "Option '-limitancestorsize' is given but ancestor size limits have been replaced with cluster size limits (see -limitclustersize). This option has no effect.",
            ),
            (
                "-limitdescendantsize",
                "Option '-limitdescendantsize' is given but descendant size limits have been replaced with cluster size limits (see -limitclustersize). This option has no effect.",
            ),
        ] {
            if self.args.is_arg_set(option) {
                self.init_warning(here!(), text.as_bytes());
            }
        }
        let name = chain.as_str();
        let errors: String = self
            .args
            .get_unsuitable_section_only_args()
            .iter()
            .map(|arg| {
                format!(
                    "Config setting for {arg} only applied on {name} network when in [{name}] section.\n"
                )
            })
            .collect();
        if !errors.is_empty() {
            return self.init_error(here!(), errors.as_bytes());
        }
        if chain == ChainType::Testnet {
            self.log(
                Level::Info,
                here!(),
                b"Warning: Support for testnet3 is deprecated and will be removed in an upcoming release. Consider switching to testnet4.\n",
            );
        }
        let mut warnings = Vec::new();
        for section in self.args.get_unrecognized_sections() {
            let line = section.line.to_string();
            warnings.extend_from_slice(&cat(&[
                &section.file,
                b":",
                line.as_bytes(),
                b" Section [",
                &section.name,
                b"] is not recognized.\n",
            ]));
        }
        if !warnings.is_empty() {
            self.init_warning(here!(), &warnings);
        }

        // What the options mean on this node (LA-041, LA-043). A conformance build answers for its own rows (section
        // 8). Core's own errors and warnings among it are given where Core's start gives them; what this node cannot
        // do comes after all of those.
        let mut findings = self.evaluate(chain)?;

        // core:src/init.cpp:998.
        let blocks_dir = self.check(here!(), self.args.get_blocks_dir_path())?;
        if !blocks_dir.is_dir() {
            let given = self.check(here!(), self.args.get_arg_or("-blocksdir", ""))?;
            return self.init_error(
                here!(),
                &cat(&[
                    b"Specified blocks directory \"",
                    &given,
                    b"\" does not exist.",
                ]),
            );
        }
        self.open_for_gui(place, &blocks_dir, &log_config)?;
        self.core_checks(&findings, CoreStep::ChainParams..=CoreStep::Prune)?;
        // core:src/init.cpp:1041-1044, after what parameter interaction made of -dnsseed.
        let forced = self.check(here!(), self.args.get_bool_arg_or("-forcednsseed", false))?;
        let seeds = self.check(here!(), self.args.get_bool_arg_or("-dnsseed", true))?;
        if forced && !seeds {
            return self.init_error(
                here!(),
                b"Cannot set -forcednsseed to true when setting -dnsseed to false.",
            );
        }

        self.core_checks(
            &findings,
            CoreStep::BindWithoutListen..=CoreStep::MaxConnections,
        )?;
        // core:src/init.cpp:1079-1083, whatever -server says.
        if let Err(text) = crate::edge_config::check_parameter_interaction(&self.args) {
            return self.init_error(here!(), &text);
        }
        // core:src/init.cpp:1090-1136 (LA-050). The children inherit the limit.
        match self.check(here!(), check_open_files(&self.args, raise_open_file_limit))? {
            OpenFiles::Enough => {}
            OpenFiles::TooFew(text) => return self.init_error(here!(), &text),
            OpenFiles::Reduced { asked, left } => {
                let text = format!(
                    "Reducing -maxconnections from {asked} to {left}, because of system limitations."
                );
                self.init_warning(here!(), text.as_bytes());
                // What is left is what the node is told.
                self.args.force_set_arg("-maxconnections", left.to_string());
                findings = self.evaluate(chain)?;
            }
        }

        // core:src/init.cpp:1139-1140.
        let mut categories = Categories::default();
        let deprecated = self.check(here!(), categories.set_from_args(&self.args))?;
        for _ in 0..deprecated {
            self.log(Level::Warning, here!(), DEPRECATED_CATEGORY_TEXT);
        }
        self.categories = categories;
        self.log(
            Level::Info,
            here!(),
            b"Log output may contain privacy-sensitive information. Be cautious when sharing logs.",
        );
        let deprecated = self.check(here!(), Categories::check_log_levels(&self.args))?;
        for _ in 0..deprecated {
            self.log(Level::Warning, here!(), DEPRECATED_CATEGORY_TEXT);
        }
        self.core_checks(
            &findings,
            CoreStep::PeerTimeout..=CoreStep::LimitClusterCount,
        )?;
        // The second lock of core:src/init.cpp:1245 (decision D20).
        let blocks_lock = self.lock(&blocks_dir)?;

        // Core makes the rest in AppInitMain, some of it once its chain is loaded; here nothing is started before all
        // of it has passed.
        if let Some(text) = self.check(here!(), check_host_port_options(&self.args))? {
            return self.init_error(here!(), &text);
        }
        self.core_checks(&findings, CoreStep::HostPorts..=CoreStep::BindingConflict)?;

        // OURS (LA-041): a refused option stops the start before any child could run, and what has no effect is named.
        // An error of Core's that no step above gave would stop it here too: none passes.
        for finding in &findings {
            if let Verdict::Refused(text) | Verdict::Invalid(_, text) = &finding.verdict {
                return self.init_error(here!(), text);
            }
        }
        for finding in &findings {
            match &finding.verdict {
                Verdict::Warning(text) => self.log(Level::Warning, here!(), text),
                Verdict::Note(text) => self.log(Level::Info, here!(), text),
                _ => {}
            }
        }
        // Decision D12.
        let defaults: Vec<&str> = defaults_not_applied(&self.args, chain).collect();
        for line in defaults {
            self.log(Level::Info, here!(), line.as_bytes());
        }

        // OURS (LA-061): the node's own settings.
        let net = self.check(here!(), self.args.get_data_dir_net())?;
        if let Err(text) = node_options::lines(&self.args, &net) {
            return self.init_error(here!(), &text);
        }

        // core:src/init/common.cpp:111-117, read here so that no option error comes after the pid file.
        let shrink_default = self.categories.none_enabled();
        let shrink_logs = self.check(
            here!(),
            self.args
                .get_bool_arg_or("-shrinkdebugfile", shrink_default),
        )?;

        // core:src/bitcoind.cpp:209-218 (LA-003): the foreground process ends here, and without -daemonwait it is
        // told so by the background process at once.
        let daemon = self.check(here!(), self.args.get_bool_arg_or("-daemon", false))?;
        let wait = self.check(here!(), self.args.get_bool_arg_or("-daemonwait", false))?;
        if (daemon || wait) && self.gui.is_some() {
            self.log(
                Level::Info,
                here!(),
                b"-daemon and -daemonwait have no effect: the graphical interface has started this process",
            );
        } else if (daemon || wait) && !self.background {
            return self.daemonize(argv, [datadir_lock, blocks_lock], &log_config.file_path);
        }
        // Held from here on, to the end of the process.
        let _locks = [datadir_lock, blocks_lock];
        if !wait && let Some(token) = self.token.take() {
            token.send();
        }

        // Step 12 (core:src/init.cpp:1507): the pid file, unless `-nopid`.
        let mut pid_file = None;
        if !self.args.is_arg_negated("-pid") {
            let name = self.check(
                here!(),
                self.args.get_path_arg("-pid", Path::new("bitcoind.pid")),
            )?;
            let path = self.check(here!(), self.args.abs_path_for_config_val(&name, true))?;
            match PidFile::create(&path) {
                Ok(file) => pid_file = Some(file),
                Err(reason) => {
                    return self.init_error(
                        here!(),
                        &cat(&[
                            b"Unable to create the PID file '",
                            bytes(&path),
                            b"': ",
                            reason.as_bytes(),
                        ]),
                    );
                }
            }
        }

        let seam = Seam {
            chain,
            datadir_net,
            findings: findings.as_slice(),
            runtime_dir: environment.runtime_dir(),
            shrink_logs,
            signals: &signals,
        };
        let logging = self.start_logging(log_config, default_datadir.as_deref(), &seam);
        // Step 13: the seam.
        let ran = match logging {
            Ok(()) => self.with_children(&seam, |context| children.run(context)),
            Err(exit) => Err(exit),
        };
        // core:src/bitcoind.cpp:252-258: what `AppInit` returns is what the foreground process is told, before Core
        // shuts down. Without an error it was a start, or a shutdown that was asked for during it.
        if let Some(token) = self.token.take()
            && ran.is_ok()
        {
            token.send();
        }

        // Step 14 (core:src/init.cpp:288, :314, :432, :434; LA-010). What was started is stopped between
        // Core's two lines, as Core stops its own services between them.
        self.interrupt();
        self.log(Level::Info, here!(), b"Shutdown in progress...");
        self.tell(|_| GuiNotice::Stopping);
        self.logger.shutdown_begins();
        let stopped = match logging {
            Ok(()) => self.with_children(&seam, |context| children.stop(context)),
            Err(_) => Ok(()),
        };
        let outcome = ran.and(stopped);
        if let Some(pid_file) = pid_file {
            let path = pid_file.path().to_path_buf();
            if let Err(reason) = pid_file.remove() {
                let text = cat(&[
                    b"Unable to remove PID file (",
                    bytes(&path),
                    b"): ",
                    reason.as_bytes(),
                ]);
                self.log(Level::Warning, here!(), &text);
            }
        }
        self.log(Level::Info, here!(), b"Shutdown done");
        outcome
    }

    /// Hands `seam` to one method of the children, as a [`StartContext`], and makes what it returns the
    /// launcher's: an error is logged and printed as an init error (LA-011), and the exit status is 1.
    fn with_children(
        &mut self,
        seam: &Seam<'_>,
        call: impl FnOnce(&mut StartContext<'_>) -> Result<(), Vec<u8>>,
    ) -> Step {
        let hooks = self.hooks;
        let clock = || hooks.now();
        let mut context = StartContext {
            args: &mut self.args,
            chain: seam.chain,
            datadir_net: seam.datadir_net,
            findings: seam.findings,
            client_name: hooks.client_name(),
            hooks,
            runtime_dir: seam.runtime_dir,
            shrink_logs: seam.shrink_logs,
            signals: seam.signals,
            logger: &mut self.logger,
            console: &self.console,
            clock: &clock,
            token: &mut self.token,
            gui: &mut self.gui,
        };
        match call(&mut context) {
            Ok(()) => Ok(()),
            Err(message) => self.init_error(here!(), &message),
        }
    }

    /// The end of step 12: `debug.log` is opened and Core's first lines are written
    /// (`init::StartLogging`, `core:src/init/common.cpp:109`; `core:src/init.cpp:1519`, `:1556`).
    fn start_logging(
        &mut self,
        log_config: LogConfig,
        default_datadir: Option<&Path>,
        seam: &Seam<'_>,
    ) -> Step {
        let (shrink, datadir_net) = (seam.shrink_logs, seam.datadir_net);
        let (timestamps, log_path) = (log_config.timestamps, log_config.file_path.clone());
        let now = self.hooks.now();
        if self
            .logger
            .start(&self.console, log_config, shrink, now)
            .is_err()
        {
            return self.init_error(
                here!(),
                &cat(&[b"Could not open debug log file ", bytes(&log_path)]),
            );
        }
        if !timestamps {
            let time = rbw_coreutil::format_iso8601_date_time(now.secs);
            self.log(
                Level::Info,
                here!(),
                format!("Startup time: {time}").as_bytes(),
            );
        }
        let default_datadir = default_datadir.map(bytes).unwrap_or_default();
        self.log(
            Level::Info,
            here!(),
            &cat(&[b"Default data directory ", default_datadir]),
        );
        self.log(
            Level::Info,
            here!(),
            &cat(&[b"Using data directory ", bytes(datadir_net)]),
        );

        // OURS (LA-100, decision D18): an explicit data directory that holds a real Core's chain data is
        // accepted, and said.
        if self.args.is_arg_set("-datadir") && datadir_net.join("chainstate").exists() {
            self.log(
                Level::Warning,
                here!(),
                &cat(&[
                    b"Data directory ",
                    bytes(datadir_net),
                    b" holds a chainstate of Bitcoin Core; only the launcher's own files in it are used",
                ]),
            );
        }

        // Only log conf file usage message if conf file actually exists.
        let config_path = self
            .args
            .get_config_file_path()
            .unwrap_or(Path::new(""))
            .to_path_buf();
        let config = bytes(&config_path);
        if self.args.is_arg_negated("-conf") {
            self.log(Level::Info, here!(), b"Config file: <disabled>");
        } else if config_path.is_dir() {
            self.log(
                Level::Warning,
                here!(),
                &cat(&[b"Config file: ", config, b" (is directory, not file)"]),
            );
        } else if config_path.exists() {
            self.log(Level::Info, here!(), &cat(&[b"Config file: ", config]));
        } else if self.args.is_arg_set("-conf") {
            self.init_warning(
                here!(),
                &cat(&[b"The specified config file ", config, b" does not exist"]),
            );
        } else {
            // Not categorizing as "Warning" because it's the default behavior
            self.log(
                Level::Info,
                here!(),
                &cat(&[b"Config file: ", config, b" (not found, skipping)"]),
            );
        }

        // Log the config arguments to debug.log
        for line in masked_log_args(&self.args) {
            self.log(Level::Info, here!(), &line);
        }

        // Warn about relative -datadir path (core:src/init.cpp:1519).
        let datadir = self.check(here!(), self.args.get_path_arg("-datadir", Path::new("")))?;
        if self.args.is_arg_set("-datadir") && !datadir.is_absolute() {
            let given = self.check(here!(), self.args.get_arg_or("-datadir", ""))?;
            let current = std::env::current_dir().unwrap_or_default();
            self.log(
                Level::Warning,
                here!(),
                &cat(&[
                    b"Relative datadir option '",
                    &given,
                    b"' specified, which will be interpreted relative to the current working directory '",
                    bytes(&current),
                    b"'. This is fragile, because if bitcoin is started in the future from a different location, it will be unable to locate the current data files. There could also be data loss if bitcoin is started while in a temporary directory.",
                ]),
            );
        }
        if !self.check(here!(), self.args.get_bool_arg_or("-logratelimit", true))? {
            self.log(Level::Info, here!(), b"Log rate limiting disabled");
        }
        Ok(())
    }
}

/// What steps 9 to 14 are done with.
struct Place<'a> {
    argv: &'a [Vec<u8>],
    environment: &'a Environment,
    chain: ChainType,
    datadir_net: &'a Path,
    default_datadir: Option<PathBuf>,
}

/// Runs the launcher: the start sequence of this module's head, then `children`, then shutdown. `argv` is
/// the command line with the program name first, as bytes, and `environment` what the launcher reads of
/// its environment. Returns the exit status: 0 after help, version or a completed shutdown, 1 after an
/// init error, an unexpected exit of a child or a stop that did not complete (LA-008). Never panics,
/// whatever the arguments, the configuration files and `settings.json` hold.
///
/// With `-daemon` or `-daemonwait` this is the foreground process: it returns once the background process, which
/// is started from `/proc/self/exe` and so has to go through [`launcher_main`], has told how its start went (LA-003).
pub fn run<H: Hooks>(
    argv: &[Vec<u8>],
    environment: &Environment,
    hooks: &H,
    children: &mut dyn Children,
) -> u8 {
    run_as(argv, environment, hooks, children, None)
}

/// [`run`], or the background process that holds `token`.
fn run_as<H: Hooks>(
    argv: &[Vec<u8>],
    environment: &Environment,
    hooks: &H,
    children: &mut dyn Children,
    token: Option<Token>,
) -> u8 {
    // Step 1 (core:src/common/system.cpp:86; LA-103): before any file is created.
    let _inherited = rustix::process::umask(Mode::from_raw_mode(0o077));
    let mut launcher = Launcher {
        hooks,
        console: Console::default(),
        logger: Logger::default(),
        args: ArgsManager::new(),
        categories: Categories::default(),
        interrupted: false,
        background: token.is_some(),
        token,
        gui: None,
    };
    match launcher
        .open_gui(argv)
        .and_then(|()| launcher.start(argv, environment, children))
    {
        Ok(()) => 0,
        Err(Exit(status)) => status,
    }
}

/// `main` for a launcher binary: [`run`] on the process's own command line and environment. Started
/// under the name of the node shim it is that shim and nothing else (LA-070; the module `exec`), and under
/// that of the background process it is what `-daemon` has started (LA-003; the module `daemon`): no
/// option, configuration file or `settings.json` entry can select either, because none of them reaches
/// `argv[0]`.
pub fn launcher_main<H: Hooks>(hooks: &H, children: &mut dyn Children) -> ExitCode {
    let argv: Vec<Vec<u8>> = std::env::args_os().map(OsStringExt::into_vec).collect();
    if crate::exec::is_shim_invocation(&argv) {
        return ExitCode::from(crate::exec::shim_main(&argv, hooks.node_environment()));
    }
    // SE-012 (d): before anything is started, or nothing is.
    if let Err(error) = rbw_sandbox::keep_descriptors() {
        Console::default().stderr(&cat(&[
            b"Error: The files that this program was started with cannot be kept from the programs that it starts: ",
            crate::files::sys_error_string(&error).as_bytes(),
            b"\n",
        ]));
        return ExitCode::from(1);
    }
    let environment = Environment::from_process();
    let token = match background_arg0(&argv).map(enter_background) {
        None => None,
        Some(Ok(token)) => Some(token),
        // Nobody would read the reason: the foreground process reports the failure (`core:src/bitcoind.cpp:82`).
        Some(Err(_)) => return ExitCode::from(1),
    };
    ExitCode::from(run_as(&argv, &environment, hooks, children, token))
}

#[cfg(test)]
mod tests {
    use super::console_text;

    #[test]
    fn a_child_s_control_bytes_do_not_reach_the_terminal() {
        assert_eq!(
            console_text(b"a\x1b[2Jb\x07\nc\x7f\xff"),
            b"a\\x1b[2Jb\\x07\nc\\x7f\xff".to_vec()
        );
    }
}
