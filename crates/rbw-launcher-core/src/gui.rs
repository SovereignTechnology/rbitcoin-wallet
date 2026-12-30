//! The control channel to the graphical interface that has started the launcher (`spec/07-launcher.md` section 10.2,
//! `spec/08-gui.md` D1; the messages are `rbw_ipc::gui`).
//!
//! The interface hands the launcher one end of a socket pair as its standard input and says so with
//! `-rbwcontrolfd=0`. A child's other end of a pair is its standard input everywhere in this workspace, because the
//! standard library makes a socket of no other descriptor without `unsafe` (`spec/06-security.md` SE-016), so 0 is the
//! one value that the option takes. Only the command line can give it: a configuration file that did would change
//! what a later start does with its standard input.
//!
//! The channel is opened before the command line is parsed (`GuiChannel::open` in `run_as`): an error in the command
//! line is the first thing that can go wrong, and somebody who has started a program with a window looks for it there.
//! From then on
//!
//! * every init error and every init warning goes to the interface too, as it stands on standard error;
//! * what the interface asks for is read in each turn of the launcher's loops ([`StartContext::hear_gui`]), a few
//!   requests at a time; nothing waits for the interface but the two questions of the start: where the data is, and
//!   what to do with a `settings.json` that cannot be read;
//! * the end of the channel, a request that is none and an interface that does not read what it is told all ask for the
//!   shutdown that SIGTERM asks for. An interface that is gone, however it went, leaves no node behind.
//!
//! What the interface may change is `settings.json`, and in it what Bitcoin-Qt writes there ([`KEYS`]), in Bitcoin-Qt's
//! shapes, and the node's own settings (LA-184). A value that the next start would refuse is refused here (LA-183).

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rbw_args::{
    ArgsError, ArgsManager, ChainType, SettingsAction, SettingsFileError, SettingsValue,
    setting_to_int,
};
use rbw_ipc::gui::{Found, GuiChoice, GuiHearer, GuiNotice, GuiPlace, GuiRequest, SayError, say};
use rbw_ipc::{BUILD_IDENTITY, CHILD_FRAME_LIMIT, Hello, RecvError, Role, Secret};
use rbw_node_keys::{Kind, NodeKey};
use rustix::event::{PollFd, PollFlags};
use rustix::net::{AddressFamily, SocketType, sockopt};
use rustix::stdio::dup2_stdin;

use crate::disk_space;
use crate::disposition::{Verdict, evaluate_option};
use crate::files::sys_error_string;
use crate::log::Level;
use crate::node_options;
use crate::options::{find_option, is_sensitive_name, register_options};
use crate::start::StartContext;

/// The option, and the one way in which it is given.
pub(crate) const OPTION: &str = "-rbwcontrolfd";

/// How long the interface may take to say hello. It has said it before it started the launcher.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// How many requests are read in one turn of a loop.
const REQUESTS: usize = 16;

/// How a key's value looks (`core:src/qt/optionsmodel.cpp:59-108`, LA-181).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    /// A JSON boolean.
    Bool,
    /// A whole number, as a JSON string.
    Number,
    /// A JSON string.
    Text,
}

/// The options that Bitcoin-Qt keeps in `settings.json`, in the order it goes through them, `-lang` last
/// (`core:src/qt/optionsmodel.cpp:35-57`, `:214-219`).
const KEYS: [(&str, Shape); 11] = [
    ("dbcache", Shape::Number),
    ("par", Shape::Number),
    ("spendzeroconfchange", Shape::Bool),
    ("signer", Shape::Text),
    ("natpmp", Shape::Bool),
    ("listen", Shape::Bool),
    ("server", Shape::Bool),
    ("prune", Shape::Number),
    ("proxy", Shape::Text),
    ("onion", Shape::Text),
    ("lang", Shape::Text),
];

/// Those of them whose last value is kept under the name with [`PREV`] while they are off
/// (`core:src/qt/optionsmodel.cpp:372`, `:428-469`, `:539-588`).
const KEPT: [&str; 3] = ["prune", "proxy", "onion"];

/// The end of the name under which Bitcoin-Qt keeps an option's last value.
const PREV: &str = "-prev";

/// Every setting that the interface shows, by its name in `settings.json`: Bitcoin-Qt's, and those of the node.
fn names() -> impl Iterator<Item = &'static str> {
    let of_the_node = rbw_node_keys::KEYS.iter().map(NodeKey::setting);
    KEYS.iter().map(|(name, _)| *name).chain(of_the_node)
}

/// Whether the command line says that the standard input is the channel. It is asked before the command line is
/// parsed, for the two ways of writing it that name nothing else, and up to where Core stops looking for options
/// (`core:src/common/args.cpp:184-199`). Every other way of giving the option is an error ([`check_option`]).
fn is_given(argv: &[Vec<u8>]) -> bool {
    argv.iter()
        .skip(1)
        .take_while(|arg| arg.starts_with(b"-") && arg.len() > 1)
        .any(|arg| arg == b"-rbwcontrolfd=0" || arg == b"--rbwcontrolfd=0")
}

/// What is wrong with how the option is given, once everything that can give it has been read. `open` says whether
/// there is a channel.
pub(crate) fn check_option(args: &ArgsManager, open: bool) -> Result<(), Vec<u8>> {
    let given = args.is_arg_set(OPTION) && !args.is_arg_negated(OPTION);
    let value = args
        .get_arg_or(OPTION, "")
        .map_err(|error| error.as_bytes().to_vec())?;
    if given == open && (!given || value == b"0") {
        return Ok(());
    }
    Err(format!(
        "{OPTION} is for the graphical interface alone: {OPTION}=0 on the command line, with its control channel as the standard input"
    )
    .into_bytes())
}

/// What is heard in one look.
enum Heard {
    Nothing,
    Request(GuiRequest),
    /// The channel is of no more use, and why.
    End(String),
}

/// The channel. It is broken for good after its first error.
#[derive(Debug)]
pub(crate) struct GuiChannel {
    hearer: GuiHearer<GuiRequest>,
    /// Why nothing more is said or heard.
    broken: Option<String>,
}

impl GuiChannel {
    /// The channel, if the command line says that there is one: the standard input, in whose place `/dev/null` is put.
    /// The interface's hello is not read yet ([`Self::greet`]).
    pub(crate) fn open(argv: &[Vec<u8>]) -> Result<Option<Self>, Vec<u8>> {
        if !is_given(argv) {
            return Ok(None);
        }
        let failed = |why: &str| format!("{OPTION}: {why}").into_bytes();
        let system = |error: io::Error| failed(&sys_error_string(&error));
        let is_channel = sockopt::socket_domain(io::stdin())
            .is_ok_and(|domain| domain == AddressFamily::UNIX)
            && sockopt::socket_type(io::stdin()).is_ok_and(|kind| kind == SocketType::STREAM);
        if !is_channel {
            return Err(failed("the standard input is no control channel"));
        }
        let channel = rbw_ipc::child::control_channel().map_err(system)?;
        let null = File::options()
            .read(true)
            .write(true)
            .open("/dev/null")
            .map_err(system)?;
        dup2_stdin(&null).map_err(|errno| system(errno.into()))?;
        Ok(Some(Self {
            hearer: GuiHearer::new(channel, CHILD_FRAME_LIMIT),
            broken: None,
        }))
    }

    /// The two hellos. The launcher says its own whatever the interface has said, so that both can tell which build
    /// the other is.
    pub(crate) fn greet(&mut self) -> Result<(), Vec<u8>> {
        let failed = |why: &dyn std::fmt::Display| {
            format!("Unable to speak with the graphical interface: {why}").into_bytes()
        };
        let hello = match self.hearer.hear(Some(HELLO_TIMEOUT)) {
            Ok(GuiRequest::Hello(hello)) => hello,
            Ok(_) => return Err(failed(&"it does not begin with its hello")),
            Err(error) => return Err(failed(&error)),
        };
        self.say(&GuiNotice::Hello(Hello::new(
            Role::Launcher,
            BUILD_IDENTITY,
        )));
        hello
            .check(Role::Gui, BUILD_IDENTITY)
            .map_err(|mismatch| failed(&mismatch))
    }

    /// Says `notice`, whole and without waiting. An interface that does not read is one that is gone.
    pub(crate) fn say(&mut self, notice: &GuiNotice) {
        if self.broken.is_some() {
            return;
        }
        if let Err(error) = say(self.hearer.stream(), notice) {
            self.broken = Some(match error {
                SayError::Io(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                    "it is gone".to_owned()
                }
                error => error.to_string(),
            });
        }
    }

    fn heard(&mut self) -> Heard {
        if let Some(why) = &self.broken {
            return Heard::End(why.clone());
        }
        match self.hearer.heard() {
            Ok(None) => Heard::Nothing,
            Ok(Some(request)) => Heard::Request(request),
            Err(error) => self.end(&error),
        }
    }

    fn end(&mut self, error: &RecvError) -> Heard {
        let why = match error {
            RecvError::Closed => "it is gone".to_owned(),
            error => error.to_string(),
        };
        self.broken = Some(why.clone());
        Heard::End(why)
    }

    /// Asks where the data is to be, and answers what the interface wants to know about a path until it says so
    /// (`core:src/qt/intro.cpp:125-190`): the data directory, which is there then, and whether to prune. `None` when
    /// the user does not want to go on, or the interface has gone.
    pub(crate) fn ask_datadir(
        &mut self,
        choice: GuiChoice,
    ) -> Option<(Option<PathBuf>, Option<bool>)> {
        self.say(&GuiNotice::Choose(choice));
        while self.broken.is_none() {
            match self.hearer.hear(None) {
                Ok(GuiRequest::Look { id, path }) => {
                    let (found, free) = look(&path);
                    self.say(&GuiNotice::Looked { id, found, free });
                }
                Ok(GuiRequest::Begin { datadir, prune }) => {
                    let made = datadir.as_deref().map_or(Ok(()), make);
                    let error = made.as_ref().err().map(sys_error_string);
                    self.say(&GuiNotice::Begun { error });
                    if made.is_ok() {
                        return Some((datadir, prune));
                    }
                }
                Ok(GuiRequest::Stop) => return None,
                Ok(_) => self.broken = Some("it did not answer what it was asked".to_owned()),
                Err(error) => {
                    self.end(&error);
                }
            }
        }
        None
    }

    /// Asks what to do with a `settings.json` that cannot be read, and waits for the answer for as long as the user
    /// takes: whether the start goes on without what the file held (`core:src/qt/bitcoin.cpp:154-171`). An interface
    /// that goes meanwhile has said no.
    pub(crate) fn ask_reset(&mut self, text: &ArgsError, details: &[ArgsError]) -> bool {
        self.say(&settings_error(true, text, details));
        if self.broken.is_some() {
            return false;
        }
        match self.hearer.hear(None) {
            Ok(GuiRequest::SettingsAnswer { reset }) => reset,
            Ok(_) => {
                self.broken = Some("it did not answer what it was asked".to_owned());
                false
            }
            Err(error) => {
                self.end(&error);
                false
            }
        }
    }

    /// What a loop waits on to hear the interface.
    pub(crate) fn wake(&self) -> PollFd<'_> {
        PollFd::new(self.hearer.stream(), PollFlags::IN)
    }
}

/// What is at `path`, and what is free there or where it would be (`core:src/qt/freespacechecker.cpp:16-60`).
fn look(path: &Path) -> (Found, u64) {
    // The nearest directory above that is there, for one that is not has no file system.
    let mut near = path;
    while let (Ok(false), Some(above)) = (near.try_exists(), near.parent()) {
        near = above;
    }
    let Some(free) = disk_space::free(near) else {
        return (Found::Unusable, 0);
    };
    let found = match fs::metadata(path) {
        Ok(meta) if meta.is_dir() => Found::Directory,
        Ok(_) => Found::NoDirectory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Found::Nothing,
        Err(_) => Found::Unusable,
    };
    (found, free)
}

/// Makes the data directory if it is not there, and the one for wallets in a new one
/// (`core:src/qt/intro.cpp:168-173`).
fn make(datadir: &Path) -> io::Result<()> {
    if fs::metadata(datadir).is_ok_and(|meta| meta.is_dir()) {
        return Ok(());
    }
    fs::create_dir_all(datadir)?;
    fs::create_dir_all(datadir.join("wallets"))
}

fn lossy(text: &[u8]) -> String {
    String::from_utf8_lossy(text).into_owned()
}

/// Core's message about `settings.json` and the errors behind it, for the interface.
pub(crate) fn settings_error(asks: bool, text: &ArgsError, details: &[ArgsError]) -> GuiNotice {
    let line = |text: &ArgsError| lossy(text.as_bytes());
    GuiNotice::SettingsError {
        asks,
        text: line(text),
        details: details.iter().map(line).collect(),
    }
}

/// What the launcher can tell the interface once it knows where everything is: the places, which options the command
/// line has taken out of the interface's hands, and what the settings say.
pub(crate) fn opening(args: &ArgsManager, place: GuiPlace) -> Result<[GuiNotice; 3], ArgsError> {
    Ok([
        GuiNotice::Place(Box::new(place)),
        overridden(args)?,
        settings(args),
    ])
}

/// `isSettingIgnored` over the options and the value shown of each (`core:src/node/interfaces.cpp:164-173`,
/// `core:src/qt/optionsmodel.cpp:154-157`; LA-182).
fn overridden(args: &ArgsManager) -> Result<GuiNotice, ArgsError> {
    let given = &args.settings().command_line_options;
    let mut options = Vec::new();
    for name in names() {
        if given
            .get(name.as_bytes())
            .is_some_and(|list| !list.is_empty())
        {
            let value = if is_sensitive_name(name.as_bytes()) {
                b"****".to_vec()
            } else {
                args.get_arg_or(&format!("-{name}"), "")?
            };
            options.push((name.to_owned(), lossy(&value)));
        }
    }
    Ok(GuiNotice::Overridden { options })
}

/// `getPersistentSetting` of every key that is set (`core:src/node/interfaces.cpp:174`).
fn settings(args: &ArgsManager) -> GuiNotice {
    let kept = KEPT.map(|name| format!("{name}{PREV}"));
    let values = names()
        .map(str::to_owned)
        .chain(kept)
        .filter_map(|name| {
            let value = shown(args.get_persistent_setting(&name));
            (!value.is_null()).then_some((name, value))
        })
        .collect();
    GuiNotice::Settings { values }
}

/// A value as the interface can read it: a text of a configuration file may be no UTF-8, and of a list or an object
/// that somebody has put into `settings.json` all that matters is that it is one (`spec/08-gui.md` GU-210).
fn shown(value: SettingsValue) -> SettingsValue {
    match value.get_str_bytes() {
        Ok(text) => SettingsValue::str(lossy(text)),
        Err(_) if value.is_array() => SettingsValue::array(),
        Err(_) if value.is_object() => SettingsValue::object(),
        Err(_) => value,
    }
}

/// Whether the interface may give `name` this value: the key is one that Bitcoin-Qt writes, the value has Bitcoin-Qt's
/// shape, and the next start will not refuse it (LA-180, LA-181, LA-183). `base` is the data directory of the chain.
fn check(name: &str, value: &SettingsValue, chain: ChainType, base: &Path) -> Result<(), Vec<u8>> {
    if let Some(one) = rbw_node_keys::find_setting(name) {
        return check_node_setting(one, value, base);
    }
    let base = name
        .strip_suffix(PREV)
        .filter(|base| KEPT.contains(base))
        .unwrap_or(name);
    let Some((_, shape)) = KEYS.iter().find(|(key, _)| *key == base) else {
        return Err(format!("{name} is no setting of the graphical interface").into_bytes());
    };
    if value.is_null() {
        return Ok(());
    }
    let fits = match shape {
        Shape::Bool => value.is_bool(),
        Shape::Text => value.is_str(),
        Shape::Number => value
            .get_str()
            .is_ok_and(|text| text.parse::<i64>().is_ok_and(|n| n.to_string() == text)),
    };
    if !fits {
        return Err(format!("Invalid value for the setting {name}").into_bytes());
    }
    // The option as the next start will find it, on its own: what it does together with others is for that start.
    let option = format!("-{base}");
    let Some(row) = find_option(&option) else {
        return Err(format!("{option} is no option").into_bytes());
    };
    let mut args = ArgsManager::new();
    register_options(&mut args).map_err(|error| error.to_string().into_bytes())?;
    args.settings_mut()
        .rw_settings
        .insert(base.as_bytes().to_vec(), value.clone());
    let verdicts = evaluate_option(row, &args, chain).map_err(|error| error.as_bytes().to_vec())?;
    for verdict in verdicts {
        if let Verdict::Refused(text) | Verdict::Invalid(_, text) = verdict {
            return Err(text);
        }
    }
    Ok(())
}

/// The same for one of the node's own settings (LA-184): one that is on or off is a boolean, every other a text, or
/// `false` for what the node does without it. `null` would leave it to a line of `bitcoin.conf`.
fn check_node_setting(one: &NodeKey, value: &SettingsValue, base: &Path) -> Result<(), Vec<u8>> {
    if value.is_null() || value.is_false() {
        return Ok(());
    }
    let wrong = || format!("Invalid value for the setting {}", one.setting()).into_bytes();
    if matches!(one.kind, Kind::Switch(_)) {
        return if value.is_bool() {
            Ok(())
        } else {
            Err(wrong())
        };
    }
    let text = value.get_str().map_err(|_| wrong())?;
    node_options::check_setting(one, text, base)
}

/// The error of a change that did not reach the disk, whose reasons are in the log.
const NOT_WRITTEN: &[u8] = b"Settings file could not be written";

/// Changes one setting, in memory and on disk or in neither (LA-024).
fn set(
    args: &mut ArgsManager,
    chain: ChainType,
    client_name: &str,
    name: &str,
    value: SettingsValue,
) -> Result<(), Vec<u8>> {
    let base = args.get_data_dir_net();
    let base = base.map_err(|error| error.as_bytes().to_vec())?;
    check(name, &value, chain, &base)?;
    writable(args)?;
    let mut before = SettingsValue::NULL;
    let written = args.update_rw_setting(name, client_name, |stored| {
        before = std::mem::replace(stored, value);
        Some(SettingsAction::Write)
    });
    let failure = match written {
        Ok(true) => return Ok(()),
        Ok(false) => NOT_WRITTEN.to_vec(),
        Err(error) => error.as_bytes().to_vec(),
    };
    let stored = &mut args.settings_mut().rw_settings;
    if before.is_null() {
        stored.remove(name.as_bytes());
    } else {
        stored.insert(name.as_bytes().to_vec(), before);
    }
    Err(failure)
}

/// The size that Bitcoin-Qt prunes to when its user names none, 2 GB, in MiB (`core:src/qt/optionsmodel.h:26-35`). The
/// node knows no size (`spec/07-launcher.md` LA-055), and Bitcoin-Qt reads this file too.
const PRUNE_TARGET: &str = "1907";

/// What the user has chosen about old block data before the start, in place of what the settings say
/// (`SetPruneTargetGB`, `core:src/qt/optionsmodel.cpp:350-374`). Whether anything was written.
pub(crate) fn set_prune(
    args: &mut ArgsManager,
    chain: ChainType,
    client_name: &str,
    prune: bool,
) -> Result<bool, Vec<u8>> {
    let failed = |error: ArgsError| error.as_bytes().to_vec();
    let before = args.get_persistent_setting("prune");
    // `PruneEnabled`: 1 is pruning by hand, which the user has not chosen in a window.
    let before = setting_to_int::<i64>(&before).map_err(failed)?;
    let before = before.filter(|target| *target > 1);
    if before.is_some() == prune {
        return Ok(false);
    }
    let value = if prune { PRUNE_TARGET } else { "0" };
    if !args.settings_enabled().map_err(failed)? {
        // For this start, as there is no other place for it.
        args.force_set_arg("-prune", value);
        return Ok(false);
    }
    set(args, chain, client_name, "prune", SettingsValue::str(value))?;
    if let Some(before) = before {
        let before = SettingsValue::str(before.to_string());
        set(args, chain, client_name, "prune-prev", before)?;
    }
    Ok(true)
}

/// `resetSettings` (`core:src/node/interfaces.cpp:196-203`): what `settings.json` holds goes to `settings.json.bak`,
/// and the file begins anew (LA-185). Without the copy nothing is cleared; Core goes on.
pub(crate) fn reset(
    args: &mut ArgsManager,
    client_name: &str,
    note: &mut dyn FnMut(&[u8]),
) -> Result<(), Vec<u8>> {
    writable(args)?;
    write(args, client_name, true, note)?;
    let before = std::mem::take(&mut args.settings_mut().rw_settings);
    write(args, client_name, false, note).inspect_err(|_| {
        args.settings_mut().rw_settings = before;
    })
}

fn write(
    args: &ArgsManager,
    client_name: &str,
    backup: bool,
    note: &mut dyn FnMut(&[u8]),
) -> Result<(), Vec<u8>> {
    match args.write_settings_file(client_name, backup) {
        Ok(()) => Ok(()),
        Err(SettingsFileError::Exception(error)) => Err(error.as_bytes().to_vec()),
        Err(SettingsFileError::Failed(details)) => {
            for detail in &details {
                let line = detail.as_bytes();
                note(line.strip_suffix(b"\n").unwrap_or(line));
            }
            Err(NOT_WRITTEN.to_vec())
        }
    }
}

/// Core throws, and Bitcoin-Qt ends, when a setting is changed under `-nosettings`.
fn writable(args: &ArgsManager) -> Result<(), Vec<u8>> {
    match args.settings_enabled() {
        Ok(true) => Ok(()),
        Ok(false) => Err(
            b"The settings cannot be changed: the program runs without a settings file (-nosettings)"
                .to_vec(),
        ),
        Err(error) => Err(error.as_bytes().to_vec()),
    }
}

/// The user the interface calls the RPC endpoint as (`spec/01-transport.md` TR-029).
pub(crate) const USER: &str = "__gui__";

/// What the interface calls the endpoint with, once the edge serves. The edge knows the password by its hash alone.
pub(crate) fn endpoint(addr: std::net::SocketAddr, password: Secret) -> GuiNotice {
    GuiNotice::Endpoint {
        addr,
        user: USER.to_owned(),
        password,
    }
}

/// `path` made absolute, for a program that may run in another directory.
pub(crate) fn absolute(path: &Path) -> std::path::PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

impl StartContext<'_> {
    /// Whether a graphical interface has started the launcher.
    pub(crate) fn has_gui(&self) -> bool {
        self.gui.is_some()
    }

    /// Tells the interface, if there is one.
    pub(crate) fn tell_gui(&mut self, notice: &GuiNotice) {
        if let Some(gui) = self.gui.as_mut() {
            gui.say(notice);
        }
    }

    /// What a loop waits on to hear the interface, if there is one.
    pub(crate) fn gui_wake(&self) -> Option<PollFd<'_>> {
        self.gui.as_ref().map(GuiChannel::wake)
    }

    /// One turn for what the interface asks for. Nothing is heard any more once shutdown is asked for.
    pub(crate) fn hear_gui(&mut self) {
        let Some(mut gui) = self.gui.take() else {
            return;
        };
        for _ in 0..REQUESTS {
            if self.signals.stop_requested() {
                break;
            }
            match gui.heard() {
                Heard::Nothing => break,
                Heard::Request(request) => self.answer_gui(&mut gui, request),
                Heard::End(why) => {
                    let line = format!(
                        "The control channel to the graphical interface has ended: {why}. Shutting down."
                    );
                    self.log(Level::Info, line.as_bytes());
                    self.signals.stop_for_gui();
                }
            }
        }
        *self.gui = Some(gui);
    }

    fn answer_gui(&mut self, gui: &mut GuiChannel, request: GuiRequest) {
        let (id, outcome) = match request {
            GuiRequest::Stop => {
                self.log(
                    Level::Info,
                    b"The graphical interface asks for the shutdown",
                );
                self.signals.stop_for_gui();
                return;
            }
            GuiRequest::SettingSet { id, name, value } => {
                let outcome = set(self.args, self.chain, self.client_name, &name, value);
                self.log_args();
                if outcome.is_ok() {
                    // The name is one of ours by now, and the value is nobody else's business.
                    let line = format!("The graphical interface has changed the setting {name}");
                    self.log(Level::Info, line.as_bytes());
                }
                (id, outcome)
            }
            GuiRequest::SettingsReset { id } => {
                let mut notes = Vec::new();
                let mut note = |line: &[u8]| notes.push(line.to_vec());
                let outcome = reset(self.args, self.client_name, &mut note);
                for line in notes {
                    self.log(Level::Warning, &line);
                }
                if outcome.is_ok() {
                    self.log(
                        Level::Info,
                        b"The graphical interface has reset the settings",
                    );
                }
                (id, outcome)
            }
            GuiRequest::Hello(_)
            | GuiRequest::Look { .. }
            | GuiRequest::Begin { .. }
            | GuiRequest::SettingsAnswer { .. } => {
                gui.broken = Some("it answers what it was not asked".to_owned());
                return;
            }
        };
        if outcome.is_ok() {
            gui.say(&settings(self.args));
        }
        gui.say(&GuiNotice::Applied {
            id,
            error: outcome.err().map(|text| lossy(&text)),
        });
    }
}

/// The path of the configuration file, whether or not it is there; none with `-noconf`.
pub(crate) fn conf_path(args: &ArgsManager) -> Option<std::path::PathBuf> {
    args.get_config_file_path()
        .filter(|path| !path.as_os_str().is_empty() && !args.is_arg_negated("-conf"))
        .map(absolute)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;

    fn argv(args: &[&str]) -> Vec<Vec<u8>> {
        args.iter().map(|arg| arg.as_bytes().to_vec()).collect()
    }

    #[test]
    fn the_option_is_found_before_the_command_line_is_parsed() {
        for given in [
            &["l", "-rbwcontrolfd=0"][..],
            &["l", "-regtest", "--rbwcontrolfd=0", "-x"],
        ] {
            assert!(is_given(&argv(given)), "{given:?}");
        }
        for not in [
            &["-rbwcontrolfd=0"][..],
            &["l", "-rbwcontrolfd"],
            &["l", "-rbwcontrolfd=1"],
            &["l", "-rbwcontrolfd=00"],
            &["l", "-norbwcontrolfd=0"],
            // Core looks at nothing behind these.
            &["l", "stop", "-rbwcontrolfd=0"],
            &["l", "-", "-rbwcontrolfd=0"],
            &["l"],
            &[],
        ] {
            assert!(!is_given(&argv(not)), "{not:?}");
        }
    }

    fn texts(values: &[&str]) -> Vec<SettingsValue> {
        values
            .iter()
            .map(|text| SettingsValue::str(*text))
            .collect()
    }

    fn refusal(name: &str, value: &SettingsValue) -> Option<String> {
        check(name, value, ChainType::Regtest, Path::new("/nowhere"))
            .err()
            .map(|text| lossy(&text))
    }

    /// LA-180, LA-181: Bitcoin-Qt's keys, each in Bitcoin-Qt's shape and no other.
    #[test]
    fn a_setting_has_a_name_and_a_shape_of_bitcoin_qts() {
        let yes = SettingsValue::bool(true);
        for (name, shape) in KEYS {
            assert_eq!(refusal(name, &SettingsValue::NULL), None, "{name}");
            let (good, bad) = match shape {
                Shape::Bool => (vec![yes.clone()], texts(&["1", ""])),
                Shape::Text => (texts(&[""]), vec![yes.clone()]),
                Shape::Number => {
                    let mut bad =
                        texts(&["", "x", " 1", "+1", "01", "1.0", "99999999999999999999"]);
                    bad.push(yes.clone());
                    (texts(&["0"]), bad)
                }
            };
            for value in good {
                assert_eq!(refusal(name, &value), None, "{name}");
            }
            for value in bad {
                assert_eq!(
                    refusal(name, &value),
                    Some(format!("Invalid value for the setting {name}")),
                );
            }
        }
        for name in KEPT {
            assert_eq!(
                refusal(&format!("{name}{PREV}"), &SettingsValue::NULL),
                None
            );
        }
        for name in [
            "",
            "-prune",
            "PRUNE",
            "rpcuser",
            "walletnotify",
            "blocknotify",
            "wallet",
            "main.prune",
            "dbcache-prev",
            "prune-prev-prev",
            "rbwnodebin",
            "rbwnode-milestone",
        ] {
            for value in [SettingsValue::NULL, SettingsValue::str("1")] {
                assert_eq!(
                    refusal(name, &value),
                    Some(format!("{name} is no setting of the graphical interface")),
                );
            }
        }
    }

    /// LA-183: what the next start would refuse is refused now, with that start's text; `dbcache` and `par` are not.
    #[test]
    fn a_value_that_the_next_start_refuses_is_refused() {
        let text = SettingsValue::str;
        assert_eq!(refusal("prune", &text("550")), None);
        assert_eq!(refusal("prune-prev", &text("1908")), None);
        for value in ["1", "2", "549", "-1"] {
            for name in ["prune", "prune-prev"] {
                assert!(refusal(name, &text(value)).is_some(), "{name}={value}");
            }
        }
        assert_eq!(refusal("proxy", &text("127.0.0.1:9050")), None);
        let refused = refusal("proxy", &text("127.0.0.1:99999")).unwrap();
        assert!(refused.contains("-proxy"), "{refused}");
        for (name, value) in [
            ("dbcache", "4096"),
            ("dbcache", "4"),
            ("par", "-3"),
            ("par", "8"),
        ] {
            assert_eq!(refusal(name, &text(value)), None, "{name}={value}");
        }
        assert_eq!(refusal("natpmp", &SettingsValue::bool(true)), None);
    }

    /// LA-184: the node's own settings, each in its shape and within its limits.
    #[test]
    fn a_setting_of_the_nodes_own_is_one_too() {
        let text = SettingsValue::str;
        let says = |why: &str| Some(why.to_owned());
        for one in rbw_node_keys::KEYS {
            let name = one.setting();
            assert_eq!(refusal(name, &SettingsValue::NULL), None, "{name}");
            let is_switch = matches!(one.kind, Kind::Switch(_));
            let (good, bad) = match one.kind {
                Kind::Switch(_) => (SettingsValue::bool(false), text("0")),
                Kind::Number { .. } => (text("4"), SettingsValue::read("4").unwrap()),
                Kind::Listener { .. } => (text("127.0.0.1:1234"), SettingsValue::bool(true)),
                Kind::Path => (text("/nowhere/else"), SettingsValue::array()),
                Kind::Choice(_) => (text("debug"), SettingsValue::object()),
            };
            assert_eq!(refusal(name, &good), None, "{name}");
            assert_eq!(refusal(name, &SettingsValue::bool(false)), None, "{name}");
            let wrong = format!("Invalid value for the setting {name}");
            assert_eq!(refusal(name, &bad), Some(wrong), "{name}");
            if !is_switch {
                let empty = says(&format!("The value of {name} is empty"));
                assert_eq!(refusal(name, &text("")), empty);
            }
        }
        assert_eq!(
            refusal("rbwnode-electrum_idle_timeout", &text("86401")),
            says("The value of rbwnode-electrum_idle_timeout is more than 86400")
        );
        // The node would delete this file for its socket.
        let file = std::env::temp_dir().join(format!("rbw-in-the-way-{}", std::process::id()));
        fs::write(&file, b"precious").unwrap();
        let file = file.to_str().unwrap();
        assert_eq!(
            refusal("rbwnode-esplora_listen", &text(file)),
            says(
                "The value of rbwnode-esplora_listen is there already and is no socket, and the node would delete it"
            )
        );
        assert_eq!(
            refusal("rbwnode-api_log", &text(file)),
            says("The value of rbwnode-api_log is there already and is no log of the node's calls")
        );
        fs::remove_file(file).unwrap();
    }

    /// `SetPruneTargetGB` (`core:src/qt/optionsmodel.cpp:350-374`): only a change is written, with what was there kept.
    #[test]
    fn what_was_chosen_about_pruning_is_a_setting_when_it_is_another() {
        let folder = std::env::temp_dir().join(format!("rbw-prune-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let settings = format!("-settings={}", folder.join("settings.json").display());
        let choose = |line: &[&str], stored: Option<&str>, prune| {
            let mut args = ArgsManager::new();
            args.set_default_data_dir(&folder);
            args.select_base_params(ChainType::Regtest);
            register_options(&mut args).unwrap();
            args.parse_parameters(&argv(&[&["l"], line].concat()))
                .unwrap();
            if let Some(stored) = stored {
                args.settings_mut()
                    .rw_settings
                    .insert(b"prune".to_vec(), SettingsValue::str(stored));
            }
            let written = set_prune(&mut args, ChainType::Regtest, "l", prune).unwrap();
            let kept = |name| args.get_persistent_setting(name);
            let text = |value: SettingsValue| value.get_str().ok().map(str::to_owned);
            let now = args.get_int_arg("-prune").unwrap();
            (written, now, text(kept("prune-prev")))
        };
        let own = settings.as_str();
        let some = |text: &str| Some(text.to_owned());
        assert_eq!(choose(&[own], None, false), (false, None, None));
        assert_eq!(choose(&[own], None, true), (true, Some(1907), None));
        assert_eq!(choose(&[own], Some("0"), false), (false, Some(0), None));
        assert_eq!(
            choose(&[own], Some("5000"), true),
            (false, Some(5000), None)
        );
        assert_eq!(
            choose(&[own], Some("5000"), false),
            (true, Some(0), some("5000"))
        );
        // There is no file: it counts for this start.
        assert_eq!(
            choose(&["-nosettings"], None, true),
            (false, Some(1907), None)
        );
        fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn the_interface_is_shown_what_it_can_read() {
        let odd = SettingsValue::str(b"a\xffb".to_vec());
        assert_eq!(shown(odd), SettingsValue::str("a\u{fffd}b"));
        let list = SettingsValue::read("[1,[2]]").unwrap();
        assert_eq!(shown(list), SettingsValue::array());
        let object = SettingsValue::read("{\"a\":1}").unwrap();
        assert_eq!(shown(object), SettingsValue::object());
        for value in ["null", "true", "1.50"] {
            let value = SettingsValue::read(value).unwrap();
            assert_eq!(shown(value.clone()), value);
        }
    }
}
