//! `ArgsManager`: option registration, the command line, the merged view and the typed getters. A port of
//! `core:src/common/args.h` and `core:src/common/args.cpp`; the configuration file half is in `config.rs`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::chain::BaseChainParams;
use crate::error::{ArgsError, LogLine, cat};
use crate::interpret::{
    ArgInt, interpret_key, interpret_value, setting_name, setting_to_bool, setting_to_int,
    setting_to_string,
};
use crate::path::normalized_path_arg;
use crate::settings::{
    Settings, SettingsSpan, SettingsValue, get_setting, get_settings_list,
    only_has_default_section_setting,
};

/// `enum class OptionsCategory` (`core:src/common/args.h:53`), in Core's order: the help text lists the
/// groups in this order and a name is looked up in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OptionsCategory {
    /// `OPTIONS`
    Options,
    /// `CONNECTION`
    Connection,
    /// `WALLET`
    Wallet,
    /// `WALLET_DEBUG_TEST`
    WalletDebugTest,
    /// `ZMQ`
    Zmq,
    /// `DEBUG_TEST`
    DebugTest,
    /// `CHAINPARAMS`
    Chainparams,
    /// `NODE_RELAY`
    NodeRelay,
    /// `BLOCK_CREATION`
    BlockCreation,
    /// `RPC`
    Rpc,
    /// `GUI`
    Gui,
    /// `COMMANDS`
    Commands,
    /// `REGISTER_COMMANDS`
    RegisterCommands,
    /// `CLI_COMMANDS`
    CliCommands,
    /// `IPC`
    Ipc,
    /// `COMMAND_OPTIONS`: specific to one or more commands; listed in the help only with their commands.
    CommandOptions,
    /// `HIDDEN`: always the last, never printed in the help.
    Hidden,
}

/// `SectionInfo` (`core:src/common/args.h:88`): where a section name appeared in a configuration file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionInfo {
    /// The section name: the text between `[` and `]`, or what precedes the last `.` of a key.
    pub name: Vec<u8>,
    /// The file as it was named to the reader.
    pub file: Vec<u8>,
    /// The line, counted from 1.
    pub line: u32,
}

/// `ArgsManager::Command` (`core:src/common/args.h:213`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Command {
    /// The command (if one has been registered with [`ArgsManager::add_command`]), or empty.
    pub command: Vec<u8>,
    /// If `command` is non-empty: any args that followed it. If it is empty: the unregistered command and
    /// any args that followed it.
    pub args: Vec<Vec<u8>>,
}

/// A registration Core refuses with a failed `Assert`, which ends the process there. Here the option table
/// is left as it was and the caller is told.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegisterError {
    /// `AddArg` with the `COMMAND` flag (`core:src/common/args.cpp:659`): commands go through `AddCommand`.
    CommandFlag(String),
    /// The name is registered already. Only a pair with one side `HIDDEN` may share a name
    /// (`core:src/common/args.cpp:672`, `:679`, `:654`).
    Duplicate(String),
    /// `AddCommand` with a name that is empty, starts with `-` or holds `=` (`core:src/common/args.cpp:635`).
    BadCommandName(String),
    /// `AddCommand` with an option that is not registered under `COMMAND_OPTIONS`
    /// (`core:src/common/args.cpp:650`).
    UnknownCommandOption(String),
}

impl fmt::Display for RegisterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegisterError::CommandFlag(name) => {
                write!(f, "option {name} has the COMMAND flag; use add_command")
            }
            RegisterError::Duplicate(name) => write!(f, "{name} is registered twice"),
            RegisterError::BadCommandName(name) => write!(f, "bad command name {name:?}"),
            RegisterError::UnknownCommandOption(name) => {
                write!(f, "command option {name} is not registered")
            }
        }
    }
}

impl std::error::Error for RegisterError {}

/// `ArgsManager::Arg` (`core:src/common/args.h:135`).
#[derive(Clone, Debug)]
pub(crate) struct Arg {
    pub(crate) help_param: String,
    pub(crate) help_text: String,
    pub(crate) flags: u32,
}

/// The cached directory paths (`m_cached_blocks_path`, `m_cached_datadir_path` and
/// `m_cached_network_datadir_path`, `core:src/common/args.h:153`). An unset cell is Core's empty path.
#[derive(Debug, Default)]
pub(crate) struct PathCache {
    pub(crate) blocks: OnceLock<PathBuf>,
    pub(crate) datadir: OnceLock<PathBuf>,
    pub(crate) network_datadir: OnceLock<PathBuf>,
}

/// Core's `ArgsManager` (`core:src/common/args.h:106`): the registered options, the settings from every
/// source, and the merged view of them.
///
/// A plain value with no lock and no global: Core's `gArgs` and `cs_args` become "the caller owns one".
/// Option names are given with their dash (`"-datadir"`), as in Core.
#[derive(Debug)]
pub struct ArgsManager {
    pub(crate) settings: Settings,
    pub(crate) command: Vec<Vec<u8>>,
    pub(crate) network: String,
    pub(crate) network_only_args: BTreeSet<String>,
    pub(crate) available_args: BTreeMap<OptionsCategory, BTreeMap<String, Arg>>,
    pub(crate) default_flags: Option<u32>,
    pub(crate) command_args: BTreeMap<String, BTreeSet<String>>,
    pub(crate) accept_any_command: bool,
    pub(crate) config_sections: Vec<SectionInfo>,
    pub(crate) config_path: Option<PathBuf>,
    pub(crate) config_read_once: bool,
    pub(crate) path_cache: PathCache,
    pub(crate) base_params: Option<BaseChainParams>,
    pub(crate) default_datadir: Option<PathBuf>,
    pub(crate) log: Vec<LogLine>,
}

impl Default for ArgsManager {
    fn default() -> Self {
        ArgsManager::new()
    }
}

impl ArgsManager {
    /// `ALLOW_ANY` (`core:src/common/args.h:114`): disable validation. Every option Core registers has it.
    pub const ALLOW_ANY: u32 = 0x01;
    /// `DISALLOW_NEGATION` (`core:src/common/args.h:119`): disallow `-nofoo` syntax.
    pub const DISALLOW_NEGATION: u32 = 0x20;
    /// `DISALLOW_ELISION` (`core:src/common/args.h:120`): disallow `-foo` syntax that doesn't assign any
    /// value.
    pub const DISALLOW_ELISION: u32 = 0x40;
    /// `DEBUG_ONLY` (`core:src/common/args.h:122`): listed in the help only with `-help-debug`.
    pub const DEBUG_ONLY: u32 = 0x100;
    /// `NETWORK_ONLY` (`core:src/common/args.h:128`): a value in the default section of the configuration
    /// file is ignored on every chain but main.
    pub const NETWORK_ONLY: u32 = 0x200;
    /// `SENSITIVE` (`core:src/common/args.h:130`): the value is a secret and is logged as `****`.
    pub const SENSITIVE: u32 = 0x400;
    /// `COMMAND` (`core:src/common/args.h:131`): set by [`ArgsManager::add_command`] only.
    pub const COMMAND: u32 = 0x800;

    /// An `ArgsManager` with nothing registered and nothing set, accepting any command.
    ///
    /// Core's default constructor (`core:src/common/args.cpp:129`) and the member initializers of the
    /// class (`core:src/common/args.h:143` to `:155`).
    pub fn new() -> Self {
        ArgsManager {
            settings: Settings::default(),
            command: Vec::new(),
            network: String::new(),
            network_only_args: BTreeSet::new(),
            available_args: BTreeMap::new(),
            default_flags: None,
            command_args: BTreeMap::new(),
            accept_any_command: true,
            config_sections: Vec::new(),
            config_path: None,
            config_read_once: false,
            path_cache: PathCache::default(),
            base_params: None,
            default_datadir: None,
            log: Vec::new(),
        }
    }

    /// The lines Core would have logged or printed since the last call, in Core's order, and forgets them.
    ///
    /// They come from [`ArgsManager::parse_parameters`], the configuration file readers,
    /// [`ArgsManager::read_settings_file`], [`ArgsManager::update_rw_setting`] and [`crate::init_config`].
    /// The getters log nothing, and [`ArgsManager::log_args`] returns its lines directly.
    pub fn take_log(&mut self) -> Vec<LogLine> {
        std::mem::take(&mut self.log)
    }

    /// The stored settings, for reading. Core's `LockSettings` (`core:src/common/args.h:442`).
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// The stored settings, for changing them directly. Core's `LockSettings`
    /// (`core:src/common/args.h:442`).
    pub fn settings_mut(&mut self) -> &mut Settings {
        &mut self.settings
    }

    // ----- registration ----------------------------------------------------------------------------------

    /// Registers an option. `name` is the option with its dash and, after an optional `=`, the parameter
    /// text the help shows: `"-datadir=<dir>"`.
    ///
    /// Port of `AddArg` (`core:src/common/args.cpp:657`). A name may be registered once, except that a
    /// `HIDDEN` registration may shadow or be shadowed by one other.
    pub fn add_arg(
        &mut self,
        name: &str,
        help: &str,
        flags: u32,
        cat: OptionsCategory,
    ) -> Result<(), RegisterError> {
        if flags & Self::COMMAND != 0 {
            return Err(RegisterError::CommandFlag(name.to_owned())); // use add_command
        }

        // Split arg name from its help param
        let (arg_name, help_param) = match name.find('=') {
            Some(eq_index) => name.split_at(eq_index),
            None => (name, ""),
        };

        // Allow duplicates involving HIDDEN — it is used as a placeholder for args unavailable in this
        // binary but tolerated for shared config files (see #13441).
        for (other_cat, arg_map) in &self.available_args {
            let hidden_involved =
                *other_cat == OptionsCategory::Hidden || cat == OptionsCategory::Hidden;
            let same_category = *other_cat == cat;
            if (!hidden_involved || same_category) && arg_map.contains_key(arg_name) {
                return Err(RegisterError::Duplicate(arg_name.to_owned()));
            }
        }

        self.available_args.entry(cat).or_default().insert(
            arg_name.to_owned(),
            Arg {
                help_param: help_param.to_owned(),
                help_text: help.to_owned(),
                flags,
            },
        );

        if flags & Self::NETWORK_ONLY != 0 {
            self.network_only_args.insert(arg_name.to_owned());
        }
        Ok(())
    }

    /// Registers a command, with the names of the `COMMAND_OPTIONS` options it accepts. From the first
    /// call on, only registered commands are accepted on the command line.
    ///
    /// Port of `AddCommand` (`core:src/common/args.cpp:633`).
    pub fn add_command(
        &mut self,
        cmd: &str,
        help: &str,
        options: &[&str],
    ) -> Result<(), RegisterError> {
        if cmd.is_empty() || cmd.contains('=') || cmd.starts_with('-') {
            return Err(RegisterError::BadCommandName(cmd.to_owned()));
        }
        let registered = |cat: OptionsCategory, name: &str| {
            self.available_args
                .get(&cat)
                .is_some_and(|arg_map| arg_map.contains_key(name))
        };
        if registered(OptionsCategory::Commands, cmd) {
            return Err(RegisterError::Duplicate(cmd.to_owned())); // Fail on duplicate commands
        }
        if let Some(missing) = options
            .iter()
            .find(|opt| !registered(OptionsCategory::CommandOptions, opt))
        {
            return Err(RegisterError::UnknownCommandOption((*missing).to_owned()));
        }

        self.accept_any_command = false; // latch to false
        self.available_args
            .entry(OptionsCategory::Commands)
            .or_default()
            .insert(
                cmd.to_owned(),
                Arg {
                    help_param: String::new(),
                    help_text: help.to_owned(),
                    flags: Self::COMMAND,
                },
            );
        if !options.is_empty() {
            self.command_args.insert(
                cmd.to_owned(),
                options.iter().map(|opt| (*opt).to_owned()).collect(),
            );
        }
        Ok(())
    }

    /// Registers each name as a hidden option with `ALLOW_ANY`.
    ///
    /// Port of `AddHiddenArgs` (`core:src/common/args.cpp:686`).
    pub fn add_hidden_args(&mut self, names: &[&str]) -> Result<(), RegisterError> {
        for name in names {
            self.add_arg(name, "", Self::ALLOW_ANY, OptionsCategory::Hidden)?;
        }
        Ok(())
    }

    /// Forgets every registered option and command and every setting.
    ///
    /// Port of `ClearArgs` (`core:src/common/args.cpp:693`). As in Core it leaves the parsed command, the
    /// selected network, the default flags, the "only registered commands" latch, the configuration file
    /// path and the path cache.
    pub fn clear_args(&mut self) {
        self.settings = Settings::default();
        self.available_args.clear();
        self.command_args.clear();
        self.network_only_args.clear();
        self.config_sections.clear();
    }

    /// `GetArgFlags_` (`core:src/common/args.cpp:256`) for a name in bytes, as it comes from input.
    pub(crate) fn arg_flags_bytes(&self, name: &[u8]) -> Option<u32> {
        // A registered name is text, so a name that is not cannot be registered.
        std::str::from_utf8(name)
            .ok()
            .and_then(|name| {
                self.available_args
                    .values()
                    .find_map(|arg_map| arg_map.get(name))
            })
            .map(|arg| arg.flags)
            .or(self.default_flags)
    }

    /// `GetArgFlags_('-' + name)`: the flags of the option a key names.
    pub(crate) fn option_flags(&self, name: &[u8]) -> Option<u32> {
        self.arg_flags_bytes(&cat(&[b"-", name]))
    }

    /// The flags of a registered option or command (`name` with its dash for an option), or the default
    /// flags for an unknown one.
    ///
    /// Port of `GetArgFlags` (`core:src/common/args.cpp:268`).
    pub fn get_arg_flags(&self, name: &str) -> Option<u32> {
        self.arg_flags_bytes(name.as_bytes())
    }

    /// Sets the flags an unknown option gets. `None`, the initial state, makes unknown options errors.
    ///
    /// Port of `SetDefaultFlags` (`core:src/common/args.cpp:274`).
    pub fn set_default_flags(&mut self, flags: Option<u32>) {
        self.default_flags = flags;
    }

    /// Selects the network whose configuration file section applies.
    ///
    /// Port of `SelectConfigNetwork` (`core:src/common/args.cpp:169`). Until it is called the network is
    /// empty: no section applies, and a `NETWORK_ONLY` option does not see the default section either.
    pub fn select_config_network(&mut self, network: &str) {
        self.network = network.to_owned();
    }

    // ----- the command line ------------------------------------------------------------------------------

    /// Reads a command line. `argv[0]` is the program name and is skipped.
    ///
    /// Port of `ParseParameters` (`core:src/common/args.cpp:175`):
    ///
    /// * `-name`, `--name`, `-name=value`; the value starts after the FIRST `=`;
    /// * `-noname` negates, `-noname=0` is a double negative that sets the option and logs a warning;
    /// * a lone `-` ends option parsing and is dropped with everything after it;
    /// * the first argument without a dash is the command, and all that follows it are its arguments,
    ///   dashes or not. If commands are registered it must be one of them, else `Invalid command '%s'`;
    /// * an unknown name, or one with a `.` in it, is `Invalid parameter %s`;
    /// * `-includeconf` is refused; only `-noincludeconf` may be given here.
    ///
    /// The previous command line options are forgotten first, as Core does; a command parsed earlier is
    /// not. On an error the options read before it stay stored.
    ///
    /// Left out: Core's Windows branch (lower-casing the name and taking `/` for `-`,
    /// `core:src/common/args.cpp:198`) and its macOS branch (skipping `-psn_*`,
    /// `core:src/common/args.cpp:183`).
    pub fn parse_parameters<A: AsRef<[u8]>>(&mut self, argv: &[A]) -> Result<(), ArgsError> {
        self.settings.command_line_options.clear();

        let mut rest = argv.iter().skip(1);
        while let Some(arg) = rest.next() {
            let arg = arg.as_ref();
            if arg == b"-" {
                break; // bitcoin-tx using stdin
            }
            let (mut key, val) = match arg.iter().position(|&b| b == b'=') {
                Some(is_index) => (
                    arg.get(..is_index).unwrap_or_default(),
                    arg.get(is_index.saturating_add(1)..),
                ),
                None => (arg, None),
            };

            if key.first() != Some(&b'-') {
                if !self.accept_any_command && self.command.is_empty() {
                    // The first non-dash arg is a registered command
                    let flags = self.arg_flags_bytes(key);
                    if !flags.is_some_and(|flags| flags & Self::COMMAND != 0) {
                        return Err(ArgsError::cat(&[b"Invalid command '", arg, b"'"]));
                    }
                }
                self.command.push(key.to_vec());
                // The remaining args are command args
                self.command
                    .extend(rest.by_ref().map(|a| a.as_ref().to_vec()));
                break;
            }

            // Transform --foo to -foo
            if key.get(1) == Some(&b'-') {
                key = key.get(1..).unwrap_or_default();
            }

            // Transform -foo to foo
            key = key.get(1..).unwrap_or_default();
            let keyinfo = interpret_key(key);
            let flags = self.option_flags(&keyinfo.name);

            // Unknown command line options and command line options with dot characters (which are returned
            // from InterpretKey with nonempty section strings) are not valid.
            let Some(flags) = flags.filter(|_| keyinfo.section.is_empty()) else {
                return Err(ArgsError::cat(&[b"Invalid parameter ", arg]));
            };

            let value = interpret_value(&keyinfo, val, flags, &mut self.log)?;
            self.settings
                .command_line_options
                .entry(keyinfo.name)
                .or_default()
                .push(value);
        }

        // we do not allow -includeconf from command line, only -noincludeconf
        if let Some(includes) = self
            .settings
            .command_line_options
            .get(b"includeconf".as_slice())
        {
            // Range may be empty if -noincludeconf was passed
            if let Some(first) = SettingsSpan(includes).values().first() {
                // pick first value as example
                return Err(ArgsError::cat(&[
                    b"-includeconf cannot be used from commandline; -includeconf=",
                    &first.write(),
                ]));
            }
        }
        Ok(())
    }

    /// The command and its arguments, or `None` if the command line had none.
    ///
    /// Port of `GetCommand` (`core:src/common/args.cpp:368`).
    pub fn get_command(&self) -> Option<Command> {
        let mut ret = Command::default();
        let mut it = self.command.iter();
        if self.command.is_empty() {
            // No command was passed
            return None;
        }
        if !self.accept_any_command {
            // The registered command
            ret.command = it.next().cloned().unwrap_or_default();
        }
        // The unregistered command and args (if any)
        ret.args.extend(it.cloned());
        Some(ret)
    }

    /// Checks that every command-specific option that is set belongs to `command`, which is the command as
    /// [`ArgsManager::get_command`] gives it. Returns one error per option that does not; an empty list is
    /// Core's `true`.
    ///
    /// Port of `CheckCommandOptions` (`core:src/common/args.cpp:388`).
    pub fn check_command_options(&self, command: &[u8]) -> Vec<ArgsError> {
        let mut errors = Vec::new();
        let Some(command_options) = self.available_args.get(&OptionsCategory::CommandOptions)
        else {
            // There are no command-specific options at all, so everything is fine
            return errors;
        };
        // Caller may not have checked that command actually exists before calling this function. In that
        // case, treat it as having no valid command-specific options.
        let command_args = std::str::from_utf8(command)
            .ok()
            .and_then(|command| self.command_args.get(command));
        for arg in command_options.keys() {
            let valid = command_args.is_some_and(|opts| opts.contains(arg));
            if !self.get_setting(arg).is_null() && !valid {
                errors.push(ArgsError::cat(&[
                    b"The ",
                    arg.as_bytes(),
                    b" option cannot be used with the '",
                    command,
                    b"' command.",
                ]));
            }
        }
        errors
    }

    /// Fails when more than one `CLI_COMMANDS` option is set.
    ///
    /// Port of `CheckMultipleCLIArgs` (`core:src/common/args.cpp:703`), which throws.
    pub fn check_multiple_cli_args(&self) -> Result<(), ArgsError> {
        let Some(cmds) = self.available_args.get(&OptionsCategory::CliCommands) else {
            return Ok(());
        };
        let found: Vec<&str> = cmds
            .keys()
            .filter(|cmd| !self.get_setting(cmd).is_null())
            .map(String::as_str)
            .collect();
        if found.len() > 1 {
            return Err(ArgsError::new(format!(
                "Only one of {} may be specified.",
                found.join(", ")
            )));
        }
        Ok(())
    }

    // ----- the merged view -------------------------------------------------------------------------------

    /// Whether values from the default section should be used: always on main, and for every option that
    /// is not `NETWORK_ONLY`.
    ///
    /// Port of `UseDefaultSection` (`core:src/common/args.cpp:956`). `arg` is compared as the caller wrote
    /// it, so a `NETWORK_ONLY` option asked for without its dash is not recognized as one. Core has that
    /// too.
    pub(crate) fn use_default_section(&self, arg: &str) -> bool {
        self.network == "main" || !self.network_only_args.contains(arg)
    }

    /// The merged value of a setting: null if unset, `false` if negated, a string if given as
    /// `-name=value` (the empty string for a bare `-name`), or whatever `settings.json` holds.
    ///
    /// Port of `GetSetting` (`core:src/common/args.cpp:962`). No registration is needed to ask.
    pub fn get_setting(&self, arg: &str) -> SettingsValue {
        get_setting(
            &self.settings,
            self.network.as_bytes(),
            setting_name(arg),
            !self.use_default_section(arg),
            false,
            false,
        )
    }

    /// Every value of a setting that may be given more than once.
    ///
    /// Port of `GetSettingsList` (`core:src/common/args.cpp:976`).
    pub fn get_settings_list(&self, arg: &str) -> Vec<SettingsValue> {
        get_settings_list(
            &self.settings,
            self.network.as_bytes(),
            setting_name(arg),
            !self.use_default_section(arg),
        )
    }

    /// Every value of an option as a string, `0` and `1` for booleans.
    ///
    /// Port of `GetArgs` (`core:src/common/args.cpp:422`). A JSON number, array or object in the list,
    /// which only `settings.json` can put there, is the error Core throws.
    pub fn get_args(&self, arg: &str) -> Result<Vec<Vec<u8>>, ArgsError> {
        let mut result = Vec::new();
        for value in self.get_settings_list(arg) {
            result.push(if value.is_false() {
                b"0".to_vec()
            } else if value.is_true() {
                b"1".to_vec()
            } else {
                value.get_str_bytes()?.to_vec()
            });
        }
        Ok(result)
    }

    /// Whether the option has been set anywhere, a negation included.
    ///
    /// Port of `IsArgSet` (`core:src/common/args.cpp:431`).
    pub fn is_arg_set(&self, arg: &str) -> bool {
        !self.get_setting(arg).is_null()
    }

    /// Whether the option's merged value is a negation (`-nofoo`).
    ///
    /// Port of `IsArgNegated` (`core:src/common/args.cpp:512`).
    pub fn is_arg_negated(&self, arg: &str) -> bool {
        self.get_setting(arg).is_false()
    }

    /// The option as a string, or `None` if it is not set.
    ///
    /// Port of `GetArg(strArg)` (`core:src/common/args.cpp:522`); see [`setting_to_string`].
    pub fn get_arg(&self, arg: &str) -> Result<Option<Vec<u8>>, ArgsError> {
        setting_to_string(&self.get_setting(arg))
    }

    /// The option as a string, or `default` if it is not set.
    ///
    /// Port of `GetArg(strArg, strDefault)` (`core:src/common/args.cpp:517`).
    pub fn get_arg_or(&self, arg: &str, default: impl AsRef<[u8]>) -> Result<Vec<u8>, ArgsError> {
        Ok(self
            .get_arg(arg)?
            .unwrap_or_else(|| default.as_ref().to_vec()))
    }

    /// The option as an integer of type `T`, or `None` if it is not set.
    ///
    /// Port of `GetArg<Int>(strArg)` (`core:src/common/args.cpp:549`); see [`setting_to_int`].
    pub fn get_arg_as<T: ArgInt>(&self, arg: &str) -> Result<Option<T>, ArgsError> {
        setting_to_int(&self.get_setting(arg))
    }

    /// The option as an integer of type `T`, or `default` if it is not set.
    ///
    /// Port of `GetArg<Int>(strArg, nDefault)` (`core:src/common/args.cpp:543`).
    pub fn get_arg_as_or<T: ArgInt>(&self, arg: &str, default: T) -> Result<T, ArgsError> {
        Ok(self.get_arg_as(arg)?.unwrap_or(default))
    }

    /// The option as an `i64`, or `None` if it is not set.
    ///
    /// Port of `GetIntArg(strArg)` (`core:src/common/args.h:324`).
    pub fn get_int_arg(&self, arg: &str) -> Result<Option<i64>, ArgsError> {
        self.get_arg_as(arg)
    }

    /// The option as an `i64`, or `default` if it is not set.
    ///
    /// Port of `GetIntArg(strArg, nDefault)` (`core:src/common/args.h:323`).
    pub fn get_int_arg_or(&self, arg: &str, default: i64) -> Result<i64, ArgsError> {
        self.get_arg_as_or(arg, default)
    }

    /// The option as a boolean, or `None` if it is not set.
    ///
    /// Port of `GetBoolArg(strArg)` (`core:src/common/args.cpp:576`); see [`setting_to_bool`].
    pub fn get_bool_arg(&self, arg: &str) -> Result<Option<bool>, ArgsError> {
        setting_to_bool(&self.get_setting(arg))
    }

    /// The option as a boolean, or `default` if it is not set.
    ///
    /// Port of `GetBoolArg(strArg, fDefault)` (`core:src/common/args.cpp:571`).
    pub fn get_bool_arg_or(&self, arg: &str, default: bool) -> Result<bool, ArgsError> {
        Ok(self.get_bool_arg(arg)?.unwrap_or(default))
    }

    /// The option as a path: normalized (`.` and `..` resolved by name, runs of separators collapsed) and
    /// without a trailing separator. A negated option gives the empty path; an option that is unset or set
    /// to the empty string gives `default` unchanged.
    ///
    /// Port of `GetPathArg` (`core:src/common/args.cpp:280`). Nothing is looked up on disk.
    pub fn get_path_arg(&self, arg: &str, default: &Path) -> Result<PathBuf, ArgsError> {
        let value = self.get_setting(arg);
        if value.is_false() {
            return Ok(PathBuf::new());
        }
        let path_str = setting_to_string(&value)?.unwrap_or_default();
        if path_str.is_empty() {
            return Ok(default.to_path_buf());
        }
        // Remove trailing slash, if present.
        Ok(normalized_path_arg(&path_str))
    }

    /// Sets an option if no source has set it yet, a negation counting as set. The value lands among the
    /// forced settings. Returns whether it was set.
    ///
    /// Port of `SoftSetArg` (`core:src/common/args.cpp:611`).
    pub fn soft_set_arg(&mut self, arg: &str, value: impl Into<Vec<u8>>) -> bool {
        if !self.get_setting(arg).is_null() {
            return false;
        }
        self.force_set_arg(arg, value);
        true
    }

    /// [`ArgsManager::soft_set_arg`] with `1` or `0`.
    ///
    /// Port of `SoftSetBoolArg` (`core:src/common/args.cpp:619`).
    pub fn soft_set_bool_arg(&mut self, arg: &str, value: bool) -> bool {
        self.soft_set_arg(arg, if value { "1" } else { "0" })
    }

    /// Sets an option above every other source.
    ///
    /// Port of `ForceSetArg` (`core:src/common/args.cpp:627`).
    pub fn force_set_arg(&mut self, arg: &str, value: impl Into<Vec<u8>>) {
        self.settings
            .forced_settings
            .insert(setting_name(arg).to_vec(), SettingsValue::str(value));
    }

    /// The `NETWORK_ONLY` options, with their dash, whose only value is in the default section of the
    /// configuration file while a chain other than main is selected: values that are being ignored. Core
    /// turns each into the init error `Config setting for %s only applied on %s network when in [%s]
    /// section.` (`core:src/init.cpp:976`).
    ///
    /// Port of `GetUnsuitableSectionOnlyArgs` (`core:src/common/args.cpp:132`).
    pub fn get_unsuitable_section_only_args(&self) -> BTreeSet<String> {
        // if there's no section selected, don't worry
        // if it's okay to use the default section for this network, don't worry
        if self.network.is_empty() || self.network == "main" {
            return BTreeSet::new();
        }
        self.network_only_args
            .iter()
            .filter(|arg| {
                only_has_default_section_setting(
                    &self.settings,
                    self.network.as_bytes(),
                    setting_name(arg),
                )
            })
            .cloned()
            .collect()
    }

    /// The sections seen in the configuration files that are not one of `main`, `test`, `testnet4`,
    /// `signet` and `regtest`, in the order they appeared. Core warns `%s:%i Section [%s] is not
    /// recognized.` for each (`core:src/init.cpp:991`).
    ///
    /// Port of `GetUnrecognizedSections` (`core:src/common/args.cpp:152`).
    pub fn get_unrecognized_sections(&self) -> Vec<SectionInfo> {
        // Section names to be recognized in the config file.
        const AVAILABLE_SECTIONS: [&[u8]; 5] =
            [b"regtest", b"signet", b"test", b"testnet4", b"main"];
        self.config_sections
            .iter()
            .filter(|appeared| !AVAILABLE_SECTIONS.contains(&appeared.name.as_slice()))
            .cloned()
            .collect()
    }
}
