//! Bitcoin Core's `ArgsManager`: the command line, configuration files and `settings.json`, merged as Core
//! merges them.
//!
//! A launcher that is started as `bitcoind` has to read its arguments exactly as Core does: the same
//! precedence between sources, the same negation and section rules, the same error texts. This crate is a
//! port of Bitcoin Core v32.1's `src/common/args.{h,cpp}`, `src/common/settings.{h,cpp}`,
//! `src/common/config.cpp` and `src/common/init.cpp`, with what they need of `src/util/chaintype.cpp` and
//! `src/chainparamsbase.cpp`; doc comments cite the source as `core:<path>:<line>`.
//!
//! * [`ArgsManager`] is Core's class of that name: [`ArgsManager::add_arg`] registers options,
//!   [`ArgsManager::parse_parameters`] reads a command line, [`ArgsManager::read_config_stream`] and
//!   [`ArgsManager::read_config_with_includes`] read configuration file text, and the getters
//!   ([`ArgsManager::get_arg`], [`ArgsManager::get_int_arg`], [`ArgsManager::get_bool_arg`],
//!   [`ArgsManager::get_args`], [`ArgsManager::get_path_arg`]) give the merged view with Core's
//!   conversions.
//! * [`Settings`] with [`get_setting`], [`get_settings_list`] and [`only_has_default_section_setting`] is
//!   the merge itself (`common::GetSetting` and its siblings), usable without an `ArgsManager`.
//! * [`init_config`] is `common::InitConfig`, what `bitcoind` does next: check `-datadir`, read the
//!   configuration files from disk, select the chain ([`ChainType`], [`ArgsManager::get_chain_type`]),
//!   create the data directories, read and rewrite `settings.json`. [`ArgsManager::log_args`] is `LogArgs`.
//!
//! # Where the file system is touched
//!
//! Parsing never is. The functions that look at or change the disk are these, and each says so:
//! [`ArgsManager::get_data_dir_base`], [`ArgsManager::get_data_dir_net`] and
//! [`ArgsManager::check_data_dir_option`] (`stat`), [`ArgsManager::get_blocks_dir_path`] (creates the
//! directory), [`ArgsManager::read_config_files`], [`read_settings`], [`write_settings`] and the
//! `ArgsManager` functions over them ([`ArgsManager::get_settings_path`],
//! [`ArgsManager::read_settings_file`], [`ArgsManager::write_settings_file`],
//! [`ArgsManager::update_rw_setting`]), and [`init_config`] with its two halves. What they parse goes
//! through [`ArgsManager::read_config_with_includes`], [`parse_settings`] and [`format_settings`], which a
//! caller that reads files its own way can use directly.
//!
//! # What differs from Core's interface
//!
//! * **No global and no lock.** Core's `gArgs`, `cs_args` and `BaseParams()` become a value the caller
//!   owns; [`ArgsManager::select_base_params`] sets the chain on it.
//! * **Nothing prints or logs.** Errors are values holding Core's message ([`ArgsError`]); what Core logs
//!   or writes to stderr on the way is collected and handed out by [`ArgsManager::take_log`], in Core's
//!   order.
//! * **Strings from input are bytes.** Core's `std::string` has no encoding, and a command line, a
//!   configuration file and a path need not be UTF-8. Values, keys read from input, messages and log
//!   lines are `Vec<u8>`; names that code supplies (the option asked for, a registered option, its help)
//!   are `&str`. A configuration file Core accepts is accepted here, whatever its bytes.
//! * **Getters return `Result`.** `GetArg`, `GetIntArg` and `GetBoolArg` throw in Core when
//!   `settings.json` holds a value of a type they cannot convert, and the path functions throw
//!   `std::filesystem` errors; here that is an [`ArgsError`] with the exception's text.
//! * **A failed `Assert` is an error value.** Registering a name twice ends a Core process; here it is a
//!   [`RegisterError`]. Asking for the chain's data directory before a chain is selected, or for a file
//!   under a data directory that is unusable, is an [`ArgsError`].
//! * **No environment.** Core's default data directory comes from `HOME`; here the caller sets it
//!   ([`ArgsManager::set_default_data_dir`], [`core_default_data_dir`]). `CLIENT_NAME` is a parameter.
//!
//! Linux only. Core's Windows branches are left out (case folding of option names and `/` as a switch
//! character in `ParseParameters`, the `AppData` data directory), as are the macOS ones (`-psn_*`, the
//! `Library/Application Support` data directory).
//!
//! No function in this crate panics, whatever its input.

mod args;
mod chain;
mod config;
mod datadir;
mod error;
mod fsx;
mod help;
mod init;
mod interpret;
mod path;
mod settings;
mod settings_file;

pub use args::{ArgsManager, Command, OptionsCategory, RegisterError, SectionInfo};
pub use chain::{BaseChainParams, ChainType};
pub use config::{ConfigFileError, IncludeError, IncludeReader};
pub use datadir::{BITCOIN_CONF_FILENAME, core_default_data_dir};
pub use error::{ArgsError, LogKind, LogLine};
pub use help::{
    has_test_option, help_message_group, help_message_opt, help_requested, setup_help_options,
};
pub use init::{
    ConfigError, ConfigStatus, SettingsAbortFn, init_config, init_config_dirs, init_settings,
};
pub use interpret::{
    ArgInt, KeyInfo, interpret_bool, interpret_key, setting_to_bool, setting_to_int,
    setting_to_string,
};
pub use settings::{
    Settings, SettingsValue, get_setting, get_settings_list, only_has_default_section_setting,
};
pub use settings_file::{
    BITCOIN_SETTINGS_FILENAME, SettingsAction, SettingsFileError, format_settings, parse_settings,
    read_settings, write_settings,
};
