//! Bitcoin Core's `ArgsManager`: the command line, configuration files and `settings.json`, merged as Core
//! merges them.
//!
//! A launcher that is started as `bitcoind` has to read its arguments exactly as Core does: the same
//! precedence between sources, the same negation and section rules, the same error texts. This crate is a
//! port of Bitcoin Core v32.1's `src/common/args.{h,cpp}`, `src/common/settings.{h,cpp}` and
//! `src/common/config.cpp`; doc comments cite the source as `core:<path>:<line>`.
//!
//! * [`ArgsManager`] is Core's class of that name: [`ArgsManager::add_arg`] registers options,
//!   [`ArgsManager::parse_parameters`] reads a command line, [`ArgsManager::read_config_stream`] and
//!   [`ArgsManager::read_config_with_includes`] read configuration file text, and the getters
//!   ([`ArgsManager::get_arg`], [`ArgsManager::get_int_arg`], [`ArgsManager::get_bool_arg`],
//!   [`ArgsManager::get_args`], [`ArgsManager::get_path_arg`]) give the merged view with Core's
//!   conversions.
//! * [`Settings`] with [`get_setting`], [`get_settings_list`] and [`only_has_default_section_setting`] is
//!   the merge itself (`common::GetSetting` and its siblings), usable without an `ArgsManager`.
//!
//! # What differs from Core's interface
//!
//! * **No global and no lock.** Core's `gArgs` and `cs_args` become a value the caller owns.
//! * **Nothing prints or logs.** Errors are values holding Core's message ([`ArgsError`]); what Core logs
//!   or writes to stderr on the way is collected and handed out by [`ArgsManager::take_log`], in Core's
//!   order.
//! * **Strings from input are bytes.** Core's `std::string` has no encoding, and a command line, a
//!   configuration file and a path need not be UTF-8. Values, keys read from input, messages and log
//!   lines are `Vec<u8>`; names that code supplies (the option asked for, a registered option, its help)
//!   are `&str`. A configuration file Core accepts is accepted here, whatever its bytes.
//! * **Getters return `Result`.** `GetArg`, `GetIntArg` and `GetBoolArg` throw in Core when
//!   `settings.json` holds a value of a type they cannot convert; here that is an [`ArgsError`] with the
//!   exception's text.
//! * **A failed `Assert` is an error value.** Registering a name twice ends a Core process; here it is a
//!   [`RegisterError`].
//!
//! Linux only. Core's Windows branches are left out (case folding of option names and `/` as a switch
//! character in `ParseParameters`), as is the macOS one (`-psn_*`).
//!
//! No function in this crate panics, whatever its input.

mod args;
mod chain;
mod config;
mod error;
mod help;
mod interpret;
mod path;
mod settings;

pub use args::{ArgsManager, Command, OptionsCategory, RegisterError, SectionInfo};
pub use chain::ChainType;
pub use config::{IncludeError, IncludeReader};
pub use error::{ArgsError, LogKind, LogLine};
pub use help::{
    has_test_option, help_message_group, help_message_opt, help_requested, setup_help_options,
};
pub use interpret::{
    ArgInt, KeyInfo, interpret_bool, interpret_key, setting_to_bool, setting_to_int,
    setting_to_string,
};
pub use settings::{
    Settings, SettingsValue, get_setting, get_settings_list, only_has_default_section_setting,
};
