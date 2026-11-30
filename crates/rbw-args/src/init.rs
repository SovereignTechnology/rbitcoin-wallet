//! `InitConfig` (`core:src/common/init.cpp:18`): what `bitcoind` does between parsing its command line and
//! starting to log, and `LogArgs` (`core:src/common/args.cpp:1000`).

use std::path::Path;

use crate::args::ArgsManager;
use crate::chain::ChainType;
use crate::config::ConfigFileError;
use crate::datadir::BITCOIN_CONF_FILENAME;
use crate::error::{ArgsError, LogLine, cat};
use crate::fsx;
use crate::path::{path_bytes, quoted};
use crate::settings::SettingsValue;
use crate::settings_file::SettingsFileError;

/// `common::ConfigStatus` (`core:src/common/init.h:18`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigStatus {
    /// `FAILED`: failed generically.
    Failed,
    /// `FAILED_WRITE`: failed to write `settings.json`.
    FailedWrite,
    /// `ABORTED`: aborted by the user.
    Aborted,
}

/// `common::ConfigError` (`core:src/common/init.h:24`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    /// What kind of failure it is.
    pub status: ConfigStatus,
    /// The message.
    pub message: ArgsError,
    /// The single errors behind it; only the two settings file failures have any.
    pub details: Vec<ArgsError>,
}

impl ConfigError {
    fn failed(message: ArgsError) -> Self {
        ConfigError {
            status: ConfigStatus::Failed,
            message,
            details: Vec::new(),
        }
    }

    /// The text `bitcoind` prints after `Error: `: the message, and under it the details as a list with
    /// `- ` before each.
    ///
    /// Port of `InitError(str, details)` (`core:src/node/interface_ui.cpp:21`) with `MakeUnorderedList`
    /// (`core:src/util/string.h:230`).
    pub fn full_message(&self) -> Vec<u8> {
        let mut text = self.message.as_bytes().to_vec();
        for (i, detail) in self.details.iter().enumerate() {
            text.extend_from_slice(if i == 0 { b":\n- " } else { b"\n- " });
            text.extend_from_slice(detail.as_bytes());
        }
        text
    }
}

impl From<ArgsError> for ConfigError {
    /// The `catch (const std::exception& e)` of `InitConfig` (`core:src/common/init.cpp:116`).
    fn from(e: ArgsError) -> Self {
        ConfigError::failed(e)
    }
}

/// `common::SettingsAbortFn` (`core:src/common/init.h:33`): lets the user decide, given the message and
/// the details, whether to abort (`true`) when `settings.json` cannot be read, or to go on and overwrite
/// the file. `bitcoind` has none and fails; the GUI asks.
pub type SettingsAbortFn<'a> = dyn FnMut(&ArgsError, &[ArgsError]) -> bool + 'a;

/// The first half of `InitConfig` (`core:src/common/init.cpp:20` to `:99`): everything before
/// `settings.json`.
///
/// * `-datadir` must name a directory: `Specified data directory "%s" does not exist.`
/// * The configuration files are read as `bitcoind` reads them, unknown keys ignored with a log line:
///   `Error reading configuration file: %s`.
/// * The chain is selected. `chain_check` runs right there, where Core builds its chain parameters and
///   throws for a bad `-signetchallenge` and the like; its error is the failure.
/// * A base data directory that does not exist is created with a `wallets` directory in it, and so is the
///   chain's data directory. An existing one gets no `wallets`.
/// * A `bitcoin.conf` in the data directory that is not the file that was read, which happens when `-conf`
///   or the file's own `datadir=` point elsewhere, is an error, or with `-allowignoredconf` a logged
///   warning. With `-noconf` it is a log line.
///
/// Anything Core would throw on the way (a file system error, a chain conflict) is a [`ConfigError`] with
/// the exception's text.
pub fn init_config_dirs(
    args: &mut ArgsManager,
    chain_check: impl FnOnce(&ArgsManager, ChainType) -> Result<(), ArgsError>,
) -> Result<(), ConfigError> {
    if !args.check_data_dir_option()? {
        return Err(ConfigError::failed(ArgsError::cat(&[
            b"Specified data directory \"",
            &args.get_arg_or("-datadir", "")?,
            b"\" does not exist.",
        ])));
    }

    // Record original datadir and config paths before parsing the config file. It is possible for the
    // config file to contain a datadir= line that changes the datadir path after it is parsed. This is
    // useful for CLI tools to let them use a different data storage location without needing to pass it
    // every time on the command line. (It is not possible for the config file to cause another
    // configuration to be used, though. Specifying a conf= option in the config file causes a parse error,
    // and specifying a datadir= location containing another bitcoin.conf file just ignores the other file.)
    let orig_datadir_path = args.get_data_dir_base()?;
    let orig_config_path = args.abs_path_for_config_val(
        &args.get_path_arg("-conf", Path::new(BITCOIN_CONF_FILENAME))?,
        false,
    )?;

    match args.read_config_files(true) {
        Ok(()) => {}
        Err(ConfigFileError::Failed(error)) => {
            return Err(ConfigError::failed(ArgsError::cat(&[
                b"Error reading configuration file: ",
                error.as_bytes(),
            ])));
        }
        Err(ConfigFileError::Exception(error)) => return Err(error.into()),
    }

    // Check for chain settings (Params() calls are only valid after this clause)
    let chain = args.get_chain_type()?;
    args.select_base_params(chain);
    chain_check(args, chain)?;

    // Create datadir if it does not exist.
    let base_path = args.get_data_dir_base()?;
    if !fsx::exists(&base_path)? {
        // When creating a *new* datadir, also create a "wallets" subdirectory, whether or not the wallet
        // is enabled now, so if the wallet is enabled in the future, it will use the "wallets"
        // subdirectory for creating and listing wallets, rather than the top-level directory where wallets
        // could be mixed up with other files.
        fsx::create_directories(&base_path.join("wallets"))?;
    }
    let net_path = args.get_data_dir_net()?;
    if !fsx::exists(&net_path)? {
        fsx::create_directories(&net_path.join("wallets"))?;
    }

    // Show an error or warn/log if there is a bitcoin.conf file in the datadir that is being ignored.
    let base_config_path = base_path.join(BITCOIN_CONF_FILENAME);
    if fsx::exists(&base_config_path)? {
        let quoted_base = quoted(path_bytes(&base_path));
        let quoted_conf = quoted(BITCOIN_CONF_FILENAME.as_bytes());
        if orig_config_path.as_os_str().is_empty() {
            args.log.push(LogLine::info(&[
                b"Data directory ",
                &quoted_base,
                b" contains a ",
                &quoted_conf,
                b" file which is explicitly ignored using -noconf.",
            ]));
        } else if !fsx::equivalent(&orig_config_path, &base_config_path)? {
            let cli_config_path = args.get_arg_or("-conf", "")?;
            let config_source = if cli_config_path.is_empty() {
                cat(&[b"data directory ", &quoted(path_bytes(&orig_datadir_path))])
            } else {
                cat(&[
                    b"command line argument ",
                    &quoted(&cat(&[b"-conf=", &cli_config_path])),
                ])
            };
            let mut error = cat(&[
                b"Data directory ",
                &quoted_base,
                b" contains a ",
                &quoted_conf,
                b" file which is ignored, because a different configuration file ",
                &quoted(path_bytes(&orig_config_path)),
                b" from ",
                &config_source,
                b" is being used instead. Possible ways to address this would be to:\n- Delete or rename the ",
                &quoted_conf,
                b" file in data directory ",
                &quoted_base,
                b".\n- Change datadir= or conf= options to specify one configuration file, not two, and use includeconf= to include any other configuration files.",
            ]);
            if args.get_bool_arg_or("-allowignoredconf", false)? {
                args.log.push(LogLine::warning(&[&error]));
            } else {
                error.extend_from_slice(
                    b"\n- Set allowignoredconf=1 option to treat this condition as a warning, not an error.",
                );
                return Err(ConfigError::failed(ArgsError::new(error)));
            }
        }
    }
    Ok(())
}

/// The second half of `InitConfig` (`core:src/common/init.cpp:101` to `:115`): unless `-nosettings`, read
/// `settings.json` and write it back, which creates it.
///
/// A file that cannot be read is `Settings file could not be read` with the reasons as details, unless
/// `settings_abort` is there to ask: if it says abort the status is [`ConfigStatus::Aborted`], if not the
/// file is overwritten. A file that cannot be written is `Settings file could not be written`,
/// [`ConfigStatus::FailedWrite`]. `client_name` goes into the file's `_warning_` text.
pub fn init_settings(
    args: &mut ArgsManager,
    client_name: &str,
    settings_abort: Option<&mut SettingsAbortFn<'_>>,
) -> Result<(), ConfigError> {
    // Create settings.json if -nosettings was not specified.
    if !args.settings_enabled()? {
        return Ok(());
    }
    match args.read_settings_file() {
        Ok(()) => {}
        Err(SettingsFileError::Exception(error)) => return Err(error.into()),
        Err(SettingsFileError::Failed(details)) => {
            let message = ArgsError::new("Settings file could not be read");
            let status = match settings_abort {
                None => Some(ConfigStatus::Failed),
                Some(abort) => abort(&message, &details).then_some(ConfigStatus::Aborted),
            };
            if let Some(status) = status {
                return Err(ConfigError {
                    status,
                    message,
                    details,
                });
            }
            // User chose to ignore the error and proceed.
        }
    }
    match args.write_settings_file(client_name, false) {
        Ok(()) => Ok(()),
        Err(SettingsFileError::Exception(error)) => Err(error.into()),
        Err(SettingsFileError::Failed(details)) => Err(ConfigError {
            status: ConfigStatus::FailedWrite,
            message: ArgsError::new("Settings file could not be written"),
            details,
        }),
    }
}

/// Reads the configuration files, selects the chain, creates the data directories and `settings.json`:
/// [`init_config_dirs`], then [`init_settings`]. On success the caller goes on with
/// [`ArgsManager::get_unsuitable_section_only_args`] and [`ArgsManager::get_unrecognized_sections`], which
/// `bitcoind` checks next, and collects the log with [`ArgsManager::take_log`].
///
/// Port of `common::InitConfig` (`core:src/common/init.cpp:18`). Core builds its full chain parameters
/// where `chain_check` is called; this crate knows only the base parameters.
pub fn init_config(
    args: &mut ArgsManager,
    client_name: &str,
    chain_check: impl FnOnce(&ArgsManager, ChainType) -> Result<(), ArgsError>,
    settings_abort: Option<&mut SettingsAbortFn<'_>>,
) -> Result<(), ConfigError> {
    init_config_dirs(args, chain_check)?;
    init_settings(args, client_name, settings_abort)
}

impl ArgsManager {
    /// `logArgsPrefix` (`core:src/common/args.cpp:982`).
    fn log_args_prefix<'a>(
        &self,
        prefix: &[u8],
        section: &[u8],
        args: impl IntoIterator<Item = (&'a Vec<u8>, &'a Vec<SettingsValue>)>,
        lines: &mut Vec<LogLine>,
    ) {
        let section_str = if section.is_empty() {
            Vec::new()
        } else {
            cat(&[b"[", section, b"] "])
        };
        for (name, values) in args {
            for value in values {
                if let Some(flags) = self.option_flags(name) {
                    let value_str = if flags & Self::SENSITIVE != 0 {
                        b"****".to_vec()
                    } else {
                        value.write()
                    };
                    lines.push(LogLine::info(&[
                        prefix,
                        b" ",
                        &section_str,
                        name,
                        b"=",
                        &value_str,
                    ]));
                }
            }
        }
    }

    /// The lines that record the configuration at startup: `Config file arg: [section] name=value` for
    /// each value of the configuration file, `Setting file arg: name = value` for each `settings.json`
    /// entry, and `Command-line arg: name=value` for each command line value. Values are JSON; the value
    /// of a `SENSITIVE` option is `****`.
    ///
    /// Port of `LogArgs` (`core:src/common/args.cpp:1000`), returning what Core logs. Two things Core does
    /// and this does too: an option that is not registered is left out of the first and third group, and
    /// a `settings.json` value is printed as it is, whatever the option's flags.
    pub fn log_args(&self) -> Vec<LogLine> {
        let mut lines = Vec::new();
        for (section, args) in &self.settings.ro_config {
            self.log_args_prefix(b"Config file arg:", section, args, &mut lines);
        }
        for (name, value) in &self.settings.rw_settings {
            lines.push(LogLine::info(&[
                b"Setting file arg: ",
                name,
                b" = ",
                &value.write(),
            ]));
        }
        self.log_args_prefix(
            b"Command-line arg:",
            b"",
            &self.settings.command_line_options,
            &mut lines,
        );
        lines
    }
}
