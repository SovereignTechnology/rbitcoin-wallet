//! `settings.json`: a port of `ReadSettings` and `WriteSettings` (`core:src/common/settings.cpp:71`, `:122`)
//! and of the `ArgsManager` functions around them (`core:src/common/args.cpp:436` to `:510`).
//!
//! [`parse_settings`] and [`format_settings`] are the file's format and touch nothing; [`read_settings`]
//! and [`write_settings`] put a file under them.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::args::ArgsManager;
use crate::datadir::abs_path_join;
use crate::error::{ArgsError, LogLine};
use crate::fsx;
use crate::interpret::interpret_key;
use crate::path::{path_bytes, path_with_suffix};
use crate::settings::{SettingsValue, get_setting};

/// `BITCOIN_SETTINGS_FILENAME` (`core:src/common/args.cpp:36`).
pub const BITCOIN_SETTINGS_FILENAME: &str = "settings.json";

/// Json object key for the auto-generated warning comment (`core:src/common/settings.cpp:32`).
const SETTINGS_WARN_MSG_KEY: &[u8] = b"_warning_";

/// Why `settings.json` could not be read or written, in the two ways `ReadSettingsFile` and
/// `WriteSettingsFile` fail (`core:src/common/args.cpp:462`, `:485`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsFileError {
    /// Core returns `false` and hands back these messages (`std::vector<std::string>& errors`).
    /// `bitcoind` prints them as a list under `Settings file could not be read` or `Settings file could
    /// not be written`.
    Failed(Vec<ArgsError>),
    /// Core throws: a `std::filesystem` error, a value of the wrong type in `-settings` or `-datadir`, or
    /// `Attempt to write settings file when dynamic settings are disabled.` `bitcoind` prints the text
    /// alone.
    Exception(ArgsError),
}

impl From<ArgsError> for SettingsFileError {
    fn from(e: ArgsError) -> Self {
        SettingsFileError::Exception(e)
    }
}

/// What `update_rw_setting`'s callback asks for (`interfaces::SettingsAction`,
/// `core:src/interfaces/chain.h:85`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsAction {
    /// `WRITE`: write `settings.json` now.
    Write,
    /// `SKIP_WRITE`: keep the change in memory only.
    SkipWrite,
}

/// The settings a `settings.json` text holds, without its `_warning_` member. `path` is only quoted in
/// the errors.
///
/// Port of the parsing in `ReadSettings` (`core:src/common/settings.cpp:86` to `:119`). Errors: text that
/// `UniValue::read` refuses, a document that is not an object, and a key that occurs twice. Values of any
/// JSON type are taken as they are.
pub fn parse_settings(
    content: &[u8],
    path: &Path,
) -> Result<BTreeMap<Vec<u8>, SettingsValue>, Vec<ArgsError>> {
    let path = path_bytes(path);
    let Ok(input) = SettingsValue::read(content) else {
        return Err(vec![ArgsError::cat(&[
            b"Settings file ",
            path,
            b" does not contain valid JSON. This may be caused by a crash, power loss, full disk, or storage error, and can be fixed by removing the file, which will reset settings to default values.",
        ])]);
    };

    if !input.is_object() {
        return Err(vec![ArgsError::cat(&[
            b"Found non-object value ",
            &input.write(),
            b" in settings file ",
            path,
        ])]);
    }

    let mut values = BTreeMap::new();
    for (key, value) in input.keys().iter().zip(input.values()) {
        if values.insert(key.clone(), value.clone()).is_some() {
            return Err(vec![ArgsError::cat(&[
                b"Found duplicate key ",
                key,
                b" in settings file ",
                path,
            ])]);
        }
    }

    // Remove auto-generated warning comment from the accessible settings.
    values.remove(SETTINGS_WARN_MSG_KEY);
    Ok(values)
}

/// Reads a settings file. A file that does not exist holds no settings.
///
/// Port of `ReadSettings` (`core:src/common/settings.cpp:71`). A file that cannot be opened is
/// `%s. Please check permissions.`; the rest is [`parse_settings`]. Core's `Failed reading settings file %s`
/// cannot happen: a read error ends the data and the JSON check speaks first, as it does for a directory.
pub fn read_settings(path: &Path) -> Result<BTreeMap<Vec<u8>, SettingsValue>, SettingsFileError> {
    // Ok for file to not exist
    if !fsx::exists(path)? {
        return Ok(BTreeMap::new());
    }

    let Some(content) = fsx::read_stream(path) else {
        return Err(SettingsFileError::Failed(vec![ArgsError::cat(&[
            path_bytes(path),
            b". Please check permissions.",
        ])]));
    };
    parse_settings(&content, path).map_err(SettingsFileError::Failed)
}

/// The text of a settings file: one JSON object, indented by 4, that starts with the `_warning_` member
/// naming `client_name` and ends with a newline.
///
/// Port of the formatting in `WriteSettings` (`core:src/common/settings.cpp:126` to `:140`), where
/// `client_name` is Core's `CLIENT_NAME`.
pub fn format_settings(values: &BTreeMap<Vec<u8>, SettingsValue>, client_name: &str) -> Vec<u8> {
    let mut out = SettingsValue::object();
    // `out` is an object, so neither push can fail.
    // Add auto-generated warning comment
    let _ = out.push_kv(
        SETTINGS_WARN_MSG_KEY,
        SettingsValue::str(format!(
            "This file is automatically generated and updated by {client_name}. Please do not edit this file while the node is running, as any changes might be ignored or overwritten."
        )),
    );
    // Push settings values
    for (key, value) in values {
        let _ = out.push_kv_end(key.clone(), value.clone());
    }
    let mut text = Vec::new();
    out.write_pretty_into(4, 1, &mut text);
    text.push(b'\n');
    text
}

/// Writes a settings file in place: the file is created or emptied, then filled. Nothing is synced.
///
/// Port of `WriteSettings` (`core:src/common/settings.cpp:122`). Its third error, `Error: Unable to close
/// settings file %s`, has no counterpart: closing a file reports nothing here.
pub fn write_settings(
    path: &Path,
    values: &BTreeMap<Vec<u8>, SettingsValue>,
    client_name: &str,
) -> Result<(), Vec<ArgsError>> {
    let text = format_settings(values, client_name);
    let Ok(mut file) = fsx::create_file(path) else {
        return Err(vec![ArgsError::cat(&[
            b"Error: Unable to open settings file ",
            path_bytes(path),
            b" for writing",
        ])]);
    };
    if file.write_all(&text).is_err() {
        return Err(vec![ArgsError::cat(&[
            b"Error: Unable to write settings file ",
            path_bytes(path),
        ])]);
    }
    Ok(())
}

impl ArgsManager {
    /// Whether the settings file is in use: `-settings` is not negated (`-nosettings`).
    ///
    /// `GetSettingsPath()` without a path to fill (`core:src/common/args.cpp:436`).
    pub fn settings_enabled(&self) -> Result<bool, ArgsError> {
        let settings = self.get_path_arg("-settings", Path::new(BITCOIN_SETTINGS_FILENAME))?;
        Ok(!settings.as_os_str().is_empty())
    }

    /// The settings file path: `-settings`, default `settings.json`, relative to the chain's data
    /// directory; with `.bak` appended for the backup and then `.tmp` for the file that is written first.
    /// `None` if `-nosettings` disables the file.
    ///
    /// Port of `GetSettingsPath` (`core:src/common/args.cpp:436`).
    pub fn get_settings_path(
        &self,
        temp: bool,
        backup: bool,
    ) -> Result<Option<PathBuf>, ArgsError> {
        let mut settings = self.get_path_arg("-settings", Path::new(BITCOIN_SETTINGS_FILENAME))?;
        if settings.as_os_str().is_empty() {
            return Ok(None);
        }
        if backup {
            settings = path_with_suffix(&settings, ".bak");
        }
        if temp {
            settings = path_with_suffix(&settings, ".tmp");
        }
        Ok(Some(abs_path_join(&self.get_data_dir_net()?, &settings)?))
    }

    /// Reads the settings file into the read-write layer, replacing it. Does nothing if the file is
    /// disabled. Logs `Ignoring unknown rw_settings value %s` for each key that is no registered option;
    /// the value stays and is written back.
    ///
    /// Port of `ReadSettingsFile` (`core:src/common/args.cpp:462`).
    pub fn read_settings_file(&mut self) -> Result<(), SettingsFileError> {
        let Some(path) = self.get_settings_path(false, false)? else {
            return Ok(()); // Do nothing if settings file disabled.
        };

        self.settings.rw_settings.clear();
        self.settings.rw_settings = read_settings(&path)?;
        for name in self.settings.rw_settings.keys() {
            let key = interpret_key(name); // Split setting key into section and argname
            if self.option_flags(&key.name).is_none() {
                self.log.push(LogLine::warning(&[
                    b"Ignoring unknown rw_settings value ",
                    name,
                ]));
            }
        }
        Ok(())
    }

    /// Writes the read-write layer to the settings file, or with `backup` to its `.bak` twin: first to
    /// the `.tmp` file beside it, which is then renamed over it.
    ///
    /// Port of `WriteSettingsFile` (`core:src/common/args.cpp:485`). `client_name` is Core's
    /// `CLIENT_NAME`. With the file disabled this is the logic error Core throws.
    pub fn write_settings_file(
        &self,
        client_name: &str,
        backup: bool,
    ) -> Result<(), SettingsFileError> {
        let (Some(path), Some(path_tmp)) = (
            self.get_settings_path(false, backup)?,
            self.get_settings_path(true, backup)?,
        ) else {
            return Err(SettingsFileError::Exception(ArgsError::new(
                "Attempt to write settings file when dynamic settings are disabled.",
            )));
        };

        write_settings(&path_tmp, &self.settings.rw_settings, client_name)
            .map_err(SettingsFileError::Failed)?;
        if !fsx::rename_over(&path_tmp, &path) {
            return Err(SettingsFileError::Failed(vec![ArgsError::cat(&[
                b"Failed renaming settings file ",
                path_bytes(&path_tmp),
                b" to ",
                path_bytes(&path),
                b"\n",
            ])]));
        }
        Ok(())
    }

    /// The setting as the files have it: `settings.json` first, then the configuration file, ignoring the
    /// command line and forced values. `name` is without its dash.
    ///
    /// Port of `GetPersistentSetting` (`core:src/common/args.cpp:505`).
    pub fn get_persistent_setting(&self, name: &str) -> SettingsValue {
        get_setting(
            &self.settings,
            self.network.as_bytes(),
            name.as_bytes(),
            !self.use_default_section(&format!("-{name}")),
            true,
            false,
        )
    }

    /// Changes one read-write setting through `update`, which gets the current value (null if there is
    /// none) and says what to do next; a value left null is removed. With [`SettingsAction::Write`] the
    /// settings file is then written.
    ///
    /// Returns `false` if `update` returned `None`, or if the file was to be written and is disabled or
    /// could not be written; the write errors are then logged as warnings, as Core logs them. The change
    /// stays in memory either way.
    ///
    /// Port of `updateRwSetting` (`core:src/node/interfaces.cpp:830`), which is where Core keeps what its
    /// header calls `UpdateRWSetting`.
    pub fn update_rw_setting(
        &mut self,
        name: &str,
        client_name: &str,
        update: impl FnOnce(&mut SettingsValue) -> Option<SettingsAction>,
    ) -> Result<bool, ArgsError> {
        let mut value = self
            .settings
            .rw_settings
            .remove(name.as_bytes())
            .unwrap_or_default();
        let action = update(&mut value);
        if !value.is_null() {
            self.settings
                .rw_settings
                .insert(name.as_bytes().to_vec(), value);
        }
        let Some(action) = action else {
            return Ok(false);
        };
        // Now dump value to disk if requested
        if action != SettingsAction::Write {
            return Ok(true);
        }
        if !self.settings_enabled()? {
            return Ok(false);
        }
        match self.write_settings_file(client_name, false) {
            Ok(()) => Ok(true),
            Err(SettingsFileError::Failed(errors)) => {
                for error in errors {
                    // A log line ends where its text does; one of these texts ends in a newline.
                    let text = error.as_bytes();
                    self.log.push(LogLine::warning(&[text
                        .strip_suffix(b"\n")
                        .unwrap_or(text)]));
                }
                Ok(false)
            }
            Err(SettingsFileError::Exception(error)) => Err(error),
        }
    }
}
