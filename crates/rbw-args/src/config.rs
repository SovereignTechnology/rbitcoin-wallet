//! The configuration file: a port of the parsing half of `core:src/common/config.cpp`. Nothing here opens
//! a file: the readers take a file's bytes, and included files come through a callback.

use rbw_coreutil::trim_bytes_with;

use crate::args::{ArgsManager, SectionInfo};
use crate::error::{ArgsError, LogLine, cat};
use crate::interpret::{KeyInfo, interpret_key, interpret_value};
use crate::settings::SettingsSpan;

/// What the configuration file reader trims from both ends of a line, a key and a value
/// (`core:src/common/config.cpp:43`).
const PATTERN: &[u8] = b" \t\r\n";

/// The lines `std::getline` yields: the pieces between newlines, with no last piece when the text ends in
/// a newline or is empty.
fn getlines(content: &[u8]) -> Vec<&[u8]> {
    let mut lines: Vec<&[u8]> = content.split(|&b| b == b'\n').collect();
    if lines.last().is_some_and(|last| last.is_empty()) {
        lines.pop();
    }
    lines
}

/// Whether `needle` occurs in `haystack` (`std::string::find` is not `npos`).
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || haystack.windows(needle.len()).any(|w| w == needle)
}

/// Splits a configuration file into `(key, value)` pairs, keys carrying their section as a `section.`
/// prefix, and appends every section name it meets to `sections`.
///
/// Port of `GetConfigOptions` (`core:src/common/config.cpp:32`). Per line: everything from the first `#`
/// on is dropped; the rest is trimmed of spaces, tabs, CR and LF; `[name]` starts a section; `key=value`
/// splits at the first `=` and both sides are trimmed; an empty line is skipped. Errors, with the line
/// number counted from 1: a line that starts with `-`, a line with no `=`, and a `#` on a line whose key
/// holds `rpcpassword`.
fn get_config_options(
    content: &[u8],
    filepath: &[u8],
    options: &mut Vec<(Vec<u8>, Vec<u8>)>,
    sections: &mut Vec<SectionInfo>,
) -> Result<(), ArgsError> {
    let mut prefix: Vec<u8> = Vec::new();
    let mut linenr: u32 = 1;
    for line in getlines(content) {
        let nr = linenr.to_string();
        let (line, used_hash) = match line.iter().position(|&b| b == b'#') {
            Some(pos) => (line.get(..pos).unwrap_or_default(), true),
            None => (line, false),
        };
        let line = trim_bytes_with(line, PATTERN);
        if let (Some(&first), Some(&last)) = (line.first(), line.last()) {
            if first == b'[' && last == b']' {
                let section = line
                    .get(1..line.len().saturating_sub(1))
                    .unwrap_or_default();
                sections.push(SectionInfo {
                    name: section.to_vec(),
                    file: filepath.to_vec(),
                    line: linenr,
                });
                prefix = cat(&[section, b"."]);
            } else if first == b'-' {
                return Err(ArgsError::cat(&[
                    b"parse error on line ",
                    nr.as_bytes(),
                    b": ",
                    line,
                    b", options in configuration file must be specified without leading -",
                ]));
            } else if let Some(pos) = line.iter().position(|&b| b == b'=') {
                let key = trim_bytes_with(line.get(..pos).unwrap_or_default(), PATTERN);
                let name = cat(&[&prefix, key]);
                let value = trim_bytes_with(
                    line.get(pos.saturating_add(1)..).unwrap_or_default(),
                    PATTERN,
                );
                if used_hash && contains(&name, b"rpcpassword") {
                    return Err(ArgsError::cat(&[
                        b"parse error on line ",
                        nr.as_bytes(),
                        b", using # in rpcpassword can be ambiguous and should be avoided",
                    ]));
                }
                if let Some(pos) = name.iter().rposition(|&b| b == b'.')
                    && prefix.len() <= pos
                {
                    sections.push(SectionInfo {
                        name: name.get(..pos).unwrap_or_default().to_vec(),
                        file: filepath.to_vec(),
                        line: linenr,
                    });
                }
                options.push((name, value.to_vec()));
            } else {
                let mut error = cat(&[b"parse error on line ", nr.as_bytes(), b": ", line]);
                if line.len() >= 2 && line.starts_with(b"no") {
                    error.extend_from_slice(&cat(&[
                        b", if you intended to specify a negated option, use ",
                        line,
                        b"=1 instead",
                    ]));
                }
                return Err(ArgsError::new(error));
            }
        }
        linenr = linenr.saturating_add(1);
    }
    Ok(())
}

/// Why reading the configuration files failed, in the two ways Core fails there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigFileError {
    /// Core returns `false` with this text in `error`. `bitcoind` prints it after
    /// `Error reading configuration file: ` (`core:src/common/init.cpp:39`).
    Failed(ArgsError),
    /// Core throws: a chain conflict found while looking for `includeconf` lines, a value of the wrong
    /// type, a `std::filesystem` error. `bitcoind` prints the text alone (`core:src/common/init.cpp:116`).
    Exception(ArgsError),
}

impl ConfigFileError {
    /// The message, whichever way it came.
    pub fn error(&self) -> &ArgsError {
        match self {
            ConfigFileError::Failed(error) | ConfigFileError::Exception(error) => error,
        }
    }
}

impl From<ArgsError> for ConfigFileError {
    fn from(e: ArgsError) -> Self {
        ConfigFileError::Exception(e)
    }
}

/// Why an included configuration file could not be had. See [`ArgsManager::read_config_with_includes`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IncludeError {
    /// The path, given here as Core prints it (absolute), is a directory:
    /// `Included config file "%s" is a directory.` (`core:src/common/config.cpp:198`).
    IsDirectory(Vec<u8>),
    /// The file could not be opened: `Failed to include configuration file %s`, with the name as the
    /// `includeconf=` line has it (`core:src/common/config.cpp:208`).
    NotReadable,
    /// Anything Core would throw while it resolves the path.
    Other(ArgsError),
}

/// Fetches an included configuration file's bytes for [`ArgsManager::read_config_with_includes`]. It gets
/// the manager as it stands when the file is wanted, and the name as the `includeconf=` line has it.
pub type IncludeReader<'a> = dyn FnMut(&ArgsManager, &[u8]) -> Result<Vec<u8>, IncludeError> + 'a;

impl ArgsManager {
    /// Whether a key may stand in a configuration file: `conf` may not, and `reindex` earns a warning.
    ///
    /// Port of `IsConfSupported` (`core:src/common/config.cpp:77`). The warning comes for the name alone:
    /// `reindex=0` and `noreindex=1` get it too.
    fn is_conf_supported(&mut self, key: &KeyInfo) -> Result<(), ArgsError> {
        if key.name == b"conf" {
            return Err(ArgsError::new(
                "conf cannot be set in the configuration file; use includeconf= if you want to include additional config files",
            ));
        }
        if key.name == b"reindex" {
            // reindex can be set in a config file but it is strongly discouraged as this will cause the
            // node to reindex on every restart. Allow the config but throw a warning
            self.log.push(LogLine::warning(&[
                b"reindex=1 is set in the configuration file, which will significantly slow down startup. Consider removing or commenting out this option for better performance, unless there is currently a condition which makes rebuilding the indexes necessary",
            ]));
        }
        Ok(())
    }

    /// Reads one configuration file's text into the config layer, on top of what is there. `filepath` is
    /// only recorded with the section names ([`ArgsManager::get_unrecognized_sections`]).
    ///
    /// Port of `ReadConfigStream` (`core:src/common/config.cpp:91`). The file is split into lines first,
    /// so a parse error anywhere leaves the settings as they were; an error at a key (`conf=`, a forbidden
    /// negation, an unknown key) leaves the keys before it stored, as in Core. An unknown key is
    /// `Invalid configuration value %s`, or with `ignore_invalid_keys`, which is how `bitcoind` reads, a
    /// logged `Ignoring unknown configuration value %s`.
    ///
    /// The values are bytes: nothing requires the file to be UTF-8 and nothing here rejects one that is
    /// not.
    pub fn read_config_stream(
        &mut self,
        content: &[u8],
        filepath: &[u8],
        ignore_invalid_keys: bool,
    ) -> Result<(), ArgsError> {
        let mut options = Vec::new();
        get_config_options(content, filepath, &mut options, &mut self.config_sections)?;
        for (name, value) in options {
            let key = interpret_key(&name);
            let flags = self.option_flags(&key.name);
            self.is_conf_supported(&key)?;
            match flags {
                Some(flags) => {
                    let value = interpret_value(&key, Some(&value), flags, &mut self.log)?;
                    self.settings
                        .ro_config
                        .entry(key.section)
                        .or_default()
                        .entry(key.name)
                        .or_default()
                        .push(value);
                }
                None if ignore_invalid_keys => {
                    self.log.push(LogLine::warning(&[
                        b"Ignoring unknown configuration value ",
                        &name,
                    ]));
                }
                None => {
                    return Err(ArgsError::cat(&[b"Invalid configuration value ", &name]));
                }
            }
        }
        Ok(())
    }

    /// Replaces the config layer with what `config` holds, unknown keys being errors.
    ///
    /// Port of `ReadConfigString` (`core:src/common/config.cpp:120`), which Core keeps for its tests.
    pub fn read_config_string(&mut self, config: &[u8]) -> Result<(), ArgsError> {
        self.settings.ro_config.clear();
        self.config_sections.clear();
        self.read_config_stream(config, b"", false)
    }

    /// Appends to `names` the `includeconf` values of one section, from position `skip` on and after the
    /// section's last negation, and returns how many values the section has.
    ///
    /// Port of the `add_includes` lambda (`core:src/common/config.cpp:176`). A value that is not a string
    /// (`noincludeconf=0` stores `true`) is the error Core throws from `get_str`.
    fn add_includes(
        &self,
        network: &[u8],
        skip: usize,
        names: &mut Vec<Vec<u8>>,
    ) -> Result<usize, ArgsError> {
        let section = self.settings.ro_config.get(network);
        let Some(values) = section.and_then(|s| s.get(b"includeconf".as_slice())) else {
            return Ok(0);
        };
        let from = skip.max(SettingsSpan(values).negated());
        for value in values.get(from..).unwrap_or_default() {
            names.push(value.get_str_bytes()?.to_vec());
        }
        Ok(values.len())
    }

    /// Reads the main configuration file's text and then the files its `includeconf=` lines name, which
    /// `read_include` fetches by the name as written.
    ///
    /// Port of the middle of `ReadConfigFiles` (`core:src/common/config.cpp:158` to `:225`):
    ///
    /// * with `-noincludeconf` on the command line nothing is included;
    /// * the names come from the section of the chain selected so far, then from the default section, each
    ///   in file order and after that section's last `noincludeconf`;
    /// * each included file is read as the main file is and logged as `Included configuration file %s`;
    /// * includes are one level deep: an `includeconf=` that an included file adds to those two sections,
    ///   or has in the section of a chain that the included files switched to, is not followed and gets
    ///   the stderr line `warning: -includeconf cannot be used from included files; ignoring
    ///   -includeconf=%s`.
    ///
    /// The config layer is not cleared first; [`ArgsManager::read_config_files`] does that.
    pub fn read_config_with_includes(
        &mut self,
        content: &[u8],
        filepath: &[u8],
        ignore_invalid_keys: bool,
        read_include: &mut IncludeReader<'_>,
    ) -> Result<(), ConfigFileError> {
        self.read_config_stream(content, filepath, ignore_invalid_keys)
            .map_err(ConfigFileError::Failed)?;
        // `-includeconf` cannot be included in the command line arguments except as `-noincludeconf`
        // (which indicates that no included conf file should be used).
        if self
            .settings
            .command_line_options
            .contains_key(b"includeconf".as_slice())
        {
            return Ok(());
        }
        let chain_id = self.get_chain_type_string()?;
        let mut conf_file_names = Vec::new();

        // We haven't set m_network yet (that happens in SelectParams()), so manually check for
        // network.includeconf args.
        let chain_includes = self.add_includes(&chain_id, 0, &mut conf_file_names)?;
        let default_includes = self.add_includes(b"", 0, &mut conf_file_names)?;

        for conf_file_name in &conf_file_names {
            let included = match read_include(self, conf_file_name) {
                Ok(included) => included,
                Err(IncludeError::IsDirectory(path)) => {
                    return Err(ConfigFileError::Failed(ArgsError::cat(&[
                        b"Included config file \"",
                        &path,
                        b"\" is a directory.",
                    ])));
                }
                Err(IncludeError::NotReadable) => {
                    return Err(ConfigFileError::Failed(ArgsError::cat(&[
                        b"Failed to include configuration file ",
                        conf_file_name,
                    ])));
                }
                Err(IncludeError::Other(error)) => return Err(ConfigFileError::Exception(error)),
            };
            self.read_config_stream(&included, conf_file_name, ignore_invalid_keys)
                .map_err(ConfigFileError::Failed)?;
            self.log.push(LogLine::info(&[
                b"Included configuration file ",
                conf_file_name,
            ]));
        }

        // Warn about recursive -includeconf
        conf_file_names.clear();
        self.add_includes(&chain_id, chain_includes, &mut conf_file_names)?;
        self.add_includes(b"", default_includes, &mut conf_file_names)?;
        let chain_id_final = self.get_chain_type_string()?;
        if chain_id_final != chain_id {
            // Also warn about recursive includeconf for the chain that was specified in one of the
            // includeconfs
            self.add_includes(&chain_id_final, 0, &mut conf_file_names)?;
        }
        for conf_file_name in &conf_file_names {
            self.log.push(LogLine::stderr(&[
                b"warning: -includeconf cannot be used from included files; ignoring -includeconf=",
                conf_file_name,
            ]));
        }
        Ok(())
    }
}
