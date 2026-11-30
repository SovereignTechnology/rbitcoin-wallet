//! The one place where the launcher writes to its standard output and standard error (LA-007), and the
//! last check that no secret leaves the process (LA-027, `spec/06-security.md` section 8).
//!
//! Nothing else in the launcher names `std::io::stdout` or `std::io::stderr`, and the workspace denies
//! `print!` and `eprintln!` everywhere. Those macros are not used here either: they panic when the stream
//! is closed, and a panic must never be how the launcher ends. A failed write is dropped, as Core drops it.

use std::io::Write;

use rbw_args::{ArgsManager, SettingsValue};

use crate::options::{is_sensitive_name, option_table};

/// The shortest value the last check looks for. A shorter secret is still masked at every place that knows
/// the option (the argument log, the error texts); searching all output for a few bytes would garble it.
const MIN_SECRET_LEN: usize = 8;

/// Whether `value` is a word of the launcher's own texts: part of an option's name, or `bitcoind`. Such a
/// value keeps no secret, and masking it wherever it occurs would garble Core's texts (`rpcpassword=password`
/// would turn every `rpcpassword` into `rpc****`).
fn is_own_word(value: &[u8]) -> bool {
    if value.is_empty() {
        return true;
    }
    let within = |word: &[u8]| word.windows(value.len()).any(|window| window == value);
    within(b"bitcoind") || option_table().iter().any(|row| within(row.name.as_bytes()))
}

/// The values of the `SENSITIVE` options, as last collected from the arguments.
#[derive(Default)]
pub(crate) struct Secrets(Vec<Vec<u8>>);

impl Secrets {
    /// Every value of a `SENSITIVE` option in any source: the command line, `settings.json` and every
    /// section of the configuration files.
    pub(crate) fn collect(args: &ArgsManager) -> Self {
        let settings = args.settings();
        let mut values: Vec<&SettingsValue> = Vec::new();
        let named = |name: &Vec<u8>| is_sensitive_name(&rbw_args::interpret_key(name).name);
        for (name, list) in &settings.command_line_options {
            values.extend(list.iter().filter(|_| named(name)));
        }
        values.extend(
            settings
                .forced_settings
                .iter()
                .filter(|(name, _)| named(name))
                .map(|(_, v)| v),
        );
        values.extend(
            settings
                .rw_settings
                .iter()
                .filter(|(name, _)| named(name))
                .map(|(_, v)| v),
        );
        for section in settings.ro_config.values() {
            for (name, list) in section {
                values.extend(list.iter().filter(|_| named(name)));
            }
        }
        let mut secrets: Vec<Vec<u8>> = values
            .into_iter()
            .map(|value| match value.get_str_bytes() {
                Ok(text) => text.to_vec(),
                Err(_) => value.write(),
            })
            .filter(|secret| secret.len() >= MIN_SECRET_LEN && !is_own_word(secret))
            .collect();
        // Longest first, so that a secret that holds another one is masked whole.
        secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
        secrets.dedup();
        Secrets(secrets)
    }

    /// `bytes` with every occurrence of a collected value replaced by `****`.
    pub(crate) fn scrub(&self, bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(bytes.len());
        let mut rest = bytes;
        while let Some(&first) = rest.first() {
            match self.0.iter().find(|secret| rest.starts_with(secret)) {
                Some(secret) => {
                    out.extend_from_slice(b"****");
                    rest = rest.get(secret.len()..).unwrap_or_default();
                }
                None => {
                    out.push(first);
                    rest = rest.get(1..).unwrap_or_default();
                }
            }
        }
        out
    }
}

/// The process's standard output and standard error.
#[derive(Default)]
pub(crate) struct Console {
    /// What must never be printed or logged; the logger scrubs its file lines with it too.
    pub(crate) secrets: Secrets,
}

impl Console {
    /// Writes a log line to standard output, under `-printtoconsole` (`core:src/logging.cpp:494`).
    /// Flushed at once, as Core flushes.
    pub(crate) fn stdout(&self, bytes: &[u8]) {
        Self::stdout_constant(&self.secrets.scrub(bytes));
    }

    /// Writes to standard output a text that is built from constants alone: the help and the version
    /// (LA-002). No argument's value can be in it, and it is Core's text byte for byte, so it is not
    /// searched for secrets.
    pub(crate) fn stdout_constant(bytes: &[u8]) {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(bytes);
        let _ = out.flush();
    }

    /// Writes to standard error: `Error: ` and `Warning: ` lines and nothing else (LA-007, LA-011).
    pub(crate) fn stderr(&self, bytes: &[u8]) {
        let _ = std::io::stderr()
            .lock()
            .write_all(&self.secrets.scrub(bytes));
    }
}

/// Whether `text` holds the name of a `SENSITIVE` option, so that a line or argument quoted in an error may
/// hold its value.
fn names_sensitive(text: &[u8]) -> bool {
    [
        b"rpcauth".as_slice(),
        b"rpcpassword",
        b"rpcuser",
        b"torpassword",
    ]
    .iter()
    .any(|name| text.windows(name.len()).any(|window| window == *name))
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// An error text of `rbw-args` with what it quotes replaced by `****` where that names a `SENSITIVE`
/// option (LA-027): the whole argument of `Invalid parameter %s` (`core:src/common/args.cpp:234`) and the
/// whole line of a configuration file's `parse error on line %i: %s` (`core:src/common/config.cpp:51`,
/// `:65`). The rest of the text stays Core's.
pub(crate) fn mask_error(text: &[u8]) -> Vec<u8> {
    const INVALID: &[u8] = b"Invalid parameter ";
    const PARSE: &[u8] = b"parse error on line ";
    const DASH: &[u8] = b", options in configuration file must be specified without leading -";
    const NEGATED: &[u8] = b", if you intended to specify a negated option, use ";
    if let Some(quoted) = text.strip_prefix(INVALID) {
        if names_sensitive(quoted) {
            return [INVALID, b"****"].concat();
        }
        return text.to_vec();
    }
    let Some(at) = find(text, PARSE) else {
        return text.to_vec();
    };
    let after = text
        .get(at.saturating_add(PARSE.len())..)
        .unwrap_or_default();
    let digits = after.iter().take_while(|b| b.is_ascii_digit()).count();
    let Some(quoted) = after
        .get(digits..)
        .and_then(|rest| rest.strip_prefix(b": "))
    else {
        return text.to_vec();
    };
    if !names_sensitive(quoted) {
        return text.to_vec();
    }
    let head_len = text.len().saturating_sub(quoted.len());
    let mut masked = text.get(..head_len).unwrap_or_default().to_vec();
    masked.extend_from_slice(b"****");
    if quoted.ends_with(DASH) {
        masked.extend_from_slice(DASH);
    } else if find(quoted, NEGATED).is_some() {
        masked.extend_from_slice(NEGATED);
        masked.extend_from_slice(b"****=1 instead");
    }
    masked
}

/// A log line of `rbw-args` with a `SENSITIVE` option's value replaced by `****` (LA-027): the
/// double-negative warning quotes the value given to a negated option (`core:src/common/args.cpp:112`).
pub(crate) fn mask_log_line(text: &[u8]) -> Vec<u8> {
    const DOUBLE_NEGATIVE: &[u8] = b"Parsed potentially confusing double-negative -";
    if let Some(rest) = text.strip_prefix(DOUBLE_NEGATIVE)
        && let Some(eq) = rest.iter().position(|&b| b == b'=')
        && is_sensitive_name(rest.get(..eq).unwrap_or_default())
    {
        let keep = text
            .len()
            .saturating_sub(rest.len())
            .saturating_add(eq)
            .saturating_add(1);
        return [text.get(..keep).unwrap_or_default(), b"****"].concat();
    }
    text.to_vec()
}

/// The lines of `LogArgs` (`core:src/common/args.cpp:1000`) with the one thing Core leaves unmasked put
/// right (LA-027): a `Setting file arg:` line of a `SENSITIVE` option shows `****`.
pub(crate) fn masked_log_args(args: &ArgsManager) -> Vec<Vec<u8>> {
    const SETTING: &[u8] = b"Setting file arg: ";
    // `LogArgs` prints one such line per `settings.json` entry, in the order of the map.
    let mut entries = args.settings().rw_settings.keys();
    args.log_args()
        .into_iter()
        .map(|line| {
            if line.text.starts_with(SETTING)
                && let Some(name) = entries.next()
                && is_sensitive_name(&rbw_args::interpret_key(name).name)
            {
                return [SETTING, name, b" = ****"].concat();
            }
            line.text
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::options::register_options;

    fn text(bytes: Vec<u8>) -> String {
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn quoted_arguments_and_lines_that_name_a_sensitive_option_are_masked() {
        // core:src/common/args.cpp:234
        assert_eq!(
            text(mask_error(b"Invalid parameter -rpcpassword.x=hunter2")),
            "Invalid parameter ****"
        );
        assert_eq!(
            text(mask_error(b"Invalid parameter -dash_cli=1")),
            "Invalid parameter -dash_cli=1"
        );
        // core:src/common/config.cpp:51, :65-67, with bitcoind's prefix (core:src/common/init.cpp:39)
        let prefix = "Error reading configuration file: parse error on line 12: ";
        assert_eq!(
            text(mask_error(format!("{prefix}-rpcuser=bob, options in configuration file must be specified without leading -").as_bytes())),
            format!("{prefix}****, options in configuration file must be specified without leading -")
        );
        assert_eq!(
            text(mask_error(
                format!("{prefix}rpcpassword hunter2").as_bytes()
            )),
            format!("{prefix}****")
        );
        assert_eq!(
            text(mask_error(format!("{prefix}notorpassword x, if you intended to specify a negated option, use notorpassword x=1 instead").as_bytes())),
            format!("{prefix}****, if you intended to specify a negated option, use ****=1 instead")
        );
        let plain = format!(
            "{prefix}nono, if you intended to specify a negated option, use nono=1 instead"
        );
        assert_eq!(text(mask_error(plain.as_bytes())), plain);
        let other = "Specified data directory \"/x/rpcuser\" does not exist.";
        assert_eq!(text(mask_error(other.as_bytes())), other);
    }

    #[test]
    fn the_double_negative_warning_hides_a_sensitive_value() {
        // core:src/common/args.cpp:113
        assert_eq!(
            text(mask_log_line(
                b"Parsed potentially confusing double-negative -rpcpassword=hunter2"
            )),
            "Parsed potentially confusing double-negative -rpcpassword=****"
        );
        let plain = "Parsed potentially confusing double-negative -listen=0";
        assert_eq!(text(mask_log_line(plain.as_bytes())), plain);
    }

    #[test]
    fn secrets_come_from_every_source_and_are_scrubbed() {
        let mut args = ArgsManager::new();
        register_options(&mut args).unwrap();
        args.parse_parameters(&[
            "bitcoind",
            "-rpcuser=command-line-user",
            "-rpcport=18443000",
            "-torpassword=short",
        ])
        .unwrap();
        args.read_config_string(
            b"rpcpassword=config-file-password\n[regtest]\nrpcauth=section:salt$hash\n",
        )
        .unwrap();
        args.settings_mut().rw_settings.insert(
            b"rpcpassword".to_vec(),
            SettingsValue::str("settings-json-password"),
        );
        let secrets = Secrets::collect(&args);
        let line = b"a command-line-user b config-file-password c section:salt$hash d settings-json-password e 18443000 short";
        assert_eq!(
            text(secrets.scrub(line)),
            "a **** b **** c **** d **** e 18443000 short"
        );
        // LogArgs: Core masks the first and the third group, the launcher the second too.
        let lines: Vec<String> = masked_log_args(&args).into_iter().map(text).collect();
        assert_eq!(
            lines,
            [
                "Config file arg: rpcpassword=****",
                "Config file arg: [regtest] rpcauth=****",
                "Setting file arg: rpcpassword = ****",
                "Command-line arg: rpcport=\"18443000\"",
                "Command-line arg: rpcuser=****",
                "Command-line arg: torpassword=****",
            ]
        );
        // A value that is a word of Core's own texts is not searched for: the texts would be garbled.
        args.parse_parameters(&["bitcoind", "-rpcpassword=password", "-rpcuser=bitcoind"])
            .unwrap();
        let secrets = Secrets::collect(&args);
        assert_eq!(
            text(secrets.scrub(b"rpcpassword of bitcoind")),
            "rpcpassword of bitcoind"
        );
    }
}
