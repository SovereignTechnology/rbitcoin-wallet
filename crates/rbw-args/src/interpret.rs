//! Keys and values: how Core reads `name`, `noname` and `section.name`, and how it turns a stored setting
//! into a string, an integer or a boolean.

use rbw_coreutil::{CoreInt, locale_independent_atoi};
use rbw_json::JsonInt;

use crate::args::ArgsManager;
use crate::error::{ArgsError, LogLine};
use crate::settings::SettingsValue;

/// `LocaleIndependentAtoi` (`core:src/util/strencodings.h:118`) for a byte string.
///
/// The parser reads leading whitespace, a sign and digits, all ASCII, and stops at the first other byte, so
/// the bytes from the first non-ASCII one on cannot change its result. What is before them is text.
fn atoi_bytes<T: CoreInt>(value: &[u8]) -> T {
    let ascii_len = value
        .iter()
        .position(|b| !b.is_ascii())
        .unwrap_or(value.len());
    let ascii = value.get(..ascii_len).unwrap_or_default();
    locale_independent_atoi(std::str::from_utf8(ascii).unwrap_or_default())
}

/// Interprets a string argument as a boolean: the empty string is true, anything else is true if C's
/// `atoi` reads a number other than zero from it.
///
/// Port of `InterpretBool` (`core:src/common/args.cpp:55`). So `1`, `2`, `-1` and `5x` are true; `0`,
/// `false`, `true`, `yes`, `no` and `x1` are all false.
pub fn interpret_bool(value: &[u8]) -> bool {
    if value.is_empty() {
        return true;
    }
    atoi_bytes::<i32>(value) != 0
}

/// `SettingName` (`core:src/common/args.cpp:62`): the option name without one leading `-`.
pub(crate) fn setting_name(arg: &str) -> &[u8] {
    arg.strip_prefix('-').unwrap_or(arg).as_bytes()
}

/// `KeyInfo` (`core:src/common/args.h:77`): a settings key taken apart.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyInfo {
    /// The option name, without section and without `no`.
    pub name: Vec<u8>,
    /// What stood before the first `.`, or nothing.
    pub section: Vec<u8>,
    /// Whether the name was written with a `no` prefix.
    pub negated: bool,
}

/// Parses `name`, `section.name`, `noname` and `section.noname` settings keys.
///
/// Port of `InterpretKey` (`core:src/common/args.cpp:75`). The section ends at the FIRST `.`, and a name
/// that merely begins with `no` loses those two letters like any other: `node` is the negation of `de`.
pub fn interpret_key(key: &[u8]) -> KeyInfo {
    let mut result = KeyInfo::default();
    let mut key = key;
    // Split section name from key name for keys like "testnet.foo" or "regtest.bar"
    if let Some(option_index) = key.iter().position(|&b| b == b'.') {
        let (section, rest) = key.split_at(option_index);
        result.section = section.to_vec();
        key = rest.get(1..).unwrap_or_default();
    }
    if let Some(rest) = key.strip_prefix(b"no") {
        key = rest;
        result.negated = true;
    }
    result.name = key.to_vec();
    result
}

/// Interprets a settings value based on the registered flags: a negated key gives `false` (or `true` for a
/// double negative such as `-nofoo=0`, with a warning), any other key gives its value as a string, the
/// empty string when it has none.
///
/// Port of `InterpretValue` (`core:src/common/args.cpp:103`). The warning goes to `log`.
pub(crate) fn interpret_value(
    key: &KeyInfo,
    value: Option<&[u8]>,
    flags: u32,
    log: &mut Vec<LogLine>,
) -> Result<SettingsValue, ArgsError> {
    // Return negated settings as false values.
    if key.negated {
        if flags & ArgsManager::DISALLOW_NEGATION != 0 {
            return Err(ArgsError::cat(&[
                b"Negating of -",
                &key.name,
                b" is meaningless and therefore forbidden",
            ]));
        }
        // Double negatives like -nofoo=0 are supported (but discouraged)
        if let Some(value) = value
            && !interpret_bool(value)
        {
            log.push(LogLine::warning(&[
                b"Parsed potentially confusing double-negative -",
                &key.name,
                b"=",
                value,
            ]));
            return Ok(SettingsValue::bool(true));
        }
        return Ok(SettingsValue::bool(false));
    }
    if value.is_none() && flags & ArgsManager::DISALLOW_ELISION != 0 {
        return Err(ArgsError::cat(&[
            b"Can not set -",
            &key.name,
            b" with no value. Please specify value with -",
            &key.name,
            b"=value.",
        ]));
    }
    Ok(SettingsValue::str(value.unwrap_or_default()))
}

/// An integer type the typed getters produce: `i8` to `i64` and `u8` to `u64`, the types Core instantiates
/// `GetArg<Int>` for (`core:src/common/args.cpp:600`).
pub trait ArgInt: JsonInt + CoreInt {}

impl<T: JsonInt + CoreInt> ArgInt for T {}

/// A setting as a string: `None` for null, `0` and `1` for the booleans, a number's own text, a string's
/// bytes.
///
/// Port of `SettingToString` (`core:src/common/args.cpp:528`). An array or an object, which only
/// `settings.json` can hold, is the error Core throws from `get_str`.
pub fn setting_to_string(value: &SettingsValue) -> Result<Option<Vec<u8>>, ArgsError> {
    if value.is_null() {
        return Ok(None);
    }
    if value.is_false() {
        return Ok(Some(b"0".to_vec()));
    }
    if value.is_true() {
        return Ok(Some(b"1".to_vec()));
    }
    if value.is_num() {
        return Ok(Some(value.val_bytes().to_vec()));
    }
    Ok(Some(value.get_str_bytes()?.to_vec()))
}

/// A setting as an integer: `None` for null, 0 and 1 for the booleans, a JSON number if it is an integer
/// that fits `T`, and for a string what C's `atoi` reads from its start, saturated to `T`.
///
/// Port of `SettingTo<Int>` (`core:src/common/args.cpp:556`). Errors as Core throws them: a JSON number
/// such as `3.25` or one outside `T` (`JSON integer out of range`), an array or an object.
pub fn setting_to_int<T: ArgInt>(value: &SettingsValue) -> Result<Option<T>, ArgsError> {
    if value.is_null() {
        return Ok(None);
    }
    if value.is_false() {
        return Ok(Some(atoi_bytes(b"0")));
    }
    if value.is_true() {
        return Ok(Some(atoi_bytes(b"1")));
    }
    if value.is_num() {
        return Ok(Some(value.get_int::<T>()?));
    }
    Ok(Some(atoi_bytes(value.get_str_bytes()?)))
}

/// A setting as a boolean: `None` for null, a boolean as it is, a string through [`interpret_bool`].
///
/// Port of `SettingToBool` (`core:src/common/args.cpp:582`). A JSON number is an error, as are an array
/// and an object: Core calls `get_str` on them. So `"foo": 1` in `settings.json` makes `GetBoolArg` throw.
pub fn setting_to_bool(value: &SettingsValue) -> Result<Option<bool>, ArgsError> {
    if value.is_null() {
        return Ok(None);
    }
    if value.is_bool() {
        return Ok(Some(value.get_bool()?));
    }
    Ok(Some(interpret_bool(value.get_str_bytes()?)))
}
