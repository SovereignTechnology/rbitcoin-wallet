//! Errors and log lines as values. Core reports through `std::string& error`, exceptions, `LogPrintf` and
//! once through `std::cerr`; nothing in this crate prints, so all of them come back to the caller.

use std::fmt;

/// The concatenation of `parts`: what `strprintf` or `+` builds from byte strings in Core.
pub(crate) fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// An error carrying Core's message text, byte for byte.
///
/// It stands for the three ways Core's argument code reports a failure: the `std::string& error` of
/// `ParseParameters` and `ReadConfigFiles` (`core:src/common/args.cpp:175`, `core:src/common/config.cpp:132`),
/// a `std::runtime_error` (`GetChainType`, `core:src/common/args.cpp:914`) and the exceptions of UniValue's
/// typed getters, which `GetArg` lets through for a `settings.json` value of the wrong type
/// (`core:src/common/args.cpp:534`). `bitcoind` prints all three as `Error: <text>`.
///
/// The text is bytes because Core's strings are: a message quotes its input (`Invalid parameter %s`), and
/// the input need not be UTF-8. [`fmt::Display`] replaces what is not.
#[derive(Clone, PartialEq, Eq)]
pub struct ArgsError {
    text: Vec<u8>,
}

impl ArgsError {
    /// An error with the given message. This crate's own errors carry Core's texts; the constructor is
    /// public for callers that hand an error of their own through it (an include reader, a chain check).
    pub fn new(text: impl Into<Vec<u8>>) -> Self {
        ArgsError { text: text.into() }
    }

    /// An error whose message is the concatenation of `parts`, as `strprintf` would build it.
    pub(crate) fn cat(parts: &[&[u8]]) -> Self {
        ArgsError { text: cat(parts) }
    }

    /// The message exactly as Core builds it.
    pub fn as_bytes(&self) -> &[u8] {
        &self.text
    }
}

impl fmt::Display for ArgsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&String::from_utf8_lossy(&self.text))
    }
}

impl fmt::Debug for ArgsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ArgsError({:?})", String::from_utf8_lossy(&self.text))
    }
}

impl std::error::Error for ArgsError {}

impl From<rbw_json::TypeError> for ArgsError {
    /// `UniValue::type_error`'s `what()` (`core:src/univalue/lib/univalue.cpp:209`).
    fn from(e: rbw_json::TypeError) -> Self {
        ArgsError::new(e.to_string())
    }
}

impl From<rbw_json::GetError> for ArgsError {
    /// The `what()` of the exception a UniValue getter throws (`core:src/univalue/include/univalue.h:150`).
    fn from(e: rbw_json::GetError) -> Self {
        ArgsError::new(e.to_string())
    }
}

/// Where Core sends a line that this crate hands back instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogKind {
    /// `LogInfo` (`LogPrintf`): a plain line in `debug.log`.
    Info,
    /// `LogWarning`: a line in `debug.log` that Core's logger prefixes with `[warning] `.
    Warning,
    /// Written straight to `std::cerr`, which Core does in one place only: the warning about `includeconf`
    /// in an included file (`core:src/common/config.cpp:223`).
    Stderr,
}

/// One line Core would have logged or printed, without its trailing newline.
///
/// Core's argument code runs before logging starts and its logger keeps such lines until it does; a caller
/// of this crate keeps them the same way, in the order [`crate::ArgsManager::take_log`] returns them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogLine {
    /// Where Core sends the line.
    pub kind: LogKind,
    /// The line. Bytes, since it may quote input that is not UTF-8.
    pub text: Vec<u8>,
}

impl LogLine {
    /// A `LogInfo` line.
    pub(crate) fn info(parts: &[&[u8]]) -> Self {
        LogLine {
            kind: LogKind::Info,
            text: cat(parts),
        }
    }

    /// A `LogWarning` line.
    pub(crate) fn warning(parts: &[&[u8]]) -> Self {
        LogLine {
            kind: LogKind::Warning,
            text: cat(parts),
        }
    }

    /// A line for `std::cerr`.
    pub(crate) fn stderr(parts: &[&[u8]]) -> Self {
        LogLine {
            kind: LogKind::Stderr,
            text: cat(parts),
        }
    }
}
