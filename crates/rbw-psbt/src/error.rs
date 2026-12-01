//! Error texts.

use std::fmt;

use rbw_coreutil::hex_str;
use rbw_keys::serialize::DeserializeError;

/// The kinds of map in a PSBT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapKind {
    /// The one at the start.
    Global,
    /// An input's.
    Input,
    /// An output's.
    Output,
}

impl MapKind {
    /// The word for it in Core's texts.
    pub fn name(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Input => "input",
            Self::Output => "output",
        }
    }
}

/// Why bytes are not a PSBT. `Display` is the text Core gives its `std::ios_base::failure`.
///
/// One of the texts holds input, as Core's does: that of a duplicate key holds the key in hex, which can be an extended
/// public key, a public key or a control block. `Debug` leaves it out.
#[derive(Clone, PartialEq, Eq)]
pub enum ParseError {
    /// What the reader of numbers, vectors and transactions refuses.
    Read(DeserializeError),
    /// A key that is in the map already (`core:src/psbt.h:583`, `:1091`, `:1385`).
    DuplicateKey {
        /// The map.
        map: MapKind,
        /// The key. Secret-grade.
        key: Vec<u8>,
    },
    /// `ExpectedKeySize` (`core:src/psbt.h:274-278`).
    KeySize {
        /// The size of a key of this type.
        expected: usize,
        /// Core's name of the type.
        name: &'static str,
    },
    /// Anything else: the text.
    Invalid(&'static str),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(error) => error.fmt(f),
            Self::DuplicateKey { map, key } => write!(
                f,
                "Duplicate Key, {} key \"{}\" already provided",
                map.name(),
                hex_str(key)
            ),
            Self::KeySize { expected, name } => {
                write!(f, "Size of key was not {expected} for the type {name}")
            }
            Self::Invalid(text) => f.write_str(text),
        }
    }
}

impl fmt::Debug for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateKey { map, .. } => {
                write!(f, "DuplicateKey({} key <redacted>)", map.name())
            }
            Self::Read(_) | Self::KeySize { .. } | Self::Invalid(_) => {
                write!(f, "ParseError({self})")
            }
        }
    }
}

impl std::error::Error for ParseError {}

impl From<DeserializeError> for ParseError {
    fn from(error: DeserializeError) -> Self {
        Self::Read(error)
    }
}

/// Why a text or bytes are not a PSBT, as `DecodeBase64PSBT` and `DecodeRawPSBT` say it (`core:src/psbt.cpp:862-883`).
/// `Display` is the text an RPC answer has after `TX decode failed `.
///
/// Core returns `e.what()`. For a `std::ios_base::failure` that was given a text, libstdc++'s is that text with
/// `: iostream error` behind it, and the RPC answers of Core's Linux builds have it. The functional tests do not pin it,
/// as they look for a part of the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// The text is not base64 (`core:src/psbt.cpp:866`).
    InvalidBase64,
    /// The bytes do not start with a PSBT. See [`ParseError`] for what the text can hold.
    Parse(ParseError),
    /// There is something after it (`core:src/psbt.cpp:877`).
    ExtraData,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBase64 => f.write_str("invalid base64"),
            Self::Parse(error) => write!(f, "{error}: iostream error"),
            Self::ExtraData => f.write_str("extra data after PSBT"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Why a PSBT has no serialization. No PSBT that was read, and none of valid keys, is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerializeError {
    /// A key with a derivation path is the invalid key (`core:src/psbt.h:210`).
    InvalidPubKey,
    /// The unsigned transaction of a version 0 PSBT cannot be made, where Core's behaviour is undefined. Not reached: in
    /// version 0 [`crate::PartiallySignedTransaction::compute_time_lock`] does not fail.
    NoUnsignedTx,
}

impl fmt::Display for SerializeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidPubKey => "Invalid CPubKey being serialized",
            Self::NoUnsignedTx => "PSBT cannot be made into a valid transaction",
        })
    }
}

impl std::error::Error for SerializeError {}

/// Why a PSBT could not be filled in or signed: `PSBTError` (`core:src/common/types.h:19-27`). `Display` is
/// `PSBTErrorString` (`core:src/common/messages.cpp:97-116`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PsbtError {
    /// `MISSING_INPUTS`.
    MissingInputs,
    /// `SIGHASH_MISMATCH`.
    SighashMismatch,
    /// `EXTERNAL_SIGNER_NOT_FOUND`.
    ExternalSignerNotFound,
    /// `EXTERNAL_SIGNER_FAILED`.
    ExternalSignerFailed,
    /// `UNSUPPORTED`.
    Unsupported,
    /// `INCOMPLETE`.
    Incomplete,
    /// `INVALID_TX`.
    InvalidTx,
}

impl fmt::Display for PsbtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingInputs => "Inputs missing or spent",
            Self::SighashMismatch => "Specified sighash value does not match value stored in PSBT",
            Self::ExternalSignerNotFound => "External signer not found",
            Self::ExternalSignerFailed => "External signer failed to sign",
            Self::Unsupported => "Signer does not support PSBT",
            Self::Incomplete => "Input needs additional signatures or other data",
            Self::InvalidTx => "The transaction cannot be valid",
        })
    }
}

impl std::error::Error for PsbtError {}
