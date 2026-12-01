//! Reading the fields of a record, strictly (WF-040).

use std::fmt;

use rbw_keys::serialize::{DeserializeError, Reader, Sink, write_bytes};
use zeroize::Zeroizing;

/// Why a key or a value was not decoded. `Display` is the text of Core's exception where Core has one. No text holds
/// a part of the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// A field does not fit its type, or the record ends early. `std::ios_base::failure` in Core.
    Stream(DeserializeError),
    /// Bytes follow the last field. Core ignores them.
    Trailing,
    /// A rule of the record is broken. Core's text, or ours.
    Rule(&'static str),
}

impl From<DeserializeError> for DecodeError {
    fn from(error: DeserializeError) -> Self {
        Self::Stream(error)
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // The loader reads a `DataStream`, and `std::ios_base::failure` of libstdc++ adds the category's text.
            Self::Stream(DeserializeError::EndOfData) => {
                f.write_str("DataStream::read(): end of data: iostream error")
            }
            Self::Stream(error) => write!(f, "{error}: iostream error"),
            Self::Trailing => f.write_str("A record is longer than its fields"),
            Self::Rule(text) => f.write_str(text),
        }
    }
}

impl std::error::Error for DecodeError {}

/// `i32`, little-endian.
pub(crate) fn read_i32(reader: &mut Reader<'_>) -> Result<i32, DeserializeError> {
    reader.array().map(i32::from_le_bytes)
}

/// `u64`, little-endian.
pub(crate) fn read_u64(reader: &mut Reader<'_>) -> Result<u64, DeserializeError> {
    reader.array().map(u64::from_le_bytes)
}

/// A byte string (`str(s)` and `vec<u8>` are the same bytes) without a copy.
pub(crate) fn read_slice<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], DeserializeError> {
    let len = reader.compact_size()?;
    reader.take(usize::try_from(len).map_err(|_| DeserializeError::SizeTooLarge)?)
}

/// The whole of `bytes` is read by `read`, and nothing is left.
pub(crate) fn whole<'a, T, E: Into<DecodeError>>(
    bytes: &'a [u8],
    read: impl FnOnce(&mut Reader<'a>) -> Result<T, E>,
) -> Result<T, DecodeError> {
    let mut reader = Reader::new(bytes);
    let value = read(&mut reader).map_err(Into::into)?;
    end(&reader)?;
    Ok(value)
}

/// Nothing is left to read.
pub(crate) fn end(reader: &Reader<'_>) -> Result<(), DecodeError> {
    if reader.is_empty() {
        Ok(())
    } else {
        Err(DecodeError::Trailing)
    }
}

/// A buffer that is wiped, with room for `len` bytes so that it need not move.
pub(crate) struct SecretSink {
    bytes: Zeroizing<Vec<u8>>,
}

impl SecretSink {
    pub(crate) fn with_capacity(len: usize) -> Self {
        Self {
            bytes: Zeroizing::new(Vec::with_capacity(len)),
        }
    }

    pub(crate) fn into_bytes(mut self) -> Vec<u8> {
        std::mem::take(&mut *self.bytes)
    }
}

impl Sink for SecretSink {
    fn put(&mut self, bytes: &[u8]) {
        let needed = self.bytes.len().saturating_add(bytes.len());
        if needed > self.bytes.capacity() {
            // The old buffer is wiped when it is replaced; a vector that grows by itself is not.
            let mut larger =
                Vec::with_capacity(needed.max(self.bytes.capacity().saturating_mul(2)));
            larger.extend_from_slice(&self.bytes);
            self.bytes = Zeroizing::new(larger);
        }
        self.bytes.extend_from_slice(bytes);
    }
}

/// `str(type)` followed by the key's fields.
pub(crate) fn key_of(type_name: &str, fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    write_bytes(&mut out, type_name.as_bytes());
    for field in fields {
        out.extend_from_slice(field);
    }
    out
}

/// `str(s)`.
pub(crate) fn string(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write_bytes(&mut out, text);
    out
}
