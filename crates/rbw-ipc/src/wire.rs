//! How one field travels: the JSON forms and the strict readers for them.
//!
//! | Rust | JSON |
//! |---|---|
//! | `u8`, `u32`, `u64` | a number of decimal digits only |
//! | `bool` | `true` or `false` |
//! | text (`String`) | a string that is UTF-8 |
//! | bytes (`Vec<u8>`, a path, a [`Secret`](crate::Secret)) | a string of lowercase hex, two digits per byte |
//! | an enum without data | its name as a string |
//! | `Vec<T>` | an array |
//! | `Option<T>` | `null` or the value |
//! | a struct | an object with exactly its fields |
//!
//! Bytes are hex because `rbw-json` writes a string's bytes above `0x7f` as they are and its reader refuses
//! what is not UTF-8: a path or a user name that is not UTF-8 would be a frame the peer cannot read.

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use rbw_json::{JsonInt, VType, Value};

use crate::frame::{DecodeError, Problem};

/// Lowercase hex of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        for nibble in [byte >> 4, byte & 0x0f] {
            out.push(char::from(
                DIGITS.get(usize::from(nibble)).copied().unwrap_or(b'0'),
            ));
        }
    }
    out
}

/// The bytes that lowercase hex `text` stands for; `None` for an odd length or any other character.
fn unhex(text: &[u8]) -> Option<Vec<u8>> {
    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    }
    let (pairs, rest) = text.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|&[high, low]| Some((nibble(high)? << 4) | nibble(low)?))
        .collect()
}

/// The JSON form of a path: its bytes.
pub(crate) fn path_value(path: &Path) -> Value {
    Value::str(hex(path.as_os_str().as_bytes()))
}

/// The JSON form of anything that prints as text: an address, a number-free name.
pub(crate) fn display_value(item: &impl ToString) -> Value {
    Value::str(item.to_string())
}

/// Builds a JSON object member by member, in the order the fields are given.
pub(crate) struct Obj(Value);

impl Obj {
    /// An object with no members.
    pub(crate) fn new() -> Self {
        Self(Value::object())
    }

    /// Adds a member.
    pub(crate) fn put(mut self, key: &'static str, value: Value) -> Self {
        // Cannot fail: `self.0` is an object.
        let _ = self.0.push_kv_end(key, value);
        self
    }

    /// Adds a text member.
    pub(crate) fn text(self, key: &'static str, text: &str) -> Self {
        self.put(key, Value::str(text))
    }

    /// Adds a bytes member.
    pub(crate) fn bytes(self, key: &'static str, bytes: &[u8]) -> Self {
        self.put(key, Value::str(hex(bytes)))
    }

    /// Adds a number member.
    pub(crate) fn uint(self, key: &'static str, n: impl Into<u64>) -> Self {
        self.put(key, Value::uint(n.into()))
    }

    /// Adds a boolean member.
    pub(crate) fn flag(self, key: &'static str, flag: bool) -> Self {
        self.put(key, Value::bool(flag))
    }

    /// Adds an array member with one element per item.
    pub(crate) fn list<T>(self, key: &'static str, items: &[T], f: impl Fn(&T) -> Value) -> Self {
        let mut array = Value::array();
        // Cannot fail: `array` is an array.
        let _ = array.push_all(items.iter().map(f));
        self.put(key, array)
    }

    /// The finished object.
    pub(crate) fn done(self) -> Value {
        self.0
    }
}

/// Reads the members of one JSON object, each exactly once, and then insists that none is left over.
pub(crate) struct Fields<'a> {
    object: &'a Value,
    taken: Vec<bool>,
}

impl<'a> Fields<'a> {
    /// A reader over `value`, which must be an object. `field` names it in the error.
    pub(crate) fn new(value: &'a Value, field: &'static str) -> Result<Self, DecodeError> {
        if !value.is_object() {
            return Err(DecodeError::field(field, Problem::WrongType));
        }
        Ok(Self {
            object: value,
            taken: vec![false; value.len()],
        })
    }

    /// The value of the member named `key`: the first of that name, which is marked as read.
    fn take(&mut self, key: &'static str) -> Result<&'a Value, DecodeError> {
        let missing = DecodeError::field(key, Problem::Missing);
        let index = self
            .object
            .keys()
            .iter()
            .position(|k| k == key.as_bytes())
            .ok_or(missing.clone())?;
        if let Some(slot) = self.taken.get_mut(index) {
            *slot = true;
        }
        self.object.values().get(index).ok_or(missing)
    }

    /// A member that is JSON as it stands.
    pub(crate) fn json(&mut self, key: &'static str) -> Result<Value, DecodeError> {
        Ok(self.take(key)?.clone())
    }

    /// A text member.
    pub(crate) fn text(&mut self, key: &'static str) -> Result<String, DecodeError> {
        text(self.take(key)?, key)
    }

    /// A bytes member.
    pub(crate) fn bytes(&mut self, key: &'static str) -> Result<Vec<u8>, DecodeError> {
        bytes(self.take(key)?, key)
    }

    /// A path member.
    pub(crate) fn path(&mut self, key: &'static str) -> Result<PathBuf, DecodeError> {
        Ok(PathBuf::from(OsString::from_vec(self.bytes(key)?)))
    }

    /// A number member that fits `T`.
    pub(crate) fn uint<T: JsonInt>(&mut self, key: &'static str) -> Result<T, DecodeError> {
        uint(self.take(key)?, key)
    }

    /// A boolean member.
    pub(crate) fn flag(&mut self, key: &'static str) -> Result<bool, DecodeError> {
        self.take(key)?
            .get_bool()
            .map_err(|_| DecodeError::field(key, Problem::WrongType))
    }

    /// A text member that `parse` understands: an enum name or an address.
    pub(crate) fn parsed<T>(
        &mut self,
        key: &'static str,
        parse: impl Fn(&str) -> Option<T>,
    ) -> Result<T, DecodeError> {
        parse(&self.text(key)?).ok_or(DecodeError::field(key, Problem::BadValue))
    }

    /// An array member, each element read by `f`.
    pub(crate) fn list<T>(
        &mut self,
        key: &'static str,
        f: impl Fn(&'a Value, &'static str) -> Result<T, DecodeError>,
    ) -> Result<Vec<T>, DecodeError> {
        let value = self.take(key)?;
        if !value.is_array() {
            return Err(DecodeError::field(key, Problem::WrongType));
        }
        value.values().iter().map(|item| f(item, key)).collect()
    }

    /// A member that is `null` or what `f` reads.
    pub(crate) fn opt<T>(
        &mut self,
        key: &'static str,
        f: impl Fn(&'a Value, &'static str) -> Result<T, DecodeError>,
    ) -> Result<Option<T>, DecodeError> {
        let value = self.take(key)?;
        if value.is_null() {
            return Ok(None);
        }
        f(value, key).map(Some)
    }

    /// An object member, as a reader of its own.
    pub(crate) fn object(&mut self, key: &'static str) -> Result<Fields<'a>, DecodeError> {
        Fields::new(self.take(key)?, key)
    }

    /// Fails if the object has a member that was not read: an unknown name, or a second member of a
    /// name that was read.
    pub(crate) fn finish(self) -> Result<(), DecodeError> {
        let unread = self.taken.iter().position(|taken| !taken);
        match unread.and_then(|index| self.object.keys().get(index)) {
            Some(key) => Err(DecodeError::UnexpectedField(clip(key))),
            None => Ok(()),
        }
    }
}

/// `value` as text.
pub(crate) fn text(value: &Value, field: &'static str) -> Result<String, DecodeError> {
    if value.vtype() != VType::Str {
        return Err(DecodeError::field(field, Problem::WrongType));
    }
    value
        .get_str()
        .map(str::to_owned)
        .map_err(|_| DecodeError::field(field, Problem::BadValue))
}

/// `value` as a number that fits `T`.
pub(crate) fn uint<T: JsonInt>(value: &Value, field: &'static str) -> Result<T, DecodeError> {
    if !value.is_num() {
        return Err(DecodeError::field(field, Problem::WrongType));
    }
    value
        .get_int::<T>()
        .map_err(|_| DecodeError::field(field, Problem::BadValue))
}

/// `value` as bytes.
pub(crate) fn bytes(value: &Value, field: &'static str) -> Result<Vec<u8>, DecodeError> {
    let hex_text = value
        .get_str_bytes()
        .map_err(|_| DecodeError::field(field, Problem::WrongType))?;
    unhex(hex_text).ok_or(DecodeError::field(field, Problem::BadValue))
}

/// `value` as text that `parse` understands.
pub(crate) fn parsed<T>(
    value: &Value,
    field: &'static str,
    parse: impl Fn(&str) -> Option<T>,
) -> Result<T, DecodeError> {
    parse(&text(value, field)?).ok_or(DecodeError::field(field, Problem::BadValue))
}

/// A name the peer sent, cut to a length fit for an error text. Bytes that are not UTF-8 are replaced.
pub(crate) fn clip(name: &[u8]) -> String {
    const MAX: usize = 64;
    String::from_utf8_lossy(name.get(..MAX).unwrap_or(name)).into_owned()
}
