//! The value tree: a port of `class UniValue` (`core:src/univalue/include/univalue.h:22`,
//! `core:src/univalue/lib/univalue.cpp`, `core:src/univalue/lib/univalue_get.cpp`).

use std::collections::BTreeMap;
use std::fmt;

use crate::num::{self, JsonInt};

/// `UniValue::VType` (`core:src/univalue/include/univalue.h:24`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VType {
    /// `VNULL`
    Null,
    /// `VOBJ`
    Obj,
    /// `VARR`
    Arr,
    /// `VSTR`
    Str,
    /// `VNUM`
    Num,
    /// `VBOOL`
    Bool,
}

impl VType {
    /// `uvTypeName` (`core:src/univalue/lib/univalue.cpp:217`): the name Core's error texts use.
    pub fn name(self) -> &'static str {
        match self {
            VType::Null => "null",
            VType::Bool => "bool",
            VType::Obj => "object",
            VType::Arr => "array",
            VType::Str => "string",
            VType::Num => "number",
        }
    }
}

/// `UniValue::type_error` (`core:src/univalue/include/univalue.h:26`), thrown by `checkType`
/// (`core:src/univalue/lib/univalue.cpp:209`). Core's RPC server turns it into `RPC_TYPE_ERROR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TypeError {
    /// The type the value has.
    pub got: VType,
    /// The type the caller asked for.
    pub want: VType,
}

impl fmt::Display for TypeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "JSON value of type {} is not of expected type {}",
            self.got.name(),
            self.want.name()
        )
    }
}

impl std::error::Error for TypeError {}

/// What a typed getter can fail with. Only [`GetError::Type`] is a `UniValue::type_error` in Core; the
/// others are plain `std::runtime_error`, which Core's RPC server reports with a different code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GetError {
    /// The value has the wrong type.
    Type(TypeError),
    /// `getInt<T>`: the number's text is not an integer of type `T`
    /// (`core:src/univalue/include/univalue.h:150`).
    IntOutOfRange,
    /// `get_real`: the number's text does not convert to a finite double
    /// (`core:src/univalue/lib/univalue_get.cpp:77`).
    DoubleOutOfRange,
    /// `getValues` on a value that is neither an object nor an array
    /// (`core:src/univalue/lib/univalue_get.cpp:55`).
    NotObjectOrArray,
    /// [`Value::get_str`] on a string whose bytes are not UTF-8. Core has no such error: its strings are
    /// bytes. Use [`Value::get_str_bytes`] where Core's behaviour on such a string matters.
    NotUtf8,
}

impl fmt::Display for GetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GetError::Type(e) => e.fmt(f),
            GetError::IntOutOfRange => f.write_str("JSON integer out of range"),
            GetError::DoubleOutOfRange => f.write_str("JSON double out of range"),
            GetError::NotObjectOrArray => {
                f.write_str("JSON value is not an object or array as expected")
            }
            GetError::NotUtf8 => f.write_str("JSON string is not valid UTF-8"),
        }
    }
}

impl std::error::Error for GetError {}

impl From<TypeError> for GetError {
    fn from(e: TypeError) -> Self {
        GetError::Type(e)
    }
}

/// A JSON value as Core holds it: a port of `class UniValue` (`core:src/univalue/include/univalue.h:22`).
///
/// * A number is its text. `1.0`, `1e3` and `-0` stay what they were when read, and are written back so.
/// * An object is two parallel lists. Keys keep their order and their duplicates.
/// * A string is bytes, as `std::string` is. [`Value::read`] yields UTF-8 with one exception that Core
///   has too: a four-byte sequence for a code point above U+10FFFF is accepted and kept as it is.
/// * `true` is the text `1` and `false` the empty text, which is what `getValStr` returns for them.
///
/// `Clone`, `PartialEq` and `Drop` are the derived ones and recurse once per nesting level, a few hundred
/// bytes of stack each. A value from [`Value::read`] is at most [`crate::MAX_JSON_DEPTH`] deep, which keeps
/// that well inside a 1 MiB stack (a test holds it to that); code that nests values itself sets its own
/// bound. Reading, scanning, writing and `Debug` do not recurse.
#[derive(Clone, PartialEq, Eq)]
pub struct Value {
    pub(crate) typ: VType,
    pub(crate) val: Vec<u8>,
    pub(crate) keys: Vec<Vec<u8>>,
    pub(crate) values: Vec<Value>,
}

/// `NullUniValue` (`core:src/univalue/lib/univalue.cpp:15`): what the lookups return a reference to.
static NULL_VALUE: Value = Value::NULL;

impl Default for Value {
    fn default() -> Self {
        Value::NULL
    }
}

impl fmt::Debug for Value {
    /// The compact JSON text, with bytes that are not UTF-8 replaced.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Value({})", String::from_utf8_lossy(&self.write()))
    }
}

impl Value {
    /// The null value: `UniValue()` (`core:src/univalue/include/univalue.h:31`).
    pub const NULL: Value = Value {
        typ: VType::Null,
        val: Vec::new(),
        keys: Vec::new(),
        values: Vec::new(),
    };

    /// `UniValue(VType, std::string)` (`core:src/univalue/include/univalue.h:32`), which checks nothing.
    pub(crate) fn raw(typ: VType, val: Vec<u8>) -> Value {
        Value {
            typ,
            val,
            keys: Vec::new(),
            values: Vec::new(),
        }
    }

    /// `setBool` (`core:src/univalue/lib/univalue.cpp:30`).
    pub fn bool(b: bool) -> Value {
        Value::raw(VType::Bool, if b { b"1".to_vec() } else { Vec::new() })
    }

    /// `setStr` (`core:src/univalue/lib/univalue.cpp:84`). Takes text or bytes: Core's strings are bytes
    /// and nothing here checks them.
    pub fn str(s: impl Into<Vec<u8>>) -> Value {
        Value::raw(VType::Str, s.into())
    }

    /// `setNumStr` (`core:src/univalue/lib/univalue.cpp:46`): a number with the given text, or `None`
    /// where Core throws.
    ///
    /// As in Core, the check (`validNumStr`, `core:src/univalue/lib/univalue.cpp:38`) is only that the
    /// FIRST token of `s` is a number. Leading whitespace and anything after that token pass, and the
    /// whole of `s` becomes the value's text: `" 1"` and `"1 2"` are accepted and written back as they
    /// are. Give it one number token and nothing else.
    pub fn num_str(s: &str) -> Option<Value> {
        num::valid_num_str(s.as_bytes()).then(|| Value::raw(VType::Num, s.as_bytes().to_vec()))
    }

    /// `setInt(int64_t)` (`core:src/univalue/lib/univalue.cpp:66`).
    pub fn int(i: i64) -> Value {
        Value::raw(VType::Num, i.to_string().into_bytes())
    }

    /// `setInt(uint64_t)` (`core:src/univalue/lib/univalue.cpp:57`).
    pub fn uint(u: u64) -> Value {
        Value::raw(VType::Num, u.to_string().into_bytes())
    }

    /// `setFloat` (`core:src/univalue/lib/univalue.cpp:75`): the text an `ostringstream` gives at
    /// `std::setprecision(16)`, which is C's `%.16g`. `None` for a NaN or an infinity, where Core throws
    /// because `nan` and `inf` are not JSON numbers.
    pub fn float(f: f64) -> Option<Value> {
        Value::num_str(&num::format_g16(f))
    }

    /// `setArray` (`core:src/univalue/lib/univalue.cpp:91`): an empty array.
    pub fn array() -> Value {
        Value::raw(VType::Arr, Vec::new())
    }

    /// `setObject` (`core:src/univalue/lib/univalue.cpp:97`): an empty object.
    pub fn object() -> Value {
        Value::raw(VType::Obj, Vec::new())
    }

    /// `clear` and `setNull` (`core:src/univalue/lib/univalue.cpp:17`): the value becomes null.
    pub fn clear(&mut self) {
        *self = Value::NULL;
    }

    /// `getType` (`core:src/univalue/include/univalue.h:67`).
    pub fn vtype(&self) -> VType {
        self.typ
    }

    /// `isNull` (`core:src/univalue/include/univalue.h:81`).
    pub fn is_null(&self) -> bool {
        self.typ == VType::Null
    }

    /// `isTrue` (`core:src/univalue/include/univalue.h:82`).
    pub fn is_true(&self) -> bool {
        self.typ == VType::Bool && self.val == b"1"
    }

    /// `isFalse` (`core:src/univalue/include/univalue.h:83`).
    pub fn is_false(&self) -> bool {
        self.typ == VType::Bool && self.val != b"1"
    }

    /// `isBool` (`core:src/univalue/include/univalue.h:84`).
    pub fn is_bool(&self) -> bool {
        self.typ == VType::Bool
    }

    /// `isStr` (`core:src/univalue/include/univalue.h:85`).
    pub fn is_str(&self) -> bool {
        self.typ == VType::Str
    }

    /// `isNum` (`core:src/univalue/include/univalue.h:86`).
    pub fn is_num(&self) -> bool {
        self.typ == VType::Num
    }

    /// `isArray` (`core:src/univalue/include/univalue.h:87`).
    pub fn is_array(&self) -> bool {
        self.typ == VType::Arr
    }

    /// `isObject` (`core:src/univalue/include/univalue.h:88`).
    pub fn is_object(&self) -> bool {
        self.typ == VType::Obj
    }

    /// `getValStr` (`core:src/univalue/include/univalue.h:68`): a string's bytes, a number's source text,
    /// `1` for true, and nothing for false, null, arrays and objects.
    pub fn val_bytes(&self) -> &[u8] {
        &self.val
    }

    /// [`Value::val_bytes`] as text. `None` only for a string whose bytes are not UTF-8.
    pub fn val_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.val).ok()
    }

    /// `size` (`core:src/univalue/include/univalue.h:71`): the number of elements or members; 0 for
    /// anything that is not an array or object.
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// `empty` (`core:src/univalue/include/univalue.h:69`).
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// `reserve` (`core:src/univalue/lib/univalue.cpp:242`): room for `new_cap` elements or members in
    /// all. A hint only: nothing happens if the memory is not to be had.
    pub fn reserve(&mut self, new_cap: usize) {
        let additional = new_cap.saturating_sub(self.values.len());
        // a hint, so a failure to reserve is not an error
        let _ = self.values.try_reserve(additional);
        if self.typ == VType::Obj {
            let _ = self
                .keys
                .try_reserve(new_cap.saturating_sub(self.keys.len()));
        }
    }

    /// An object's keys in order, duplicates included; empty for anything else. Core's `getKeys` throws
    /// for a value that is not an object: that is [`Value::get_keys`].
    pub fn keys(&self) -> &[Vec<u8>] {
        &self.keys
    }

    /// An array's elements or an object's member values, in order; empty for anything else. Core's
    /// `getValues` throws for those: that is [`Value::get_values`].
    pub fn values(&self) -> &[Value] {
        &self.values
    }

    /// `getKeys` (`core:src/univalue/lib/univalue_get.cpp:46`).
    pub fn get_keys(&self) -> Result<&[Vec<u8>], TypeError> {
        self.check_type(VType::Obj)?;
        Ok(&self.keys)
    }

    /// `getValues` (`core:src/univalue/lib/univalue_get.cpp:52`).
    pub fn get_values(&self) -> Result<&[Value], GetError> {
        if self.typ != VType::Obj && self.typ != VType::Arr {
            return Err(GetError::NotObjectOrArray);
        }
        Ok(&self.values)
    }

    /// `findKey` (`core:src/univalue/lib/univalue.cpp:155`): the index of the first member named `key`.
    fn find_key(&self, key: &[u8]) -> Option<usize> {
        self.keys.iter().position(|k| k == key)
    }

    /// `find_value` (`core:src/univalue/lib/univalue.cpp:232`) and `operator[](const std::string&)`
    /// (`core:src/univalue/lib/univalue.cpp:187`): the value of the FIRST member named `key`, or the null
    /// value when there is none or this is not an object.
    pub fn find_value(&self, key: impl AsRef<[u8]>) -> &Value {
        self.find_key(key.as_ref())
            .and_then(|i| self.values.get(i))
            .unwrap_or(&NULL_VALUE)
    }

    /// `exists` (`core:src/univalue/include/univalue.h:79`).
    pub fn exists(&self, key: impl AsRef<[u8]>) -> bool {
        self.find_key(key.as_ref()).is_some()
    }

    /// `operator[](size_t)` (`core:src/univalue/lib/univalue.cpp:199`): the element or member value at
    /// `i`, or the null value when `i` is out of range or this is not an array or object.
    pub fn at(&self, i: usize) -> &Value {
        self.values.get(i).unwrap_or(&NULL_VALUE)
    }

    /// `checkObject` (`core:src/univalue/lib/univalue.cpp:167`): whether this is an object in which every
    /// listed key exists and its first member of that name has the listed type.
    pub fn check_object(&self, member_types: &[(&str, VType)]) -> bool {
        if self.typ != VType::Obj {
            return false;
        }
        member_types.iter().all(|(key, vtype)| {
            self.find_key(key.as_bytes())
                .and_then(|i| self.values.get(i))
                .is_some_and(|v| v.typ == *vtype)
        })
    }

    /// `getObjMap` (`core:src/univalue/lib/univalue.cpp:145`): replaces `kv` with this object's members;
    /// of duplicate keys the LAST one stays. Leaves `kv` alone when this is not an object.
    pub fn get_obj_map(&self, kv: &mut BTreeMap<Vec<u8>, Value>) {
        if self.typ != VType::Obj {
            return;
        }
        kv.clear();
        for (key, value) in self.keys.iter().zip(&self.values) {
            kv.insert(key.clone(), value.clone());
        }
    }

    /// `checkType` (`core:src/univalue/lib/univalue.cpp:209`).
    fn check_type(&self, want: VType) -> Result<(), TypeError> {
        if self.typ == want {
            Ok(())
        } else {
            Err(TypeError {
                got: self.typ,
                want,
            })
        }
    }

    /// `push_back` (`core:src/univalue/lib/univalue.cpp:103`): appends to an array.
    pub fn push(&mut self, v: Value) -> Result<(), TypeError> {
        self.check_type(VType::Arr)?;
        self.values.push(v);
        Ok(())
    }

    /// `push_backV` (`core:src/univalue/lib/univalue.cpp:110`): appends every item to an array.
    pub fn push_all(&mut self, items: impl IntoIterator<Item = Value>) -> Result<(), TypeError> {
        self.check_type(VType::Arr)?;
        self.values.extend(items);
        Ok(())
    }

    /// `pushKVEnd` (`core:src/univalue/lib/univalue.cpp:117`): appends a member to an object without
    /// looking for the key, so a duplicate is possible.
    pub fn push_kv_end(&mut self, k: impl Into<Vec<u8>>, v: Value) -> Result<(), TypeError> {
        self.check_type(VType::Obj)?;
        self.keys.push(k.into());
        self.values.push(v);
        Ok(())
    }

    /// `pushKV` (`core:src/univalue/lib/univalue.cpp:125`): replaces the value of the first member named
    /// `k`, or appends a member when there is none.
    pub fn push_kv(&mut self, k: impl Into<Vec<u8>>, v: Value) -> Result<(), TypeError> {
        self.check_type(VType::Obj)?;
        let k = k.into();
        match self.find_key(&k).and_then(|i| self.values.get_mut(i)) {
            Some(slot) => *slot = v,
            None => {
                self.keys.push(k);
                self.values.push(v);
            }
        }
        Ok(())
    }

    /// `pushKVs` (`core:src/univalue/lib/univalue.cpp:136`): appends every member of `obj`, duplicates
    /// and all.
    pub fn push_kvs(&mut self, obj: Value) -> Result<(), TypeError> {
        self.check_type(VType::Obj)?;
        obj.check_type(VType::Obj)?;
        let Value { keys, values, .. } = obj;
        self.keys.extend(keys);
        self.values.extend(values);
        Ok(())
    }

    /// `get_bool` (`core:src/univalue/lib/univalue_get.cpp:59`).
    pub fn get_bool(&self) -> Result<bool, TypeError> {
        self.check_type(VType::Bool)?;
        Ok(self.is_true())
    }

    /// `get_str` (`core:src/univalue/lib/univalue_get.cpp:65`), exactly: the string's bytes.
    pub fn get_str_bytes(&self) -> Result<&[u8], TypeError> {
        self.check_type(VType::Str)?;
        Ok(&self.val)
    }

    /// `get_str` for callers that want text. Differs from Core only for a string that is not UTF-8
    /// ([`GetError::NotUtf8`]), which [`Value::read`] produces for nothing but code points above U+10FFFF.
    pub fn get_str(&self) -> Result<&str, GetError> {
        self.check_type(VType::Str)?;
        std::str::from_utf8(&self.val).map_err(|_| GetError::NotUtf8)
    }

    /// `getInt<T>` (`core:src/univalue/include/univalue.h:142`): `std::from_chars` over the whole of the
    /// number's text. `1.0`, `1e3` and a value outside `T` are all [`GetError::IntOutOfRange`].
    pub fn get_int<T: JsonInt>(&self) -> Result<T, GetError> {
        self.check_type(VType::Num)?;
        T::from_chars(&self.val).ok_or(GetError::IntOutOfRange)
    }

    /// `get_real` (`core:src/univalue/lib/univalue_get.cpp:71`).
    pub fn get_real(&self) -> Result<f64, GetError> {
        self.check_type(VType::Num)?;
        num::parse_double(&self.val).ok_or(GetError::DoubleOutOfRange)
    }

    /// `get_obj` (`core:src/univalue/lib/univalue_get.cpp:80`).
    pub fn get_obj(&self) -> Result<&Value, TypeError> {
        self.check_type(VType::Obj)?;
        Ok(self)
    }

    /// `get_array` (`core:src/univalue/lib/univalue_get.cpp:86`).
    pub fn get_array(&self) -> Result<&Value, TypeError> {
        self.check_type(VType::Arr)?;
        Ok(self)
    }
}
