//! The span scanner: where the top-level pieces of a document are, without building it.
//!
//! The RPC front finds `method`, `params` and `id` in a request, and `result` and `error` in a node's reply,
//! and copies those bytes onward. Reading into a tree and writing it back keeps a number's text but not a
//! string's escapes or the whitespace, and a tree costs many times the memory of its text. The scanner runs
//! the same grammar as [`Value::read`](crate::Value::read) (`crate::read::parse`) with a sink that keeps
//! offsets, so the two can not disagree on what is valid.

use std::mem;

use crate::read::{ReadError, Sink, parse};
use crate::token::Tok;
use crate::value::VType;

/// A byte range of the scanned input: `start` is the first byte of a value and `end` one past its last.
/// No whitespace around the value is included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    /// Offset of the value's first byte.
    pub start: usize,
    /// Offset one past the value's last byte.
    pub end: usize,
}

impl Span {
    /// The bytes of `json` this span covers, or `None` if it does not lie inside `json`.
    pub fn get(self, json: &[u8]) -> Option<&[u8]> {
        json.get(self.start..self.end)
    }
}

/// One member of a scanned object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// The member's name, decoded as [`Value::read`](crate::Value::read) decodes it (bytes, like every
    /// string here).
    pub key: Vec<u8>,
    /// Where the member's value is.
    pub value: Span,
    /// What the member's value is.
    pub vtype: VType,
}

/// What a document is at its top level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Top {
    /// An object: its members in order, duplicates included. `UniValue::find_value` takes the FIRST of
    /// several members with one name.
    Object(Vec<Member>),
    /// An array: where each element is and what it is.
    Array(Vec<(Span, VType)>),
    /// A bare null, bool, number or string.
    Scalar(VType),
}

/// Records the direct children of the document's top-level value.
#[derive(Default)]
struct ScanSink {
    /// How many arrays and objects are open.
    depth: usize,
    /// The type of the top-level value, once seen.
    top: Option<VType>,
    /// The name of the member whose value comes next (top-level object only).
    key: Vec<u8>,
    /// Where and what the open child array or object is.
    child: Option<(usize, VType)>,
    members: Vec<Member>,
    elements: Vec<(Span, VType)>,
}

impl ScanSink {
    fn item(&mut self, value: Span, vtype: VType) {
        if self.top == Some(VType::Obj) {
            self.members.push(Member {
                key: mem::take(&mut self.key),
                value,
                vtype,
            });
        } else {
            self.elements.push((value, vtype));
        }
    }

    fn finish(self) -> Top {
        match self.top {
            Some(VType::Obj) => Top::Object(self.members),
            Some(VType::Arr) => Top::Array(self.elements),
            Some(vtype) => Top::Scalar(vtype),
            // not reached: `parse` succeeds only after a value
            None => Top::Scalar(VType::Null),
        }
    }
}

impl Sink for ScanSink {
    fn wants_text(&self, is_name: bool) -> bool {
        is_name && self.depth == 1
    }

    fn open(&mut self, vtype: VType, start: usize) {
        match self.depth {
            0 => self.top = Some(vtype),
            1 => self.child = Some((start, vtype)),
            _ => {}
        }
        self.depth = self.depth.saturating_add(1);
    }

    fn close(&mut self, end: usize) {
        self.depth = self.depth.saturating_sub(1);
        if self.depth == 1
            && let Some((start, vtype)) = self.child.take()
        {
            self.item(Span { start, end }, vtype);
        }
    }

    fn name(&mut self, text: &mut Vec<u8>) {
        if self.depth == 1 {
            self.key = mem::take(text);
        }
    }

    fn scalar(&mut self, tok: Tok, span: Span, _text: &mut Vec<u8>) {
        let vtype = match tok {
            Tok::KwTrue | Tok::KwFalse => VType::Bool,
            Tok::Number => VType::Num,
            Tok::String => VType::Str,
            _ => VType::Null,
        };
        match self.depth {
            0 => self.top = Some(vtype),
            1 => self.item(span, vtype),
            _ => {}
        }
    }
}

/// Checks `json` exactly as [`Value::read`](crate::Value::read) does and says what its top level holds.
/// Every span it returns is itself a document that `Value::read` accepts, and reads to the value the tree
/// would hold at that place.
pub fn scan_top(json: &[u8]) -> Result<Top, ReadError> {
    let mut sink = ScanSink::default();
    parse(json, &mut sink)?;
    Ok(sink.finish())
}

/// The members of the object at `object` inside `json`, with spans that index `json` (not the object).
///
/// The bytes of `object` are checked as a document of their own, so a span from [`scan_top`] or from an
/// earlier call is fine and any other range is safe. An error is returned when the range is not inside
/// `json`, is not valid, or holds something other than an object; its offset indexes `json` too.
pub fn scan_members(json: &[u8], object: Span) -> Result<Vec<Member>, ReadError> {
    let base = object.start;
    let not_an_object = ReadError { offset: base };
    let Some(bytes) = object.get(json) else {
        return Err(not_an_object);
    };
    let top = scan_top(bytes).map_err(|e| ReadError {
        offset: e.offset.saturating_add(base),
    })?;
    let Top::Object(mut members) = top else {
        return Err(not_an_object);
    };
    for member in &mut members {
        member.value.start = member.value.start.saturating_add(base);
        member.value.end = member.value.end.saturating_add(base);
    }
    Ok(members)
}
