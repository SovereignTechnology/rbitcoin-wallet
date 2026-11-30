//! The grammar: a port of `UniValue::read_impl` (`core:src/univalue/lib/univalue_read.cpp:275`).
//!
//! [`parse`] is the one place that decides what a JSON document is. It keeps Core's `expectMask` and
//! `last_tok` logic as written, and reports what it sees to a [`Sink`]. [`Value::read`] is that with a sink
//! that builds the tree; the scanner (`crate::scan`) is that with a sink that records spans.

use std::fmt;
use std::mem;

use crate::scan::Span;
use crate::token::{Lexed, Tok, get_json_token};
use crate::value::{VType, Value};

/// The deepest nesting of arrays and objects that is read: a document with 512 open at once is fine, the
/// 513th is refused (`core:src/univalue/lib/univalue_read.cpp:22`, the test at line 351).
pub const MAX_JSON_DEPTH: usize = 512;

/// The input is not what `UniValue::read` accepts. Core reports only that it failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadError {
    /// The byte offset at which the reader gave up: the start of a token that may not come there, a place
    /// inside a malformed token, or the input's length when it ended too soon. For logs only.
    pub offset: usize,
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JSON parse error at byte {}", self.offset)
    }
}

impl std::error::Error for ReadError {}

/// `enum expect_bits` (`core:src/univalue/lib/univalue_read.cpp:252`).
const EXP_OBJ_NAME: u32 = 1;
const EXP_COLON: u32 = 1 << 1;
const EXP_ARR_VALUE: u32 = 1 << 2;
const EXP_VALUE: u32 = 1 << 3;
const EXP_NOT_VALUE: u32 = 1 << 4;

/// What [`parse`] reports. Calls come in document order and are balanced: one `close` per `open`.
pub(crate) trait Sink {
    /// Whether the next token's text is wanted, should it be a string or a number. `is_name` says that a
    /// string there would be an object member's name.
    fn wants_text(&self, is_name: bool) -> bool;
    /// An object or array opens at byte `start`.
    fn open(&mut self, vtype: VType, start: usize);
    /// The innermost open object or array closes; `end` is one past its bracket.
    fn close(&mut self, end: usize);
    /// A member name of the innermost open object. `text` holds it if it was wanted.
    fn name(&mut self, text: &mut Vec<u8>);
    /// A null, true, false, number or string value. `text` holds a string's decoded bytes or a number's
    /// source text if it was wanted.
    fn scalar(&mut self, tok: Tok, span: Span, text: &mut Vec<u8>);
}

/// `UniValue::read_impl` (`core:src/univalue/lib/univalue_read.cpp:275`).
///
/// Core keeps a stack of pointers into the tree it builds; here the stack holds only the types, the sink
/// keeps whatever else it needs, and nothing recurses. The stack never holds more than
/// [`MAX_JSON_DEPTH`] entries.
pub(crate) fn parse<S: Sink>(json: &[u8], sink: &mut S) -> Result<(), ReadError> {
    let mut expect_mask: u32 = 0;
    let mut stack: Vec<VType> = Vec::new();
    let mut text: Vec<u8> = Vec::new();
    let mut tok: Option<Tok> = None;
    let mut raw: usize = 0;

    loop {
        let last_tok = tok;

        text.clear();
        let wanted = sink.wants_text(expect_mask & EXP_OBJ_NAME != 0);
        let (t, start, end) = match get_json_token(json, raw, wanted.then_some(&mut text)) {
            Lexed::None => return Err(ReadError { offset: json.len() }),
            Lexed::Err(offset) => return Err(ReadError { offset }),
            Lexed::Tok(t, start, end) => (t, start, end),
        };
        tok = Some(t);
        raw = end;
        let refused = Err(ReadError { offset: start });

        let is_value_open = t.is_value() || t == Tok::ObjOpen || t == Tok::ArrOpen;

        if expect_mask & EXP_VALUE != 0 {
            if !is_value_open {
                return refused;
            }
            expect_mask &= !EXP_VALUE;
        } else if expect_mask & EXP_ARR_VALUE != 0 {
            let is_arr_value = is_value_open || t == Tok::ArrClose;
            if !is_arr_value {
                return refused;
            }
            expect_mask &= !EXP_ARR_VALUE;
        } else if expect_mask & EXP_OBJ_NAME != 0 {
            let is_obj_name = t == Tok::ObjClose || t == Tok::String;
            if !is_obj_name {
                return refused;
            }
        } else if expect_mask & EXP_COLON != 0 {
            if t != Tok::Colon {
                return refused;
            }
            expect_mask &= !EXP_COLON;
        } else if t == Tok::Colon {
            // Core: `!expect(COLON) && (tok == JTOK_COLON)`; the first half always holds here
            return refused;
        }

        if expect_mask & EXP_NOT_VALUE != 0 {
            if is_value_open {
                return refused;
            }
            expect_mask &= !EXP_NOT_VALUE;
        }

        match t {
            Tok::ObjOpen | Tok::ArrOpen => {
                let utyp = if t == Tok::ObjOpen {
                    VType::Obj
                } else {
                    VType::Arr
                };
                // Core pushes and then tests `stack.size() > MAX_JSON_DEPTH`
                if stack.len() >= MAX_JSON_DEPTH {
                    return refused;
                }
                stack.push(utyp);
                sink.open(utyp, start);

                if utyp == VType::Obj {
                    expect_mask |= EXP_OBJ_NAME;
                } else {
                    expect_mask |= EXP_ARR_VALUE;
                }
            }

            Tok::ObjClose | Tok::ArrClose => {
                let Some(&top) = stack.last() else {
                    return refused;
                };
                if last_tok == Some(Tok::Comma) {
                    return refused;
                }
                let utyp = if t == Tok::ObjClose {
                    VType::Obj
                } else {
                    VType::Arr
                };
                if utyp != top {
                    return refused;
                }

                stack.pop();
                sink.close(end);
                expect_mask &= !EXP_OBJ_NAME;
                expect_mask |= EXP_NOT_VALUE;
            }

            Tok::Colon => {
                let Some(&top) = stack.last() else {
                    return refused;
                };
                if top != VType::Obj {
                    return refused;
                }
                expect_mask |= EXP_VALUE;
            }

            Tok::Comma => {
                let Some(&top) = stack.last() else {
                    return refused;
                };
                if last_tok == Some(Tok::Comma) || last_tok == Some(Tok::ArrOpen) {
                    return refused;
                }
                if top == VType::Obj {
                    expect_mask |= EXP_OBJ_NAME;
                } else {
                    expect_mask |= EXP_ARR_VALUE;
                }
            }

            Tok::KwNull | Tok::KwTrue | Tok::KwFalse | Tok::Number => {
                sink.scalar(t, Span { start, end }, &mut text);
                // Core leaves the switch before this when the value is the whole document; the loop
                // ends right after, so the mask no longer matters
                expect_mask |= EXP_NOT_VALUE;
            }

            Tok::String => {
                if expect_mask & EXP_OBJ_NAME != 0 {
                    sink.name(&mut text);
                    expect_mask &= !EXP_OBJ_NAME;
                    expect_mask |= EXP_COLON;
                } else {
                    sink.scalar(t, Span { start, end }, &mut text);
                }
                expect_mask |= EXP_NOT_VALUE;
            }
        }

        if stack.is_empty() {
            break;
        }
    }

    // Check that nothing follows the initial construct (parsed above).
    match get_json_token(json, raw, None) {
        Lexed::None => Ok(()),
        Lexed::Err(offset) => Err(ReadError { offset }),
        Lexed::Tok(_, start, _) => Err(ReadError { offset: start }),
    }
}

/// Builds the tree. Core links a new array or object into its parent when it opens; this sink holds each
/// open one by value and links it when it closes, which gives the same tree and needs no pointers.
#[derive(Default)]
struct TreeSink {
    open: Vec<Value>,
    root: Option<Value>,
}

impl TreeSink {
    fn attach(&mut self, v: Value) {
        match self.open.last_mut() {
            Some(top) => top.values.push(v),
            None => self.root = Some(v),
        }
    }
}

impl Sink for TreeSink {
    fn wants_text(&self, _is_name: bool) -> bool {
        true
    }

    fn open(&mut self, vtype: VType, _start: usize) {
        self.open.push(Value::raw(vtype, Vec::new()));
    }

    fn close(&mut self, _end: usize) {
        if let Some(v) = self.open.pop() {
            self.attach(v);
        }
    }

    fn name(&mut self, text: &mut Vec<u8>) {
        if let Some(top) = self.open.last_mut() {
            top.keys.push(mem::take(text));
        }
    }

    fn scalar(&mut self, tok: Tok, _span: Span, text: &mut Vec<u8>) {
        let v = match tok {
            Tok::KwTrue => Value::bool(true),
            Tok::KwFalse => Value::bool(false),
            Tok::Number => Value::raw(VType::Num, mem::take(text)),
            Tok::String => Value::raw(VType::Str, mem::take(text)),
            _ => Value::NULL,
        };
        self.attach(v);
    }
}

impl Value {
    /// `UniValue::read` (`core:src/univalue/lib/univalue_read.cpp:264`): the value `json` holds, if it is
    /// one JSON value with nothing but whitespace (space, tab, LF, CR) around it. A bare number, string,
    /// `true`, `false` or `null` is a document.
    ///
    /// Where Core's tokenizer looks one byte past its input, this reads the NUL that ends a
    /// `std::string`, which is what Core's callers give it.
    pub fn read(json: impl AsRef<[u8]>) -> Result<Value, ReadError> {
        let json = json.as_ref();
        let mut sink = TreeSink::default();
        parse(json, &mut sink)?;
        sink.root.ok_or(ReadError { offset: json.len() })
    }
}
