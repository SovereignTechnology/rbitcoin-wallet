//! The writer: a port of `UniValue::write` (`core:src/univalue/lib/univalue_write.cpp:30`).

use crate::value::{VType, Value};

/// The first 32 entries of `escapes` (`core:src/univalue/include/univalue_escapes.h:8`).
static CONTROL_ESCAPES: [&[u8]; 32] = [
    b"\\u0000", b"\\u0001", b"\\u0002", b"\\u0003", b"\\u0004", b"\\u0005", b"\\u0006", b"\\u0007",
    b"\\b", b"\\t", b"\\n", b"\\u000b", b"\\f", b"\\r", b"\\u000e", b"\\u000f", b"\\u0010",
    b"\\u0011", b"\\u0012", b"\\u0013", b"\\u0014", b"\\u0015", b"\\u0016", b"\\u0017", b"\\u0018",
    b"\\u0019", b"\\u001a", b"\\u001b", b"\\u001c", b"\\u001d", b"\\u001e", b"\\u001f",
];

/// `escapes[ch]` (`core:src/univalue/include/univalue_escapes.h:8`): what the writer puts for a byte of
/// a string, or `None` for the 221 bytes it copies. `/` is not escaped and neither is any byte from 0x80
/// up, so a string's bytes above ASCII go out as they are.
fn escape(ch: u8) -> Option<&'static [u8]> {
    match ch {
        0x00..=0x1f => CONTROL_ESCAPES.get(usize::from(ch)).copied(),
        b'"' => Some(b"\\\""),
        b'\\' => Some(b"\\\\"),
        0x7f => Some(b"\\u007f"),
        _ => None,
    }
}

/// `json_escape` (`core:src/univalue/lib/univalue_write.cpp:11`).
fn json_escape(s: &[u8], out: &mut Vec<u8>) {
    for &ch in s {
        match escape(ch) {
            Some(esc) => out.extend_from_slice(esc),
            None => out.push(ch),
        }
    }
}

/// `indentStr` (`core:src/univalue/lib/univalue_write.cpp:64`). The product is `unsigned int` in Core
/// and wraps like one.
fn indent_str(pretty_indent: u32, indent_level: u32, out: &mut Vec<u8>) {
    let spaces = pretty_indent.wrapping_mul(indent_level);
    let spaces = usize::try_from(spaces).unwrap_or(usize::MAX);
    out.extend(std::iter::repeat_n(b' ', spaces));
}

/// An array or object whose children are being written.
struct Frame<'a> {
    value: &'a Value,
    /// Index of the next child to write.
    next: usize,
    /// The `indentLevel` that `writeArray` or `writeObject` got for this value.
    level: u32,
}

/// The start of `UniValue::write(prettyIndent, indentLevel)` for one value
/// (`core:src/univalue/lib/univalue_write.cpp:30`): all of a null, bool, number or string, or the opening
/// bracket of an array or object, which then waits on `stack` for its children. Says whether it opened one.
fn begin<'a>(
    value: &'a Value,
    pretty_indent: u32,
    indent_level: u32,
    out: &mut Vec<u8>,
    stack: &mut Vec<Frame<'a>>,
) -> bool {
    match value.typ {
        VType::Null => out.extend_from_slice(b"null"),
        VType::Str => {
            out.push(b'"');
            json_escape(&value.val, out);
            out.push(b'"');
        }
        VType::Num => out.extend_from_slice(&value.val),
        VType::Bool => out.extend_from_slice(if value.val == b"1" {
            b"true".as_slice()
        } else {
            b"false".as_slice()
        }),
        VType::Obj | VType::Arr => {
            // Core: `modIndent`
            let level = if indent_level == 0 { 1 } else { indent_level };
            out.push(if value.typ == VType::Obj { b'{' } else { b'[' });
            if pretty_indent != 0 {
                out.push(b'\n');
            }
            stack.push(Frame {
                value,
                next: 0,
                level,
            });
            return true;
        }
    }
    false
}

/// What follows each child in `writeArray` and `writeObject`: a comma unless it was the last, and a
/// newline when pretty-printing. `written` is how many children are out.
fn end_child(written: usize, total: usize, pretty_indent: u32, out: &mut Vec<u8>) {
    if written != total {
        out.push(b',');
    }
    if pretty_indent != 0 {
        out.push(b'\n');
    }
}

/// `UniValue::write` with `writeArray` and `writeObject` (`core:src/univalue/lib/univalue_write.cpp:30`,
/// `:70`, `:93`). Core's three functions call each other once per nesting level; this keeps the open
/// arrays and objects on a heap stack instead, so a deep value costs no call stack.
fn write_value(root: &Value, pretty_indent: u32, indent_level: u32, out: &mut Vec<u8>) {
    let mut stack: Vec<Frame<'_>> = Vec::new();
    begin(root, pretty_indent, indent_level, out, &mut stack);

    while let Some(frame) = stack.last_mut() {
        let value = frame.value;
        let level = frame.level;
        let index = frame.next;

        if let Some(child) = value.values.get(index) {
            frame.next = index + 1;
            if pretty_indent != 0 {
                indent_str(pretty_indent, level, out);
            }
            if value.typ == VType::Obj {
                out.push(b'"');
                if let Some(key) = value.keys.get(index) {
                    json_escape(key, out);
                }
                out.extend_from_slice(b"\":");
                if pretty_indent != 0 {
                    out.push(b' ');
                }
            }
            if !begin(child, pretty_indent, level.wrapping_add(1), out, &mut stack) {
                end_child(index + 1, value.values.len(), pretty_indent, out);
            }
        } else {
            if pretty_indent != 0 {
                indent_str(pretty_indent, level.wrapping_sub(1), out);
            }
            out.push(if value.typ == VType::Obj { b'}' } else { b']' });
            stack.pop();
            if let Some(parent) = stack.last() {
                end_child(parent.next, parent.value.values.len(), pretty_indent, out);
            }
        }
    }
}

impl Value {
    /// `write()` (`core:src/univalue/lib/univalue_write.cpp:30`): the compact text. A number is written
    /// as its stored text and a string's bytes from 0x80 up are copied, so the result is bytes; it is
    /// UTF-8 whenever every string in the value is.
    pub fn write(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_value(self, 0, 0, &mut out);
        out
    }

    /// `write(prettyIndent)`: one member or element per line, `indent` spaces per level, and a space
    /// after each colon. An empty array or object is its two brackets with a newline between them.
    /// `indent` 0 is the compact text.
    pub fn write_pretty(&self, indent: u32) -> Vec<u8> {
        let mut out = Vec::new();
        write_value(self, indent, 0, &mut out);
        out
    }

    /// [`Value::write`], appended to `out`.
    pub fn write_into(&self, out: &mut Vec<u8>) {
        write_value(self, 0, 0, out);
    }

    /// `write(prettyIndent, indentLevel)` in full, appended to `out`. `indent_level` is the level the
    /// value's own children are indented to; 0 means 1, as in Core, and the closing bracket sits one level
    /// further out. The first line is never indented.
    pub fn write_pretty_into(&self, pretty_indent: u32, indent_level: u32, out: &mut Vec<u8>) {
        write_value(self, pretty_indent, indent_level, out);
    }
}
