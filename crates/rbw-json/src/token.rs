//! The tokenizer: a port of `getJsonToken` (`core:src/univalue/lib/univalue_read.cpp:56`).
//!
//! Core's function looks at the byte after the input in three places without asking whether there is one
//! (`*firstDigit`, `firstDigit[1]` and the `strncmp` calls for the keywords). Every caller in Core hands it
//! a `std::string`, where that byte is the terminating NUL, so the port reads a NUL there too
//! ([`byte_or_nul`]). One oddity follows and is kept: a lone `-` that ends the input is a number token.
//!
//! Core counts the bytes a token took in an `unsigned int`, which wraps for a token (with the whitespace
//! before it) of 4 GiB or more. Offsets here are `usize`; no input this workspace reads is near that size.

use crate::utf8::Utf8Filter;

/// `enum jtokentype` without `JTOK_ERR` and `JTOK_NONE` (`core:src/univalue/include/univalue.h:155`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tok {
    ObjOpen,
    ObjClose,
    ArrOpen,
    ArrClose,
    Colon,
    Comma,
    KwNull,
    KwTrue,
    KwFalse,
    Number,
    String,
}

impl Tok {
    /// `jsonTokenIsValue` (`core:src/univalue/include/univalue.h:175`).
    pub(crate) fn is_value(self) -> bool {
        matches!(
            self,
            Tok::KwNull | Tok::KwTrue | Tok::KwFalse | Tok::Number | Tok::String
        )
    }
}

/// What `getJsonToken` returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lexed {
    /// `JTOK_NONE`: nothing but whitespace was left.
    None,
    /// `JTOK_ERR`, with the offset at which the tokenizer gave up (for logs; Core has no such thing).
    Err(usize),
    /// A token: its kind, the offset of its first byte, and the offset one past its last byte.
    Tok(Tok, usize, usize),
}

/// `json_isspace` (`core:src/univalue/include/univalue.h:192`).
pub(crate) fn json_isspace(ch: u8) -> bool {
    matches!(ch, 0x20 | 0x09 | 0x0a | 0x0d)
}

/// `json_isdigit` (`core:src/univalue/lib/univalue_read.cpp:24`).
pub(crate) fn json_isdigit(ch: u8) -> bool {
    ch.is_ascii_digit()
}

/// The byte at `i`, or the NUL that ends a `std::string` when `i` is past the input.
fn byte_or_nul(json: &[u8], i: usize) -> u8 {
    json.get(i).copied().unwrap_or(0)
}

/// Core's `raw < end && json_isdigit(*raw)`.
fn digit_at(json: &[u8], i: usize) -> bool {
    json.get(i).copied().is_some_and(json_isdigit)
}

/// The offset after the run of digits that starts at `i`.
fn skip_digits(json: &[u8], mut i: usize) -> usize {
    while digit_at(json, i) {
        i += 1;
    }
    i
}

/// `hatoui` (`core:src/univalue/lib/univalue_read.cpp:30`): the value of the leading hexadecimal digits
/// of `digits`, and how many there were.
fn hatoui(digits: &[u8]) -> (u32, usize) {
    let mut result: u32 = 0;
    let mut taken = 0;
    for &ch in digits {
        let digit = match ch {
            b'0'..=b'9' => ch - b'0',
            b'a'..=b'f' => ch - b'a' + 10,
            b'A'..=b'F' => ch - b'A' + 10,
            _ => break,
        };
        result = result.wrapping_mul(16).wrapping_add(u32::from(digit));
        taken += 1;
    }
    (result, taken)
}

/// `getJsonToken` (`core:src/univalue/lib/univalue_read.cpp:56`): the next token of `json` at or after
/// `pos`.
///
/// With `text`, a string token's decoded bytes or a number token's source text are appended to it (Core's
/// `tokenVal`); what it holds after anything but those two tokens means nothing. Without, the same checks
/// run and nothing is kept.
pub(crate) fn get_json_token(json: &[u8], pos: usize, text: Option<&mut Vec<u8>>) -> Lexed {
    let len = json.len();
    let mut raw = pos;

    // skip whitespace
    while json.get(raw).copied().is_some_and(json_isspace) {
        raw += 1;
    }
    let Some(&first_byte) = json.get(raw) else {
        return Lexed::None;
    };
    let start = raw;

    match first_byte {
        b'{' => Lexed::Tok(Tok::ObjOpen, start, start + 1),
        b'}' => Lexed::Tok(Tok::ObjClose, start, start + 1),
        b'[' => Lexed::Tok(Tok::ArrOpen, start, start + 1),
        b']' => Lexed::Tok(Tok::ArrClose, start, start + 1),
        b':' => Lexed::Tok(Tok::Colon, start, start + 1),
        b',' => Lexed::Tok(Tok::Comma, start, start + 1),

        b'n' | b't' | b'f' => {
            let rest = json.get(start..).unwrap_or_default();
            if rest.starts_with(b"null") {
                Lexed::Tok(Tok::KwNull, start, start + 4)
            } else if rest.starts_with(b"true") {
                Lexed::Tok(Tok::KwTrue, start, start + 4)
            } else if rest.starts_with(b"false") {
                Lexed::Tok(Tok::KwFalse, start, start + 5)
            } else {
                Lexed::Err(start)
            }
        }

        b'-' | b'0'..=b'9' => {
            // part 1: int
            let first = raw;
            let mut first_digit = first;
            if !json_isdigit(byte_or_nul(json, first_digit)) {
                first_digit += 1;
            }
            if byte_or_nul(json, first_digit) == b'0'
                && json_isdigit(byte_or_nul(json, first_digit + 1))
            {
                return Lexed::Err(first_digit);
            }

            raw += 1; // copy first char

            // `raw < end`: a `-` that ends the input passes
            if first_byte == b'-' && raw < len && !digit_at(json, raw) {
                return Lexed::Err(raw);
            }
            raw = skip_digits(json, raw); // copy digits

            // part 2: frac
            if json.get(raw) == Some(&b'.') {
                raw += 1; // copy .
                if !digit_at(json, raw) {
                    return Lexed::Err(raw);
                }
                raw = skip_digits(json, raw); // copy digits
            }

            // part 3: exp
            if matches!(json.get(raw), Some(b'e' | b'E')) {
                raw += 1; // copy E
                if matches!(json.get(raw), Some(b'-' | b'+')) {
                    raw += 1; // copy +/-
                }
                if !digit_at(json, raw) {
                    return Lexed::Err(raw);
                }
                raw = skip_digits(json, raw); // copy digits
            }

            if let Some(text) = text {
                text.extend_from_slice(json.get(first..raw).unwrap_or_default());
            }
            Lexed::Tok(Tok::Number, start, raw)
        }

        b'"' => {
            raw += 1; // skip "

            let mut writer = Utf8Filter::new(text);
            loop {
                let Some(&ch) = json.get(raw) else {
                    return Lexed::Err(raw); // no closing quote
                };
                if ch < 0x20 {
                    return Lexed::Err(raw);
                }
                if ch == b'\\' {
                    raw += 1; // skip backslash
                    let Some(&esc) = json.get(raw) else {
                        return Lexed::Err(raw);
                    };
                    match esc {
                        b'"' => writer.push_back(b'"'),
                        b'\\' => writer.push_back(b'\\'),
                        b'/' => writer.push_back(b'/'),
                        b'b' => writer.push_back(0x08),
                        b'f' => writer.push_back(0x0c),
                        b'n' => writer.push_back(b'\n'),
                        b'r' => writer.push_back(b'\r'),
                        b't' => writer.push_back(b'\t'),
                        b'u' => {
                            // Core: `raw + 1 + 4 >= end`, so a byte must follow the four digits
                            if raw + 5 >= len {
                                return Lexed::Err(raw);
                            }
                            let (codepoint, taken) =
                                hatoui(json.get(raw + 1..raw + 5).unwrap_or_default());
                            if taken != 4 {
                                return Lexed::Err(raw + 1 + taken);
                            }
                            writer.push_back_u(codepoint);
                            raw += 4;
                        }
                        _ => return Lexed::Err(raw),
                    }
                    raw += 1; // skip esc'd char
                } else if ch == b'"' {
                    raw += 1; // skip "
                    break; // stop scanning
                } else {
                    writer.push_back(ch);
                    raw += 1;
                }
                if !writer.is_valid() {
                    // Core scans on to the closing quote and fails there; nothing can change that answer
                    return Lexed::Err(raw.saturating_sub(1));
                }
            }

            if !writer.finalize() {
                return Lexed::Err(raw.saturating_sub(1));
            }
            Lexed::Tok(Tok::String, start, raw)
        }

        _ => Lexed::Err(start),
    }
}
