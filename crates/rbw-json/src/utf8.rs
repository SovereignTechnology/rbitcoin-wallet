//! The string filter: a port of `JSONUTF8StringFilter` (`core:src/univalue/include/univalue_utffilter.h:13`).
//!
//! It is not a UTF-8 validator, and the port keeps what it does instead:
//!
//! * an overlong form is accepted and re-encoded in its shortest form (`C0 80` becomes a NUL byte, `C0 A2`
//!   becomes a quote inside the string);
//! * a four-byte sequence for a code point from 0x110000 to 0x1FFFFF is accepted and kept as it is, so the
//!   result is not always UTF-8;
//! * a surrogate half counts as one whether it came as `\uD834` or as the three bytes `ED A0 B4`;
//! * a pair is combined with OR, not addition: `0x10000 | (high - 0xD800) << 10 | (low - 0xDC00)`. For a
//!   high half with bit 6 set (`D840` to `D87F`, `D8C0` to `D8FF` and so on: half of them) that is not the
//!   code point the pair stands for. The escapes for `D840` and `DC00` read as U+10000, not U+20000;
//! * an ASCII byte between the two halves of a pair is taken, and lands BEFORE the combined character.

/// `JSONUTF8StringFilter` (`core:src/univalue/include/univalue_utffilter.h:13`). `out` is where the
/// decoded bytes go; with `None` the same checks run and nothing is kept.
pub(crate) struct Utf8Filter<'a> {
    out: Option<&'a mut Vec<u8>>,
    is_valid: bool,
    /// Current UTF-8 decoding state.
    codepoint: u32,
    /// Top bit to be filled in for the next UTF-8 byte, or 0.
    state: u32,
    /// First half of an open UTF-16 surrogate pair, or 0.
    surpair: u32,
}

impl<'a> Utf8Filter<'a> {
    pub(crate) fn new(out: Option<&'a mut Vec<u8>>) -> Self {
        Utf8Filter {
            out,
            is_valid: true,
            codepoint: 0,
            state: 0,
            surpair: 0,
        }
    }

    fn emit(&mut self, byte: u8) {
        if let Some(out) = self.out.as_mut() {
            out.push(byte);
        }
    }

    /// `push_back` (`core:src/univalue/include/univalue_utffilter.h:21`): one byte of the string, which
    /// may be part of a UTF-8 sequence.
    pub(crate) fn push_back(&mut self, ch: u8) {
        let wide = u32::from(ch);
        if self.state == 0 {
            if ch < 0x80 {
                // 7-bit ASCII, fast direct pass-through (an open surrogate pair is NOT looked at)
                self.emit(ch);
            } else if ch < 0xc0 {
                // Mid-sequence character, invalid in this state
                self.is_valid = false;
            } else if ch < 0xe0 {
                // Start of 2-byte sequence
                self.codepoint = (wide & 0x1f) << 6;
                self.state = 6;
            } else if ch < 0xf0 {
                // Start of 3-byte sequence
                self.codepoint = (wide & 0x0f) << 12;
                self.state = 12;
            } else if ch < 0xf8 {
                // Start of 4-byte sequence
                self.codepoint = (wide & 0x07) << 18;
                self.state = 18;
            } else {
                // Reserved, invalid
                self.is_valid = false;
            }
        } else {
            if (ch & 0xc0) != 0x80 {
                // Not a continuation, invalid
                self.is_valid = false;
            }
            // `state` is 6, 12 or 18 here
            self.state = self.state.saturating_sub(6);
            self.codepoint |= (wide & 0x3f) << self.state;
            if self.state == 0 {
                self.push_back_u(self.codepoint);
            }
        }
    }

    /// `push_back_u` (`core:src/univalue/include/univalue_utffilter.h:49`): a whole code point, from a
    /// `\u` escape or from a finished UTF-8 sequence, possibly one half of a surrogate pair.
    pub(crate) fn push_back_u(&mut self, codepoint: u32) {
        if self.state != 0 {
            // Only accept full codepoints in open state
            self.is_valid = false;
        }
        if (0xD800..0xDC00).contains(&codepoint) {
            // First half of surrogate pair
            if self.surpair != 0 {
                // Two subsequent surrogate pair openers - fail
                self.is_valid = false;
            } else {
                self.surpair = codepoint;
            }
        } else if (0xDC00..0xE000).contains(&codepoint) {
            // Second half of surrogate pair
            if self.surpair != 0 {
                // Open surrogate pair, expect second half.
                // Core computes the code point with OR where UTF-16 says to add.
                self.append_codepoint(
                    0x10000 | ((self.surpair - 0xD800) << 10) | (codepoint - 0xDC00),
                );
                self.surpair = 0;
            } else {
                // Second half doesn't follow a first half - fail
                self.is_valid = false;
            }
        } else if self.surpair != 0 {
            // First half of surrogate pair not followed by second - fail
            self.is_valid = false;
        } else {
            self.append_codepoint(codepoint);
        }
    }

    /// Whether nothing has been refused yet. Core has no such query: its tokenizer runs to the end of the
    /// string and asks `finalize`. A refusal is never taken back, so stopping at the first one gives the
    /// same answer.
    pub(crate) fn is_valid(&self) -> bool {
        self.is_valid
    }

    /// `finalize` (`core:src/univalue/include/univalue_utffilter.h:74`): whether the string may end
    /// here, with no open sequence and no open surrogate pair.
    pub(crate) fn finalize(mut self) -> bool {
        if self.state != 0 || self.surpair != 0 {
            self.is_valid = false;
        }
        self.is_valid
    }

    /// `append_codepoint` (`core:src/univalue/include/univalue_utffilter.h:99`). The `as u8` casts keep
    /// the low eight bits, as Core's `(char)` casts do; every operand is below 0x100 already.
    fn append_codepoint(&mut self, codepoint: u32) {
        if codepoint <= 0x7f {
            self.emit(codepoint as u8);
        } else if codepoint <= 0x7FF {
            self.emit((0xC0 | (codepoint >> 6)) as u8);
            self.emit((0x80 | (codepoint & 0x3F)) as u8);
        } else if codepoint <= 0xFFFF {
            self.emit((0xE0 | (codepoint >> 12)) as u8);
            self.emit((0x80 | ((codepoint >> 6) & 0x3F)) as u8);
            self.emit((0x80 | (codepoint & 0x3F)) as u8);
        } else if codepoint <= 0x1FFFFF {
            self.emit((0xF0 | (codepoint >> 18)) as u8);
            self.emit((0x80 | ((codepoint >> 12) & 0x3F)) as u8);
            self.emit((0x80 | ((codepoint >> 6) & 0x3F)) as u8);
            self.emit((0x80 | (codepoint & 0x3F)) as u8);
        }
    }
}
