//! ASCII-only string helpers: case, trimming, splitting, replacing and sanitizing.
//!
//! Core compares bytes. The `&str` functions here that take a pattern or separator compare characters, which
//! is the same thing for ASCII and is exact for every caller Core has. With a non-ASCII pattern Core would
//! match each byte of the character on its own and could cut a character in half; a `&str` cannot hold that
//! result, so there the functions match the whole character instead, and say so.

/// Core's default trim pattern `" \f\n\r\t\v"` (`core:src/util/string.h:163`).
const WHITESPACE: &[u8] = b" \x0c\n\r\t\x0b";

/// Whether `c` is one of Core's six whitespace characters: space, `\f`, `\n`, `\r`, `\t`, `\v`.
///
/// Port of `IsSpace` (`core:src/util/strencodings.h:166`). Not `u8::is_ascii_whitespace`, which leaves out
/// `\v`.
pub(crate) const fn is_space(c: u8) -> bool {
    matches!(c, b' ' | 0x0c | b'\n' | b'\r' | b'\t' | 0x0b)
}

/// Whether `c` is a decimal digit. Port of `IsDigit` (`core:src/util/strencodings.h:150`).
pub(crate) const fn is_digit(c: u8) -> bool {
    c.is_ascii_digit()
}

/// Lowercases `A` to `Z` and leaves every other byte, non-ASCII included, as it is.
///
/// Port of `ToLower` (`core:src/util/strencodings.cpp:362`, per character `core:src/util/strencodings.h:255`).
pub fn to_lower(s: &str) -> String {
    s.to_ascii_lowercase()
}

/// Uppercases `a` to `z` and leaves every other byte, non-ASCII included, as it is.
///
/// Port of `ToUpper` (`core:src/util/strencodings.cpp:370`, per character `core:src/util/strencodings.h:281`).
pub fn to_upper(s: &str) -> String {
    s.to_ascii_uppercase()
}

/// Uppercases the first byte if it is `a` to `z`; the rest is unchanged.
///
/// Port of `Capitalize` (`core:src/util/strencodings.cpp:378`).
pub fn capitalize(s: &str) -> String {
    let mut out = s.to_owned();
    if let Some(first) = out.get_mut(..1) {
        // `first` is None when the string is empty or starts with a multi-byte character, which Core leaves
        // alone too: its first byte is not a lowercase ASCII letter.
        first.make_ascii_uppercase();
    }
    out
}

/// Removes Core's whitespace (space, `\f`, `\n`, `\r`, `\t`, `\v`) from both ends.
///
/// Port of `util::TrimStringView` and `util::TrimString` with the default pattern
/// (`core:src/util/string.h:163`). Not `str::trim`, which also removes Unicode whitespace such as U+00A0.
/// A NUL is not whitespace.
pub fn trim_string(s: &str) -> &str {
    s.trim_matches(|c: char| u8::try_from(c).is_ok_and(is_space))
}

/// Removes every leading and trailing character that occurs in `pattern`.
///
/// Port of `util::TrimStringView` and `util::TrimString` (`core:src/util/string.h:163`). `pattern` is a set
/// of characters, not a prefix or suffix. Exact for an ASCII `pattern`; a non-ASCII character in `pattern`
/// matches as a whole character where Core matches its bytes one by one. [`trim_bytes_with`] has Core's byte
/// rule for any input.
pub fn trim_string_with<'a>(s: &'a str, pattern: &str) -> &'a str {
    s.trim_matches(|c: char| pattern.contains(c))
}

/// [`trim_string`] for a byte string. Not `<[u8]>::trim_ascii`, which leaves `\v` in place.
pub fn trim_bytes(s: &[u8]) -> &[u8] {
    trim_bytes_with(s, WHITESPACE)
}

/// Removes every leading and trailing byte that occurs in `pattern`.
///
/// Port of `util::TrimStringView` (`core:src/util/string.h:163`), exact for every input.
pub fn trim_bytes_with<'a>(s: &'a [u8], pattern: &[u8]) -> &'a [u8] {
    // Core: front = find_first_not_of(pattern), end = find_last_not_of(pattern), substr(front, end - front + 1).
    let front = s
        .iter()
        .position(|c| !pattern.contains(c))
        .unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|c| !pattern.contains(c))
        .map_or(front, |last| last + 1);
    s.get(front..end).unwrap_or_default()
}

/// Splits on every `sep`, keeping empty fields.
///
/// Port of `util::Split` and `util::SplitString` with one separator (`core:src/util/string.h:148` and `:153`).
/// The result is never empty: a string without `sep` (the empty string too) gives one field, `"-"` gives two
/// empty ones. Core's `sep` is one byte; a non-ASCII `sep` here splits on that character.
pub fn split(s: &str, sep: char) -> Vec<&str> {
    s.split(sep).collect()
}

/// Splits on every character that occurs in `seps`, keeping empty fields.
///
/// Port of `util::Split` and `util::SplitString` with a separator set (`core:src/util/string.h:120` and
/// `:158`). Each separator character ends a field, so adjacent separators give empty fields, and an empty
/// `seps` gives the whole string as one field. Exact for ASCII `seps`; a non-ASCII character in `seps`
/// matches as a whole character where Core matches its bytes one by one. For byte strings,
/// `s.split(|b| seps.contains(b))` is the same function.
pub fn split_any<'a>(s: &'a str, seps: &str) -> Vec<&'a str> {
    s.split(|c: char| seps.contains(c)).collect()
}

/// Replaces every non-overlapping occurrence of `from` with `to`, left to right, both taken literally. The
/// replacement text is not searched again. An empty `from` changes nothing.
///
/// Port of `util::ReplaceAll` (`core:src/util/string.cpp:14`), which edits in place; this returns the result.
pub fn replace_all(s: &str, from: &str, to: &str) -> String {
    if from.is_empty() {
        // `str::replace` would insert `to` between all characters.
        return s.to_owned();
    }
    s.replace(from, to)
}

/// The character sets of [`sanitize_string`].
///
/// Port of `enum SafeChars` (`core:src/util/strencodings.h:31`) and the `SAFE_CHARS` table
/// (`core:src/util/strencodings.cpp:21`). Every set holds the 62 ASCII letters and digits plus the characters
/// listed at its variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SafeChars {
    /// `SAFE_CHARS_DEFAULT`, the full set: letters, digits and `` .,;-_/:?@()`` (the first is a space).
    Default,
    /// `SAFE_CHARS_UA_COMMENT`, the BIP 14 subset: letters, digits and `` .,;-_?@`` (the first is a space).
    UaComment,
    /// `SAFE_CHARS_FILENAME`, characters allowed in file names: letters, digits and `.-_`.
    Filename,
    /// `SAFE_CHARS_URI`, characters allowed in URIs (RFC 3986): letters, digits and
    /// ``!*'();:@&=+$,/?#[]-_.~%``.
    Uri,
}

impl SafeChars {
    /// What the set holds besides `CHARS_ALPHA_NUM`.
    const fn extra(self) -> &'static [u8] {
        match self {
            Self::Default => b" .,;-_/:?@()",
            Self::UaComment => b" .,;-_?@",
            Self::Filename => b".-_",
            Self::Uri => b"!*'();:@&=+$,/?#[]-_.~%",
        }
    }

    /// Whether the set holds `c`.
    fn allows(self, c: u8) -> bool {
        c.is_ascii_alphanumeric() || self.extra().contains(&c)
    }
}

/// Removes every character that is not in the `rule` set. The result is ASCII.
///
/// Port of `SanitizeString` (`core:src/util/strencodings.cpp:29`). Core's default argument is
/// [`SafeChars::Default`]. Unsafe characters are dropped, not replaced; every non-ASCII character and every
/// control character, NUL included, is unsafe under all four rules.
pub fn sanitize_string(s: &str, rule: SafeChars) -> String {
    sanitize_bytes(s.as_bytes(), rule)
}

/// [`sanitize_string`] for a byte string, for example a request URI off the wire that need not be UTF-8.
pub fn sanitize_bytes(s: &[u8], rule: SafeChars) -> String {
    s.iter()
        .filter(|&&c| rule.allows(c))
        .map(|&c| char::from(c))
        .collect()
}

/// Wraps text at spaces to lines of at most `width` characters, continuation lines indented by `indent`.
///
/// Port of `FormatParagraph` (`core:src/util/strencodings.cpp:201`), which Core's help text goes through
/// (`HelpMessageOpt`, `core:src/common/args.cpp:827`). Its rules, kept as they are:
///
/// - a line breaks at the last space at or before column `width`, the indent counted in; that space is
///   dropped and no other;
/// - a word longer than the room left is not split: it gets a line to itself;
/// - a newline in the input ends a line and the next line is not indented;
/// - the first line is never indented: the caller writes that indent itself.
///
/// Columns are bytes, as in Core. Core asserts `width >= indent`; here a smaller `width` behaves like room
/// for nothing, so every word gets its own line.
pub fn format_paragraph(input: &str, width: usize, indent: usize) -> String {
    let text = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(text.len());
    let mut ptr = 0usize;
    let mut indented = 0usize;
    while ptr < text.len() {
        let rest = text.get(ptr..).unwrap_or_default();
        let lineend = rest
            .iter()
            .position(|&c| c == b'\n')
            .map_or(text.len(), |i| ptr.saturating_add(i));
        let linelen = lineend.saturating_sub(ptr);
        let rem_width = width.saturating_sub(indented);
        if linelen <= rem_width {
            // `in.substr(ptr, linelen + 1)`: the line with its newline, if it has one.
            let end = lineend.saturating_add(1).min(text.len());
            out.extend_from_slice(text.get(ptr..end).unwrap_or_default());
            ptr = lineend.saturating_add(1);
            indented = 0;
        } else {
            // `in.find_last_of(" \n", ptr + rem_width)`: the last break at or before that column.
            let limit = ptr
                .saturating_add(rem_width)
                .min(text.len().saturating_sub(1));
            let mut finalspace = text
                .get(..=limit)
                .unwrap_or_default()
                .iter()
                .rposition(|&c| c == b' ' || c == b'\n')
                .filter(|&at| at >= ptr);
            if finalspace.is_none() {
                // No place to break; just include the entire word and move on
                finalspace = rest
                    .iter()
                    .position(|&c| c == b'\n' || c == b' ')
                    .map(|i| ptr.saturating_add(i));
            }
            let Some(finalspace) = finalspace else {
                // End of the string, just add it and break
                out.extend_from_slice(rest);
                break;
            };
            out.extend_from_slice(text.get(ptr..finalspace).unwrap_or_default());
            out.push(b'\n');
            if text.get(finalspace) == Some(&b'\n') {
                indented = 0;
            } else if indent > 0 {
                out.resize(out.len().saturating_add(indent), b' ');
                indented = indent;
            }
            ptr = finalspace.saturating_add(1);
        }
    }
    // Every cut is at an ASCII space or newline, so the pieces are whole characters.
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::{WHITESPACE, is_digit, is_space};

    #[test]
    fn is_space_is_the_default_trim_pattern() {
        for c in 0..=u8::MAX {
            assert_eq!(is_space(c), WHITESPACE.contains(&c), "byte {c:#04x}");
            assert_eq!(
                is_space(c),
                matches!(c, 0x20 | 0x09..=0x0d),
                "byte {c:#04x}"
            );
        }
    }

    /// Every byte, which includes the twelve of Core's `test_IsDigit` (`core:src/test/util_tests.cpp:619`).
    #[test]
    fn test_is_digit() {
        for c in 0..=u8::MAX {
            assert_eq!(is_digit(c), b"0123456789".contains(&c), "byte {c:#04x}");
        }
    }
}
