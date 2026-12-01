//! Pieces of texts. The readers of `core:src/script/parsing.cpp` are in `rbw_miniscript::parsing`.
//!
//! The texts are ASCII: the parser is not reached with anything else, as the checksum has no symbol for it.

/// `Split` with `include_sep` (`core:src/util/string.h:120-138`): the pieces, each with the separator at its end, and what is
/// after the last separator, which may be nothing.
pub(crate) fn split_with_separator(text: &str, separator: char) -> Vec<&str> {
    let mut pieces: Vec<&str> = text.split_inclusive(separator).collect();
    if text.is_empty() || text.ends_with(separator) {
        pieces.push("");
    }
    pieces
}

/// `IsSpace` (`core:src/util/strencodings.h:166-168`).
pub(crate) fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | 0x0c | b'\n' | b'\r' | b'\t' | 0x0b)
}

/// The first character, for the texts that say which one was found instead.
pub(crate) fn first_char(text: &str) -> char {
    text.chars().next().unwrap_or('\0')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits() {
        assert_eq!(split_with_separator("", ')'), [""]);
        assert_eq!(split_with_separator("a", ')'), ["a"]);
        assert_eq!(split_with_separator("a)", ')'), ["a)", ""]);
        assert_eq!(split_with_separator("a)/1", ')'), ["a)", "/1"]);
        assert_eq!(split_with_separator("))", ')'), [")", ")", ""]);
    }
}
