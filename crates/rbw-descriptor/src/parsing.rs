//! The tokens of the language: `core:src/script/parsing.cpp`, and the two forms of `Split`.
//!
//! Each reader takes what it has read from the front of the text it is given. The texts are ASCII: the parser is not
//! reached with anything else, as the checksum has no symbol for it.

/// `Const` (`core:src/script/parsing.cpp:13-20`): whether the text begins with `what`. It is then taken.
pub(crate) fn constant(text: &mut &str, what: &str) -> bool {
    match text.strip_prefix(what) {
        Some(rest) => {
            *text = rest;
            true
        }
        None => false,
    }
}

/// `Func` (`core:src/script/parsing.cpp:22-29`): whether the text is `name(...)` up to its end. It is then replaced by what
/// is between the two parentheses.
pub(crate) fn func(text: &mut &str, name: &str) -> bool {
    let inside = text
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix('('))
        .and_then(|rest| rest.strip_suffix(')'));
    match inside {
        Some(inside) => {
            *text = inside;
            true
        }
        None => false,
    }
}

/// `Expr` (`core:src/script/parsing.cpp:31-48`): takes everything up to the first `)`, `}` or `,` that is not inside of `(`
/// or `{`. The two kinds of brackets are not told apart.
pub(crate) fn expr<'a>(text: &mut &'a str) -> &'a str {
    let mut level = 0usize;
    let mut end = text.len();
    for (position, byte) in text.bytes().enumerate() {
        match byte {
            b'(' | b'{' => level = level.saturating_add(1),
            b')' | b'}' if level > 0 => level -= 1,
            b')' | b'}' | b',' if level == 0 => {
                end = position;
                break;
            }
            _ => {}
        }
    }
    let (taken, rest) = text.split_at_checked(end).unwrap_or((text, ""));
    *text = rest;
    taken
}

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

    /// `test_script_parsing` (`core:src/test/util_tests.cpp:1190-1290`), and the edges.
    #[test]
    fn readers() {
        let mut text = "MilkToastHoney";
        assert!(constant(&mut text, ""));
        assert!(constant(&mut text, "Milk"));
        assert_eq!(text, "ToastHoney");
        assert!(!constant(&mut text, "Bread"));
        assert!(constant(&mut text, "Toast"));
        assert!(!constant(&mut text, "Honeybadger"));
        assert!(constant(&mut text, "Honey"));
        assert_eq!(text, "");

        let mut text = "Foo(Bar(xy,z()))";
        for name in ["FooBar", "Foo("] {
            assert!(!func(&mut text, name));
        }
        assert!(func(&mut text, "Foo"));
        assert_eq!(text, "Bar(xy,z())");
        assert!(func(&mut text, "Bar"));
        assert_eq!(text, "xy,z()");
        assert!(!func(&mut text, "xy"));
        for short in ["", "foo", "foo(", "foo)", "foo(x", "foo(x)y"] {
            let mut text = short;
            assert!(!func(&mut text, "foo"));
            assert_eq!(text, short);
        }
        let mut text = "foo()";
        assert!(func(&mut text, "foo"));
        assert_eq!(text, "");

        for (whole, taken) in [
            ("(n*(n-1))/2", "(n*(n-1))/2"),
            ("foo,bar", "foo"),
            ("(aaaaa,bbbbb()),c", "(aaaaa,bbbbb())"),
            ("xyz)foo", "xyz"),
            ("((a),(b),(c)),xxx", "((a),(b),(c))"),
            ("", ""),
            (",x", ""),
            ("a,x", "a"),
            ("(ab)c", "(ab)c"),
            ("(x),y", "(x)"),
            ("a{b,c}d),e", "a{b,c}d"),
            ("{a,b},c", "{a,b}"),
            ("(a}b,c", "(a}b"),
            ("((a),b", "((a),b"),
            (")", ""),
            ("}a", ""),
        ] {
            let mut text = whole;
            assert_eq!(expr(&mut text), taken);
            assert_eq!(text, &whole[taken.len()..]);
        }
    }

    #[test]
    fn splits() {
        assert_eq!(split_with_separator("", ')'), [""]);
        assert_eq!(split_with_separator("a", ')'), ["a"]);
        assert_eq!(split_with_separator("a)", ')'), ["a)", ""]);
        assert_eq!(split_with_separator("a)/1", ')'), ["a)", "/1"]);
        assert_eq!(split_with_separator("))", ')'), [")", ")", ""]);
    }
}
