//! The tokens of the languages of descriptors and miniscript: `core:src/script/parsing.cpp`, and `FindNextChar`.
//!
//! Each reader takes what it has read from the front of the text it is given. The texts are ASCII in all that reaches them
//! from a descriptor, as its checksum has no symbol for anything else; another text is read as Core reads its bytes.

/// `Const` (`core:src/script/parsing.cpp:13-20`): whether the text begins with `what`. It is then taken.
pub fn constant(text: &mut &str, what: &str) -> bool {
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
pub fn func(text: &mut &str, name: &str) -> bool {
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
pub fn expr<'a>(text: &mut &'a str) -> &'a str {
    let mut level = 0usize;
    let mut end = text.len();
    for (position, byte) in text.bytes().enumerate() {
        match byte {
            b'(' | b'{' => level = level.saturating_add(1),
            b')' | b'}' if level > 0 => level = level.saturating_sub(1),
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

/// `FindNextChar` (`core:src/script/miniscript.cpp:421-429`): where `wanted`, an ASCII character, is, if it is before the next `)`
/// or is that.
pub(crate) fn find_next_char(text: &str, wanted: u8) -> Option<usize> {
    let end = text
        .bytes()
        .position(|byte| byte == wanted || byte == b')')?;
    (text.as_bytes().get(end) == Some(&wanted)).then_some(end)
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
    fn next_char() {
        for (text, wanted, found) in [
            ("ab,c)", b',', Some(2)),
            ("ab)c,", b',', None),
            ("ab)", b')', Some(2)),
            (",", b',', Some(0)),
            ("", b',', None),
            ("abc", b')', None),
            ("\u{e9},", b',', Some(2)),
        ] {
            assert_eq!(find_next_char(text, wanted), found, "{text}");
        }
    }
}
