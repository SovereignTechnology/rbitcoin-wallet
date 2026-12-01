//! The parts of `std::filesystem::path` the directory rules need, and how Core puts a path and a system's error into a text.

use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// `fs::PathToString`: the path's bytes. A text of ours is UTF-8: bytes that are not are replaced.
pub fn path_text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// The system's text for an error, as `std::error_code::message` has it.
pub fn os_text(error: &io::Error) -> String {
    let text = error.to_string();
    match (error.raw_os_error(), text.rfind(" (os error ")) {
        (Some(_), Some(end)) => text.get(..end).unwrap_or(&text).to_owned(),
        _ => text,
    }
}

/// The path of these bytes.
pub fn path_of(bytes: &[u8]) -> PathBuf {
    PathBuf::from(OsStr::from_bytes(bytes))
}

/// The bytes of a path.
pub fn path_bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_bytes()
}

/// `base / path` of `std::filesystem`: an absolute `path` replaces `base`, and an empty one leaves it as it is
/// (`fsbridge::AbsPathJoin`, `core:src/util/fs.cpp:32-36`).
pub fn abs_path_join(base: &Path, path: &Path) -> PathBuf {
    if path.as_os_str().is_empty() {
        base.to_path_buf()
    } else {
        base.join(path)
    }
}

/// `fs::quoted` (`core:src/util/fs.h:104`): between double quotes, `&` before every `"` and `&`.
pub fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len().saturating_add(2));
    out.push('"');
    for c in text.chars() {
        if c == '"' || c == '&' {
            out.push('&');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// `std::filesystem::path::lexically_normal` for a POSIX path. The same function is in `rbw-args`, which the wallet
/// process does not link.
pub fn lexically_normal(path: &[u8]) -> Vec<u8> {
    if path.is_empty() {
        return Vec::new();
    }
    let root = path.first() == Some(&b'/');
    let mut names: Vec<&[u8]> = Vec::new();
    // Whether what is built so far ends in a separator that follows a name.
    let mut trailing = false;
    for name in path.split(|&b| b == b'/') {
        match name {
            b"" => {}
            b"." => trailing = true,
            b".." => match names.last() {
                Some(last) if *last != b".." => {
                    names.pop();
                    trailing = true;
                }
                None if root => trailing = true,
                _ => {
                    names.push(name);
                    trailing = false;
                }
            },
            _ => {
                names.push(name);
                trailing = false;
            }
        }
    }
    if path.last() == Some(&b'/') {
        trailing = true;
    }
    let mut out = Vec::with_capacity(path.len());
    if root {
        out.push(b'/');
    }
    match names.last() {
        None if root => {}
        None => out.push(b'.'),
        Some(last) => {
            out.extend_from_slice(&names.join(&b'/'));
            if trailing && *last != b".." {
                out.push(b'/');
            }
        }
    }
    out
}

/// What two `std::filesystem` paths are compared by: whether there is a root, and the elements. `a//b` is `a/b`, and
/// `a/` has an empty element at its end.
pub fn elements(path: &[u8]) -> (bool, Vec<&[u8]>) {
    let root = path.first() == Some(&b'/');
    let mut out: Vec<&[u8]> = path
        .split(|&b| b == b'/')
        .filter(|e| !e.is_empty())
        .collect();
    if path.last() == Some(&b'/') && !out.is_empty() {
        out.push(b"");
    }
    (root, out)
}

/// `path::extension() != ".bak"`, negated: the name ends in `.bak` and is more than that.
pub fn has_bak_extension(name: &OsStr) -> bool {
    let name = name.as_bytes();
    name.len() > 4 && name.ends_with(b".bak")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_forms() {
        for (path, normal) in [
            ("", ""),
            ("a", "a"),
            ("a/b", "a/b"),
            ("a//b", "a/b"),
            ("a/./b", "a/b"),
            ("a/../b", "b"),
            ("./a", "a"),
            ("../a", "../a"),
            ("..", ".."),
            ("../", ".."),
            (".", "."),
            ("./", "."),
            ("a/..", "."),
            ("a/", "a/"),
            ("a/.", "a/"),
            ("/", "/"),
            ("//", "/"),
            ("/..", "/"),
            ("/a/../../b", "/b"),
        ] {
            assert_eq!(
                String::from_utf8_lossy(&lexically_normal(path.as_bytes())),
                normal,
                "{path}"
            );
        }
    }

    #[test]
    fn comparison_is_by_elements() {
        assert_eq!(elements(b"a//b"), elements(b"a/b"));
        assert_ne!(elements(b"a/"), elements(b"a"));
        assert_ne!(elements(b"/a"), elements(b"a"));
        assert_eq!(elements(b"//"), elements(b"/"));
        assert_eq!(elements(b""), (false, vec![]));
    }

    #[test]
    fn quoting_and_joining() {
        assert_eq!(quoted(r#"a"b&c\"#), r#""a&"b&&c\""#);
        assert_eq!(
            abs_path_join(Path::new("/w"), Path::new("")),
            Path::new("/w")
        );
        assert_eq!(
            path_bytes(&abs_path_join(Path::new("/w"), Path::new(""))),
            b"/w"
        );
        assert_eq!(
            abs_path_join(Path::new("/w"), Path::new("/x")),
            Path::new("/x")
        );
        assert_eq!(
            abs_path_join(Path::new("/w"), Path::new("x")),
            Path::new("/w/x")
        );
    }

    #[test]
    fn extensions() {
        for (name, is) in [
            ("a.bak", true),
            (".bak", false),
            ("bak", false),
            ("a.bak.x", false),
            ("..bak", true),
        ] {
            assert_eq!(has_bak_extension(OsStr::new(name)), is, "{name}");
        }
    }
}
