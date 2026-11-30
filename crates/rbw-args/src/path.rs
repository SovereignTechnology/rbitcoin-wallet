//! The pieces of `std::filesystem::path` that Core's argument code leans on, for POSIX paths. Nothing here
//! touches the file system.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// `fs::PathFromString` (`core:src/util/fs.h:183`): on POSIX a path is its bytes.
pub(crate) fn path_from_bytes(bytes: &[u8]) -> PathBuf {
    PathBuf::from(OsStr::from_bytes(bytes))
}

/// `fs::PathToString` (`core:src/util/fs.h:160`).
pub(crate) fn path_bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_bytes()
}

/// `path + suffix` (`fs::path::operator+=`): the path's bytes with `suffix` appended, no separator added.
pub(crate) fn path_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut bytes = path_bytes(path).to_vec();
    bytes.extend_from_slice(suffix.as_bytes());
    path_from_bytes(&bytes)
}

/// `fs::quoted` (`core:src/util/fs.h:104`), which is `std::quoted(s, '"', '&')`: the string between double
/// quotes, with `&` put before every `"` and `&` inside it.
pub(crate) fn quoted(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len().saturating_add(2));
    out.push(b'"');
    for &c in s {
        if c == b'"' || c == b'&' {
            out.push(b'&');
        }
        out.push(c);
    }
    out.push(b'"');
    out
}

/// `std::filesystem::path::lexically_normal` for a POSIX path, the algorithm of C++17 [fs.path.generic]/6:
/// runs of `/` collapse, `.` names go, `name/..` pairs cancel, `..` directly under the root goes, and
/// what is left empty becomes `.`. A trailing separator stays (`a/` and `a/.` both give `a/`) unless the
/// last name is `..`.
///
/// libstdc++ on Linux knows no root name, so a leading `//` is a plain root directory.
pub(crate) fn lexically_normal(path: &[u8]) -> Vec<u8> {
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

/// What `GetPathArg` makes of a path string (`core:src/common/args.cpp:287`): normalized, then without
/// its trailing separator (`result.has_filename() ? result : result.parent_path()`). The root stays `/`.
pub(crate) fn normalized_path_arg(path: &[u8]) -> PathBuf {
    let mut normal = lexically_normal(path);
    if normal.len() > 1 && normal.last() == Some(&b'/') {
        normal.pop();
    }
    path_from_bytes(&normal)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn normal(path: &str) -> String {
        String::from_utf8_lossy(&lexically_normal(path.as_bytes())).into_owned()
    }

    /// The examples of cppreference's `lexically_normal` page and of [fs.path.generic]/6, then the rest
    /// of the rule set one case each.
    #[test]
    fn lexically_normal_cases() {
        for (input, want) in [
            ("", ""),
            ("a/./b/..", "a/"),
            ("a/.///b/../", "a/"),
            ("foo/./bar/..", "foo/"),
            ("foo/.///bar/../", "foo/"),
            ("/", "/"),
            ("//", "/"),
            ("//a", "/a"),
            ("/.", "/"),
            ("/./", "/"),
            ("/.//", "/"),
            ("/..", "/"),
            ("/../..", "/"),
            ("/../a", "/a"),
            ("/a/..", "/"),
            ("/a/../", "/"),
            (".", "."),
            ("./", "."),
            ("./.", "."),
            ("./a", "a"),
            ("a", "a"),
            ("a/", "a/"),
            ("a/.", "a/"),
            ("a//b", "a/b"),
            ("a/..", "."),
            ("a/../", "."),
            ("a/../b", "b"),
            ("a/b/../..", "."),
            ("a/b/../../..", ".."),
            ("..", ".."),
            ("../", ".."),
            ("../..", "../.."),
            ("../a/..", ".."),
            ("../a/../..", "../.."),
            ("../../a/../..", "../../.."),
            ("...", "..."),
            ("a/.../..", "a/"),
            (".a/..b", ".a/..b"),
            ("/home/./user/.bitcoin", "/home/user/.bitcoin"),
            ("/root/../home/user/.bitcoin", "/home/user/.bitcoin"),
            ("/home/user/.bitcoin/.//", "/home/user/.bitcoin/"),
        ] {
            assert_eq!(normal(input), want, "input {input:?}");
        }
    }

    #[test]
    fn quoted_escapes_with_ampersand() {
        assert_eq!(quoted(b""), b"\"\"");
        assert_eq!(quoted(b"/a b"), b"\"/a b\"");
        assert_eq!(quoted(b"a\"b&c"), b"\"a&\"b&&c\"");
    }

    #[test]
    fn suffix_is_appended_to_the_bytes() {
        let path = path_from_bytes(b"/d/settings.json");
        assert_eq!(
            path_bytes(&path_with_suffix(&path, ".tmp")),
            b"/d/settings.json.tmp"
        );
        assert_eq!(
            path_bytes(&path_with_suffix(Path::new("a/"), ".bak")),
            b"a/.bak"
        );
    }

    #[test]
    fn normalized_path_arg_drops_one_trailing_separator() {
        for (input, want) in [
            ("/", "/"),
            ("/.", "/"),
            ("a/", "a"),
            ("a/.", "a"),
            ("a/b/..", "a"),
            ("../", ".."),
            (".", "."),
            ("/a/", "/a"),
        ] {
            assert_eq!(
                path_bytes(&normalized_path_arg(input.as_bytes())),
                want.as_bytes(),
                "input {input:?}"
            );
        }
    }
}
