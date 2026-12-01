//! The cookie file: Core's `GenerateAuthCookie`, `GetAuthCookieFile` and `DeleteAuthCookie`
//! (`core:src/rpc/request.cpp:86-179`), which the launcher does in place of the edge
//! (`docs/m0-plan.md` decision D9; `spec/07-launcher.md` LA-212; `spec/01-transport.md` TR-023).
//!
//! The file holds `__cookie__:<64 hex digits>` and no newline. It is the one file the cookie's
//! password is ever written to; nothing here logs or returns it.
//!
//! Two things are done more carefully than Core does them, with the same result where nothing goes
//! wrong. Core opens `<path>.tmp` whatever is there, so a file that someone left under that name gives
//! the cookie its mode; here such a file is removed and the new one is made with `O_EXCL`. And Core
//! renames the file into place with the mode the umask gave it and applies `-rpccookieperms` afterwards
//! (`core:src/rpc/request.cpp:135-143`); here the temporary file is given its final mode while it is
//! still empty, so the cookie appears under its name with the mode it is meant to have.

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rbw_ipc::Secret;

use crate::files::sys_error_string;

/// Core's `COOKIEAUTH_USER` and the separator (`core:src/rpc/request.cpp:86`, `:125`).
const COOKIE_PREFIX: &[u8] = b"__cookie__:";

/// The mode the umask of 077 gives a new file (`core:src/common/system.cpp:86`,
/// `core:src/rpc/request.cpp:113-115`): what the cookie has without `-rpccookieperms`.
const DEFAULT_MODE: u32 = 0o600;

/// The mode `-rpccookieperms` asks for: `owner` 0600, `group` 0640, `all` 0644; `None` for any other
/// value. Port of `InterpretPermString` (`core:src/util/fs_helpers.cpp:310-324`).
pub fn interpret_perm_string(perms: &[u8]) -> Option<u32> {
    match perms {
        b"owner" => Some(0o600),
        b"group" => Some(0o640),
        b"all" => Some(0o644),
        _ => None,
    }
}

/// A mode as `rwxrwxrwx`, a dash where a bit is off. Port of `PermsToSymbolicString`
/// (`core:src/util/fs_helpers.cpp:287-308`).
pub fn perms_to_symbolic_string(mode: u32) -> String {
    "rwxrwxrwx"
        .chars()
        .zip((0..9u32).rev())
        .map(|(letter, bit)| {
            if mode.checked_shr(bit).unwrap_or(0) & 1 == 1 {
                letter
            } else {
                '-'
            }
        })
        .collect()
}

/// A cookie that is to be written once the edge has its listeners (LA-212): where, with which mode, and
/// the password. `Debug` shows no password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CookieFile {
    /// `-rpccookiefile`, by default `.cookie`, a relative path in the chain's data directory
    /// (`GetAuthCookieFile`, `core:src/rpc/request.cpp:91-101`).
    pub path: PathBuf,
    /// The same with `.tmp` added to the name before it was made absolute.
    pub tmp: PathBuf,
    /// The mode of `-rpccookieperms`; `None` without the option.
    pub mode: Option<u32>,
    /// The password: 64 hex digits (`core:src/rpc/request.cpp:109-112`).
    pub password: Secret,
}

/// The cookie file this process wrote: Core's `g_generated_cookie` (`core:src/rpc/request.cpp:103`),
/// with the file's identity, so that only this very file is ever deleted.
///
/// The identity is the open file itself. A device and an inode number alone are not one: a file system
/// may give the number of an unlinked file to the next file it makes, so a cookie that another process
/// put in this one's place could look like it. While the descriptor is open the number is taken. It is
/// closed on exec, as every file std opens is, so no child of the launcher has it.
#[derive(Debug)]
pub struct WrittenCookie {
    path: PathBuf,
    file: File,
}

fn text(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_bytes()
}

impl CookieFile {
    /// Writes the cookie: a new temporary file of the final mode, the content, the rename over the
    /// file's name. Gives the file as written and Core's two lines for the log, `Generated RPC
    /// authentication cookie %s` and `Permissions used for cookie: %s`
    /// (`core:src/rpc/request.cpp:146-147`). An error is the text of the warning Core logs before its
    /// start fails (`:119`, `:131`, `:139`), or ours for a write that failed, which Core does not look
    /// at; nothing is left under the temporary name then.
    pub fn write(&self) -> Result<(WrittenCookie, [Vec<u8>; 2]), Vec<u8>> {
        let (path, tmp) = (bytes(&self.path), bytes(&self.tmp));
        let cannot_open = || {
            text(&[
                b"Unable to open cookie authentication file ",
                tmp,
                b" for writing",
            ])
        };
        match fs::remove_file(&self.tmp) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(cannot_open()),
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(DEFAULT_MODE)
            .open(&self.tmp)
            .map_err(|_| cannot_open())?;
        let mode = self.mode.unwrap_or(DEFAULT_MODE);
        let written = (|| {
            // The umask kept the new file to its owner. It is given its final mode now, while it is
            // empty: a mode asked for with `-rpccookieperms` is asked for whatever the umask is.
            if self.mode.is_some() && file.set_permissions(Permissions::from_mode(mode)).is_err() {
                return Err(text(&[
                    b"Unable to set permissions on cookie authentication file ",
                    path,
                ]));
            }
            let content = [COOKIE_PREFIX, self.password.expose()].concat();
            let written = file.write_all(&content).and_then(|()| file.flush());
            // The mode for Core's line, taken from the descriptor and not by the file's name.
            let meta = written.and_then(|()| file.metadata()).map_err(|error| {
                let reason = sys_error_string(&error);
                text(&[
                    b"Unable to write cookie authentication file ",
                    tmp,
                    b": ",
                    reason.as_bytes(),
                ])
            })?;
            fs::rename(&self.tmp, &self.path).map_err(|_| {
                text(&[
                    b"Unable to rename cookie authentication file ",
                    tmp,
                    b" to ",
                    path,
                ])
            })?;
            Ok(meta.permissions().mode() & 0o777)
        })();
        let used = match written {
            Ok(used) => used,
            Err(warning) => {
                let _ = fs::remove_file(&self.tmp);
                return Err(warning);
            }
        };
        let lines = [
            text(&[b"Generated RPC authentication cookie ", path]),
            text(&[
                b"Permissions used for cookie: ",
                perms_to_symbolic_string(used).as_bytes(),
            ]),
        ];
        let written = WrittenCookie {
            path: self.path.clone(),
            file,
        };
        Ok((written, lines))
    }
}

impl WrittenCookie {
    /// The file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Deletes the cookie file if it is still the one this process wrote: Core's `DeleteAuthCookie`
    /// (`core:src/rpc/request.cpp:169-179`), which removes the file only when this process generated
    /// it. A file that is gone, or that is another file by now, is left alone. An error is the text
    /// of Core's warning, `Unable to remove random auth cookie file %s: %s`.
    pub fn delete(self) -> Result<(), Vec<u8>> {
        let identity = |meta: &fs::Metadata| (meta.dev(), meta.ino());
        let same = match (self.file.metadata(), fs::symlink_metadata(&self.path)) {
            (Ok(ours), Ok(there)) => identity(&ours) == identity(&there),
            _ => false,
        };
        if !same {
            return Ok(());
        }
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => {
                // `e.code().message()` is the text without the number.
                let reason = sys_error_string(&error);
                let message = reason.rfind(" (").map_or(reason.as_str(), |end| {
                    reason.get(..end).unwrap_or(reason.as_str())
                });
                Err(text(&[
                    b"Unable to remove random auth cookie file ",
                    bytes(&self.path),
                    b": ",
                    message.as_bytes(),
                ]))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// A directory of the test's own under the system's temporary directory, removed at the end.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("rbw-cookie-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Dir(dir)
        }

        fn cookie(&self, mode: Option<u32>) -> CookieFile {
            CookieFile {
                path: self.0.join(".cookie"),
                tmp: self.0.join(".cookie.tmp"),
                mode,
                password: Secret::new("ab".repeat(32)),
            }
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mode_of(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn string(bytes: Vec<u8>) -> String {
        String::from_utf8(bytes).unwrap()
    }

    /// `core:src/util/fs_helpers.cpp:287-324`.
    #[test]
    fn the_permission_words_and_the_symbolic_string_are_cores() {
        assert_eq!(interpret_perm_string(b"owner"), Some(0o600));
        assert_eq!(interpret_perm_string(b"group"), Some(0o640));
        assert_eq!(interpret_perm_string(b"all"), Some(0o644));
        for bad in [&b""[..], b"0", b"Owner", b"owner ", b"other", b"0600"] {
            assert_eq!(interpret_perm_string(bad), None);
        }
        assert_eq!(perms_to_symbolic_string(0o600), "rw-------");
        assert_eq!(perms_to_symbolic_string(0o640), "rw-r-----");
        assert_eq!(perms_to_symbolic_string(0o644), "rw-r--r--");
        assert_eq!(perms_to_symbolic_string(0o777), "rwxrwxrwx");
        assert_eq!(perms_to_symbolic_string(0), "---------");
    }

    /// `core:test/functional/rpc_users.py:86-119`: 0600 by default and for `owner`, 0640 for `group`,
    /// 0644 for `all`; the content is what `core:test/functional/test_framework/util.py:617-621` splits
    /// at the colon.
    #[test]
    fn the_cookie_is_written_with_its_mode_and_deleted_again() {
        let dir = Dir::new("write");
        for (mode, expected, symbolic) in [
            (None, 0o600, "rw-------"),
            (Some(0o600), 0o600, "rw-------"),
            (Some(0o640), 0o640, "rw-r-----"),
            (Some(0o644), 0o644, "rw-r--r--"),
        ] {
            let cookie = dir.cookie(mode);
            // A file someone left under the temporary name, readable by all, and an old cookie.
            fs::write(&cookie.tmp, "stale").unwrap();
            fs::set_permissions(&cookie.tmp, Permissions::from_mode(0o666)).unwrap();
            fs::write(&cookie.path, "__cookie__:old").unwrap();
            let (written, lines) = cookie.write().unwrap();
            assert_eq!(
                string(fs::read(&cookie.path).unwrap()),
                format!("__cookie__:{}", "ab".repeat(32))
            );
            // The test's own umask may be wider than the launcher's 077; an explicit mode is exact.
            if mode.is_some() {
                assert_eq!(mode_of(&cookie.path), expected);
                assert_eq!(
                    string(lines[1].clone()),
                    format!("Permissions used for cookie: {symbolic}")
                );
            } else {
                assert_eq!(mode_of(&cookie.path) & 0o177, 0, "never more than asked");
            }
            assert!(!cookie.tmp.exists());
            assert_eq!(
                string(lines[0].clone()),
                format!(
                    "Generated RPC authentication cookie {}",
                    cookie.path.display()
                )
            );
            assert_eq!(written.path(), cookie.path);
            written.delete().unwrap();
            assert!(!cookie.path.exists());
        }
    }

    /// `core:src/rpc/request.cpp:103`, `:169-179`: only the file this process generated is deleted.
    #[test]
    fn a_cookie_that_is_another_file_by_now_is_left_alone() {
        let dir = Dir::new("other");
        let cookie = dir.cookie(None);
        // Another process wrote its own cookie at the same place: after removing this one, where a
        // file system may give the new file the old one's inode number, or with a rename over it. A gate
        // run failed here while only the number was remembered.
        for round in 0..200 {
            let (written, _) = cookie.write().unwrap();
            let ours = written.file.metadata().unwrap();
            if round % 2 == 0 {
                fs::remove_file(&cookie.path).unwrap();
                fs::write(&cookie.path, "__cookie__:theirs").unwrap();
            } else {
                let theirs = dir.0.join("theirs");
                fs::write(&theirs, "__cookie__:theirs").unwrap();
                fs::rename(&theirs, &cookie.path).unwrap();
            }
            let there = fs::metadata(&cookie.path).unwrap();
            assert_ne!(
                (ours.dev(), ours.ino()),
                (there.dev(), there.ino()),
                "round {round}: the number of an open file was given out again"
            );
            written.delete().unwrap();
            let left = fs::read(&cookie.path);
            assert_eq!(
                string(left.unwrap_or_else(|e| panic!("round {round}: {e}"))),
                "__cookie__:theirs"
            );
        }
        // And one that is gone is no error.
        let (written, _) = cookie.write().unwrap();
        fs::remove_file(&cookie.path).unwrap();
        written.delete().unwrap();
    }

    /// `core:test/functional/rpc_users.py:189-194`: a directory in the temporary file's place fails
    /// the start, and no cookie is left. The other two failures have Core's texts too.
    #[test]
    fn a_cookie_that_cannot_be_written_gives_cores_warning() {
        let dir = Dir::new("fail");
        let cookie = dir.cookie(None);
        fs::create_dir(&cookie.tmp).unwrap();
        assert_eq!(
            string(cookie.write().unwrap_err()),
            format!(
                "Unable to open cookie authentication file {} for writing",
                cookie.tmp.display()
            )
        );
        assert!(!cookie.path.exists());
        fs::remove_dir(&cookie.tmp).unwrap();

        // The cookie's own name is taken by a directory that is not empty: the rename fails.
        fs::create_dir(&cookie.path).unwrap();
        fs::write(cookie.path.join("file"), "").unwrap();
        assert_eq!(
            string(cookie.write().unwrap_err()),
            format!(
                "Unable to rename cookie authentication file {} to {}",
                cookie.tmp.display(),
                cookie.path.display()
            )
        );
        assert!(!cookie.tmp.exists(), "nothing is left behind");

        // A directory that does not exist.
        let missing = CookieFile {
            path: dir.0.join("none/.cookie"),
            tmp: dir.0.join("none/.cookie.tmp"),
            ..dir.cookie(None)
        };
        assert!(string(missing.write().unwrap_err()).starts_with("Unable to open cookie "));
    }

    #[test]
    fn the_password_is_not_in_the_debug_output() {
        let dir = Dir::new("debug");
        let shown = format!("{:?}", dir.cookie(Some(0o640)));
        assert!(!shown.contains("abab"), "{shown}");
    }
}
