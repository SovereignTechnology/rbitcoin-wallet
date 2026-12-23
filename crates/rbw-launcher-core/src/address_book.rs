//! The node's address book while `-connect` is given (`spec/07-launcher.md` LA-052).
//!
//! With `-connect` Bitcoin Core connects to the peers that it names and leaves its own address book out of use
//! (`core:src/init.cpp:2328-2332`). The node also connects to the addresses in its book for as long as it catches up
//! with the chain (`rbitcoin:crates/rbitcoin-ibd/src/ibd/dial.rs:297-312`), and has no switch against that
//! (`spec/11-open-questions.md` U41). It reads the book from one file of its data directory when it starts
//! (`rbitcoin:crates/rbitcoin-node/src/run.rs:993-1012`), so the launcher keeps that file out of its way while
//! `-connect` is given, and puts it back at the first start without.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use rustix::fs::{FlockOperation, OFlags, flock};

use crate::files::sys_error_string;

/// The node's address book, in its data directory.
const BOOK_NAME: &str = "peers";

/// Where the book is while `-connect` is given, in the same directory. The node looks at no other name than
/// [`BOOK_NAME`] there.
const KEPT_NAME: &str = "peers.before-connect";

/// The node's lock on its data directory (`rbitcoin:crates/rbitcoin-node/src/lock.rs:41-55`).
const LOCK_NAME: &str = ".lock";

fn text(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_bytes()
}

/// The text of the init error for a step that failed.
fn failed(what: &str, path: &Path, error: &io::Error) -> Vec<u8> {
    let reason = sys_error_string(error);
    text(&[
        what.as_bytes(),
        b" the address book of rbitcoin-node '",
        bytes(path),
        b"': ",
        reason.as_bytes(),
    ])
}

/// Whether there is something with the name `path`, a link to nowhere included.
fn exists(path: &Path) -> Result<bool, Vec<u8>> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(failed("Unable to look for", path, &error)),
    }
}

/// The node's own lock on its data directory, taken the way the node takes it
/// (`rbitcoin:crates/rbitcoin-node/src/lock.rs:75-138`): a node that somebody else has running there reads and writes
/// the book, and its file must not be moved then. The lock ends with the value. The error is the node's own text
/// (`:27-32`), which it would give a moment later.
fn lock(datadir: &Path) -> Result<File, Vec<u8>> {
    let path = datadir.join(LOCK_NAME);
    let no_follow = i32::try_from(OFlags::NOFOLLOW.bits()).unwrap_or_default();
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(no_follow)
        .open(&path)
        .map_err(|error| {
            let reason = sys_error_string(&error);
            text(&[
                b"Unable to open the lock file of rbitcoin-node '",
                bytes(&path),
                b"': ",
                reason.as_bytes(),
            ])
        })?;
    flock(&file, FlockOperation::NonBlockingLockExclusive).map_err(|_| {
        text(&[
            b"Cannot obtain a lock on directory ",
            bytes(datadir),
            b". rbitcoin is probably already running.",
        ])
    })?;
    Ok(file)
}

/// Puts the node's address book where this start wants it: out of the node's way with `-connect` (`pinned`), in its
/// place without. Gives the line for `debug.log` when something was changed, or the text of the init error.
///
/// The book from before the first start with `-connect` is the one that is kept. What the node gathers while `-connect`
/// is given, the peers of `-connect` and what they tell it, is dropped at the next start: the node would connect to
/// those addresses then. Each change is one rename or one removal, so a start that is cut short leaves nothing half
/// done.
pub(crate) fn arrange(datadir: &Path, pinned: bool) -> Result<Option<Vec<u8>>, Vec<u8>> {
    let (book, kept) = (datadir.join(BOOK_NAME), datadir.join(KEPT_NAME));
    let (has_book, has_kept) = (exists(&book)?, exists(&kept)?);
    if if pinned { !has_book } else { !has_kept } {
        return Ok(None);
    }
    let _lock = lock(datadir)?;
    let line = if !pinned {
        fs::rename(&kept, &book).map_err(|error| failed("Unable to put back", &kept, &error))?;
        b"The address book that rbitcoin-node had before -connect was given is in use again"
            .to_vec()
    } else if has_kept {
        fs::remove_file(&book).map_err(|error| failed("Unable to remove", &book, &error))?;
        text(&[
            b"The addresses that rbitcoin-node gathered in its last run with -connect are dropped, so that it connects to the peers of -connect alone. Its address book from before stays in ",
            bytes(&kept),
        ])
    } else {
        fs::rename(&book, &kept).map_err(|error| failed("Unable to set aside", &book, &error))?;
        text(&[
            b"The address book of rbitcoin-node is set aside, so that it connects to the peers of -connect alone. It stays in ",
            bytes(&kept),
            b" until a start without -connect",
        ])
    };
    Ok(Some(line))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    use super::*;

    /// A data directory of the node's with these files; removed at the end.
    struct Datadir(PathBuf);

    impl Datadir {
        fn new(name: &str, files: &[(&str, &str)]) -> Self {
            let dir = std::env::temp_dir().join(format!("rbw-book-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).unwrap();
            for (file, content) in files {
                fs::write(dir.join(file), content).unwrap();
            }
            Self(dir)
        }

        /// What is in the book, and in the one that is kept.
        fn books(&self) -> [Option<String>; 2] {
            [BOOK_NAME, KEPT_NAME].map(|name| fs::read_to_string(self.0.join(name)).ok())
        }

        /// One start: whether something was changed.
        fn start(&self, pinned: bool) -> bool {
            arrange(&self.0, pinned).unwrap().is_some()
        }

        /// The node's run: it writes the book anew.
        fn run(&self, book: &str) {
            fs::write(self.0.join(BOOK_NAME), book).unwrap();
        }
    }

    impl Drop for Datadir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn some(text: &str) -> Option<String> {
        Some(text.to_owned())
    }

    #[test]
    fn the_book_is_kept_while_connect_is_given_and_then_put_back() {
        let node = Datadir::new("kept", &[]);
        // The first start of all has none, with -connect or without, and takes no lock.
        assert!(!node.start(false) && !node.start(true));
        assert!(!node.0.join(LOCK_NAME).exists());
        node.run("everybody");
        assert!(!node.start(false));
        assert_eq!(node.books(), [some("everybody"), None]);

        assert!(node.start(true));
        assert_eq!(node.books(), [None, some("everybody")]);
        // The node wrote no book: nothing to do.
        assert!(!node.start(true));
        // What it gathered with -connect is not dialled at the next start.
        node.run("the peer of -connect, and who it told of");
        assert!(node.start(true));
        assert_eq!(node.books(), [None, some("everybody")]);

        node.run("the peer of -connect, and who it told of");
        assert!(node.start(false));
        assert_eq!(node.books(), [some("everybody"), None]);
        assert!(!node.start(false));
    }

    #[test]
    fn a_first_run_with_connect_leaves_its_own_book() {
        let node = Datadir::new("first", &[]);
        assert!(!node.start(true));
        node.run("the peer of -connect");
        assert!(node.start(true));
        assert_eq!(node.books(), [None, some("the peer of -connect")]);
        assert!(node.start(false));
        assert_eq!(node.books(), [some("the peer of -connect"), None]);
    }

    #[test]
    fn the_lines_say_where_the_book_is() {
        let node = Datadir::new("lines", &[(BOOK_NAME, "everybody")]);
        let line = |pinned| String::from_utf8(arrange(&node.0, pinned).unwrap().unwrap()).unwrap();
        let kept = node.0.join(KEPT_NAME);
        let kept = kept.to_str().unwrap();
        let aside = line(true);
        assert!(
            aside.contains("set aside") && aside.contains(kept),
            "{aside}"
        );
        node.run("another");
        let dropped = line(true);
        assert!(
            dropped.contains("dropped") && dropped.ends_with(kept),
            "{dropped}"
        );
        assert!(line(false).contains("in use again"));
    }

    #[test]
    fn a_node_that_runs_there_keeps_its_book() {
        let node = Datadir::new("running", &[(BOOK_NAME, "everybody")]);
        let held = lock(&node.0).unwrap();
        let mode = fs::metadata(node.0.join(LOCK_NAME)).unwrap().permissions();
        assert_eq!(mode.mode() & 0o777, 0o600);
        // rbitcoin:crates/rbitcoin-node/src/lock.rs:27-32
        let expected = format!(
            "Cannot obtain a lock on directory {}. rbitcoin is probably already running.",
            node.0.display()
        );
        assert_eq!(arrange(&node.0, true).unwrap_err(), expected.as_bytes());
        assert_eq!(node.books(), [some("everybody"), None]);
        // Nothing is to be changed: the lock is the node's own affair.
        assert_eq!(arrange(&node.0, false), Ok(None));
        drop(held);
        assert!(node.start(true));
    }

    #[test]
    fn the_lock_file_is_never_followed_elsewhere() {
        let node = Datadir::new("link", &[(BOOK_NAME, "everybody")]);
        let elsewhere = node.0.join("elsewhere");
        symlink(&elsewhere, node.0.join(LOCK_NAME)).unwrap();
        let error = String::from_utf8(arrange(&node.0, true).unwrap_err()).unwrap();
        assert!(
            error.starts_with("Unable to open the lock file of rbitcoin-node '"),
            "{error}"
        );
        assert!(!elsewhere.exists());
        assert_eq!(node.books(), [some("everybody"), None]);
    }

    #[test]
    fn a_change_that_fails_stops_the_start() {
        // A directory in the place of a book: it is not removed, and a file does not take its place.
        let node = Datadir::new("fails", &[(KEPT_NAME, "everybody")]);
        fs::create_dir(node.0.join(BOOK_NAME)).unwrap();
        for (pinned, start) in [
            (true, "Unable to remove the address book of rbitcoin-node '"),
            (
                false,
                "Unable to put back the address book of rbitcoin-node '",
            ),
        ] {
            let error = String::from_utf8(arrange(&node.0, pinned).unwrap_err()).unwrap();
            assert!(error.starts_with(start), "{error}");
            assert_eq!(node.books()[1], some("everybody"));
        }
    }
}
