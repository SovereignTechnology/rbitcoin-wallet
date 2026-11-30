//! Temporary directories for tests.

use std::fs::{self, DirBuilder};
use std::io::{self, ErrorKind};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU32, Ordering};

/// Numbers the directories of one process.
static NEXT: AtomicU32 = AtomicU32::new(0);

/// A directory of a test's own, mode 0700, removed with everything in it when the value is dropped.
///
/// The name holds the process id and a counter, and the directory is made with `mkdir`, which fails
/// on a name that exists: two tests, in one process or in two, never share one.
#[derive(Debug)]
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// A directory under the system's temporary directory (`TMPDIR`, else `/tmp`), with `label` in
    /// its name.
    pub fn new(label: &str) -> io::Result<Self> {
        Self::create(&std::env::temp_dir(), &format!("rbw-{label}-"))
    }

    /// A directory with a short path, directly under `/tmp`: about 16 bytes, whatever `TMPDIR` is.
    /// For anything that holds a unix socket, whose path may be at most 107 bytes, and which some
    /// shared filesystems cannot hold at all.
    pub fn short() -> io::Result<Self> {
        Self::create(Path::new("/tmp"), "rbw")
    }

    fn create(base: &Path, prefix: &str) -> io::Result<Self> {
        let pid = process::id();
        for _ in 0..10_000 {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("{prefix}{pid:x}-{n:x}"));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self { path }),
                // Left behind by an earlier process with this id: take the next name.
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            ErrorKind::AlreadyExists,
            "no free temporary directory name",
        ))
    }

    /// The directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A path inside the directory.
    pub fn join(&self, name: impl AsRef<Path>) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // Nothing to do about a failure here, and a test that is already failing must not abort.
        let _ = fs::remove_dir_all(&self.path);
    }
}
