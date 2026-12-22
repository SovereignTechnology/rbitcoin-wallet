//! The file system, as Core's argument code sees it through `std::filesystem` and `std::ifstream`. Every
//! file system access of this crate goes through this module.
//!
//! Core's calls throw `fs::filesystem_error` for anything but "not found"; `bitcoind` catches it at the top
//! of `InitConfig` and prints its `what()`. The functions here return that text as an [`ArgsError`], in
//! the form libstdc++ gives it: `filesystem error: <what>: <strerror> [<path>]`.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::error::{ArgsError, cat};
use crate::path::{path_bytes, path_from_bytes};

/// `ENOENT` and `ENOTDIR`, the two errors libstdc++ reads as "no such file" (`is_not_found_error`), and
/// `EOVERFLOW`, for which it reports a file of unknown type.
const ENOENT: i32 = 2;
const ENOTDIR: i32 = 20;
const EOVERFLOW: i32 = 75;

/// The path a C++ system call gets: `path.c_str()`, which ends at the first NUL. A path holds one only if
/// a configuration file or `settings.json` put it there.
pub(crate) fn c_path(path: &Path) -> PathBuf {
    let bytes = path_bytes(path);
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    path_from_bytes(bytes.get(..end).unwrap_or_default())
}

/// `std::error_code::message()`: the `strerror` text. Rust prints an OS error as that text followed by
/// ` (os error N)`.
fn strerror(err: &io::Error) -> String {
    let text = err.to_string();
    match err.raw_os_error() {
        Some(code) => text
            .strip_suffix(&format!(" (os error {code})"))
            .unwrap_or(&text)
            .to_owned(),
        None => text,
    }
}

/// `fs::filesystem_error::what()` as libstdc++ builds it.
fn fs_error(what: &str, err: &io::Error, path1: &Path, path2: Option<&Path>) -> ArgsError {
    let mut text = cat(&[
        b"filesystem error: ",
        what.as_bytes(),
        b": ",
        strerror(err).as_bytes(),
        b" [",
        path_bytes(path1),
        b"]",
    ]);
    if let Some(path2) = path2 {
        text.extend_from_slice(&cat(&[b" [", path_bytes(path2), b"]"]));
    }
    ArgsError::new(text)
}

/// What `fs::status` tells apart.
enum Status {
    NotFound,
    Unknown,
    Found(fs::Metadata),
}

/// `fs::status(path)`, the throwing overload: symlinks are followed, a missing file is no error.
fn status(path: &Path) -> Result<Status, io::Error> {
    match fs::metadata(c_path(path)) {
        Ok(metadata) => Ok(Status::Found(metadata)),
        Err(e) => match e.raw_os_error() {
            Some(ENOENT | ENOTDIR) => Ok(Status::NotFound),
            Some(EOVERFLOW) => Ok(Status::Unknown),
            _ => Err(e),
        },
    }
}

/// `fs::exists(path)`.
pub(crate) fn exists(path: &Path) -> Result<bool, ArgsError> {
    match status(path) {
        Ok(Status::NotFound) => Ok(false),
        Ok(_) => Ok(true),
        Err(e) => Err(fs_error("status", &e, path, None)),
    }
}

/// `fs::is_directory(path)`.
pub(crate) fn is_directory(path: &Path) -> Result<bool, ArgsError> {
    match status(path) {
        Ok(Status::Found(metadata)) => Ok(metadata.is_dir()),
        Ok(_) => Ok(false),
        Err(e) => Err(fs_error("status", &e, path, None)),
    }
}

/// `fs::absolute(path)`: the path itself if it is absolute, else the current directory joined with it.
/// Nothing is normalized. An empty path is an error, as it is in libstdc++.
pub(crate) fn absolute(path: &Path) -> Result<PathBuf, ArgsError> {
    const WHAT: &str = "cannot make absolute path";
    if path.as_os_str().is_empty() {
        let invalid = io::Error::from_raw_os_error(22); // EINVAL
        return Err(fs_error(WHAT, &invalid, path, None));
    }
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    match std::env::current_dir() {
        Ok(current) => Ok(current.join(path)),
        Err(e) => Err(fs_error(WHAT, &e, path, None)),
    }
}

/// `fs::create_directories(path)`.
pub(crate) fn create_directories(path: &Path) -> Result<(), ArgsError> {
    fs::create_dir_all(c_path(path))
        .map_err(|e| fs_error("cannot create directories", &e, path, None))
}

/// `fs::equivalent(path1, path2)`: whether both name the same file. Core calls it for two files that
/// exist; a missing one is reported as libstdc++ reports two missing ones.
pub(crate) fn equivalent(path1: &Path, path2: &Path) -> Result<bool, ArgsError> {
    use std::os::unix::fs::MetadataExt;

    const WHAT: &str = "cannot check file equivalence";
    let stat = |path: &Path| match status(path) {
        Ok(Status::Found(metadata)) => Ok(metadata),
        Ok(_) => Err(io::Error::from_raw_os_error(ENOENT)),
        Err(e) => Err(e),
    };
    match (stat(path1), stat(path2)) {
        (Ok(a), Ok(b)) => Ok(a.dev() == b.dev() && a.ino() == b.ino()),
        (Err(e), _) | (_, Err(e)) => Err(fs_error(WHAT, &e, path1, Some(path2))),
    }
}

/// What reading an `std::ifstream` opened on `path` to its end yields, or `None` if the stream is not
/// `good()` because the file could not be opened. A read error ends the data, as it ends a stream; that
/// is also what a directory gives.
pub(crate) fn read_stream(path: &Path) -> Option<Vec<u8>> {
    let mut file = fs::File::open(c_path(path)).ok()?;
    let mut content = Vec::new();
    // What was read before an error stays in `content`.
    let _ = file.read_to_end(&mut content);
    Some(content)
}

/// [`read_stream`], and whether a process started later from this one, without its standard input, may find less at
/// `path`: the bytes of a pipe or a terminal are gone with this read, as a shell's `<(...)`, and those of the standard
/// input are out of its reach, a file put there with `<` included.
pub(crate) fn read_stream_once(path: &Path) -> Option<(Vec<u8>, bool)> {
    let mut file = fs::File::open(c_path(path)).ok()?;
    let again = file
        .metadata()
        .is_ok_and(|metadata| metadata.is_file() && !is_standard_input(&metadata));
    let mut content = Vec::new();
    let _ = file.read_to_end(&mut content);
    let gone = !again && !content.is_empty();
    Some((content, gone))
}

/// Whether this is the file the process has as its standard input.
fn is_standard_input(metadata: &fs::Metadata) -> bool {
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;

    let input = io::stdin().as_fd().try_clone_to_owned();
    input
        .and_then(|input| fs::File::from(input).metadata())
        .is_ok_and(|input| input.dev() == metadata.dev() && input.ino() == metadata.ino())
}

/// `fs::rename` with an error code, as `RenameOver` calls it (`core:src/util/fs_helpers.cpp:262`).
pub(crate) fn rename_over(src: &Path, dest: &Path) -> bool {
    fs::rename(c_path(src), c_path(dest)).is_ok()
}

/// An `std::ofstream` opened on `path`: the file is created or emptied.
pub(crate) fn create_file(path: &Path) -> io::Result<fs::File> {
    fs::File::create(c_path(path))
}
