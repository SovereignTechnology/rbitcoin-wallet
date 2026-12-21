//! A wrapper for a child of the launcher in its spawn tests (`tests/edge/cases.rs`): it notes the names of the
//! variables it was started with, and becomes the child. Never installed, never released.
//!
//! A child confines itself once it runs and is then not dumpable, so its `/proc/<pid>/environ` cannot be read by
//! the tests. This reads the environment from inside, before the child's own code runs. It is started as
//! `<dir>/run`, a link to it, where `<dir>/target` is a link to the child's program. Into
//! `<dir>/environment-<pid>` it writes one line for each variable: its name, and `same` where its value is the one
//! `rbw_launcher_core::CHILD_ENVIRONMENT` gives it, else `other`. No value is written. Then it executes the child in
//! its own place, with the same arguments, environment and descriptors, so that the launcher hears the child itself,
//! under the pid it started.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

use rbw_launcher_core::CHILD_ENVIRONMENT;

/// The wrapper.
pub fn main() -> ExitCode {
    let mut args = std::env::args_os();
    let dir = PathBuf::from(args.next().unwrap())
        .parent()
        .unwrap()
        .to_path_buf();
    let mut lines: Vec<Vec<u8>> = std::env::vars_os()
        .map(|(name, value)| {
            let same = CHILD_ENVIRONMENT.iter().any(|(known, known_value)| {
                name.as_bytes() == known.as_bytes() && value.as_bytes() == known_value.as_bytes()
            });
            let mut line = name.as_bytes().to_vec();
            line.extend_from_slice(if same { b" same\n" } else { b" other\n" });
            line
        })
        .collect();
    lines.sort();
    let pid = std::process::id();
    let partial = dir.join(format!(".environment-{pid}"));
    std::fs::write(&partial, lines.concat()).unwrap();
    std::fs::rename(&partial, dir.join(format!("environment-{pid}"))).unwrap();
    let target = std::fs::read_link(dir.join("target")).unwrap();
    let error = Command::new(&target).args(args).exec();
    let _ = writeln!(
        std::io::stderr(),
        "cannot execute {}: {error}",
        target.display()
    );
    ExitCode::from(127)
}
