//! The shell commands an operator configures, run as Core's `runCommand` runs them
//! (`core:src/common/system.cpp:48-55`; `spec/07-launcher.md` section 7, LA-120 to LA-127):
//! `-startupnotify` and `-shutdownnotify` so far. [`crate::exec`] starts them; here is what is waited for
//! and what is logged.
//!
//! Core gives each command a thread that waits for it. The launcher has no such threads: it starts the
//! command and looks at it again from its own loop ([`Commands::reap`]), or waits for several at once
//! ([`run_all`]).

use std::os::unix::process::ExitStatusExt;
use std::process::Child;
use std::time::Duration;

use crate::exec;

/// How often [`run_all`] looks at the commands it waits for.
const POLL: Duration = Duration::from_millis(5);

/// The status Core sees of a command that could not be started. glibc's `system` answers as if the shell
/// had exited with 127.
const NOT_STARTED: i32 = 127 << 8;

/// A command that was started and not yet seen to end.
#[derive(Debug)]
struct Running {
    command: Vec<u8>,
    child: Child,
}

/// Core's line for a command that failed (`core:src/common/system.cpp:53`). The number is the wait status,
/// as `system(3)` returns it, not the exit status.
fn failed(command: &[u8], status: i32) -> Vec<u8> {
    let status = status.to_string();
    [
        b"runCommand error: system(",
        command,
        b") returned ",
        status.as_bytes(),
    ]
    .concat()
}

/// Starts one command; the line to log if it cannot be started.
fn start(command: Vec<u8>) -> Result<Running, Vec<u8>> {
    match exec::spawn_shell(&command) {
        Ok(child) => Ok(Running { command, child }),
        Err(_) => Err(failed(&command, NOT_STARTED)),
    }
}

/// Takes the commands that have ended out of `running`; the lines to log about those that failed.
fn reap(running: &mut Vec<Running>) -> Vec<Vec<u8>> {
    let mut lines = Vec::new();
    running.retain_mut(|one| {
        let status = match one.child.try_wait() {
            Ok(None) => return true,
            Ok(Some(status)) => status.into_raw(),
            // `waitpid` failed: what `system` returns for it.
            Err(_) => -1,
        };
        if status != 0 {
            lines.push(failed(&one.command, status));
        }
        false
    });
    lines
}

/// The commands that nothing waits for: Core detaches their threads. They are never killed (LA-123), and
/// those that still run when the launcher exits go on without it.
#[derive(Debug, Default)]
pub(crate) struct Commands {
    running: Vec<Running>,
}

impl Commands {
    /// Starts `command`; an empty one is none (`core:src/common/system.cpp:50`). The line to log, as a
    /// warning, if it cannot be started.
    pub(crate) fn start(&mut self, command: Vec<u8>) -> Option<Vec<u8>> {
        if command.is_empty() {
            return None;
        }
        match start(command) {
            Ok(running) => {
                self.running.push(running);
                None
            }
            Err(line) => Some(line),
        }
    }

    /// Looks at the commands that were started, without waiting; the lines to log, as warnings, about those
    /// that have ended and failed.
    pub(crate) fn reap(&mut self) -> Vec<Vec<u8>> {
        reap(&mut self.running)
    }
}

/// Runs `commands` at the same time and waits for all of them, however long they take, as Core's
/// `ShutdownNotify` does (`core:src/init.cpp:275-286`). The lines to log, as warnings, about those that
/// failed.
pub(crate) fn run_all(commands: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut lines = Vec::new();
    let mut running = Vec::new();
    for command in commands {
        if command.is_empty() {
            continue;
        }
        match start(command) {
            Ok(one) => running.push(one),
            Err(line) => lines.push(line),
        }
    }
    loop {
        lines.append(&mut reap(&mut running));
        if running.is_empty() {
            return lines;
        }
        std::thread::sleep(POLL);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn all(commands: &[&str]) -> Vec<String> {
        let commands = commands.iter().map(|c| c.as_bytes().to_vec()).collect();
        run_all(commands)
            .into_iter()
            .map(|line| String::from_utf8(line).unwrap())
            .collect()
    }

    #[test]
    fn a_failure_is_cores_line_with_the_wait_status() {
        assert_eq!(all(&["true", "", "exit 0"]), Vec::<String>::new());
        assert_eq!(
            all(&["exit 3"]),
            ["runCommand error: system(exit 3) returned 768"]
        );
        assert_eq!(
            all(&["kill -9 $$"]),
            ["runCommand error: system(kill -9 $$) returned 9"]
        );
        // The shell reports a command it does not find with 127.
        assert_eq!(
            all(&["/nonexistent/command 2>/dev/null"]),
            ["runCommand error: system(/nonexistent/command 2>/dev/null) returned 32512"]
        );
    }

    #[test]
    fn a_command_is_the_shells_word_whatever_it_starts_with() {
        // glibc passes `--` before the command, so that one with a leading dash is not an option of the shell.
        assert_eq!(
            all(&["-x 2>/dev/null"]),
            ["runCommand error: system(-x 2>/dev/null) returned 32512"]
        );
        // A C string ends at its first zero byte; the line has the whole.
        assert_eq!(
            all(&["exit 2\0exit 3"]),
            ["runCommand error: system(exit 2\0exit 3) returned 512"]
        );
        assert_eq!(all(&["\0exit 3"]), Vec::<String>::new());
    }

    #[test]
    fn all_commands_run_at_once_and_are_waited_for() {
        // Each waits for the file the other makes: one after the other they would never end.
        let dir = std::env::temp_dir().join(format!("rbw-notify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let at = dir.to_str().unwrap();
        let one = |mine: &str, other: &str| {
            format!(
                "cd '{at}' && : > {mine} && while [ ! -e {other} ]; do sleep 0.01; done && : > {mine}.done"
            )
        };
        assert_eq!(all(&[&one("a", "b"), &one("b", "a")]), Vec::<String>::new());
        assert!(dir.join("a.done").exists() && dir.join("b.done").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_command_nobody_waits_for_is_reaped_when_it_has_ended() {
        let mut commands = Commands::default();
        assert_eq!(commands.start(Vec::new()), None);
        assert!(commands.running.is_empty());
        assert_eq!(commands.start(b"exit 1".to_vec()), None);
        assert_eq!(commands.start(b"true".to_vec()), None);
        let mut lines = Vec::new();
        while !commands.running.is_empty() {
            lines.append(&mut commands.reap());
            std::thread::sleep(POLL);
        }
        assert_eq!(
            lines,
            [b"runCommand error: system(exit 1) returned 256".to_vec()]
        );
        assert_eq!(commands.reap(), Vec::<Vec<u8>>::new());
    }
}
