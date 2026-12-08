//! The shell commands an operator configures, run as Core's `runCommand` runs them
//! (`core:src/common/system.cpp:48-55`; `spec/07-launcher.md` section 7, LA-120 to LA-127):
//! `-startupnotify`, `-shutdownnotify`, `-blocknotify`, `-alertnotify` and `-walletnotify`. [`crate::exec`] starts them; here is
//! what they are made of, what is waited for and what is logged.
//!
//! Core gives each command a thread that waits for it. The launcher has no such threads: it starts the
//! command and looks at it again from its own loop ([`Commands::reap`]), or waits for several at once
//! ([`run_all`]).

use std::os::unix::process::ExitStatusExt;
use std::process::Child;
use std::time::Duration;

use rbw_coreutil::{SafeChars, sanitize_string};
use rbw_ipc::{BlockHashText, TxidText};

use crate::exec;

/// How often [`run_all`] looks at the commands it waits for.
const POLL: Duration = Duration::from_millis(5);

/// The status Core sees of a command that could not be started. glibc's `system` answers as if the shell
/// had exited with 127.
const NOT_STARTED: i32 = 127 << 8;

/// Core's `ReplaceAll` of `%s`.
fn fill(template: &[u8], text: &[u8]) -> Vec<u8> {
    replace_all(template, b"%s", text)
}

/// Core's `ReplaceAll` (`core:src/util/string.cpp:14`), on the bytes an option is: every `what`, left to right, and not in
/// what was put in.
fn replace_all(template: &[u8], what: &[u8], text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(template.len().saturating_add(text.len()));
    let mut rest = template;
    while let Some((first, tail)) = rest.split_first() {
        if let Some(after) = rest.strip_prefix(what) {
            out.extend_from_slice(text);
            rest = after;
        } else {
            out.push(*first);
            rest = tail;
        }
    }
    out
}

/// The command of `-blocknotify` for a block (`core:src/init.cpp:2087-2093`).
pub(crate) fn block_command(template: &[u8], hash: &BlockHashText) -> Vec<u8> {
    fill(template, hash.as_str().as_bytes())
}

/// The command of `-alertnotify` for a warning (`core:src/node/kernel_notifications.cpp:30-47`): what is left of
/// the text after `SanitizeString`, which leaves no quote in it, between single quotes.
pub(crate) fn alert_command(template: &[u8], text: &str) -> Vec<u8> {
    let safe = format!("'{}'", sanitize_string(text, SafeChars::Default));
    fill(template, safe.as_bytes())
}

/// `ShellEscape` (`core:src/common/system.cpp:39-44`).
fn shell_escape(text: &[u8]) -> Vec<u8> {
    let mut out = vec![b'\''];
    for byte in text {
        if *byte == b'\'' {
            out.extend_from_slice(b"'\"'\"'");
        } else {
            out.push(*byte);
        }
    }
    out.push(b'\'');
    out
}

/// The command of `-walletnotify` for a transaction of a wallet (`core:src/wallet/wallet.cpp:1172-1199`), in Core's order: what
/// looks like one of them in a wallet's name stays what it is.
pub(crate) fn wallet_command(
    template: &[u8],
    txid: &TxidText,
    block: Option<&(BlockHashText, u32)>,
    wallet: &[u8],
) -> Vec<u8> {
    let (hash, height) = match block {
        Some((hash, height)) => (hash.as_str(), height.to_string()),
        None => ("unconfirmed", "-1".to_owned()),
    };
    let command = replace_all(template, b"%s", txid.as_str().as_bytes());
    let command = replace_all(&command, b"%b", hash.as_bytes());
    let command = replace_all(&command, b"%h", height.as_bytes());
    replace_all(&command, b"%w", &shell_escape(wallet))
}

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

/// How many notify commands may run at once, and how many may be started per minute (LA-127). A wallet
/// process decides when to send `wallet_transaction`; this is what stops a compromised one from making the
/// launcher spawn shells without end.
const MAX_RUNNING: usize = 32;
const MAX_PER_MINUTE: u32 = 60;

/// The commands that nothing waits for: Core detaches their threads. They are never killed (LA-123), and
/// those that still run when the launcher exits go on without it.
#[derive(Debug, Default)]
pub(crate) struct Commands {
    running: Vec<Running>,
    window_start: Option<std::time::Instant>,
    window_count: u32,
}

impl Commands {
    /// Starts `command`; an empty one is none (`core:src/common/system.cpp:50`). The line to log, as a
    /// warning, if it cannot be started, or if the limits are reached (the command is then dropped).
    pub(crate) fn start(&mut self, command: Vec<u8>) -> Option<Vec<u8>> {
        if command.is_empty() {
            return None;
        }
        let now = std::time::Instant::now();
        let window = self.window_start.get_or_insert(now);
        if now.duration_since(*window) >= std::time::Duration::from_secs(60) {
            *window = now;
            self.window_count = 0;
        }
        if self.running.len() >= MAX_RUNNING {
            return Some(b"wallet notify: too many commands running; dropping one".to_vec());
        }
        if self.window_count >= MAX_PER_MINUTE {
            return Some(
                b"wallet notify: more than 60 commands in a minute; dropping one".to_vec(),
            );
        }
        match start(command) {
            Ok(running) => {
                self.window_count += 1;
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
    fn a_hash_is_put_wherever_the_operator_has_percent_s() {
        let hash = BlockHashText::new(&"0f".repeat(32)).unwrap();
        let of =
            |template: &str| String::from_utf8(block_command(template.as_bytes(), &hash)).unwrap();
        let text = hash.as_str();
        assert_eq!(of("echo %s"), format!("echo {text}"));
        assert_eq!(of("%s%s%%s%"), format!("{text}{text}%{text}%"));
        assert_eq!(of("no %d"), "no %d");
        // An option is bytes and need not be UTF-8.
        assert_eq!(
            block_command(b"\xff%s\xff", &hash),
            [b"\xff", text.as_bytes(), b"\xff"].concat()
        );
    }

    #[test]
    fn a_wallets_transaction_in_cores_order() {
        let txid = TxidText::new(&"0e".repeat(32)).unwrap();
        let hash = BlockHashText::new(&"0f".repeat(32)).unwrap();
        let of = |template: &str, block: Option<&(BlockHashText, u32)>, wallet: &str| {
            let command = wallet_command(template.as_bytes(), &txid, block, wallet.as_bytes());
            String::from_utf8(command).unwrap()
        };
        let (id, block) = ("0e".repeat(32), "0f".repeat(32));
        assert_eq!(
            of("echo %s %b %h %w", None, ""),
            format!("echo {id} unconfirmed -1 ''")
        );
        assert_eq!(
            of("echo %w%h%b%s%s", Some(&(hash, 840_000)), "a b"),
            format!("echo 'a b'840000{block}{id}{id}")
        );
        // A name is put in last, and nothing in it is one of the others or leaves its quotes.
        assert_eq!(
            of("%w", None, "it's %s %b %h %w $1 \\1 `id`"),
            "'it'\"'\"'s %s %b %h %w $1 \\1 `id`'"
        );
    }

    /// `core:src/util/strencodings.cpp:19-38`: the characters that stay, none of which ends the quotes.
    #[test]
    fn a_warning_is_one_quoted_word_for_the_shell() {
        let of = |text: &str| String::from_utf8(alert_command(b"echo %s >> f", text)).unwrap();
        assert_eq!(
            of("Unknown new rules activated (versionbit 28)"),
            "echo 'Unknown new rules activated (versionbit 28)' >> f"
        );
        assert_eq!(
            of("'; touch x; echo '$(id)`id`\\\n%s"),
            "echo '; touch x; echo (id)ids' >> f"
        );
        // What was put in is not looked at again.
        assert_eq!(alert_command(b"%s", "50%s"), b"'50s'");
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
