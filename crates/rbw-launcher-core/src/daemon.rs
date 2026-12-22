//! `-daemon` and `-daemonwait` (`core:src/bitcoind.cpp:53-110`, `:209-237`, `:252-258`; `spec/07-launcher.md` LA-003).
//!
//! Core forks once its options are checked and before it takes its locks. The child goes on as the server; the parent
//! waits at a pipe for one byte and exits. `fork` cannot be called without `unsafe`, and this crate forbids that
//! (`spec/06-security.md` SE-050), so the launcher starts ITSELF again instead ([`spawn_background`]), with its own
//! command line, environment and working directory, and the new process goes through the start sequence from its first
//! step:
//!
//! * the process that was started, the foreground process, has done steps 1 to 11 of [`crate::start`] by then: what is
//!   wrong with the options, the data directory or its lock is reported on the terminal, as Core does. Then it prints
//!   `<CLIENT_NAME> starting`, lets go of its locks, which were a probe (LA-101), starts the background process and
//!   waits at the pipe;
//! * the background process has `/dev/null` for its three standard streams and a session of its own from its first
//!   lines on. It does steps 1 to 11 again, then sends the byte: at once with `-daemon`, at “initialization complete”
//!   (decision D16) with `-daemonwait`. No child process exists before it.
//!
//! What a fork would have carried over and this does not: what the first process has read. The files are the same a
//! moment later, but a pipe is not (`-conf=<(...)`), nor is the standard input (`-conf=/dev/stdin < file`), and a server
//! that starts without the configuration it was given is the worst outcome, so the foreground process refuses that ([`ArgsManager::config_read_once`]).
//!
//! The background process is told what it is by its `argv[0]`: that of the first process with [`ARG0_END`] behind it. No
//! option, configuration file or `settings.json` reaches `argv[0]`, and it ends in `/`, which no path of an executable
//! file does. Nothing is gained by forging it: that is a launcher that leaves its session and writes a byte to what it
//! was given as its standard input.
//!
//! [`ArgsManager::config_read_once`]: rbw_args::ArgsManager::config_read_once

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};

use rustix::io::fcntl_dupfd_cloexec;
use rustix::process::setsid;
use rustix::stdio::dup2_stdin;
use rustix::thread::set_name;

use crate::exec::spawn_background;

/// What follows the first process's own `argv[0]` in that of the background process.
const ARG0_END: &[u8] = b"/background/";

/// The background process's end of the pipe. Dropping it without [`Token::send`] tells the foreground process that the
/// start has failed, as the end of the process does, however it comes.
#[derive(Debug)]
pub(crate) struct Token(File);

impl Token {
    /// The start has succeeded: the foreground process exits with status 0 (`TokenWrite(1)`).
    pub(crate) fn send(mut self) {
        // A foreground process that is gone needs no answer.
        let _ = self.0.write_all(&[1]);
    }
}

/// The `argv[0]` the first process was started with, if this is a background process.
pub(crate) fn background_arg0(argv: &[Vec<u8>]) -> Option<&[u8]> {
    argv.first()?.strip_suffix(ARG0_END)
}

/// The first thing the background process does (`fork_daemon`, `core:src/bitcoind.cpp:77-107`): its standard input,
/// which is the pipe, becomes the token and `/dev/null` takes its place, and it leaves the session, and so the terminal,
/// of the process that started it. `arg0` is that process's `argv[0]`.
pub(crate) fn enter_background(arg0: &[u8]) -> io::Result<Token> {
    // Not one of the three standard streams, and closed in every child process.
    let pipe = fcntl_dupfd_cloexec(io::stdin(), 3)?;
    let null = File::options().read(true).write(true).open("/dev/null")?;
    dup2_stdin(&null)?;
    setsid()?;
    // The kernel names a process after the file it was started from, here `/proc/self/exe`. `ps`, `pidof` and `killall`
    // are to know it by the name of the first process.
    let name = arg0.rsplit(|&byte| byte == b'/').next().unwrap_or(arg0);
    if let Ok(name) = CString::new(name) {
        let _ = set_name(&name);
    }
    Ok(Token(File::from(pipe)))
}

/// Starts the background process for the command line `argv` and waits for its token. `Ok(true)` when the start has
/// succeeded; `Ok(false)` when the background process has let go of the pipe without a word, which its end does too;
/// `Err` when there is no background process.
///
/// Nothing ends the wait but the background process, as in Core: SIGINT and SIGTERM have their handlers by now, and
/// the background process does not get what the terminal sends.
pub(crate) fn run_in_background(argv: &[Vec<u8>]) -> io::Result<bool> {
    let mut arg0 = argv.first().cloned().unwrap_or_default();
    arg0.extend_from_slice(ARG0_END);
    let (mut pipe, its_end) = io::pipe()?;
    spawn_background(&arg0, argv.get(1..).unwrap_or_default(), its_end)?;
    let mut token = [0u8; 1];
    loop {
        match pipe.read(&mut token) {
            Ok(read) => return Ok(read == 1 && token != [0]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Ok(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ARG0_END, background_arg0};

    #[test]
    fn only_the_launcher_s_own_argv0_is_a_background_process() {
        let argv = |arg0: &[u8]| vec![arg0.to_vec(), b"-daemon".to_vec()];
        let own = [b"/usr/bin/bitcoind".as_slice(), ARG0_END].concat();
        assert_eq!(
            background_arg0(&argv(&own)),
            Some(b"/usr/bin/bitcoind".as_slice())
        );
        for other in [
            b"bitcoind".as_slice(),
            b"",
            b"/opt/background",
            b"/background/bitcoind",
            crate::exec::SHIM_ARG0.as_bytes(),
        ] {
            assert_eq!(background_arg0(&argv(other)), None);
        }
        assert_eq!(background_arg0(&[]), None);
        // The argument itself says nothing.
        assert_eq!(background_arg0(&[b"bitcoind".to_vec(), own]), None);
    }
}
