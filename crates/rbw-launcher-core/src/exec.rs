//! Every program the launcher executes is started here, and nowhere else in the crate is a
//! `std::process::Command` made (`spec/06-security.md` SE-012; `spec/07-launcher.md` LA-062, LA-070,
//! LA-120). The rules for every child are in [`command`]: a cleared environment, a process group of its
//! own, no standard input. The commands of the operator's are the exception: in the environment, which is
//! theirs ([`spawn_shell`], [`spawn_signer`], LA-126), and in how the signer's program is found, and is
//! written to. So is the launcher's own background process ([`spawn_background`], LA-003).
//!
//! # The node shim
//!
//! The node is to get SIGTERM when its launcher dies, however that happens (LA-070). Linux offers that
//! as `PR_SET_PDEATHSIG`, which a process can only set for itself, so it has to be set in the child
//! between `fork` and `exec`. The standard library's hook for that, `pre_exec`, is `unsafe`, and this
//! crate forbids `unsafe`. So the launcher starts ITSELF once more, in a mode in which it does three
//! things and nothing else: it sets the parent-death signal on itself (a safe call of `rustix`), checks
//! that its launcher is still there, and replaces itself with the node (`CommandExt::exec`, safe). The
//! setting survives `exec` (`PR_SET_PDEATHSIG` in `prctl(2)`); the node is the same process, in the
//! launcher's eyes the child it started.
//!
//! The same manual page names the race: a parent that died before the call sent no signal. The shim is
//! told its launcher's process id and compares it with its parent after the call; a parent that is
//! another process means the launcher is gone, and the shim exits instead of starting a node nobody
//! watches. "Parent" there is the thread that forked: the launcher starts the node from its main thread,
//! which lives as long as the process.
//!
//! The mode cannot be selected by an option, a configuration file or `settings.json`: it is taken when
//! `argv[0]` is [`SHIM_ARG0`] and never otherwise, and no input of `bitcoind` reaches `argv[0]`. The name
//! ends in `/`, which no path of an executable file does, so no installed name or link can produce it by
//! accident. And it runs for the launcher only: the shim refuses unless its parent is the process named
//! in its arguments and that process runs the very executable file the shim is (the same device and
//! inode behind `/proc/<pid>/exe` and `/proc/self/exe`). A program that calls the launcher's binary with
//! a forged `argv[0]` is therefore refused; it could have executed the node itself in any case.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, PipeWriter, Read};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::process::{
    Pid, Signal, getppid, kill_process, kill_process_group, set_parent_process_death_signal,
};

use crate::files::sys_error_string;
use crate::output::Console;

/// `argv[0]` of the node shim. See the module documentation for why it looks like this.
pub(crate) const SHIM_ARG0: &str = "rbw-launcher/node-shim/";

/// The shim's word for a node that is to have [`REBUILD_INDEX`] in its environment. The program that stands there
/// otherwise is an absolute path.
const REBUILD_WORD: &str = "rebuild-index";

/// With this the node makes its index of addresses anew
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:351-353`; `node_options::is_index_torn`).
pub(crate) const REBUILD_INDEX: (&str, &str) = ("RBITCOIN_SH_FORCE_REBUILD", "1");

/// The launcher's own executable, whatever has happened to its name since it was started.
const OWN_EXECUTABLE: &str = "/proc/self/exe";

/// The whole environment of a child (LA-062): `PATH`, and a fixed one. The launcher does not pass on its
/// own, not even its `PATH`: `RBITCOIN_*` and `RUST_LOG` variables change what the node does
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:342-389`, `rbitcoin:crates/rbitcoin-log/src/lib.rs:67`,
/// `:204-205`), and the allow-list of the supported release (0.10.3) is empty.
pub const CHILD_ENVIRONMENT: [(&str, &str); 1] = [(
    "PATH",
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
)];

/// The names of the variables [`command`] gives the child, and of `extra`, joined with `", "`. For the
/// “Started … (environment: …)” log line: names only, never values (LA-062, LA-214).
pub(crate) fn child_environment_names(extra: &[(&str, &str)]) -> String {
    CHILD_ENVIRONMENT
        .iter()
        .map(|(name, _)| *name)
        .chain(extra.iter().map(|(name, _)| *name))
        .collect::<Vec<_>>()
        .join(", ")
}

/// How long `<node> --version` may take (LA-060).
const VERSION_TIMEOUT: Duration = Duration::from_secs(10);

/// The most that is read of what `<node> --version` prints.
const VERSION_OUTPUT_MAX: usize = 1024;

/// The place where a `Command` is made, for every child but the background process ([`spawn_background`]). It gets:
///
/// * a cleared environment with [`CHILD_ENVIRONMENT`] and nothing else (LA-062, decision D22);
/// * a process group of its own, so that a terminal's Ctrl-C, which goes to the foreground process
///   group, reaches the launcher alone and the launcher decides when and how its children are told to
///   stop (LA-069). The child joins its group only once it runs, before `exec`, and a signal for the
///   launcher's group that comes before that ends it too (LA-215);
/// * `/dev/null` as its standard input, unless the caller hands it something else (a control channel,
///   LA-209).
///
/// `program` is used as it is given: `PATH` is never searched for it, every caller passes an absolute
/// path.
fn command(program: &OsStr) -> Command {
    let mut command = detached(program);
    command.env_clear().envs(CHILD_ENVIRONMENT);
    command
}

/// [`command`] without its first rule: the launcher's environment.
fn detached(program: &OsStr) -> Command {
    let mut command = Command::new(program);
    command.process_group(0).stdin(Stdio::null());
    command
}

/// Why `<node> --version` gave no output to look at.
#[derive(Debug)]
pub(crate) enum ProbeError {
    /// The program could not be started.
    Start(io::Error),
    /// It did not finish within [`VERSION_TIMEOUT`] and was killed.
    TimedOut,
    /// It finished with another status than 0.
    Failed(ExitStatus),
}

/// Runs `<node> --version` and gives what it printed on its standard output, at most
/// [`VERSION_OUTPUT_MAX`] bytes of it (LA-060). The node prints one line and exits
/// (`rbitcoin:crates/rbitcoin-node/src/cli.rs:97-98`); this is run before anything else of the node. A
/// program that does not finish is killed outright: it is not a running node with a store to close, and
/// LA-069's rule against SIGKILL is about that one.
pub(crate) fn node_version_output(node: &Path) -> Result<Vec<u8>, ProbeError> {
    let mut child = command(node.as_os_str())
        .arg("--version")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(ProbeError::Start)?;
    let mut output = Vec::new();
    let mut pipe = child.stdout.take();
    // The pipe is read without blocking, so that neither a program that fills it nor one that leaves it
    // open in a process of its own can hold the launcher.
    if let Some(stdout) = &pipe
        && fcntl_getfl(stdout)
            .and_then(|flags| fcntl_setfl(stdout, flags | OFlags::NONBLOCK))
            .is_err()
    {
        pipe = None;
    }
    let deadline = Instant::now().checked_add(VERSION_TIMEOUT);
    loop {
        // The status first, then the pipe: what a finished program wrote is all there by then.
        let status = child.try_wait();
        let mut buf = [0u8; 256];
        // A bounded number of reads per look at the clock: a program that never stops writing must not
        // keep the launcher from giving up on it.
        for _ in 0..64 {
            let Some(stdout) = &mut pipe else {
                break;
            };
            match stdout.read(&mut buf) {
                Ok(0) => pipe = None,
                Ok(read) if output.len() < VERSION_OUTPUT_MAX => {
                    output.extend_from_slice(buf.get(..read).unwrap_or_default());
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                // Nothing to read now, or nothing to read ever.
                Err(_) => break,
            }
        }
        match status {
            Ok(Some(status)) if status.success() => {
                output.truncate(VERSION_OUTPUT_MAX);
                return Ok(output);
            }
            Ok(Some(status)) => return Err(ProbeError::Failed(status)),
            Ok(None) if deadline.is_some_and(|deadline| Instant::now() < deadline) => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(None) | Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ProbeError::TimedOut);
            }
        }
    }
}

/// Starts the node: `<node> --conf <conf>` and nothing else on its command line (decision D6, LA-061),
/// through the node shim (LA-070; the module documentation), with [`command`]'s rules and its standard
/// output and standard error in `log` (LA-066). The returned child is the shim and, once that has
/// replaced itself, the node: one process. Call this from the launcher's main thread only: the
/// parent-death signal follows the thread that started the child.
///
/// The node gets the log file itself, not a pipe to the launcher: a node whose launcher was killed must
/// still be able to write its log while it stops.
///
/// With `rebuild_index` the node has [`REBUILD_INDEX`] in its environment, which the shim is told by a word of its own.
pub(crate) fn spawn_node(
    node: &Path,
    conf: &Path,
    log: File,
    rebuild_index: bool,
) -> io::Result<Child> {
    let errors = log.try_clone()?;
    command(OsStr::new(OWN_EXECUTABLE))
        .arg0(SHIM_ARG0)
        .arg(std::process::id().to_string())
        .args(rebuild_index.then_some(REBUILD_WORD))
        .arg(node)
        .arg("--conf")
        .arg(conf)
        .stdout(log)
        .stderr(errors)
        .spawn()
}

/// Starts the launcher's background process (LA-003; the module `daemon`): this very executable file, with `arg0` as its
/// `argv[0]` and `arguments` after it. The one child that goes on as the launcher, so none of [`command`]'s rules is
/// for it: it has the environment and the working directory of this process, and it leaves the process group itself,
/// with `setsid`, which a group's leader could not. `token` is its standard input, and `/dev/null` its standard output
/// and standard error. This process's own copy of `token` is closed when this returns.
pub(crate) fn spawn_background(
    arg0: &[u8],
    arguments: &[Vec<u8>],
    token: PipeWriter,
) -> io::Result<()> {
    // It is not waited for: this process ends before it does.
    let _child = Command::new(OWN_EXECUTABLE)
        .arg0(OsStr::from_bytes(arg0))
        .args(arguments.iter().map(|arg| OsStr::from_bytes(arg)))
        .stdin(Stdio::from(token))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
}

/// Starts a child of the launcher's own (LA-209, `spec/06-security.md` SE-016): `program` with no
/// argument, with [`command`]'s rules, `control`, its end of the control channel, as its standard
/// input, `/dev/null` as its standard output and a pipe as its standard error, whose lines the caller
/// writes to `debug.log` (LA-214). Nothing the child is configured with is on its command line or in
/// its environment: it is told on the channel. The launcher's own copy of `control` is closed when
/// this returns, so that the end of the channel is the child's end and nobody else's.
pub(crate) fn spawn_child(program: &Path, control: OwnedFd) -> io::Result<Child> {
    command(program.as_os_str())
        .stdin(Stdio::from(control))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
}

/// Starts a command of the operator's as `system(3)` does, and does not wait for it
/// (`core:src/common/system.cpp:51`; LA-122, LA-126): `/bin/sh -c -- <command>`, with the launcher's
/// environment, working directory, standard output and standard error. The shell's own name is `sh`: a script
/// sees it in `$0` and the shell's error messages begin with it. `--` is what glibc passes since
/// 2.38; with it a command that starts with a dash is no option of the shell. The command ends at its first
/// zero byte, as a C string does.
///
/// Different from Core: the standard input is `/dev/null`, no descriptor beyond the three is passed on, the
/// process group is the command's own (a Ctrl-C that stops the launcher leaves it running, LA-123), and
/// SIGPIPE, which Core's children inherit as ignored, has its default action.
pub(crate) fn spawn_shell(text: &[u8]) -> io::Result<Child> {
    let text = text.split(|&byte| byte == 0).next().unwrap_or_default();
    detached(OsStr::new("/bin/sh"))
        .arg0("sh")
        .arg("-c")
        .arg("--")
        .arg(OsStr::from_bytes(text))
        .spawn()
}

/// Starts the external signer (`core:src/common/run_command.cpp:26`; LA-125, LA-126): the program `argv[0]`, with
/// the rest as its arguments and no shell, the launcher's environment and working directory, and a pipe for each
/// standard stream. A name without a slash is searched for in the launcher's `PATH`, as `execvp(3)` does
/// (`core:src/util/subprocess.h:1303`). Each word ends at its first zero byte, as a C string does.
///
/// Different from Core: as for [`spawn_shell`]; and a file that can be executed but has no format the kernel
/// knows is not given to `/bin/sh`.
pub(crate) fn spawn_signer(argv: &[Vec<u8>]) -> io::Result<Child> {
    let mut words = argv.iter().map(|word| {
        let word = word.split(|&byte| byte == 0).next().unwrap_or_default();
        OsStr::from_bytes(word)
    });
    detached(words.next().unwrap_or_default())
        .args(words)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

/// Tells the process group of a signer to end. `child` must not have been waited for yet, so that its process id is
/// still its own.
pub(crate) fn terminate_group(child: &Child) -> io::Result<()> {
    kill_process_group(Pid::from_child(child), Signal::TERM).map_err(io::Error::from)
}

/// Sends the node the one signal it is ever sent, SIGTERM (LA-069). `node` must not have been waited
/// for yet, so that its process id is still its own.
pub(crate) fn terminate(node: &Child) -> io::Result<()> {
    kill_process(Pid::from_child(node), Signal::TERM).map_err(io::Error::from)
}

/// Whether this process was started as the node shim.
pub(crate) fn is_shim_invocation(argv: &[Vec<u8>]) -> bool {
    argv.first()
        .is_some_and(|arg0| arg0 == SHIM_ARG0.as_bytes())
}

/// What the shim is started with.
#[derive(Debug, PartialEq, Eq)]
struct ShimCall<'a> {
    /// The launcher's process id.
    parent: i32,
    /// Whether [`REBUILD_WORD`] is there.
    rebuild_index: bool,
    /// The program to become, by its absolute path.
    program: &'a [u8],
    /// The program's arguments.
    arguments: &'a [Vec<u8>],
}

/// The arguments of the shim, as only [`spawn_node`] writes them: `None` for anything else.
fn shim_arguments(argv: &[Vec<u8>]) -> Option<ShimCall<'_>> {
    let [_, given, rest @ ..] = argv else {
        return None;
    };
    let word = rest.first().map(Vec::as_slice);
    let rebuild_index = word == Some(REBUILD_WORD.as_bytes());
    let [program, arguments @ ..] = rest.get(usize::from(rebuild_index)..)? else {
        return None;
    };
    let parent: i32 = std::str::from_utf8(given).ok()?.parse().ok()?;
    // A process id as the launcher writes it, and a program by its absolute path.
    let plain = parent > 0 && parent.to_string().as_bytes() == given.as_slice();
    (plain && program.first() == Some(&b'/')).then_some(ShimCall {
        parent,
        rebuild_index,
        program,
        arguments,
    })
}

/// The device and inode of the executable file a process runs.
fn executable_of(process: &str) -> io::Result<(u64, u64)> {
    let metadata = std::fs::metadata(format!("/proc/{process}/exe"))?;
    Ok((metadata.dev(), metadata.ino()))
}

/// The shim (the module documentation). Returns only when the node was not started, with the reason.
/// `environment` is what this build adds to the node's environment
/// ([`Hooks::node_environment`](crate::Hooks::node_environment)): nothing in the product.
fn shim(argv: &[Vec<u8>], environment: &[(&str, &str)]) -> String {
    let Some(ShimCall {
        parent,
        rebuild_index,
        program,
        arguments,
    }) = shim_arguments(argv)
    else {
        return "the node shim was not started by the launcher".to_owned();
    };
    if let Err(errno) = set_parent_process_death_signal(Some(Signal::TERM)) {
        let reason = sys_error_string(&io::Error::from(errno));
        return format!("cannot set the parent-death signal: {reason}");
    }
    // The race of prctl(2): a launcher that died before the call has sent no signal.
    if getppid().map(Pid::as_raw_nonzero).map(i32::from) != Some(parent) {
        return "the launcher is gone".to_owned();
    }
    // Only a launcher may use the shim: the parent runs this very executable file.
    match (executable_of("self"), executable_of(&parent.to_string())) {
        (Ok(own), Ok(parents)) if own == parents => {}
        _ => return "the node shim was not started by the launcher".to_owned(),
    }
    let arguments = arguments.iter().map(|arg| OsStr::from_bytes(arg));
    let error = command(OsStr::from_bytes(program))
        .envs(environment.iter().copied())
        .envs(rebuild_index.then_some(REBUILD_INDEX))
        .args(arguments)
        .exec();
    format!(
        "cannot be executed as {}: {}",
        OsString::from_vec(program.to_vec()).to_string_lossy(),
        sys_error_string(&error)
    )
}

/// `main` of the node shim. It prints why the node was not started as one `Error:` line on its standard
/// error, which is the node's log, where the launcher finds it (LA-066), and gives exit status 1.
pub(crate) fn shim_main(argv: &[Vec<u8>], environment: &[(&str, &str)]) -> u8 {
    let reason = shim(argv, environment);
    Console::default().stderr(format!("Error: {reason}\n").as_bytes());
    1
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::path::PathBuf;

    use super::*;
    use crate::options::{LAUNCHER_OPTIONS, option_table};

    fn argv(args: &[&str]) -> Vec<Vec<u8>> {
        args.iter().map(|arg| arg.as_bytes().to_vec()).collect()
    }

    /// `spec/06-security.md` SE-012: every program is started in this module. Tests and examples may start some.
    #[test]
    fn no_other_source_file_starts_a_program() {
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let mut folders: Vec<PathBuf> = std::fs::read_dir(crates)
            .unwrap()
            .map(|entry| entry.unwrap().path().join("src"))
            .collect();
        let (mut files, mut found) = (0, Vec::new());
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(&folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                } else if path.extension().is_some_and(|extension| extension == "rs") {
                    let text = std::fs::read_to_string(&path).unwrap();
                    files += 1;
                    if ["process::Command", "CommandExt", "Command::new"]
                        .iter()
                        .any(|name| text.contains(name))
                    {
                        found.push(path.strip_prefix(crates).unwrap().to_owned());
                    }
                }
            }
        }
        assert!(files > 100, "{files}");
        assert_eq!(found, [Path::new("rbw-launcher-core/src/exec.rs")]);
    }

    #[test]
    fn the_shim_is_selected_by_its_name_alone() {
        assert!(is_shim_invocation(&argv(&[SHIM_ARG0, "1", "/bin/true"])));
        assert!(is_shim_invocation(&argv(&[SHIM_ARG0])));
        for arg0 in ["bitcoind", "rbw-launcher", "/usr/bin/bitcoind", ""] {
            // The name as an argument, or as an option, selects nothing.
            assert!(!is_shim_invocation(&argv(&[arg0, SHIM_ARG0])));
            assert!(!is_shim_invocation(&argv(&[
                arg0,
                "-rbw-launcher/node-shim/"
            ])));
        }
        assert!(!is_shim_invocation(&[]));
        // No file can be executed under a name that ends in a slash, and no option has the name.
        assert!(SHIM_ARG0.ends_with('/'));
        let name = SHIM_ARG0.trim_end_matches('/');
        assert!(option_table().iter().all(|row| !row.name.contains(name)));
        assert!(LAUNCHER_OPTIONS.iter().all(|option| !option.contains(name)));
    }

    #[test]
    fn the_shims_arguments_are_read_strictly() {
        let parsed = |args: &[&str]| {
            let argv = argv(args);
            shim_arguments(&argv).map(|call| {
                let program = call.program.to_vec();
                let arguments = call.arguments.to_vec();
                (call.parent, call.rebuild_index, program, arguments)
            })
        };
        let rest = ["/opt/rbitcoin-node", "--conf", "/d/rbw-node.conf"];
        for (word, rebuild_index) in [(&[][..], false), (&[REBUILD_WORD], true)] {
            assert_eq!(
                parsed(&[&[SHIM_ARG0, "4242"], word, &rest].concat()),
                Some((
                    4242,
                    rebuild_index,
                    b"/opt/rbitcoin-node".to_vec(),
                    argv(&["--conf", "/d/rbw-node.conf"])
                ))
            );
        }
        for bad in [
            &[SHIM_ARG0][..],
            &[SHIM_ARG0, "4242"],
            &[SHIM_ARG0, "0", "/bin/true"],
            &[SHIM_ARG0, "-1", "/bin/true"],
            &[SHIM_ARG0, "+7", "/bin/true"],
            &[SHIM_ARG0, "07", "/bin/true"],
            &[SHIM_ARG0, "x", "/bin/true"],
            &[SHIM_ARG0, "99999999999", "/bin/true"],
            // PATH is never searched: the program is an absolute path.
            &[SHIM_ARG0, "4242", "rbitcoin-node"],
            &[SHIM_ARG0, "4242", ""],
            &[SHIM_ARG0, "4242", REBUILD_WORD],
            &[SHIM_ARG0, "4242", REBUILD_WORD, REBUILD_WORD, "/bin/true"],
            &[SHIM_ARG0, REBUILD_WORD, "4242", "/bin/true"],
        ] {
            assert_eq!(parsed(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_child_gets_a_path_and_nothing_else() {
        let built = command(OsStr::new("/bin/true"));
        let environment: Vec<_> = built.get_envs().collect();
        assert_eq!(
            environment,
            [(
                OsStr::new("PATH"),
                Some(OsStr::new(
                    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
                ))
            )]
        );
    }
}
