//! The external signer, `-signer`, run for the processes that ask for it (`spec/07-launcher.md` LA-121, LA-125, LA-126;
//! `core:src/common/run_command.cpp:16-44`, `core:src/external_signer.cpp:27-127`).
//!
//! Each wallet process and `rbw-util` has a link of its own (`rbw-signerlink`). What comes on it says which of Core's
//! four calls is meant and what it is about; the command, the chain and how the command line is put together are known
//! here and nowhere else. The program's answer goes back as it was written, unread.
//!
//! # A call
//!
//! The value of `-signer` is split at each space and tab, as Core splits it, and executed without a shell. It is not a command of
//! `system(3)` (LA-125). The program's standard input is a pipe, with `signtx <base64>` in it for that call and with
//! nothing otherwise. Its standard output and standard error are read to their ends, however long that takes, and then
//! it is waited for. Core has no time limit, and a device that waits for a person's finger is a reason to have none. The first
//! line of each is kept. What comes to more than [`STDOUT_MAX`] or [`STDERR_MAX`] bytes ends the call: Core would hold all
//! of it in memory.
//!
//! # No thread
//!
//! Nothing here waits. [`Broker::turn`] does what can be done at once, for every link, with a bound for each; the loop it is called
//! from waits for all descriptors together ([`Broker::descriptors`]). A signer that hangs holds up its own asker alone.
//!
//! # The end
//!
//! A program whose asker is gone is told to end. While the launcher stops, calls go on for [`STOP_GRACE`], and those that still
//! run after that are told to end and fail, so that the process that asked can stop too. A program is told with SIGTERM to its process
//! group and is not waited for; what does not heed it goes on without the launcher, as LA-123 has it for the other commands.
//!
//! # What is not logged
//!
//! Nothing that is asked, and nothing the program writes (`spec/06` SE-001).

use std::fmt;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, ExitStatus};
use std::time::{Duration, Instant};

use rbw_coreutil::encode_base64;
use rbw_signerlink::{Fingerprint, Received, Reply, Request, RequestReader, reply_frame};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};

use crate::exec;
use crate::files::sys_error_string;

/// How long calls go on after the launcher was told to stop.
pub(crate) const STOP_GRACE: Duration = Duration::from_secs(30);

/// The most a signer may write to its standard output. The longest PSBT that is asked about has 64 MiB, which is 86
/// MiB of its text.
const STDOUT_MAX: usize = 128 * 1024 * 1024;

/// The same of its standard error, of which a line is shown.
const STDERR_MAX: usize = 16 * 1024 * 1024;

/// How much is read or written at once, and how often in one turn.
const CHUNK: usize = 64 * 1024;
const CHUNKS: usize = 64;

/// How soon a program that has closed its pipes is looked at again.
const EXIT_POLL: Duration = Duration::from_millis(5);

/// What becomes of a call that still runs when the launcher stops.
const STOPPED: &str = "External signer call ended because of shutdown";

/// What becomes of one whose program writes without end.
const TOO_MUCH: &str = "External signer wrote too much";

/// The command line of a request, and what is written to the program's standard input.
fn command_line(command: &[u8], chain: &str, request: &Request) -> (Vec<Vec<u8>>, Vec<u8>) {
    let mut argv: Vec<Vec<u8>> = command
        .split(|byte| matches!(byte, b' ' | b'\t'))
        .map(<[u8]>::to_vec)
        .collect();
    let mut push = |words: &[&str]| argv.extend(words.iter().map(|word| word.as_bytes().to_vec()));
    let of = |fingerprint: &Fingerprint, push: &mut dyn FnMut(&[&str])| {
        push(&["--fingerprint", fingerprint.as_str(), "--chain", chain]);
    };
    let mut input = Vec::new();
    match request {
        Request::Enumerate => push(&["enumerate"]),
        Request::DisplayAddress {
            fingerprint,
            descriptor,
        } => {
            of(fingerprint, &mut push);
            push(&["displayaddress", "--desc", descriptor]);
        }
        Request::GetDescriptors {
            fingerprint,
            account,
        } => {
            of(fingerprint, &mut push);
            push(&["getdescriptors", "--account", &account.to_string()]);
        }
        Request::SignTransaction { fingerprint, psbt } => {
            push(&["--stdin"]);
            of(fingerprint, &mut push);
            input = format!("signtx {}", encode_base64(psbt)).into_bytes();
        }
    }
    (argv, input)
}

/// What is kept of a pipe: its first line.
struct FirstLine<R> {
    /// `None` once the pipe has ended.
    pipe: Option<R>,
    line: Vec<u8>,
    /// Whether the line is whole.
    whole: bool,
    total: usize,
    max: usize,
}

/// More came than is taken.
#[derive(Debug)]
struct TooMuch;

impl<R: Read> FirstLine<R> {
    fn new(pipe: Option<R>, max: usize) -> Self {
        Self {
            pipe,
            line: Vec::new(),
            whole: false,
            total: 0,
            max,
        }
    }

    /// Reads what is there, up to a bound.
    fn read(&mut self) -> Result<(), TooMuch> {
        let mut chunk = [0; CHUNK];
        for _ in 0..CHUNKS {
            let Some(pipe) = &mut self.pipe else {
                return Ok(());
            };
            match pipe.read(&mut chunk) {
                Ok(0) => self.pipe = None,
                Ok(len) => self.take(chunk.get(..len).unwrap_or_default())?,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                // What cannot be read has ended.
                Err(_) => self.pipe = None,
            }
        }
        Ok(())
    }

    fn take(&mut self, bytes: &[u8]) -> Result<(), TooMuch> {
        self.total = self.total.saturating_add(bytes.len());
        if self.total > self.max {
            return Err(TooMuch);
        }
        if !self.whole {
            let mut lines = bytes.split(|byte| *byte == b'\n');
            self.line
                .extend_from_slice(lines.next().unwrap_or_default());
            self.whole = lines.next().is_some();
        }
        Ok(())
    }
}

/// A program that runs.
struct Call {
    /// For the text about it: its command line.
    argv: Vec<Vec<u8>>,
    /// For [`Request::Enumerate`] the command.
    enumerated: Option<Vec<u8>>,
    child: Child,
    /// `None` once everything is written.
    stdin: Option<ChildStdin>,
    input: Vec<u8>,
    written: usize,
    stdout: FirstLine<ChildStdout>,
    stderr: FirstLine<ChildStderr>,
}

fn failed(text: impl Into<Vec<u8>>) -> Reply {
    Reply::Failed(text.into())
}

fn no_wait(pipe: Option<&impl AsFd>) -> io::Result<()> {
    if let Some(pipe) = pipe {
        fcntl_setfl(pipe, fcntl_getfl(pipe)? | OFlags::NONBLOCK)?;
    }
    Ok(())
}

impl Call {
    /// Starts the program; the reply if it cannot be started.
    fn start(command: &[u8], chain: &str, request: &Request) -> Result<Self, Reply> {
        let (argv, input) = command_line(command, chain, request);
        let cannot = |error: &io::Error| {
            let reason = sys_error_string(error);
            failed(format!("execve failed: {reason}"))
        };
        let mut child = exec::spawn_signer(&argv).map_err(|error| cannot(&error))?;
        let (stdin, stdout, stderr) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let unblocked = no_wait(stdin.as_ref())
            .and_then(|()| no_wait(stdout.as_ref()))
            .and_then(|()| no_wait(stderr.as_ref()));
        if let Err(error) = unblocked {
            // It has not been asked anything.
            let _ = child.kill();
            let _ = child.wait();
            return Err(cannot(&error));
        }
        Ok(Self {
            argv,
            enumerated: matches!(request, Request::Enumerate).then(|| command.to_vec()),
            child,
            stdin,
            input,
            written: 0,
            stdout: FirstLine::new(stdout, STDOUT_MAX),
            stderr: FirstLine::new(stderr, STDERR_MAX),
        })
    }

    /// Writes what the pipe takes, up to a bound. A program that does not read it is its own affair: Core ignores that too.
    fn write(&mut self) {
        for _ in 0..CHUNKS {
            let Some(stdin) = &mut self.stdin else {
                return;
            };
            let rest = self.input.get(self.written..).unwrap_or_default();
            let chunk = rest.get(..rest.len().min(CHUNK)).unwrap_or_default();
            if chunk.is_empty() {
                self.stdin = None;
                self.input = Vec::new();
                return;
            }
            match stdin.write(chunk) {
                Ok(len) => self.written = self.written.saturating_add(len),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
                Err(_) => self.stdin = None,
            }
        }
    }

    /// Whether only its exit is left to see.
    fn only_exit(&self) -> bool {
        self.stdin.is_none() && self.stdout.pipe.is_none() && self.stderr.pipe.is_none()
    }

    /// Does what can be done. The reply, once there is one, and whether the program has exited.
    fn turn(&mut self) -> Option<(Reply, bool)> {
        self.write();
        if self
            .stdout
            .read()
            .and_then(|()| self.stderr.read())
            .is_err()
        {
            return Some((failed(TOO_MUCH), false));
        }
        if self.stdout.pipe.is_some() || self.stderr.pipe.is_some() {
            return None;
        }
        // Nobody reads any more.
        self.stdin = None;
        match self.child.try_wait() {
            Ok(None) => None,
            Ok(Some(status)) => Some((self.reply(status), true)),
            Err(error) => {
                let reason = sys_error_string(&error);
                Some((failed(format!("waitpid failed: {reason}")), true))
            }
        }
    }

    /// `core:src/common/run_command.cpp:37-38`, with `wait_for_child_exit` of `core:src/util/subprocess.h:1068-1070`.
    fn reply(&mut self, status: ExitStatus) -> Reply {
        let code = status.code().or_else(|| status.signal()).unwrap_or(255);
        if code != 0 {
            let code = code.to_string();
            return failed(
                [
                    b"RunCommandParseJSON error: process(",
                    self.argv.join(&b' ').as_slice(),
                    b") returned ",
                    code.as_bytes(),
                    b": ",
                    &self.stderr.line,
                    b"\n",
                ]
                .concat(),
            );
        }
        let line = std::mem::take(&mut self.stdout.line);
        match self.enumerated.take() {
            Some(command) => Reply::Enumerated { command, line },
            None => Reply::Line(line),
        }
    }
}

/// Where a link is.
enum State {
    /// Waits for a request.
    Idle(RequestReader),
    Running(Box<Call>),
    Answering {
        frame: Vec<u8>,
        written: usize,
    },
    /// The asker is gone, or broke the link.
    Gone,
}

/// One link.
struct Asker {
    link: UnixStream,
    state: State,
}

/// Whether the other end is closed. What it wrote before that does not matter: an asker sends nothing while it waits.
fn hung_up(link: &UnixStream) -> bool {
    let gone = PollFlags::HUP | PollFlags::RDHUP | PollFlags::ERR;
    let mut fds = [PollFd::new(link, PollFlags::RDHUP)];
    matches!(poll(&mut fds, Some(&Timespec::default())), Ok(ready) if ready > 0)
        && fds.iter().any(|fd| fd.revents().intersects(gone))
}

impl Asker {
    /// The state of a link whose call came to this.
    fn answer(reply: &Reply) -> State {
        // A reply that does not fit is one of a program that wrote too much.
        match reply_frame(reply).or_else(|_| reply_frame(&failed(TOO_MUCH))) {
            Ok(frame) => State::Answering { frame, written: 0 },
            Err(_) => State::Gone,
        }
    }

    /// Reads a request, up to a bound, and starts its call.
    fn listen(&mut self, mut reader: RequestReader, broker: &Settings, stopped: bool) -> State {
        for _ in 0..CHUNKS {
            match reader.read(&mut self.link) {
                Ok(Received::Request(_)) if stopped => return Self::answer(&failed(STOPPED)),
                Ok(Received::Request(request)) => {
                    return match Call::start(&broker.command, broker.chain, &request) {
                        Ok(call) => State::Running(Box::new(call)),
                        Err(reply) => Self::answer(&reply),
                    };
                }
                Ok(Received::Part) => {}
                Ok(Received::Nothing) => return State::Idle(reader),
                Ok(Received::End) | Err(_) => return State::Gone,
            }
        }
        State::Idle(reader)
    }

    /// Goes on with a call. A program that is not seen to its end goes to `left`.
    fn run(&mut self, mut call: Box<Call>, stopped: bool, left: &mut Vec<Child>) -> State {
        let (state, exited) = match call.turn() {
            Some((reply, exited)) => (Self::answer(&reply), exited),
            None if hung_up(&self.link) => (State::Gone, false),
            None if stopped => (Self::answer(&failed(STOPPED)), false),
            None => return State::Running(call),
        };
        if !exited {
            // It has not been waited for, so that the process group is still its own.
            let _ = exec::terminate_group(&call.child);
            left.push(call.child);
        }
        state
    }

    /// Writes what the asker takes.
    fn reply(&mut self, frame: Vec<u8>, mut written: usize) -> State {
        loop {
            let rest = frame.get(written..).unwrap_or_default();
            if rest.is_empty() {
                return State::Idle(RequestReader::new());
            }
            match self.link.write(rest) {
                Ok(len) => written = written.saturating_add(len),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    return State::Answering { frame, written };
                }
                Err(_) => return State::Gone,
            }
        }
    }

    fn turn(&mut self, broker: &Settings, stopped: bool, left: &mut Vec<Child>) {
        // At most a request, its call, and its reply.
        for _ in 0..3 {
            let before = std::mem::discriminant(&self.state);
            self.state = match std::mem::replace(&mut self.state, State::Gone) {
                State::Idle(reader) => self.listen(reader, broker, stopped),
                State::Running(call) => self.run(call, stopped, left),
                State::Answering { frame, written } => self.reply(frame, written),
                State::Gone => State::Gone,
            };
            if std::mem::discriminant(&self.state) == before {
                return;
            }
        }
    }
}

/// What every call is made of.
struct Settings {
    /// `-signer`.
    command: Vec<u8>,
    /// The chain, as Core's `GetChainTypeString` names it.
    chain: &'static str,
}

/// Runs the signer for all links.
pub(crate) struct Broker {
    settings: Settings,
    askers: Vec<Asker>,
    /// Programs that were told to end and are to be reaped.
    left: Vec<Child>,
    /// When calls end, once the launcher stops.
    until: Option<Instant>,
}

impl fmt::Debug for Broker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Broker({} links)", self.askers.len())
    }
}

/// Both ends of a link, the launcher's first.
pub(crate) fn link() -> io::Result<(UnixStream, UnixStream)> {
    let (ours, theirs) = UnixStream::pair()?;
    ours.set_nonblocking(true)?;
    Ok((ours, theirs))
}

impl Broker {
    /// For `-signer=<command>`, which is not empty.
    pub(crate) fn new(command: Vec<u8>, chain: &'static str) -> Self {
        Self {
            settings: Settings { command, chain },
            askers: Vec::new(),
            left: Vec::new(),
            until: None,
        }
    }

    /// Answers what comes on the launcher's end of a [`link`] from now on.
    pub(crate) fn serve(&mut self, link: UnixStream) {
        self.askers.push(Asker {
            link,
            state: State::Idle(RequestReader::new()),
        });
    }

    /// Does what can be done at once.
    pub(crate) fn turn(&mut self) {
        let stopped = self.until.is_some_and(|until| Instant::now() >= until);
        for asker in &mut self.askers {
            asker.turn(&self.settings, stopped, &mut self.left);
        }
        self.askers
            .retain(|asker| !matches!(asker.state, State::Gone));
        self.left
            .retain_mut(|child| matches!(child.try_wait(), Ok(None)));
    }

    /// What the next [`Broker::turn`] waits for.
    pub(crate) fn descriptors(&self) -> Vec<PollFd<'_>> {
        let mut fds = Vec::new();
        for asker in &self.askers {
            match &asker.state {
                State::Idle(_) => fds.push(PollFd::new(&asker.link, PollFlags::IN)),
                State::Running(call) => {
                    fds.push(PollFd::new(&asker.link, PollFlags::RDHUP));
                    if let Some(pipe) = &call.stdin {
                        fds.push(PollFd::new(pipe, PollFlags::OUT));
                    }
                    if let Some(pipe) = &call.stdout.pipe {
                        fds.push(PollFd::new(pipe, PollFlags::IN));
                    }
                    if let Some(pipe) = &call.stderr.pipe {
                        fds.push(PollFd::new(pipe, PollFlags::IN));
                    }
                }
                State::Answering { .. } => fds.push(PollFd::new(&asker.link, PollFlags::OUT)),
                State::Gone => {}
            }
        }
        fds
    }

    /// How long to wait for them at most, of the `usual` time.
    pub(crate) fn timeout(&self, usual: Duration) -> Duration {
        let exits = self
            .askers
            .iter()
            .any(|asker| matches!(&asker.state, State::Running(call) if call.only_exit()));
        if exits { usual.min(EXIT_POLL) } else { usual }
    }

    /// The launcher stops: calls end after `grace` (the module documentation).
    pub(crate) fn stop(&mut self, grace: Duration) {
        if self.until.is_none() {
            self.until = Some(
                Instant::now()
                    .checked_add(grace)
                    .unwrap_or_else(Instant::now),
            );
        }
    }

    /// Nobody asks any more. A program that still runs is told to end.
    pub(crate) fn close(&mut self) {
        for asker in self.askers.drain(..) {
            if let State::Running(call) = asker.state {
                let _ = exec::terminate_group(&call.child);
                self.left.push(call.child);
            }
        }
        self.left
            .retain_mut(|child| matches!(child.try_wait(), Ok(None)));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread::JoinHandle;

    use rbw_signerlink::{AskError, Signer, SignerClient};

    use super::*;

    /// A directory with a signer in it, which is a script.
    struct Script {
        dir: PathBuf,
    }

    impl Script {
        fn new(body: &str) -> Self {
            static COUNT: AtomicUsize = AtomicUsize::new(0);
            let name = format!(
                "rbw-signer-{}-{}",
                std::process::id(),
                COUNT.fetch_add(1, Ordering::Relaxed)
            );
            let dir = std::env::temp_dir().join(name);
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(
                dir.join("signer.sh"),
                format!("dir='{}'\n{body}\n", dir.display()),
            )
            .unwrap();
            Self { dir }
        }

        fn command(&self) -> Vec<u8> {
            format!("/bin/sh {}/signer.sh", self.dir.display()).into_bytes()
        }

        fn broker(&self) -> Broker {
            Broker::new(self.command(), "regtest")
        }

        fn read(&self, name: &str) -> Vec<u8> {
            std::fs::read(self.dir.join(name)).unwrap()
        }

        /// The process id the script has written.
        fn pid(&self, broker: &mut Broker) -> i32 {
            let path = self.dir.join("pid");
            pump(broker, || path.exists());
            std::fs::read_to_string(path)
                .unwrap()
                .trim()
                .parse()
                .unwrap()
        }
    }

    impl Drop for Script {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// The loop of the launcher, until `done`.
    fn pump(broker: &mut Broker, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !done() {
            assert!(Instant::now() < deadline, "nothing came of it");
            broker.turn();
            let timeout = Timespec::try_from(broker.timeout(Duration::from_millis(25))).unwrap();
            let mut fds = broker.descriptors();
            let _ = poll(&mut fds, Some(&timeout));
        }
    }

    type Asked = JoinHandle<Result<Reply, AskError>>;

    fn connect(broker: &mut Broker) -> SignerClient {
        let (ours, theirs) = link().unwrap();
        broker.serve(ours);
        SignerClient::new(theirs)
    }

    fn start(client: SignerClient, request: Request) -> Asked {
        std::thread::spawn(move || client.ask(&request))
    }

    fn finish(broker: &mut Broker, asked: Asked) -> Reply {
        pump(broker, || asked.is_finished());
        asked.join().unwrap().unwrap()
    }

    fn ask(broker: &mut Broker, request: Request) -> Reply {
        let client = connect(broker);
        let asked = start(client, request);
        finish(broker, asked)
    }

    fn fingerprint() -> Fingerprint {
        Fingerprint::new(b"00000001").unwrap()
    }

    fn sign(psbt: Vec<u8>) -> Request {
        Request::SignTransaction {
            fingerprint: fingerprint(),
            psbt,
        }
    }

    fn account(account: u32) -> Request {
        Request::GetDescriptors {
            fingerprint: fingerprint(),
            account,
        }
    }

    /// What the script's line came to.
    fn line(body: &str) -> Vec<u8> {
        match ask(&mut Script::new(body).broker(), account(0)) {
            Reply::Line(line) => line,
            Reply::Failed(text) => panic!("failed: {}", String::from_utf8_lossy(&text)),
            Reply::Enumerated { .. } => panic!("the line of enumerate"),
        }
    }

    /// The text of a call that came to nothing, with the directory left out.
    fn failure_of(script: &Script, request: Request) -> String {
        match ask(&mut script.broker(), request) {
            Reply::Failed(text) => {
                let text = String::from_utf8(text).unwrap();
                text.replace(script.dir.to_str().unwrap(), "DIR")
            }
            _ => panic!("it did not fail"),
        }
    }

    fn failure(body: &str) -> String {
        failure_of(&Script::new(body), Request::Enumerate)
    }

    fn is_running(pid: i32) -> bool {
        // One that has ended and is not waited for yet is a zombie.
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .is_ok_and(|stat| !stat.contains(") Z "))
    }

    #[test]
    fn command_lines_are_cores() {
        let of = |command: &str, request: &Request| {
            let (argv, input) = command_line(command.as_bytes(), "signet", request);
            let argv: Vec<_> = argv
                .into_iter()
                .map(|word| String::from_utf8(word).unwrap())
                .collect();
            (argv, String::from_utf8(input).unwrap())
        };
        let request = Request::DisplayAddress {
            fingerprint: fingerprint(),
            descriptor: "raw(00)#x; rm -rf $HOME `id` --chain main\"'".to_owned(),
        };
        assert_eq!(
            of("hwi.py", &request),
            (
                vec![
                    "hwi.py".to_owned(),
                    "--fingerprint".to_owned(),
                    "00000001".to_owned(),
                    "--chain".to_owned(),
                    "signet".to_owned(),
                    "displayaddress".to_owned(),
                    "--desc".to_owned(),
                    // One word, whatever is in it.
                    "raw(00)#x; rm -rf $HOME `id` --chain main\"'".to_owned(),
                ],
                String::new()
            )
        );
        assert_eq!(
            of("a b", &account(7)).0.join("|"),
            "a|b|--fingerprint|00000001|--chain|signet|getdescriptors|--account|7"
        );
        let (argv, input) = of("a", &sign(b"psbt\xff".to_vec()));
        assert_eq!(
            argv.join("|"),
            "a|--stdin|--fingerprint|00000001|--chain|signet"
        );
        assert_eq!(input, "signtx cHNidP8=");
        // Core's split leaves empty words in, and knows no quotes.
        assert_eq!(
            of("a  b\t'c d' ", &Request::Enumerate).0,
            ["a", "", "b", "'c", "d'", "", "enumerate"]
        );
        assert_eq!(of(" ", &Request::Enumerate).0, ["", "", "enumerate"]);
    }

    #[test]
    fn the_program_gets_its_words_and_its_input() {
        let script = Script::new(
            "for word in \"$@\"; do echo \"$word\"; done > \"$dir/words\"\ncat > \"$dir/input\"\npwd > \"$dir/cwd\"\necho '{}'",
        );
        let reply = ask(
            &mut script.broker(),
            Request::DisplayAddress {
                fingerprint: fingerprint(),
                descriptor: "raw(00)#x; id".to_owned(),
            },
        );
        assert!(reply == Reply::Line(b"{}".to_vec()));
        assert_eq!(
            script.read("words"),
            b"--fingerprint\n00000001\n--chain\nregtest\ndisplayaddress\n--desc\nraw(00)#x; id\n"
        );
        assert_eq!(script.read("input"), b"");
        let here = std::env::current_dir().unwrap();
        assert_eq!(
            String::from_utf8(script.read("cwd")).unwrap().trim(),
            here.to_str().unwrap()
        );
        // More than a pipe holds.
        let psbt: Vec<u8> = (0..1_000_000_u32).flat_map(u32::to_be_bytes).collect();
        let reply = ask(&mut script.broker(), sign(psbt.clone()));
        assert!(reply == Reply::Line(b"{}".to_vec()));
        assert!(script.read("input") == format!("signtx {}", encode_base64(&psbt)).into_bytes());
        // The command is told with the line of enumerate, and with no other.
        let reply = ask(&mut script.broker(), Request::Enumerate);
        assert!(
            reply
                == Reply::Enumerated {
                    command: script.command(),
                    line: b"{}".to_vec()
                }
        );
        assert_eq!(script.read("words"), b"enumerate\n");
    }

    #[test]
    fn a_link_serves_one_call_after_the_other() {
        let script = Script::new("echo $5$7");
        let mut broker = script.broker();
        let client = connect(&mut broker);
        let asked = std::thread::spawn(move || {
            (0..20).map(|n| client.ask(&account(n))).collect::<Vec<_>>()
        });
        pump(&mut broker, || asked.is_finished());
        for (n, reply) in asked.join().unwrap().into_iter().enumerate() {
            assert!(reply == Ok(Reply::Line(format!("getdescriptors{n}").into_bytes())));
        }
        // The asker is gone, and nothing is left of it.
        broker.turn();
        assert!(broker.askers.is_empty() && broker.left.is_empty());
    }

    #[test]
    fn the_first_line_is_kept_as_it_is() {
        assert_eq!(line("printf '{}'"), b"{}");
        assert_eq!(line("printf '[1]\\n[2]\\n'"), b"[1]");
        assert_eq!(line(":"), b"");
        assert_eq!(line("printf '\\n{}'"), b"");
        assert_eq!(line("printf 'a\\r\\n'"), b"a\r");
        assert_eq!(line("printf '\\377\\000\\001x'"), b"\xff\0\x01x");
        assert_eq!(line("echo noise >&2; echo a"), b"a");
        // Megabytes of one line, and megabytes after it.
        let long = line("head -c 5000000 /dev/zero | tr '\\0' x; echo; echo rest");
        assert!(long.len() == 5_000_000 && long.iter().all(|byte| *byte == b'x'));
        let first = line("echo first; head -c 5000000 /dev/zero; head -c 5000000 /dev/zero >&2");
        assert_eq!(first, b"first");
    }

    #[test]
    fn a_program_that_fails() {
        assert_eq!(
            failure("echo out; echo one >&2; echo two >&2; exit 2"),
            "RunCommandParseJSON error: process(/bin/sh DIR/signer.sh enumerate) returned 2: one\n"
        );
        assert_eq!(
            failure("exit 255"),
            "RunCommandParseJSON error: process(/bin/sh DIR/signer.sh enumerate) returned 255: \n"
        );
        // The number of the signal.
        assert_eq!(
            failure("kill -9 $$"),
            "RunCommandParseJSON error: process(/bin/sh DIR/signer.sh enumerate) returned 9: \n"
        );
        // What it wrote on its way is none of the text's.
        let script = Script::new("printf 'out\\377'; printf 'a\\r\\nb' >&2; exit 1");
        assert_eq!(
            failure_of(&script, account(3)),
            "RunCommandParseJSON error: process(/bin/sh DIR/signer.sh --fingerprint 00000001 --chain regtest getdescriptors --account 3) returned 1: a\r\n"
        );
        // The PSBT is on no command line.
        assert_eq!(
            failure_of(&script, sign(b"psbt".to_vec())),
            "RunCommandParseJSON error: process(/bin/sh DIR/signer.sh --stdin --fingerprint 00000001 --chain regtest) returned 1: a\r\n"
        );
    }

    #[test]
    fn a_program_that_cannot_be_started() {
        let of = |command: &[u8]| {
            let mut broker = Broker::new(command.to_vec(), "regtest");
            match ask(&mut broker, Request::Enumerate) {
                Reply::Failed(text) => String::from_utf8(text).unwrap(),
                other => panic!("{other:?}"),
            }
        };
        let missing = "execve failed: No such file or directory (2)";
        assert_eq!(of(b"fake-signer.py"), missing);
        assert_eq!(of(b"/nonexistent/signer --flag"), missing);
        assert_eq!(of(b" "), missing);
        assert_eq!(of(b"\0"), missing);
        assert_eq!(of(b"/"), "execve failed: Permission denied (13)");
        // A word ends at its first zero byte, and a name is searched for in PATH.
        assert!(
            ask(
                &mut Broker::new(b"echo\0x a\0b".to_vec(), "main"),
                account(1)
            ) == Reply::Line(
                b"a --fingerprint 00000001 --chain main getdescriptors --account 1".to_vec()
            )
        );
    }

    #[test]
    fn a_program_that_does_not_read_its_input() {
        let script = Script::new("exec <&-; echo '{}'");
        assert!(ask(&mut script.broker(), sign(vec![7; 3_000_000])) == Reply::Line(b"{}".to_vec()));
        let script = Script::new("echo no >&2; exit 4");
        assert!(failure_of(&script, sign(vec![7; 3_000_000])).ends_with(" returned 4: no\n"));
    }

    #[test]
    fn a_program_that_writes_without_end() {
        for body in ["yes", "yes >&2", "cat /dev/zero"] {
            let script = Script::new(&format!(
                "echo $$ > \"$dir/pid.new\"; mv \"$dir/pid.new\" \"$dir/pid\"; exec {body}"
            ));
            let mut broker = script.broker();
            let reply = ask(&mut broker, Request::Enumerate);
            assert!(reply == failed(TOO_MUCH), "{body}");
            let pid = script.pid(&mut broker);
            pump(&mut broker, || !is_running(pid));
            broker.turn();
            assert!(broker.left.is_empty());
        }
    }

    #[test]
    fn its_exit_is_waited_for() {
        let asked = Instant::now();
        assert!(failure("exec <&- >&- 2>&-; sleep 0.3; exit 3").ends_with(" returned 3: \n"));
        // So is the end of its output, whoever writes it.
        assert_eq!(line("(sleep 0.3; echo late) &"), b"late");
        assert!(asked.elapsed() >= Duration::from_millis(600));
    }

    #[test]
    fn a_process_group_of_its_own() {
        let words = line("read -r stat < /proc/$$/stat; set -- $stat; echo $1 $5");
        let words = String::from_utf8(words).unwrap();
        let (pid, group) = words.split_once(' ').unwrap();
        assert_eq!(pid, group);
    }

    #[test]
    fn a_signer_that_hangs_holds_up_nobody_else() {
        let hanging = Script::new("[ $7 = 1 ] && exec sleep 600\necho $7");
        let mut broker = hanging.broker();
        let client = connect(&mut broker);
        let hung = start(client, account(1));
        for n in [2, 3] {
            let reply = ask(&mut broker, account(n));
            assert!(reply == Reply::Line(n.to_string().into_bytes()));
        }
        assert!(!hung.is_finished());
        broker.stop(Duration::ZERO);
        assert!(finish(&mut broker, hung) == failed(STOPPED));
    }

    #[test]
    fn a_stop_ends_the_calls_that_run_after_its_grace() {
        let hold = "echo $$ > \"$dir/pid.new\"; mv \"$dir/pid.new\" \"$dir/pid\"";
        let script = Script::new(&format!(
            "[ $7 = 1 ] || {{ echo $7; exit; }}\n{hold}\nsleep 600"
        ));
        let mut broker = script.broker();
        let client = connect(&mut broker);
        let hung = start(client, account(1));
        let pid = script.pid(&mut broker);
        let told = Instant::now();
        broker.stop(Duration::from_millis(500));
        // A second time does not give more time.
        broker.stop(Duration::from_secs(600));
        // Until then everything goes on: a call that has begun may ask more than once.
        assert!(ask(&mut broker, account(5)) == Reply::Line(b"5".to_vec()));
        assert!(!hung.is_finished());
        assert!(finish(&mut broker, hung) == failed(STOPPED));
        assert!(told.elapsed() >= Duration::from_millis(500));
        // The program and what it started are told to end, and reaped.
        pump(&mut broker, || !is_running(pid));
        // After it nothing is started.
        assert!(ask(&mut broker, account(5)) == failed(STOPPED));
    }

    #[test]
    fn a_program_that_does_not_heed_its_end_is_left() {
        let script = Script::new(
            "trap '' TERM\necho $$ > \"$dir/pid.new\"; mv \"$dir/pid.new\" \"$dir/pid\"\nwhile [ ! -e \"$dir/end\" ]; do sleep 0.01; done",
        );
        let mut broker = script.broker();
        let client = connect(&mut broker);
        let hung = start(client, Request::Enumerate);
        let pid = script.pid(&mut broker);
        let told = Instant::now();
        broker.stop(Duration::ZERO);
        assert!(finish(&mut broker, hung) == failed(STOPPED));
        assert!(told.elapsed() < Duration::from_secs(30));
        assert!(is_running(pid) && broker.left.len() == 1);
        std::fs::write(script.dir.join("end"), b"").unwrap();
        pump(&mut broker, || !is_running(pid));
    }

    #[test]
    fn an_asker_that_goes_away_ends_its_call() {
        let script = Script::new(
            "echo $$ > \"$dir/pid.new\"; mv \"$dir/pid.new\" \"$dir/pid\"\nexec sleep 600",
        );
        let mut broker = script.broker();
        let (ours, mut theirs) = link().unwrap();
        broker.serve(ours);
        theirs
            .write_all(&rbw_signerlink::request_frame(&Request::Enumerate).unwrap())
            .unwrap();
        // What else it sent does not hide that it is gone.
        theirs.write_all(b"more").unwrap();
        let pid = script.pid(&mut broker);
        assert!(is_running(pid));
        drop(theirs);
        pump(&mut broker, || !is_running(pid));
        broker.turn();
        assert!(broker.askers.is_empty() && broker.left.is_empty());
    }

    #[test]
    fn a_broken_request_ends_its_link_alone() {
        let script = Script::new("echo '{}'");
        let mut broker = script.broker();
        for bytes in [
            b"\xff\xff\xff\xff".as_slice(),
            b"\0\0\0\0",
            b"\0\0\0\x01\x09",
            b"\0\0\0\x0a\x0100000001!",
        ] {
            let (ours, mut theirs) = link().unwrap();
            broker.serve(ours);
            theirs.write_all(bytes).unwrap();
            pump(&mut broker, || hung_up(&theirs));
        }
        // One that stops in the middle of a request is waited for, and holds up nobody.
        let (ours, mut theirs) = link().unwrap();
        broker.serve(ours);
        theirs.write_all(b"\0\0").unwrap();
        assert!(ask(&mut broker, account(0)) == Reply::Line(b"{}".to_vec()));
        drop(theirs);
        // Let go once the broker has seen the hang-up, which a turn need not see at once (gate of 2026-12-06).
        let deadline = Instant::now() + Duration::from_secs(60);
        while !broker.askers.is_empty() {
            assert!(Instant::now() < deadline, "a link that hung up is kept");
            broker.turn();
            let timeout = Timespec::try_from(broker.timeout(Duration::from_millis(25))).unwrap();
            let mut fds = broker.descriptors();
            let _ = poll(&mut fds, Some(&timeout));
        }
    }

    #[test]
    fn closing_tells_a_program_to_end() {
        let script = Script::new(
            "echo $$ > \"$dir/pid.new\"; mv \"$dir/pid.new\" \"$dir/pid\"\nexec sleep 600",
        );
        let mut broker = script.broker();
        let client = connect(&mut broker);
        let hung = start(client, Request::Enumerate);
        let pid = script.pid(&mut broker);
        broker.close();
        assert_eq!(hung.join().unwrap(), Err(AskError::Gone));
        pump(&mut broker, || !is_running(pid));
    }

    #[test]
    fn nothing_is_shown() {
        let broker = Broker::new(b"secret command".to_vec(), "main");
        assert_eq!(format!("{broker:?}"), "Broker(0 links)");
    }
}
