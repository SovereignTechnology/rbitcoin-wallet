//! A process of our own that the launcher starts and talks to over a control channel (`spec/07-launcher.md`
//! section 10b, LA-209 to LA-216): the edge, `rbw-util` and `rbw-chain`. How a child is started, watched and stopped is
//! here; what is said to it in between is the module [`edge`](crate::edge)'s.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rbw_args::ArgsManager;
use rbw_ipc::{
    CHILD_FRAME_LIMIT, HelloMismatch, Message, MessageReader, RecvError, Role, SendError,
    write_file_handle, write_listener, write_message, write_message_now, write_worker_link,
};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;

use crate::exec;
use crate::files::sys_error_string;
use crate::log::Level;
use crate::managed::{ManagedNode, describe};
use crate::signals::Signals;
use crate::start::StartContext;

/// How long a child whose control channel has ended may take to exit before it is killed.
const EXIT_AFTER_CLOSE: Duration = Duration::from_secs(10);

/// How long a child that was told `shutdown` may take to exit before it is killed (LA-010): a wallet
/// process that does not answer is killed rather than hold the stop forever. The wallet honours
/// `shutdown` by draining its calls and closing; a rescan or a signature that is not interrupted
/// outlasts this and is killed — SQLite commits are atomic, so the wallet recovers on the next start.
const EXIT_AFTER_SHUTDOWN: Duration = Duration::from_secs(60);

/// How often a stop that takes its time is logged (as LA-069 has it for the node).
const REPORT_INTERVAL: Duration = Duration::from_secs(10);

/// The longest line of a child's standard error that is logged as one: a longer one is cut there,
/// and the rest is logged as lines of their own.
const MAX_LINE: u64 = 64 * 1024;

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_bytes()
}

/// Whether a failed read or write of the control channel means that the child closed its end: `EPIPE`,
/// or `ECONNRESET` when it closed with bytes of the launcher's unread.
fn peer_gone(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
    )
}

/// How long a message that has begun to arrive may take to be whole, before the loop goes on without it.
const READ: Duration = Duration::from_millis(1);

/// Whether reading from this channel would not wait: there are bytes, or it has ended.
fn readable(channel: &UnixStream) -> bool {
    let mut fds = [PollFd::new(channel, PollFlags::IN)];
    matches!(poll(&mut fds, Some(&Timespec::default())), Ok(ready) if ready > 0)
}

/// Waits until one of `children` has something to say on its channel or its standard error, or one of
/// `others` is ready, for at most `timeout`. Every child's [`OwnChild::log_lines`] must run in each turn of
/// the loop that calls this: a wake byte it leaves unread makes this return at once.
pub(crate) fn wait_for_any<'a>(
    children: impl Iterator<Item = &'a OwnChild>,
    others: Vec<PollFd<'a>>,
    timeout: Duration,
) {
    let mut fds = others;
    for child in children {
        if child.more {
            return;
        }
        if child.readable {
            fds.push(PollFd::new(&child.channel, PollFlags::IN));
        }
        fds.push(PollFd::new(&child.woken, PollFlags::IN));
    }
    let Ok(timeout) = Timespec::try_from(timeout) else {
        return;
    };
    // An interruption is a signal, and those are looked at next.
    let _ = poll(&mut fds, Some(&timeout));
}

/// The binary of a child (`spec/07-launcher.md` section 2.4): `option`, made absolute against the current
/// directory as `-rbwnodebin` is, else `name` in the directory of the launcher's own executable, every
/// link resolved. `PATH` is never searched.
pub(crate) fn own_binary(args: &ArgsManager, option: &str, name: &str) -> Result<PathBuf, Vec<u8>> {
    if args.is_arg_set(option) {
        let given = args
            .get_path_arg(option, Path::new(""))
            .map_err(|error| error.as_bytes().to_vec())?;
        return match std::path::absolute(&given) {
            Ok(path) if !given.as_os_str().is_empty() => Ok(path),
            _ => Err(format!("{option} must be the path of the {name} binary").into_bytes()),
        };
    }
    let beside = std::env::current_exe()
        .ok()
        .and_then(|own| Some(own.parent()?.join(name)));
    beside.ok_or_else(|| {
        format!("Cannot tell where the launcher's own executable is, to find {name} beside it. Specify {option}.")
            .into_bytes()
    })
}

/// The thread `<name>-stderr`: every line of the child's standard error, without its line feed, to
/// `lines`, until the pipe ends (LA-214), and after the lines of each read a byte to `wake`, which the main loop
/// waits on ([`wait_for_any`]). It never waits for the main thread: `wake` does not block, and when it is full a
/// byte is waiting there already. It holds `relay` from the moment it takes bytes out of the pipe until their
/// lines are queued, so that whoever holds `relay` and finds the pipe empty knows that every line written before
/// is queued ([`OwnChild::read`]). `stderr` does not block.
///
/// The lines of a read are queued before the next read, not once the pipe is empty: a child that writes faster
/// than this reads never lets the pipe empty, and what it writes, with line feeds or without, would otherwise pile
/// up here until it stops. So what is held of a line not yet ended stays below [`MAX_LINE`] and one read.
fn read_lines(
    stderr: &OwnedFd,
    relay: &Mutex<()>,
    lines: &SyncSender<Vec<u8>>,
    mut wake: UnixStream,
    dropped: &std::sync::atomic::AtomicU64,
) {
    let mut pending = Vec::new();
    let mut chunk = vec![0_u8; 64 * 1024];
    loop {
        let mut fds = [PollFd::new(stderr, PollFlags::IN)];
        match poll(&mut fds, None) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(_) => return,
        }
        let guard = relay.lock().unwrap_or_else(PoisonError::into_inner);
        let ended = loop {
            match rustix::io::read(stderr, &mut chunk) {
                Ok(0) => break true,
                Ok(got) => {
                    pending.extend_from_slice(&chunk[..got]);
                    if queue_lines(&mut pending, false, lines, dropped) {
                        let _ = wake.write(&[0]);
                    }
                }
                Err(Errno::AGAIN) => break false,
                Err(Errno::INTR) => {}
                Err(_) => break true,
            }
        };
        let queued = queue_lines(&mut pending, ended, lines, dropped);
        drop(guard);
        if queued {
            let _ = wake.write(&[0]);
        }
        if ended {
            return;
        }
    }
}

/// Queues the lines [`take_line`] finds in `pending`; whether there was one.
fn queue_lines(
    pending: &mut Vec<u8>,
    ended: bool,
    lines: &SyncSender<Vec<u8>>,
    dropped: &std::sync::atomic::AtomicU64,
) -> bool {
    let mut queued = false;
    while let Some(line) = take_line(pending, ended) {
        // The receiver gone (the launcher is stopping) still has the pipe read empty. A full queue drops the
        // line rather than block here: the launcher drains it every loop turn, so this is a bound, not a loss,
        // and the drop is counted for the log.
        if lines.try_send(line).is_err() {
            dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        queued = true;
    }
    queued
}

/// The next line of `pending`, without its line feed: one of at most [`MAX_LINE`] bytes, the line feed counted, is
/// cut there; what is left at the end of the pipe is a line of its own.
fn take_line(pending: &mut Vec<u8>, ended: bool) -> Option<Vec<u8>> {
    let most = usize::try_from(MAX_LINE).unwrap_or(usize::MAX);
    match pending.iter().take(most).position(|byte| *byte == b'\n') {
        Some(at) => {
            let mut line: Vec<u8> = pending.drain(..=at).collect();
            line.pop();
            Some(line)
        }
        None if pending.len() >= most => Some(pending.drain(..most).collect()),
        None if ended && !pending.is_empty() => Some(std::mem::take(pending)),
        None => None,
    }
}

/// How long a read waits at most for the thread `<name>-stderr` to empty the pipe ([`OwnChild::read`]): it does so
/// at once unless it has ended, which only the pipe's end does.
const SYNC_AT_MOST: Duration = Duration::from_millis(200);

/// The log rate limit for one child: `LINES_PER_MINUTE` lines per window, the rest dropped and counted.
#[derive(Debug)]
struct LogRate {
    window: std::time::Instant,
    lines: u32,
    dropped: u64,
}

impl LogRate {
    const LINES_PER_MINUTE: u32 = 10_000;

    fn new() -> Self {
        Self {
            window: std::time::Instant::now(),
            lines: 0,
            dropped: 0,
        }
    }
}

impl Default for LogRate {
    fn default() -> Self {
        Self::new()
    }
}

/// A child process and its control channel.
#[derive(Debug)]
pub(crate) struct OwnChild {
    /// Its name in the launcher's lines and in `debug.log` (LA-214).
    name: &'static str,
    program: PathBuf,
    child: Child,
    /// The exit status, once the child has been waited for.
    exited: Option<ExitStatus>,
    /// The launcher's end of the channel, for writing; [`OwnChild::reader`] reads a clone.
    channel: UnixStream,
    reader: MessageReader,
    /// Whether the channel can still be read: not after its end or a broken frame.
    readable: bool,
    /// Whether its configuration was sent: from then on `shutdown` is how the child is stopped.
    pub(crate) configured: bool,
    /// Whether a failure of the child has been reported: its end is then not judged again.
    pub(crate) failed: bool,
    /// Whether it was killed here.
    killed: bool,
    /// Whether [`OwnChild::unexpected_end`] found that the signal which asked the launcher to shut down ended it before
    /// it had its configuration ([`OwnChild::stop_end_text`]): the error it gave is then no failure of the launcher's.
    pub(crate) went_with_stop: bool,
    /// Whether `shutdown` has been sent.
    asked: bool,
    /// Whether the last [`OwnChild::read_ready`] had a message: there may be another that no poll would show.
    more: bool,
    lines: Receiver<Vec<u8>>,
    /// The log rate limit: at most this many lines per minute are written per child, the rest are dropped and counted.
    log_rate: LogRate,
    /// Lines dropped because the queue was full.
    dropped: Arc<AtomicU64>,
    /// Readable when the thread that reads the child's standard error has queued a line: the loop waits on it
    /// beside the channel ([`wait_for_any`]), so that a line reaches `debug.log` as it is written, and not one
    /// turn later. Core writes its own lines before it acts on what they say, and its tests read `debug.log`
    /// at once after a reply (`core:test/functional/test_framework/test_node.py:612-642`, `timeout=0`).
    woken: UnixStream,
    /// The other end, which the thread writes to through a clone: kept here so that [`OwnChild::woken`] never
    /// reads an end of file once the thread has ended, which a poll would report as ready on every turn.
    _waker: UnixStream,
    stderr: Option<JoinHandle<()>>,
    /// The read end of the standard error pipe, to see whether bytes are left in it, and the lock the thread that
    /// reads it holds while it queues their lines ([`read_lines`]).
    relay: Option<(OwnedFd, Arc<Mutex<()>>)>,
}

impl OwnChild {
    /// LA-209: the socket pair, the child with its end as its standard input, the reader of its standard
    /// error. The child is `program`; `name` is what it is called.
    pub(crate) fn start(name: &'static str, program: PathBuf) -> Result<OwnChild, Vec<u8>> {
        let failed = |what: &str, error: &io::Error| {
            let reason = sys_error_string(error);
            cat(&[
                b"Unable to start ",
                name.as_bytes(),
                b" '",
                bytes(&program),
                b"': ",
                what.as_bytes(),
                reason.as_bytes(),
            ])
        };
        let (channel, theirs) =
            UnixStream::pair().map_err(|error| failed("socket pair: ", &error))?;
        let reading = channel
            .try_clone()
            .map_err(|error| failed("socket pair: ", &error))?;
        let mut child = exec::spawn_child(&program, OwnedFd::from(theirs))
            .map_err(|error| failed("", &error))?;
        // A bounded queue: a line read while it is full is dropped and counted (`read_lines`) instead of growing
        // memory without end, and the rate limit below caps the log itself (LA-214).
        let (sender, lines) = mpsc::sync_channel(4096);
        let dropped = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let wake_pair = UnixStream::pair().and_then(|(waker, woken)| {
            waker.set_nonblocking(true)?;
            woken.set_nonblocking(true)?;
            let wake = waker.try_clone()?;
            Ok((waker, woken, wake))
        });
        let (waker, woken, wake) = match wake_pair {
            Ok(ends) => ends,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(failed("socket pair: ", &error));
            }
        };
        let relay = Arc::new(Mutex::new(()));
        let thread = child.stderr.take().map(|stderr| {
            let stderr = OwnedFd::from(stderr);
            rustix::io::ioctl_fionbio(&stderr, true)?;
            let seen = stderr.try_clone()?;
            let held = Arc::clone(&relay);
            let dropped_for_thread = Arc::clone(&dropped);
            let handle = std::thread::Builder::new()
                .name(format!("{name}-stderr"))
                .spawn(move || read_lines(&stderr, &held, &sender, wake, &dropped_for_thread))?;
            io::Result::Ok((handle, seen))
        });
        let (stderr, relay) = match thread {
            Some(Ok((handle, seen))) => (Some(handle), Some((seen, relay))),
            Some(Err(error)) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(failed("cannot start a thread: ", &error));
            }
            None => (None, None),
        };
        Ok(OwnChild {
            name,
            program,
            child,
            exited: None,
            channel,
            reader: MessageReader::new(reading, CHILD_FRAME_LIMIT),
            readable: true,
            configured: false,
            failed: false,
            killed: false,
            went_with_stop: false,
            asked: false,
            more: false,
            lines,
            log_rate: LogRate::new(),
            dropped,
            woken,
            _waker: waker,
            stderr,
            relay,
        })
    }

    /// Bounds each write to the child's channel: one that the child does not take in `at_most` fails, as a broken
    /// channel does, instead of holding the launcher (`06` SE-024).
    pub(crate) fn bound_writes(&self, at_most: Duration) -> io::Result<()> {
        self.channel.set_write_timeout(Some(at_most))
    }

    /// The child's process id, for the line that says it was started.
    pub(crate) fn pid(&self) -> u32 {
        self.child.id()
    }

    /// The text for a child whose `hello` is not the one that is expected (LA-210, LA-217).
    pub(crate) fn mismatch(&mut self, mismatch: &HelloMismatch) -> Vec<u8> {
        self.failed = true;
        cat(&[
            b"Cannot use ",
            self.name.as_bytes(),
            b" '",
            bytes(&self.program),
            format!("': {mismatch}").as_bytes(),
        ])
    }

    /// The text for a child that did not send `what` by the deadline (LA-210).
    pub(crate) fn late(&mut self, what: &str) -> Vec<u8> {
        self.failed = true;
        format!("{} did not send {what} in time.", self.name).into_bytes()
    }

    /// Writes what the child wrote to its standard error into `debug.log` (LA-214). The wake bytes go first: a
    /// line queued after them leaves a byte of its own, so none waits for the next turn unseen. Lines beyond
    /// [`LogRate::LINES_PER_MINUTE`] per minute are dropped and counted; one line at window end says how many.
    pub(crate) fn log_lines(&mut self, context: &mut StartContext<'_>) {
        let mut sink = [0_u8; 256];
        while matches!((&self.woken).read(&mut sink), Ok(got) if got > 0) {}
        let dropped = self.dropped.swap(0, Ordering::Relaxed);
        if dropped > 0 {
            self.log_rate.dropped = self.log_rate.dropped.saturating_add(dropped);
        }
        let now = std::time::Instant::now();
        if now.duration_since(self.log_rate.window) >= std::time::Duration::from_secs(60) {
            if self.log_rate.dropped > 0 {
                context.log_child(
                    self.name,
                    format!(
                        "{} lines dropped (log is rate limited or the queue was full)",
                        self.log_rate.dropped
                    )
                    .as_bytes(),
                );
            }
            self.log_rate = LogRate::new();
        }
        while let Ok(line) = self.lines.try_recv() {
            if self.log_rate.lines < LogRate::LINES_PER_MINUTE {
                self.log_rate.lines += 1;
                context.log_child(self.name, &line);
            } else {
                self.log_rate.dropped += 1;
            }
        }
    }

    /// Sends a message in the bring-up. A write that finds the child gone is the child's end, reported with
    /// its exit status as a read would report it (LA-213).
    pub(crate) fn deliver(
        &mut self,
        context: &mut StartContext<'_>,
        message: &Message,
    ) -> Result<(), Vec<u8>> {
        let sent = write_message(&self.channel, message);
        self.delivered(context, sent)
    }

    /// Answers a question the child asked (`log_sync`, `wallet_opened`, `wallet_closed`) and waits for nothing: a child
    /// that reads its channel has room for the answer, as it asks again only after it has read the last one. One whose
    /// channel has no room does not read it: it is killed, and that is its failure (`06` SE-024).
    pub(crate) fn answer(
        &mut self,
        context: &mut StartContext<'_>,
        message: &Message,
    ) -> Result<(), Vec<u8>> {
        let outcome = match write_message_now(&self.channel, message) {
            Ok(true) => return Ok(()),
            Ok(false) => {
                self.failed = true;
                Err(format!("{} does not read its control channel.", self.name).into_bytes())
            }
            Err(error) => self.delivered(context, Err(error)),
        };
        self.kill();
        outcome
    }

    /// [`OwnChild::deliver`] of a `worker_link`: the child's end of its pair to `peer` (`06` SE-023).
    pub(crate) fn deliver_link(
        &mut self,
        context: &mut StartContext<'_>,
        peer: Role,
        link: UnixStream,
    ) -> Result<(), Vec<u8>> {
        let sent = write_worker_link(&self.channel, peer, link);
        self.delivered(context, sent)
    }

    /// [`OwnChild::deliver`] of a `listener`: a socket the launcher bound to `addr` and listens on, for the edge to
    /// accept on (`spec/01-transport.md` TR-001). The launcher's copy stays its own.
    pub(crate) fn deliver_listener(
        &mut self,
        context: &mut StartContext<'_>,
        addr: SocketAddr,
        listener: BorrowedFd<'_>,
    ) -> Result<(), Vec<u8>> {
        let sent = write_listener(&self.channel, addr, listener);
        self.delivered(context, sent)
    }

    /// Hands the child the file a client named for request `id`, or why there is none (`spec/06-security.md` SE-053).
    pub(crate) fn deliver_file(
        &mut self,
        context: &mut StartContext<'_>,
        id: u64,
        file: Result<OwnedFd, crate::handoff::Refusal>,
    ) -> Result<(), Vec<u8>> {
        let sent = match file {
            Ok(file) => write_file_handle(&self.channel, id, file),
            Err((errno, stage)) => {
                let errno = u32::try_from(errno.raw_os_error()).unwrap_or(0);
                write_message(&self.channel, &Message::FileRefused { id, errno, stage })
            }
        };
        self.delivered(context, sent)
    }

    fn delivered(
        &mut self,
        context: &mut StartContext<'_>,
        sent: Result<(), SendError>,
    ) -> Result<(), Vec<u8>> {
        match sent {
            Ok(()) => Ok(()),
            Err(SendError::Io(error)) if peer_gone(&error) => Err(self.unexpected_end(context)),
            Err(error) => {
                self.failed = true;
                let name = self.name;
                let text = format!("Cannot write to the control channel of {name}: {error}");
                Err(text.into_bytes())
            }
        }
    }

    /// The child's exit status, if it has exited.
    pub(crate) fn try_exit(&mut self) -> Result<Option<ExitStatus>, Vec<u8>> {
        if self.exited.is_none() {
            self.exited = self.child.try_wait().map_err(|error| {
                let reason = sys_error_string(&error);
                format!("Cannot wait for {}: {reason}", self.name).into_bytes()
            })?;
        }
        Ok(self.exited)
    }

    /// Kills the child, if it still runs, and waits for it. Only a child whose channel is gone, or that
    /// failed to start, is killed.
    pub(crate) fn kill(&mut self) {
        if self.exited.is_none() {
            self.killed = true;
            let _ = self.child.kill();
            self.exited = self.child.wait().ok();
        }
    }

    /// Reads one message for at most `timeout`; `None` when none came. A channel that cannot be read
    /// any more is waited on for `timeout` all the same, so that this paces a loop. A message is given only once
    /// the lines the child wrote to its standard error before it are in `debug.log`: Core writes its lines before it
    /// acts, and the launcher's own lines about the message come after them.
    pub(crate) fn read(
        &mut self,
        context: &mut StartContext<'_>,
        timeout: Duration,
    ) -> Result<Option<Message>, RecvError> {
        if !self.readable {
            std::thread::sleep(timeout);
            return Ok(None);
        }
        match self.reader.read_message(Some(timeout)) {
            Ok(message) => {
                self.sync_lines();
                self.log_lines(context);
                Ok(Some(message))
            }
            Err(RecvError::TimedOut) => Ok(None),
            // A peer that exits with the launcher's bytes unread resets the socket: that is its end too.
            Err(RecvError::Io(error)) if peer_gone(&error) => {
                self.readable = false;
                Err(RecvError::Closed)
            }
            Err(error) => {
                self.readable = false;
                Err(error)
            }
        }
    }

    /// The next message that is there, without waiting for one; as [`OwnChild::read`], after the lines before it.
    pub(crate) fn read_ready(
        &mut self,
        context: &mut StartContext<'_>,
    ) -> Result<Option<Message>, RecvError> {
        let message = match self.reader.read_message(Some(Duration::ZERO)) {
            Ok(message) => {
                self.sync_lines();
                self.log_lines(context);
                Ok(Some(message))
            }
            Err(RecvError::TimedOut) if readable(&self.channel) => self.read(context, READ),
            Err(RecvError::TimedOut) => Ok(None),
            Err(error) => {
                self.readable = false;
                Err(error)
            }
        };
        self.more = matches!(message, Ok(Some(_)));
        message
    }

    /// Waits until every line the child wrote to its standard error before now is queued: the pipe is empty while
    /// the thread that reads it is between two reads ([`read_lines`]). Not longer than [`SYNC_AT_MOST`].
    fn sync_lines(&self) {
        let Some((pipe, relay)) = &self.relay else {
            return;
        };
        let begun = Instant::now();
        loop {
            let guard = relay.lock().unwrap_or_else(PoisonError::into_inner);
            let left = rustix::io::ioctl_fionread(pipe).unwrap_or(0);
            drop(guard);
            if left == 0 || begun.elapsed() >= SYNC_AT_MOST {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Once the child is gone: its last lines, the reader thread joined.
    pub(crate) fn finish(&mut self, context: &mut StartContext<'_>) {
        if let Some(handle) = self.stderr.take() {
            // The thread ends at the end of the pipe, which the child's exit closes.
            let _ = handle.join();
        }
        self.log_lines(context);
    }

    /// The child ended, or ended its channel, while it was not asked to (LA-008, LA-213, LA-216). A
    /// child that is still running after its channel ended is killed. Gives the text of the error. When the
    /// signal that asked the launcher to shut down ended the child before it had its configuration, the end
    /// is that shutdown's and not a failure (LA-215): [`OwnChild::went_with_stop`] says so, and the caller
    /// that ends the launcher's start or run with this error goes on with the shutdown instead.
    pub(crate) fn unexpected_end(&mut self, context: &mut StartContext<'_>) -> Vec<u8> {
        self.failed = true;
        let deadline = Instant::now() + EXIT_AFTER_CLOSE;
        let status = loop {
            match self.try_exit() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if Instant::now() < deadline => std::thread::sleep(ManagedNode::POLL),
                Ok(None) | Err(_) => break None,
            }
        };
        if status.is_none() {
            self.kill();
        }
        self.finish(context);
        self.went_with_stop = self.stop_end_text(context.signals).is_some();
        self.end_text_of(status)
    }

    /// The line for a child that the signal which asked the launcher to shut down ended before it had its
    /// configuration (LA-215): SIGINT or SIGTERM, sent to the launcher's process group while the child was
    /// being started and so before it was in a group of its own. `None` for any other end, for a child that
    /// was killed here, and while its end is not seen.
    pub(crate) fn stop_end_text(&self, signals: &Signals) -> Option<Vec<u8>> {
        if self.configured || self.killed {
            return None;
        }
        let signal = signals.stop_signal_of(self.exited?)?;
        let name = self.name;
        Some(format!("{name} was ended by {signal} while it was being started").into_bytes())
    }

    /// The text for a child that ended when it was not asked to, or that had to be killed.
    pub(crate) fn end_text(&self) -> Vec<u8> {
        self.end_text_of(self.exited.filter(|_| !self.killed))
    }

    fn end_text_of(&self, status: Option<ExitStatus>) -> Vec<u8> {
        let name = self.name;
        match status {
            Some(status) => format!("{name} exited unexpectedly ({}).", describe(status)),
            None => {
                format!("{name} ended its control channel and did not exit; it was killed.")
            }
        }
        .into_bytes()
    }

    /// Tells the child `shutdown`, if it has its configuration; [`OwnChild::stop`] waits for it.
    pub(crate) fn ask_to_stop(&mut self) {
        if self.configured && !self.failed && self.try_exit().ok().flatten().is_none() {
            self.asked = write_message(&self.channel, &Message::Shutdown).is_ok();
        }
    }

    /// A failure of the channel itself (LA-210): its text. The child is ended with the channel.
    pub(crate) fn broken(&mut self, error: &RecvError) -> Vec<u8> {
        self.failed = true;
        let _ = self.channel.shutdown(Shutdown::Both);
        format!("{} broke its control channel: {error}", self.name).into_bytes()
    }

    /// A message that is not in its place: its text. The child is ended with the channel.
    pub(crate) fn unexpected(&mut self, message: &Message) -> Vec<u8> {
        self.failed = true;
        let _ = self.channel.shutdown(Shutdown::Both);
        format!(
            "{} sent the control message {} where it has no place",
            self.name,
            message.tag()
        )
        .into_bytes()
    }

    /// LA-010, LA-213, LA-216: `shutdown` to a child that has its configuration, and the wait
    /// for its exit without a deadline. A child that has no configuration yet, or whose failure has
    /// been reported, gets the end of its channel instead, which it takes as `shutdown` (`06` SE-018),
    /// and [`EXIT_AFTER_CLOSE`] before it is killed. `Err` when a child that was told `shutdown` did
    /// not exit with status 0.
    pub(crate) fn stop(&mut self, context: &mut StartContext<'_>) -> Result<(), Vec<u8>> {
        self.stop_with(context, |_| ())
    }

    /// [`Self::stop`], with `meanwhile` again and again until the child has exited.
    pub(crate) fn stop_with(
        &mut self,
        context: &mut StartContext<'_>,
        mut meanwhile: impl FnMut(&mut StartContext<'_>),
    ) -> Result<(), Vec<u8>> {
        let mut judged = false;
        if self.try_exit().ok().flatten().is_none() {
            if !self.asked {
                self.ask_to_stop();
            }
            judged = self.asked;
            if !judged {
                let _ = self.channel.shutdown(Shutdown::Both);
            }
            let begun = Instant::now();
            let mut reported = Instant::now();
            loop {
                self.log_lines(context);
                meanwhile(context);
                match self.try_exit() {
                    Ok(Some(_)) => break,
                    Ok(None) if !judged && begun.elapsed() >= EXIT_AFTER_CLOSE => {
                        self.kill();
                        break;
                    }
                    Ok(None) if judged && begun.elapsed() >= EXIT_AFTER_SHUTDOWN => {
                        context.log(
                            Level::Warning,
                            format!(
                                "{} did not exit within 60 s of shutdown; killing it",
                                self.name
                            )
                            .as_bytes(),
                        );
                        self.kill();
                        break;
                    }
                    Ok(None) => {}
                    Err(error) => {
                        self.kill();
                        self.finish(context);
                        return Err(error);
                    }
                }
                if context.signals.take_reopen() {
                    context.reopen_log();
                }
                if reported.elapsed() >= REPORT_INTERVAL {
                    reported = Instant::now();
                    let waited = begun.elapsed().as_secs();
                    let line = format!("Still waiting for {} to stop ({waited} s)", self.name);
                    context.log(Level::Info, line.as_bytes());
                }
                // What the child says while it stops: a warning is logged, the rest is moot now.
                if let Ok(Some(Message::Warning { text })) = self.read(context, ManagedNode::POLL) {
                    context.log(Level::Warning, text.as_bytes());
                }
            }
        }
        self.finish(context);
        match self.exited {
            Some(status) if judged && !status.success() => {
                let how = describe(status);
                Err(format!("{} did not stop cleanly ({how}).", self.name).into_bytes())
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_cut_at_line_feeds_at_the_cap_and_at_the_end() {
        let mut pending = b"one\ntwo\npart".to_vec();
        assert_eq!(take_line(&mut pending, false), Some(b"one".to_vec()));
        assert_eq!(take_line(&mut pending, false), Some(b"two".to_vec()));
        // A line without its line feed waits for the rest, unless the pipe has ended.
        assert_eq!(take_line(&mut pending, false), None);
        assert_eq!(pending, b"part");
        assert_eq!(take_line(&mut pending, true), Some(b"part".to_vec()));
        assert_eq!(take_line(&mut pending, true), None);

        let most = usize::try_from(MAX_LINE).unwrap();
        let mut long = vec![b'x'; most + 3];
        long.push(b'\n');
        assert_eq!(take_line(&mut long, false), Some(vec![b'x'; most]));
        assert_eq!(take_line(&mut long, false), Some(b"xxx".to_vec()));
        // A line feed that is the last byte of the cap belongs to its line.
        let mut exact = vec![b'y'; most - 1];
        exact.extend_from_slice(b"\nz\n");
        assert_eq!(take_line(&mut exact, false), Some(vec![b'y'; most - 1]));
        assert_eq!(take_line(&mut exact, false), Some(b"z".to_vec()));
    }

    /// A child that never ends its line and never lets the pipe empty (LA-214): its text comes out in lines cut at the
    /// cap while it still writes, so that the reader holds no more of it than a line under the cap and one read. A
    /// blocking pipe stands for that child, whatever the timing: the reader never finds it empty, and only its end
    /// would stop a reader that takes the lines once the pipe is empty. After each cap's worth the child waits until
    /// that much has come out, so that a reader that holds the text back is seen at once.
    #[test]
    fn a_line_without_end_is_cut_at_the_cap_while_the_child_writes() {
        let most = usize::try_from(MAX_LINE).unwrap();
        let (reading, mut writing) = io::pipe().unwrap();
        let stderr = OwnedFd::from(reading);
        let relay = Mutex::new(());
        let (sender, lines) = mpsc::sync_channel(4096);
        let (wake, _woken) = UnixStream::pair().unwrap();
        wake.set_nonblocking(true).unwrap();
        let dropped = AtomicU64::new(0);
        let run = vec![b'x'; most];
        std::thread::scope(|scope| {
            let reader = scope.spawn(|| read_lines(&stderr, &relay, &sender, wake, &dropped));
            for written in 1..=64 {
                writing.write_all(&run).unwrap();
                let line = lines
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap_or_else(|_| {
                        panic!("{written} times the cap written, {} lines out", written - 1)
                    });
                assert_eq!(line.len(), most);
                assert!(line == run);
            }
            writing.write_all(b"tail").unwrap();
            drop(writing);
            reader.join().unwrap();
        });
        assert_eq!(lines.try_recv(), Ok(b"tail".to_vec()));
        assert!(lines.try_recv().is_err());
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
    }
}
