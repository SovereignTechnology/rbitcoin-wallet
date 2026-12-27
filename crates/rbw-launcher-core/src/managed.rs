//! Managed mode: `rbitcoin-node` as a child of the launcher (`spec/07-launcher.md` section 4.2, LA-060 to
//! LA-072; step S10 of `docs/m0-plan.md`). [`ManagedNode`] is the [`Children`] of the product.
//!
//! # The sequence
//!
//! [`Children::run`], from the seam of the start sequence, is [`ManagedNode::start`] (steps 1 to 6) and
//! then [`ManagedNode::watch`] in a loop (step 7); step S14 calls the two itself, with the edge between:
//!
//! 1. The node binary: `-rbwnodebin`, else `rbitcoin-node` beside the launcher's executable. `PATH` is
//!    never searched (section 2.4).
//! 2. `<node> --version`, and the key table of the release it names (LA-060).
//! 3. The node's data directory `<net datadir>/rbitcoin/` (decision D5, LA-065) and the place of its
//!    socket (LA-063).
//! 4. A look at what earlier starts left in the node's directories (LA-055) and at the free space there (LA-056). Then
//!    a rehearsal of the node's binds: every TCP address it is told to listen on is bound, all at once,
//!    and let go (LA-072); a question to Tor's control port and to each SOCKS proxy, if the options name one
//!    (LA-053, LA-054); then `rbw-node.conf` is written (LA-061), and the node's address book put aside or back
//!    (LA-052).
//! 5. `node.log` (decision D17, LA-066), then the node itself, through the shim of the module `exec`
//!    (LA-062, LA-070).
//! 6. The wait for `run/health.addr` and for the first answer of `/healthz` (LA-064, LA-067). With that
//!    the node is up and [`ManagedNode::link`] says where it is; whether it is serving is the edge's to
//!    judge (step S14).
//! 7. The watch: until a signal asks for shutdown (LA-006), a disk is full (LA-056) or the node exits, which it must
//!    not do by itself (LA-068). The launcher never starts it again.
//!
//! [`Children::stop`], between Core's two shutdown lines, in the order of LA-010: the node gets SIGTERM
//! and all the time it needs (LA-069); then the cookie's place (none is written before step S14); then
//! the socket directory, if the launcher made one. The pid file is the start sequence's, after this.
//!
//! # Threads and locks
//!
//! There are none. Everything here runs on the launcher's main thread, which also is the thread whose
//! end the node's parent-death signal follows. The signal handlers set flags; the loops below look at
//! the flags and at the node every [`POLL`], and the only blocking calls are short and bounded: one
//! health request (two seconds at most), the version check (ten), and the questions to Tor and to the proxies (two
//! each).

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus};
use std::time::{Duration, Instant};

use rbw_args::ArgsManager;
use rbw_ipc::gui::GuiNotice;
use rustix::event::{PollFd, PollFlags};
use rustix::fs::inotify;
use rustix::net::sockopt;

use crate::address_book;
use crate::block_files::{self, Wanted};
use crate::disk_space;
use crate::exec::{self, ProbeError};
use crate::files::sys_error_string;
use crate::health::{file_id, is_alive, progress, read_listener_addr};
use crate::log::{Level, shrink_debug_file};
use crate::node_conf::{
    ConfLine, NODE_CONF_NAME, NODE_DATADIR_NAME, NodeEndpoints, SocketDir, conf_lines,
    ensure_node_datadir, listener_of, make_socket_dir, remove_socket_dir, render, socket_path_fits,
    write_private,
};
use crate::node_keys::{NodeKeyTable, parse_version_line};
use crate::node_options;
use crate::services::{proxies_that_refuse, settle_tor};
use crate::signals::Signals;
use crate::start::{Children, StartContext};

/// How often the launcher looks at its signals and at the node.
const POLL: Duration = Duration::from_millis(25);

/// How long the node may take from its start to the first answer of its health listener. The node binds
/// that listener before it takes its lock or opens its store
/// (`rbitcoin:crates/rbitcoin-node/src/run.rs:619-631`), so this does not depend on catch-up.
const START_TIMEOUT: Duration = Duration::from_secs(60);

/// How often a running node is asked whether it is alive and its disks are looked at (LA-056), and how often a node
/// that takes its time to stop is reported (LA-069).
const REPORT_INTERVAL: Duration = Duration::from_secs(10);

/// The node's log in its data directory (decision D17).
pub(crate) const NODE_LOG_NAME: &str = "node.log";

/// How much of the node's log one look copies into `debug.log` at most in conformance mode (CM-020), so that a node
/// that logs fast does not hold up the loop; the rest follows at the next look.
const COPY_BUDGET: usize = 1 << 20;

/// The longest line of the node's that is copied whole; what is longer is copied in pieces of this size.
const COPY_LINE_MAX: usize = 64 * 1024;

/// How much of the end of the node's log is searched for its errors, and how many are relayed.
const ERROR_TAIL: u64 = 64 * 1024;
const ERROR_LINES: usize = 4;

/// How the node's line begins when the tip of its chain is from the future. It goes on with what to do, in options of
/// the node's. It comes twice and has no `Error:` before it (`rbitcoin:crates/rbitcoin-node/src/error.rs:10`,
/// `rbitcoin:crates/rbitcoin-node/src/run.rs:733-740`).
const FUTURE_TIP: &[u8] = b"Store tip time is more than two hours ahead of the node clock.";

/// Core's text for the same (`core:src/node/chainstate.cpp:249-255`).
const FUTURE_TIP_TEXT: &[u8] = b"The block database contains a block which appears to be from the future. This may be due to your computer's date and time being set incorrectly. Only rebuild the block database if you are sure that your computer's date and time are correct.";

/// Where the managed node is: what the edge is handed to reach it (LA-067; step S14).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeLink {
    /// The node's unix RPC socket: `<node datadir>/rpc.sock`, or the one in the private directory the
    /// launcher made when that path is too long (LA-063).
    pub rpc_socket: PathBuf,
    /// The node's health listener, as it published it in `run/health.addr` (LA-064).
    pub health: SocketAddr,
}

/// The node as the launcher's child: the [`Children`] of managed mode (LA-060 to LA-072). See the module
/// documentation for the sequence.
#[derive(Debug, Default)]
pub struct ManagedNode {
    /// The node, from its start until it has been waited for.
    child: Option<Child>,
    link: Option<NodeLink>,
    /// The socket directory the launcher made and has to remove.
    socket_dir: Option<SocketDir>,
    log_path: PathBuf,
    /// The length `node.log` had when this run opened it.
    log_start: u64,
    /// The directories whose disks must not become full while the node runs (LA-056).
    disks: Vec<PathBuf>,
    /// Whether the node has to make its index of addresses anew in this run (LA-058).
    rebuild_index: bool,
    /// Whether the node answered `/healthz` when it was last asked, and when that was.
    alive: bool,
    asked: Option<Instant>,
    /// Whether the edge has reported that the node serves ([`ManagedNode::node_serving`]; LA-067).
    serving: bool,
    /// Where the copying of `node.log` into `debug.log` has got to, when the build copies it
    /// ([`Hooks::copies_node_log`](crate::Hooks::copies_node_log)): conformance mode alone.
    copy: Option<LogCopy>,
}

/// The node's log as conformance mode copies it into `debug.log`, line by line (CM-020): a second handle on
/// `node.log`, from where this run began, and the line the node has begun and not yet ended.
#[derive(Debug)]
struct LogCopy {
    file: File,
    partial: Vec<u8>,
    /// An inotify instance that watches `node.log` for writes, which the loop waits on
    /// ([`ManagedNode::log_wake`]): a line the node logged before it answered a call is then in `debug.log`
    /// before the test that made the call reads that file, at once and only once
    /// (`core:test/functional/test_framework/test_node.py:612-642`, `timeout=0`). Without it the copy
    /// follows at the next look, [`POLL`] later at most.
    notify: Option<OwnedFd>,
}

impl LogCopy {
    /// Copies the whole lines the node has written since the last call, up to `budget` bytes of them. The
    /// events of [`LogCopy::notify`] are read first: a write after them leaves an event of its own.
    fn copy(&mut self, context: &mut StartContext<'_>, budget: usize) {
        if let Some(notify) = &self.notify {
            drain_events(notify);
        }
        let mut chunk = [0_u8; 16 * 1024];
        let mut read = 0_usize;
        while read < budget {
            let got = match self.file.read(&mut chunk) {
                Ok(0) => break,
                Ok(got) => got,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            read = read.saturating_add(got);
            self.partial
                .extend_from_slice(chunk.get(..got).unwrap_or(&chunk));
            let mut lines = self.partial.split(|&byte| byte == b'\n');
            let unfinished = lines.next_back().map_or(0, <[u8]>::len);
            for line in lines {
                context.copy_node_line(line);
            }
            let done = self.partial.len().saturating_sub(unfinished);
            self.partial.drain(..done);
            while self.partial.len() >= COPY_LINE_MAX {
                let piece: Vec<u8> = self.partial.drain(..COPY_LINE_MAX).collect();
                context.copy_node_line(&piece);
            }
        }
    }

    /// Copies everything that is left, the last line too if the node did not end it: once the node has exited.
    fn finish(&mut self, context: &mut StartContext<'_>) {
        self.copy(context, usize::MAX);
        if !self.partial.is_empty() {
            let rest = std::mem::take(&mut self.partial);
            context.copy_node_line(&rest);
        }
    }
}

/// An inotify instance that is readable once the file at `path` has been written to, for [`LogCopy::notify`];
/// `None` when the kernel gives none, and the copy then follows the loop's pace.
fn watch_writes(path: &Path) -> Option<OwnedFd> {
    let flags = inotify::CreateFlags::CLOEXEC | inotify::CreateFlags::NONBLOCK;
    let notify = inotify::init(flags).ok()?;
    inotify::add_watch(&notify, path, inotify::WatchFlags::MODIFY).ok()?;
    Some(notify)
}

/// Reads every event [`watch_writes`] has queued, so that a poll waits again.
fn drain_events(notify: &OwnedFd) {
    // An event of a watch on a file carries no name: 16 bytes.
    let mut events = [0_u8; 1024];
    while matches!(rustix::io::read(notify, &mut events), Ok(got) if got > 0) {}
}

/// What one look at the signals and the node found.
enum Tick {
    Continue,
    /// SIGTERM or SIGINT arrived.
    Stop,
    /// The node is gone, with this status.
    Exited(ExitStatus),
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_bytes()
}

/// An exit status in words: `exit status 1`, `signal 9`.
pub(crate) fn describe(status: ExitStatus) -> String {
    match (status.code(), status.signal()) {
        (Some(code), _) => format!("exit status {code}"),
        (None, Some(signal)) => format!("signal {signal}"),
        (None, None) => "an unknown status".to_owned(),
    }
}

/// The node binary (section 2.4): `-rbwnodebin`, made absolute against the current directory as
/// `-datadir` is, else `rbitcoin-node` in the directory of the launcher's own executable.
fn node_binary(args: &ArgsManager) -> Result<PathBuf, Vec<u8>> {
    if args.is_arg_set("-rbwnodebin") {
        let given = args
            .get_path_arg("-rbwnodebin", Path::new(""))
            .map_err(|error| error.as_bytes().to_vec())?;
        return match std::path::absolute(&given) {
            Ok(path) if !given.as_os_str().is_empty() => Ok(path),
            _ => Err(b"-rbwnodebin must be the path of the rbitcoin-node binary".to_vec()),
        };
    }
    let beside = std::env::current_exe()
        .ok()
        .and_then(|own| Some(own.parent()?.join("rbitcoin-node")));
    beside.ok_or_else(|| {
        b"Cannot tell where the launcher's own executable is, to find rbitcoin-node beside it. Specify -rbwnodebin."
            .to_vec()
    })
}

/// Runs `<node> --version` and gives the key table of the release it names (LA-060). `None` when the signal that
/// asked for shutdown ended the program while it was being started, in the launcher's process group (LA-215).
fn check_version(node: &Path, signals: &Signals) -> Result<Option<NodeKeyTable>, Vec<u8>> {
    let named =
        |before: &str, after: &str| cat(&[before.as_bytes(), bytes(node), after.as_bytes()]);
    let output = match exec::node_version_output(node) {
        Ok(output) => output,
        Err(ProbeError::Start(error)) => {
            let reason = format!("': {}", sys_error_string(&error));
            return Err(named("Unable to start rbitcoin-node '", &reason));
        }
        Err(ProbeError::TimedOut) => {
            return Err(named("'", "' did not answer --version in time"));
        }
        Err(ProbeError::Failed(status)) if signals.stop_signal_of(status).is_some() => {
            return Ok(None);
        }
        Err(ProbeError::Failed(status)) => {
            let how = format!("' --version failed ({})", describe(status));
            return Err(named("'", &how));
        }
    };
    let Some(version) = parse_version_line(&output) else {
        return Err(named(
            "'",
            "' is not rbitcoin-node: --version did not print one line 'rbitcoin-node <version>'",
        ));
    };
    NodeKeyTable::for_version(version)
        .map(Some)
        .ok_or_else(|| format!("rbitcoin-node {version} is not a supported version").into_bytes())
}

/// `-rbwnoderpcport` (section 2.4, LA-063): a port from 1 to 65535. The error has Core's text for a bad
/// port (`core:src/common/messages.cpp:150`).
fn node_rpc_port(args: &ArgsManager) -> Result<Option<u16>, Vec<u8>> {
    const OPTION: &str = "-rbwnoderpcport";
    if !args.is_arg_set(OPTION) || args.is_arg_negated(OPTION) {
        return Ok(None);
    }
    let value = args
        .get_arg_or(OPTION, "")
        .map_err(|error| error.as_bytes().to_vec())?;
    let port = std::str::from_utf8(&value)
        .ok()
        .and_then(rbw_coreutil::to_integral::<u16>)
        .filter(|port| *port != 0);
    match port {
        Some(port) => Ok(Some(port)),
        None => Err(cat(&[
            b"Invalid port specified in -rbwnoderpcport: '",
            &value,
            b"'",
        ])),
    }
}

/// Adds to the conf file's content the lines this build's hooks ask for
/// ([`Hooks::node_conf_extra`](crate::Hooks::node_conf_extra)): none in the product. A key must be one
/// the node's release knows, and the launcher writes it never or only for the user's own `-rbwnode-` option (LA-058),
/// whose value then stands alone; and neither of the node's notify keys (LA-071); a value is printable ASCII without
/// white space, so that the node reads back what was meant (LA-061). The error is the text of the init error.
fn add_hook_lines(
    table: &NodeKeyTable,
    lines: &[ConfLine],
    mut content: Vec<u8>,
    extra: &[(&str, &str)],
) -> Result<Vec<u8>, Vec<u8>> {
    for (key, value) in extra {
        let known = table.keys().iter().any(|known| known == key)
            && (table.written_type(key).is_none() || rbw_node_keys::find(key).is_some())
            && !matches!(*key, "alert_notify" | "startup_notify");
        let plain = !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_graphic());
        if !known || !plain {
            let text = format!(
                "Cannot write the configuration of rbitcoin-node {}: this build's own line for the key {key} has no place in it",
                table.version()
            );
            return Err(text.into_bytes());
        }
        if lines.iter().any(|line| line.key == *key) {
            continue;
        }
        content.extend_from_slice(format!("{key}={value}\n").as_bytes());
    }
    Ok(content)
}

/// The init error for an address the node could not bind, in Core's texts (`core:src/net.cpp:3436`,
/// `:3438`).
pub(crate) fn bind_error(
    address: SocketAddr,
    error: &std::io::Error,
    client_name: &str,
) -> Vec<u8> {
    let text = if error.kind() == std::io::ErrorKind::AddrInUse {
        format!(
            "Unable to bind to {address} on this computer. {client_name} is probably already running."
        )
    } else {
        format!(
            "Unable to bind to {address} on this computer (bind returned error {})",
            sys_error_string(error)
        )
    };
    text.into_bytes()
}

/// A socket that [`rehearse_binds`] holds, with its address and the index of the line that asks for it.
struct Held {
    address: SocketAddr,
    line: usize,
    socket: TcpListener,
}

fn hold(held: &mut Vec<Held>, address: SocketAddr, line: usize) -> std::io::Result<()> {
    let socket = TcpListener::bind(address)?;
    held.push(Held {
        address,
        line,
        socket,
    });
    Ok(())
}

/// Lets go of the sockets held here that can be why `address` is in use: the one on `[::]` for an IPv4 address, and the
/// ones on IPv4 addresses for `[::]`, on the same port. Gives the address and the line of each.
fn release(held: &mut Vec<Held>, address: SocketAddr) -> Vec<(SocketAddr, usize)> {
    let is_any = |address: SocketAddr| address.ip() == Ipv6Addr::UNSPECIFIED;
    let is_pair = |other: &mut Held| {
        let other = other.address;
        other.port() == address.port()
            && ((is_any(address) && other.is_ipv4()) || (address.is_ipv4() && is_any(other)))
    };
    let released = held.extract_if(.., is_pair);
    released.map(|other| (other.address, other.line)).collect()
}

/// Whether the node can start on what earlier starts left in its directories (LA-055), and whether there is room for it
/// (LA-056); gives the directories whose disks have to be watched from then on. What this start asks for is in `lines`.
/// The order is Core's: its chain first, then the space (`core:src/init.cpp:1912`, `:2034-2060`).
fn look_at_files(
    context: &mut StartContext<'_>,
    lines: &[ConfLine],
    net: &Path,
    datadir: &Path,
) -> Result<Vec<PathBuf>, Vec<u8>> {
    let value = |key: &str| {
        let line = lines.iter().find(|line| line.key == key);
        line.map(|line| line.value.as_slice())
    };
    let second = value("datadir_cold").map(|path| Path::new(OsStr::from_bytes(path)));
    let last_second = block_files::second_of(&net.join(NODE_CONF_NAME));
    let pruned = value("prune_seqsigwit") == Some(b"1");
    block_files::check(&Wanted {
        datadir,
        second,
        last_second: last_second.as_deref(),
        pruned,
    })?;
    let blocks = context
        .args
        .get_blocks_dir_path()
        .map_err(|error| error.as_bytes().to_vec())?;
    let disks = vec![net.to_path_buf(), datadir.to_path_buf(), blocks.clone()];
    if let Some(dir) = disk_space::low(&disks, 0) {
        // Core's text begins with the word that its printing puts before every init error.
        return Err(cat(&[b"Error: ", &disk_space::low_text(dir)]));
    }
    if !block_files::has_chain(datadir) {
        let elsewhere = second.map(|_| blocks.as_path());
        for warning in disk_space::new_chain_warnings(context.chain, pruned, datadir, elsewhere) {
            context.init_warning(&warning);
        }
    }
    Ok(disks)
}

/// Rehearses the node's binds (LA-072): every TCP address `lines` tell the node to listen on is bound,
/// all held at once as the node will hold them, and then let go, so that a busy port fails the start now
/// and not when the node gets to it, which can be after catch-up. The sockets are made as the node makes
/// its own, with `SO_REUSEADDR` and no `IPV6_V6ONLY` (`rbitcoin:crates/rbitcoin-net/src/listen.rs:26-42`),
/// so two things show here as they would there, and the lines are corrected for them; what there is to say of it
/// is returned for the log:
///
/// * Core keeps `[::]` and the IPv4 addresses apart, with `IPV6_V6ONLY` (`core:src/net.cpp:3415-3423`). Where the
///   kernel gives a `[::]` socket IPv4 as well, the node cannot bind an IPv4 address on the same port beside it. The
///   line of the IPv4 address is then dropped, because the `[::]` listener takes its connections; so it is with Core's
///   own bind on `[::]` and `0.0.0.0`. A `[::]` line that came later takes the place of the first one dropped: the node
///   goes by the port of its first listener, and what the options gave the others was decided for that one
///   (`Inbound::first` in `mappings.rs`). If one of the two is Tor's (`=onion`) or a `-whitebind`, the node would give
///   the peers of one what is for those of the other, and the start fails instead. A `[::]` that somebody asked for
///   takes more there than it says, which is a warning.
/// * Core does not mind when its own bind on `[::]`, the one no `-bind` asked for, fails
///   (`core:src/net.cpp:3556-3561`). That line, which `-listen` wrote, is dropped when it cannot be bound.
///
/// A listener that a window has asked for (`window` has its key) fails no start either: its line is dropped, and what
/// there is to say has the level of an error, which the caller shows to the user.
fn rehearse_binds(
    table: &NodeKeyTable,
    lines: &mut Vec<ConfLine>,
    window: &[&'static str],
    client_name: &str,
) -> Result<Vec<(Level, String)>, Vec<u8>> {
    let is_plain = |line: usize| {
        let line = lines.get(line);
        line.is_some_and(|line| line.key == "listen" && !line.value.ends_with(b"=onion"))
    };
    let mut held = Vec::new();
    // The IPv4 addresses that `[::]` takes, and the lines to drop.
    let mut taken: Vec<SocketAddr> = Vec::new();
    let mut dropped: Vec<usize> = Vec::new();
    // The lines of `[::]` that come after one they cover, and the first such one.
    let mut moved: Vec<(usize, usize)> = Vec::new();
    let mut notes = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let Some(address) = listener_of(table, line) else {
            continue;
        };
        let same = held.iter().find(|other: &&Held| other.address == address);
        if let Some(other) = same.and_then(|other| lines.get(other.line)) {
            // One listener of the node: a `-whitebind` on an address that `-bind` names too.
            let is_for_peers = |key: &str| matches!(key, "listen" | "net_permission_bind");
            if is_for_peers(line.key) && is_for_peers(other.key) {
                continue;
            }
            if !window.contains(&line.key) {
                let text = format!(
                    "Cannot listen on {address} twice, for {} and for {}. Give one of the two a port of its own.",
                    other.source, line.source
                );
                return Err(text.into_bytes());
            }
        }
        let Err(error) = hold(&mut held, address, index) else {
            continue;
        };
        if window.contains(&line.key) {
            let why = bind_error(address, &error, client_name);
            let text = format!(
                "{} is left out of this run: {}",
                line.source,
                String::from_utf8_lossy(&why)
            );
            notes.push((Level::Error, text));
            dropped.push(index);
            continue;
        }
        let failed = |address: SocketAddr| {
            move |error: std::io::Error| bind_error(address, &error, client_name)
        };
        if error.kind() == std::io::ErrorKind::AddrInUse {
            let mut pair = release(&mut held, address);
            // Without those the bind succeeds if it was they that had the port.
            if !pair.is_empty() && TcpListener::bind(address).is_ok() {
                pair.push((address, index));
                let all_plain = pair.iter().all(|(_, line)| is_plain(*line));
                let (any6, ip4): (Vec<_>, Vec<_>) =
                    pair.into_iter().partition(|(address, _)| address.is_ipv6());
                for (any6, line) in any6 {
                    if let Some((ip4, _)) = ip4.first().filter(|_| !all_plain) {
                        let text = format!(
                            "Cannot listen on {ip4} beside {any6}: the listener of rbitcoin-node on {any6} takes IPv4 connections too. Give one of the two a port of its own."
                        );
                        return Err(text.into_bytes());
                    }
                    hold(&mut held, any6, line).map_err(failed(any6))?;
                    if let Some(first) = ip4.iter().map(|(_, line)| *line).min()
                        && first < line
                    {
                        moved.push((line, first));
                    }
                    for (ip4, line) in &ip4 {
                        let text = format!(
                            "No separate listener on {ip4}: the one on {any6} takes IPv4 connections too"
                        );
                        notes.push((Level::Info, text));
                        taken.push(*ip4);
                        dropped.push(*line);
                    }
                }
                continue;
            }
            for (address, line) in pair {
                hold(&mut held, address, line).map_err(failed(address))?;
            }
        }
        let is_cores_own = line.key == "listen" && line.source == "-listen";
        if address.ip() == Ipv6Addr::UNSPECIFIED && is_cores_own {
            let reason = sys_error_string(&error);
            notes.push((Level::Info, format!("Not listening on {address}: {reason}")));
            dropped.push(index);
            continue;
        }
        return Err(bind_error(address, &error, client_name));
    }
    for other in &held {
        let Some(line) = lines.get(other.line).filter(|_| other.address.is_ipv6()) else {
            continue;
        };
        let any4 = SocketAddr::from((Ipv4Addr::UNSPECIFIED, other.address.port()));
        if other.address.ip() == Ipv6Addr::UNSPECIFIED
            && line.source != "-listen"
            && !taken.contains(&any4)
            && sockopt::ipv6_v6only(&other.socket) == Ok(false)
        {
            let and = match line.key {
                "net_permission_bind" => " and gives them its permissions",
                _ => "",
            };
            let text = format!(
                "The listener on {} takes connections to every IPv4 address of this machine too{and}. That of Bitcoin Core takes IPv6 connections only.",
                other.address
            );
            notes.push((Level::Warning, text));
        }
    }
    drop(held);
    for (any6, first) in moved {
        lines.swap(any6, first);
        for index in &mut dropped {
            if *index == first {
                *index = any6;
            }
        }
    }
    dropped.sort_unstable();
    for index in dropped.into_iter().rev() {
        lines.remove(index);
    }
    Ok(notes)
}

/// Another program's text as the launcher prints it: cut to 512 bytes, and with control characters replaced.
fn shown(text: &[u8]) -> Vec<u8> {
    let text = text.trim_ascii();
    let printable = |&byte: &u8| {
        if byte < 0x20 || byte == 0x7f {
            b'?'
        } else {
            byte
        }
    };
    let cut = text.get(..512).unwrap_or(text);
    cut.iter().map(printable).collect()
}

/// The text of a line that the node logged as an error: `<time> ERROR <text>`, with a time of 24 characters
/// (`rbitcoin:crates/rbitcoin-log/src/lib.rs:103-112`, `:243-249`).
fn logged_error(line: &[u8]) -> Option<&[u8]> {
    let (time, text) = line.split_at_checked(24)?;
    text.strip_prefix(b" ERROR ")
        .filter(|_| time.ends_with(b"Z"))
}

/// The launcher's errors for what the node wrote to `log` from offset `from` on, before it was serving (LA-066). A line
/// that starts with `Error:` is given in the node's words, and [`FUTURE_TIP`] in Core's. `failed` is whether the node
/// ended with status 1. If it has said neither by then, what it logged as its last error is given: that is where most
/// of its errors go (`rbitcoin:crates/rbitcoin-node/src/cli.rs:642-648`).
///
/// At most the last [`ERROR_TAIL`] bytes are searched and [`ERROR_LINES`] errors given.
fn relayed_errors(log: &Path, from: u64, failed: bool) -> Vec<Vec<u8>> {
    let Ok(mut file) = File::open(log) else {
        return Vec::new();
    };
    let len = file.metadata().map_or(0, |metadata| metadata.len());
    let start = from.max(len.saturating_sub(ERROR_TAIL));
    if file.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut tail = Vec::new();
    let _ = file.take(ERROR_TAIL).read_to_end(&mut tail);
    let mut lines = tail.split(|&byte| byte == b'\n');
    if start > from {
        // The search began inside a line.
        lines.next();
    }
    let of_node = |text: &[u8]| {
        let text = shown(text);
        let wipes = text
            .windows(4)
            .any(|word| word.eq_ignore_ascii_case(b"wipe"));
        // What the node calls its datadir is not what the user gave as -datadir, which has the wallets.
        let place = log.parent().filter(|_| wipes).map(|datadir| {
            cat(&[
                b" (The datadir of rbitcoin-node is \"",
                bytes(datadir),
                b"\" and no other directory. No wallet is in there unless -walletdir or -wallet put it there.)",
            ])
        });
        cat(&[b"rbitcoin-node: ", &text, &place.unwrap_or_default()])
    };
    let mut errors = Vec::new();
    let mut last_logged = None;
    for line in lines {
        let error = match line.strip_prefix(b"Error:") {
            Some(text) if text.trim_ascii().is_empty() => continue,
            Some(text) => of_node(text),
            None if line.starts_with(FUTURE_TIP) => FUTURE_TIP_TEXT.to_vec(),
            None => {
                last_logged = logged_error(line).or(last_logged);
                continue;
            }
        };
        if !errors.contains(&error) {
            errors.push(error);
        }
    }
    if errors.is_empty() && failed {
        errors.extend(last_logged.map(of_node));
    }
    errors.truncate(ERROR_LINES);
    errors
}

impl ManagedNode {
    /// A node that is not started yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Where the node is, from the moment it is up until it is stopped (LA-067): what step S14 puts into
    /// the edge's configuration.
    pub fn link(&self) -> Option<&NodeLink> {
        self.link.as_ref()
    }

    /// The edge has reported that the node serves (`node_serving`; LA-067). From here on a node that
    /// ends is not one that failed to start, and its errors are no longer relayed (LA-066).
    pub fn node_serving(&mut self) {
        self.serving = true;
    }

    /// What the loop that calls [`Self::watch`] waits on beside its children, when the build copies the node's
    /// log: ready once the node has written to `node.log` ([`LogCopy::notify`]).
    pub(crate) fn log_wake(&self) -> Option<PollFd<'_>> {
        let notify = self.copy.as_ref()?.notify.as_ref()?;
        Some(PollFd::new(notify, PollFlags::IN))
    }

    /// Copies what the node logged since the last look into `debug.log`, when the build copies its log.
    fn copy_log(&mut self, context: &mut StartContext<'_>) {
        if let Some(copy) = &mut self.copy {
            copy.copy(context, COPY_BUDGET);
        }
    }

    /// Copies the rest of the node's log, once it has exited, and lets go of it.
    fn finish_log(&mut self, context: &mut StartContext<'_>) {
        if let Some(mut copy) = self.copy.take() {
            copy.finish(context);
        }
    }

    fn log_note(&self) -> Vec<u8> {
        cat(&[b" Its log is ", bytes(&self.log_path), b"."])
    }

    /// One look at the signals, at what the graphical interface asks for and at the node. SIGHUP is acted on here and nowhere else: the log is
    /// reopened, and nothing is passed on (LA-006). A request to shut down is looked for before the
    /// node's exit: from then on how the node ends is for [`Self::stop_node`] to judge (LA-069), so that a
    /// signal sent to the launcher and the node at once, as a service manager stops a whole unit, does
    /// not make the node's orderly exit an unexpected one.
    fn tick(&mut self, context: &mut StartContext<'_>) -> Result<Tick, Vec<u8>> {
        if context.signals.take_reopen() {
            context.reopen_log();
        }
        self.copy_log(context);
        context.hear_gui();
        if context.signals.stop_requested() {
            return Ok(Tick::Stop);
        }
        if let Some(child) = &mut self.child {
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.child = None;
                    self.finish_log(context);
                    return Ok(Tick::Exited(status));
                }
                Ok(None) => {}
                Err(error) => {
                    let reason = sys_error_string(&error);
                    return Err(format!("Cannot wait for rbitcoin-node: {reason}").into_bytes());
                }
            }
        }
        Ok(Tick::Continue)
    }

    /// Shutdown was asked for before the node was up. Core's line for a stop during its own start
    /// (`core:src/init.cpp:1946`); the exit status is 0 there too (`:1947`, `core:src/bitcoind.cpp:286`).
    fn interrupted(context: &mut StartContext<'_>) -> bool {
        context.log(Level::Info, b"Shutdown requested. Exiting.");
        false
    }

    /// Relays the errors the node wrote in this run as init errors of the launcher ([`relayed_errors`]; LA-011,
    /// LA-066): while the node has not been serving, which the edge reports.
    fn relay_errors(&self, context: &mut StartContext<'_>, status: ExitStatus) {
        if self.serving {
            return;
        }
        for error in relayed_errors(&self.log_path, self.log_start, status.code() == Some(1)) {
            context.init_error(&error);
        }
    }

    /// A second handle on `node.log`, at the place this run began, for [`LogCopy`]. A log that cannot be read is
    /// not copied, with a warning: the node runs all the same.
    fn open_copy(&self, context: &mut StartContext<'_>) -> Option<LogCopy> {
        let opened = File::open(&self.log_path).and_then(|mut file| {
            file.seek(SeekFrom::Start(self.log_start))?;
            Ok(file)
        });
        match opened {
            Ok(file) => Some(LogCopy {
                file,
                partial: Vec::new(),
                notify: watch_writes(&self.log_path),
            }),
            Err(error) => {
                let reason = sys_error_string(&error);
                let line = cat(&[
                    b"Unable to read the node log file ",
                    bytes(&self.log_path),
                    b" to copy it into debug.log: ",
                    reason.as_bytes(),
                ]);
                context.log(Level::Warning, &line);
                None
            }
        }
    }

    /// The node ended although nobody told it to (LA-068). Its errors are relayed as the launcher's own init
    /// errors (LA-011, LA-066); what is returned is the last error's text, which names how the node ended. A full disk
    /// ends it too (LA-056).
    fn unexpected_exit(&self, context: &mut StartContext<'_>, status: ExitStatus) -> Vec<u8> {
        self.relay_errors(context, status);
        if let Some(dir) = disk_space::low(&self.disks, disk_space::RESERVE) {
            context.init_error(&disk_space::low_text(dir));
        }
        let how = format!("rbitcoin-node exited unexpectedly ({}).", describe(status));
        cat(&[how.as_bytes(), &self.log_note()])
    }

    /// Steps 3 and 4 of the module's sequence, in the chain's data directory `net` and the node's
    /// `datadir`. Gives the conf file's path and the socket's path.
    fn prepare(
        &mut self,
        context: &mut StartContext<'_>,
        table: &NodeKeyTable,
        net: &Path,
        datadir: &Path,
    ) -> Result<(PathBuf, PathBuf), Vec<u8>> {
        ensure_node_datadir(datadir)?;
        let default_socket = datadir.join("rpc.sock");
        if !socket_path_fits(&default_socket) {
            let place = make_socket_dir(context.runtime_dir).map_err(|error| {
                let reason = sys_error_string(&error);
                format!("Unable to make a directory for the socket of rbitcoin-node: {reason}")
                    .into_bytes()
            })?;
            context.log(
                Level::Info,
                &cat(&[
                    b"The node's socket is ",
                    bytes(&place.socket),
                    b": its data directory's path is too long for a unix socket",
                ]),
            );
            self.socket_dir = Some(place);
        }
        let socket_override = self.socket_dir.as_ref().map(|place| place.socket.as_path());
        let endpoints = NodeEndpoints {
            datadir,
            socket_override,
            rpc_port: node_rpc_port(context.args)?,
            metrics: context.has_gui(),
        };
        let mut lines = conf_lines(&endpoints, context.chain, context.findings);
        // The node's own settings come last, and of those the ones that can be left out: they give way to the others.
        let window = node_options::from_the_window(context.args);
        let mut own = node_options::lines(context.args, net)?;
        own.sort_by_key(|line| window.contains(&line.key));
        lines.extend(own);
        // Every value is checked before any of them is used as an address.
        render(table, &lines)?;
        self.disks = look_at_files(context, &lines, net, datadir)?;
        let conf = net.join(NODE_CONF_NAME);
        let mut left_out = node_options::settle(&mut lines, &window, datadir, &conf)?;
        for (level, note) in rehearse_binds(table, &mut lines, &window, context.client_name)? {
            match level {
                Level::Error => left_out.push(note),
                level => context.log(level, note.as_bytes()),
            }
        }
        // What had no fault of its own can have lost the listener that it was for.
        left_out.extend(node_options::settle(&mut lines, &window, datadir, &conf)?);
        self.rebuild_index = node_options::is_index_torn(&lines, datadir);
        if self.rebuild_index {
            left_out.push("rbitcoin-node was stopped while it wrote its index of addresses (-rbwnode-sh_index), so it makes that index anew in this run, which can take hours. Until then no address can be looked up through Electrum or Esplora.".to_owned());
        }
        for warning in left_out {
            context.init_warning(warning.as_bytes());
        }
        let without_tor = settle_tor(&mut lines);
        for warning in without_tor.into_iter().chain(proxies_that_refuse(&lines)) {
            context.init_warning(warning.as_bytes());
        }
        let content = render(table, &lines)?;
        let content = add_hook_lines(table, &lines, content, context.hooks.node_conf_extra())?;
        write_private(&conf, &content).map_err(|error| {
            let reason = sys_error_string(&error);
            cat(&[b"Unable to write ", bytes(&conf), b": ", reason.as_bytes()])
        })?;
        let pinned = lines.iter().any(|line| line.key == "connect");
        if let Some(line) = address_book::arrange(datadir, pinned)? {
            context.log(Level::Info, &line);
        }
        let socket = socket_override.map_or(default_socket, Path::to_path_buf);
        Ok((conf, socket))
    }

    /// LA-069: SIGTERM, once, and then the wait, with no deadline. Every [`REPORT_INTERVAL`] the wait is
    /// logged, with the node's `/progress` while its health listener still answers. The node's exit
    /// status decides whether the shutdown completed: 0 does, and so does the end by SIGTERM itself of a
    /// node that had no handler for it yet, or by the SIGINT that asked for this shutdown, which reaches the
    /// shim while it is being started in the launcher's process group (LA-215). A node that is found gone
    /// before it was signalled is judged the same way: shutdown was asked for, and whoever asked may have
    /// told the node too.
    fn stop_node(
        &mut self,
        context: &mut StartContext<'_>,
        mut child: Child,
    ) -> Result<(), Vec<u8>> {
        let pid = child.id();
        let mut signalled: Option<Instant> = None;
        let mut reported = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(error) => {
                    let reason = sys_error_string(&error);
                    return Err(format!("Cannot wait for rbitcoin-node: {reason}").into_bytes());
                }
            }
            if signalled.is_none() {
                let line = match exec::terminate(&child) {
                    Ok(()) => format!(
                        "Stopping rbitcoin-node (pid {pid}): SIGTERM sent, waiting for it to exit"
                    ),
                    Err(error) => format!(
                        "Unable to send SIGTERM to rbitcoin-node (pid {pid}): {}; waiting for it to exit",
                        sys_error_string(&error)
                    ),
                };
                context.log(Level::Info, line.as_bytes());
                signalled = Some(Instant::now());
                reported = Instant::now();
            }
            if context.signals.take_reopen() {
                context.reopen_log();
            }
            self.copy_log(context);
            if reported.elapsed() >= REPORT_INTERVAL {
                reported = Instant::now();
                let waited = signalled.map_or(0, |since| since.elapsed().as_secs());
                let mut line =
                    format!("Still waiting for rbitcoin-node to stop ({waited} s)").into_bytes();
                if let Some(body) = self.link.as_ref().and_then(|link| progress(link.health)) {
                    line.extend_from_slice(b": ");
                    line.extend_from_slice(body.get(..512).unwrap_or(&body));
                }
                context.log(Level::Info, &line);
            }
            std::thread::sleep(POLL);
        };
        self.finish_log(context);
        // The launcher's own SIGTERM, or the signal that asked for this shutdown and reached the shim while it was
        // being started, in the launcher's process group (LA-215).
        let ended_by = match status.signal() {
            Some(signal_hook::consts::SIGTERM) => Some("SIGTERM"),
            _ => context.signals.stop_signal_of(status),
        };
        if status.success() {
            let line: &[u8] = match signalled {
                Some(_) => b"rbitcoin-node stopped",
                None => b"rbitcoin-node had stopped already",
            };
            context.log(Level::Info, line);
            Ok(())
        } else if let Some(signal) = ended_by {
            // The signal found the node, or the shim before it, without a handler yet: it ended on
            // request all the same, and Core's exit status for a stop during the start is 0.
            let line = format!("rbitcoin-node was ended by {signal} before it handled the signal");
            context.log(Level::Info, line.as_bytes());
            Ok(())
        } else {
            self.relay_errors(context, status);
            let how = format!("rbitcoin-node did not stop cleanly ({}).", describe(status));
            Err(cat(&[how.as_bytes(), &self.log_note()]))
        }
    }
}

impl ManagedNode {
    /// How often [`Self::watch`] is to be called.
    pub const POLL: Duration = POLL;

    /// Steps 1 to 6 of the module's sequence: from the node binary to the node being up (LA-060 to
    /// LA-067, LA-070, LA-072). `Ok(true)` when it is up, and [`Self::link`] then says where it is;
    /// `Ok(false)` when shutdown was asked for before that, whether or not the node was started by
    /// then; `Err` with the text of the init error. Whatever it returns, [`Children::stop`] has to
    /// follow: the node may be running.
    pub fn start(&mut self, context: &mut StartContext<'_>) -> Result<bool, Vec<u8>> {
        if context.signals.stop_requested() {
            return Ok(Self::interrupted(context));
        }
        // Steps 1 and 2 (LA-060).
        let node = node_binary(context.args)?;
        let Some(table) = check_version(&node, context.signals)? else {
            return Ok(Self::interrupted(context));
        };
        let using = format!("Using rbitcoin-node {} at ", table.version());
        context.log(Level::Info, &cat(&[using.as_bytes(), bytes(&node)]));

        // Steps 3 and 4 (LA-061, LA-063, LA-065, LA-072).
        // The node is told absolute paths: the chain's data directory is one but for a relative `HOME`.
        let net = std::path::absolute(context.datadir_net)
            .unwrap_or_else(|_| context.datadir_net.to_path_buf());
        let datadir = net.join(NODE_DATADIR_NAME);
        let (conf, socket) = self.prepare(context, &table, &net, &datadir)?;

        // Step 5 (LA-066, LA-062, LA-070).
        self.log_path = datadir.join(NODE_LOG_NAME);
        if context.shrink_logs
            && let Some(warning) = shrink_debug_file(&self.log_path)
        {
            context.log(Level::Warning, warning.as_bytes());
        }
        let opened = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&self.log_path)
            .and_then(|file| Ok((file.metadata()?.len(), file)));
        let (log_start, log) = opened.map_err(|error| {
            let reason = sys_error_string(&error);
            cat(&[
                b"Could not open the node log file ",
                bytes(&self.log_path),
                b": ",
                reason.as_bytes(),
            ])
        })?;
        self.log_start = log_start;
        if context.hooks.copies_node_log() {
            self.copy = self.open_copy(context);
        }
        // The node does not remove the file of its last run: only a new one counts.
        let published = datadir.join("run").join("health.addr");
        let stale = file_id(&published);
        if context.signals.stop_requested() {
            // Asked to stop while the node's version was read: it is not started at all.
            return Ok(Self::interrupted(context));
        }
        let child = exec::spawn_node(&node, &conf, log, self.rebuild_index).map_err(|error| {
            let reason = sys_error_string(&error);
            format!("Unable to start rbitcoin-node: {reason}").into_bytes()
        })?;
        let mut environment = context.hooks.node_environment().to_vec();
        environment.extend(self.rebuild_index.then_some(exec::REBUILD_INDEX));
        let started = format!(
            "Started rbitcoin-node (pid {}, environment: {}).",
            child.id(),
            exec::child_environment_names(&environment)
        );
        self.child = Some(child);
        context.log(Level::Info, &cat(&[started.as_bytes(), &self.log_note()]));

        // Step 6 (LA-064, LA-067).
        let begun = Instant::now();
        let mut announced = None;
        let health = loop {
            match self.tick(context)? {
                Tick::Stop => return Ok(Self::interrupted(context)),
                Tick::Exited(status) => return Err(self.unexpected_exit(context, status)),
                Tick::Continue => {}
            }
            if announced.is_none() && file_id(&published).is_some_and(|id| Some(id) != stale) {
                announced = read_listener_addr(&published);
            }
            if let Some(address) = announced
                && is_alive(address)
            {
                break address;
            }
            if begun.elapsed() >= START_TIMEOUT {
                let what = match announced {
                    None => "rbitcoin-node did not publish its health address in time.".to_owned(),
                    Some(address) => {
                        format!("rbitcoin-node does not answer /healthz at {address}.")
                    }
                };
                return Err(cat(&[what.as_bytes(), &self.log_note()]));
            }
            std::thread::sleep(POLL);
        };
        let up = format!("rbitcoin-node is up: health listener {health}, RPC socket ");
        context.log(Level::Info, &cat(&[up.as_bytes(), bytes(&socket)]));
        self.link = Some(NodeLink {
            rpc_socket: socket,
            health,
        });
        (self.alive, self.asked) = (true, Some(Instant::now()));
        context.tell_gui(&GuiNotice::Node {
            version: table.version().to_owned(),
            health,
        });
        Ok(true)
    }

    /// Step 7 of the module's sequence, one look: `Ok(true)` while the node runs and nothing asks for
    /// shutdown, `Ok(false)` once SIGTERM or SIGINT has arrived (LA-006), the graphical interface has asked for it or is
    /// gone (LA-180), or a disk is full (LA-056), `Err` with
    /// the error's text when the node has exited by itself (LA-068). Every ten seconds the node is asked
    /// whether it is alive (LA-067); a change is logged, and nothing else is done about it: the launcher neither
    /// restarts nor kills a node. Call this every [`Self::POLL`], and not again after `Ok(false)`.
    pub fn watch(&mut self, context: &mut StartContext<'_>) -> Result<bool, Vec<u8>> {
        match self.tick(context)? {
            Tick::Stop => return Ok(false),
            Tick::Exited(status) => return Err(self.unexpected_exit(context, status)),
            Tick::Continue => {}
        }
        let due = self
            .asked
            .is_none_or(|asked| asked.elapsed() >= REPORT_INTERVAL);
        if let Some(health) = self.link.as_ref().map(|link| link.health)
            && due
        {
            self.asked = Some(Instant::now());
            let answers = is_alive(health);
            if answers != self.alive {
                let (level, what) = if answers {
                    (Level::Info, "answers /healthz again")
                } else {
                    (Level::Warning, "does not answer /healthz")
                };
                context.log(
                    level,
                    format!("rbitcoin-node {what} at {health}").as_bytes(),
                );
            }
            self.alive = answers;
            if let Some(dir) = disk_space::low(&self.disks, disk_space::RESERVE) {
                // core:src/init.cpp:1543, and which disk it is.
                context.log(Level::Error, b"Shutting down due to lack of disk space!");
                context.log(Level::Error, &disk_space::low_text(dir));
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl ManagedNode {
    /// Step 8 of the module's sequence, [`Children::stop`] for the node: LA-010 (4), the node is stopped
    /// (LA-069); then `after_node` runs, which is where the caller deletes its cookie file, LA-010 (5);
    /// then the socket directory is removed, if the launcher made one (LA-063). Steps (1) to (3), the
    /// notify hooks, the edge and the wallets, are the caller's and come before this.
    pub fn stop_with(
        &mut self,
        context: &mut StartContext<'_>,
        after_node: impl FnOnce(&mut StartContext<'_>),
    ) -> Result<(), Vec<u8>> {
        let stopped = match self.child.take() {
            Some(child) => self.stop_node(context, child),
            None => Ok(()),
        };
        self.link = None;
        after_node(context);
        if let Some(place) = self.socket_dir.take()
            && let Err(error) = remove_socket_dir(&place)
        {
            let reason = sys_error_string(&error);
            context.log(
                Level::Warning,
                &cat(&[
                    b"Unable to remove the socket directory ",
                    bytes(&place.dir),
                    b": ",
                    reason.as_bytes(),
                ]),
            );
        }
        stopped
    }
}

impl Children for ManagedNode {
    fn run(&mut self, context: &mut StartContext<'_>) -> Result<(), Vec<u8>> {
        if !self.start(context)? {
            return Ok(());
        }
        context.start_complete();
        while self.watch(context)? {
            std::thread::sleep(POLL);
        }
        Ok(())
    }

    fn stop(&mut self, context: &mut StartContext<'_>) -> Result<(), Vec<u8>> {
        self.stop_with(context, |_| {})
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn ready(notify: &OwnedFd) -> bool {
        let mut fds = [PollFd::new(notify, PollFlags::IN)];
        rustix::event::poll(&mut fds, Some(&rustix::event::Timespec::default())).unwrap() > 0
    }

    #[test]
    fn a_write_to_the_node_log_wakes_the_loop_until_it_is_read() {
        let dir = std::env::temp_dir().join(format!("rbw-watch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(NODE_LOG_NAME);
        std::fs::write(&path, b"").unwrap();
        let notify = watch_writes(&path).unwrap();
        assert!(!ready(&notify));
        let mut log = OpenOptions::new().append(true).open(&path).unwrap();
        std::io::Write::write_all(&mut log, b"a line\n").unwrap();
        assert!(ready(&notify));
        drain_events(&notify);
        assert!(!ready(&notify));
        // Many writes are one wait, not one per write.
        for _ in 0..200 {
            std::io::Write::write_all(&mut log, b"another line\n").unwrap();
        }
        assert!(ready(&notify));
        drain_events(&notify);
        assert!(!ready(&notify));
        // Reading the file is not a write.
        let _ = std::fs::read(&path).unwrap();
        assert!(!ready(&notify));
        // A file that is not there gives no watch: the copy keeps the loop's pace.
        assert!(watch_writes(&dir.join("absent")).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// LA-066: what the launcher says of a node that ended before it was serving, by what it wrote.
    #[test]
    fn the_errors_of_a_node_that_ended_are_relayed() {
        const TIME: &str = "2026-12-23T18:00:00.123Z";
        const FUTURE: &str = "Store tip time is more than two hours ahead of the node clock. Check the clock (or --mock-time). Wipe the datadir and redo IBD only if you are sure the clock is correct.\n";
        let dir = std::env::temp_dir().join(format!("rbw-relayed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(NODE_LOG_NAME);
        let relayed = |before: &str, text: &str, failed: bool| -> Vec<String> {
            std::fs::write(&path, format!("{before}{text}")).unwrap();
            let errors = relayed_errors(&path, before.len().try_into().unwrap(), failed);
            let text = |error: Vec<u8>| String::from_utf8(error).unwrap();
            errors.into_iter().map(text).collect()
        };
        let line = |level: &str, text: &str| format!("{TIME} {level:<5} {text}\n");

        // Its own init errors, in its words, however it ended. What it logged beside them is not needed then.
        let own = format!(
            "{}Error: one\n{}Error:\nError: two\n",
            line("INFO", "a start"),
            line("ERROR", "logged")
        );
        for failed in [true, false] {
            assert_eq!(
                relayed("Error: of an earlier run\n", &own, failed),
                ["rbitcoin-node: one", "rbitcoin-node: two"]
            );
        }
        // Core's text for a tip from the future, once.
        let core = [std::str::from_utf8(FUTURE_TIP_TEXT).unwrap()];
        assert_eq!(relayed("", &format!("{FUTURE}{FUTURE}"), true), core);

        // Else the last line of the level ERROR, for a node that says by its status that it failed.
        let logged = [
            line("ERROR", "ibd: a peer task ended"),
            line("ERROR", "io_uring unavailable"),
            line("INFO", "a line with ERROR in it"),
            line("WARN", "ERROR"),
            "ERROR of nobody\n".to_owned(),
        ]
        .concat();
        assert_eq!(
            relayed("", &logged, true),
            ["rbitcoin-node: io_uring unavailable"]
        );
        assert_eq!(relayed("", &logged, false), [""; 0]);
        assert_eq!(relayed(&logged, &line("INFO", "a start"), true), [""; 0]);

        // Where the node says to wipe its datadir, the user has to know which directory that is.
        let place = format!(
            " (The datadir of rbitcoin-node is \"{}\" and no other directory. No wallet is in there unless -walletdir or -wallet put it there.)",
            dir.display()
        );
        assert_eq!(
            relayed(
                "",
                &line("ERROR", "an old schema; wipe datadir and redo IBD"),
                true
            ),
            [format!(
                "rbitcoin-node: an old schema; wipe datadir and redo IBD{place}"
            )]
        );
        assert_eq!(
            relayed("", "Error: Wipe store/tx.head\n", true),
            [format!("rbitcoin-node: Wipe store/tx.head{place}")]
        );

        // It is another program's text: no control characters, 512 bytes, four errors.
        let long = format!("Error: a\x1b[1mb{}\n", "c".repeat(600));
        let relayed_long = relayed("", &long, true).concat();
        assert!(relayed_long.starts_with("rbitcoin-node: a?[1mbccc"));
        assert_eq!(relayed_long.len(), "rbitcoin-node: ".len() + 512);
        let many: String = (0..9).map(|n| format!("Error: {n}\n")).collect();
        assert_eq!(relayed("", &many, true).len(), ERROR_LINES);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(relayed_errors(&path, 0, true), Vec::<Vec<u8>>::new());
    }

    #[test]
    fn an_exit_status_is_put_in_words() {
        assert_eq!(describe(ExitStatus::from_raw(0)), "exit status 0");
        assert_eq!(describe(ExitStatus::from_raw(3 << 8)), "exit status 3");
        assert_eq!(describe(ExitStatus::from_raw(9)), "signal 9");
        assert_eq!(describe(ExitStatus::from_raw(15)), "signal 15");
    }

    /// LA-056. `/proc` has a file system of its own, which says that none of its space is free: that is a full disk.
    #[test]
    fn a_full_disk_ends_the_start_and_the_run() {
        let full = Path::new("/proc");
        let room = std::env::temp_dir().join(format!("rbw-room-{}", std::process::id()));
        std::fs::create_dir_all(&room).unwrap();
        let mut args = rbw_args::ArgsManager::new();
        crate::register_options(&mut args).unwrap();
        let datadir = format!("-datadir={}", room.display());
        args.parse_parameters(&["bitcoind", datadir.as_str()])
            .unwrap();
        args.select_base_params(rbw_args::ChainType::Main);

        // Before the start: Core's text, which begins with the word that is printed before it.
        let (found, logged) = StartContext::in_test(&mut args, full, |context| {
            look_at_files(context, &[], full, &full.join(NODE_DATADIR_NAME))
        });
        let error = b"Error: Disk space is low for \"/proc\"".to_vec();
        assert_eq!((found, logged), (Err(error), Vec::new()));

        // While it runs: at the look every ten seconds, not before.
        let mut node = ManagedNode {
            link: Some(NodeLink {
                rpc_socket: PathBuf::new(),
                health: SocketAddr::from((Ipv4Addr::LOCALHOST, free_port())),
            }),
            disks: vec![room.clone(), full.to_path_buf()],
            asked: Some(Instant::now()),
            ..ManagedNode::default()
        };
        let mut watch = |node: &mut ManagedNode| {
            StartContext::in_test(&mut args, full, |context| node.watch(context))
        };
        assert_eq!(watch(&mut node), (Ok(true), Vec::new()));
        node.asked = None;
        let low = "Disk space is low for \"/proc\"";
        assert_eq!(
            watch(&mut node),
            (
                Ok(false),
                owned(&["Shutting down due to lack of disk space!", low])
            )
        );

        // A node that was faster: the disk is named before its end is.
        let mut ended = |node: &ManagedNode| {
            let status = ExitStatus::from_raw(0);
            StartContext::in_test(&mut args, full, |context| {
                String::from_utf8(node.unexpected_exit(context, status)).unwrap()
            })
        };
        let text = "rbitcoin-node exited unexpectedly (exit status 0). Its log is .";
        assert_eq!(ended(&node), (text.to_owned(), owned(&[low])));
        node.disks = Vec::new();
        assert_eq!(ended(&node), (text.to_owned(), Vec::new()));
        std::fs::remove_dir_all(&room).unwrap();
    }

    /// LA-056: Core's warning about the space for the whole chain is for a data directory that has none yet.
    #[test]
    fn the_space_for_the_whole_chain_is_looked_at_before_there_is_one() {
        let room = std::env::temp_dir().join(format!("rbw-new-chain-{}", std::process::id()));
        let datadir = room.join(NODE_DATADIR_NAME);
        std::fs::create_dir_all(datadir.join("store")).unwrap();
        let mut args = rbw_args::ArgsManager::new();
        crate::register_options(&mut args).unwrap();
        let option = format!("-datadir={}", room.display());
        args.parse_parameters(&["bitcoind", option.as_str()])
            .unwrap();
        args.select_base_params(rbw_args::ChainType::Main);
        let mut look = |lines: &[ConfLine]| {
            StartContext::in_test(&mut args, &room, |context| {
                look_at_files(context, lines, &room, &datadir)
            })
        };
        let disks = vec![room.clone(), datadir.clone(), room.join("blocks")];
        // How much is free here is the machine's: the texts are those of `disk_space`.
        let texts = |pruned: bool, blocks: Option<&Path>| -> Vec<String> {
            let chain = rbw_args::ChainType::Main;
            let texts = disk_space::new_chain_warnings(chain, pruned, &datadir, blocks);
            let text = |text: &Vec<u8>| String::from_utf8_lossy(text).into_owned();
            texts.iter().map(text).collect()
        };
        assert_eq!(look(&[]), (Ok(disks.clone()), texts(false, None)));
        let pruned = [line("prune_seqsigwit", "1", "-prune")];
        assert_eq!(look(&pruned), (Ok(disks.clone()), texts(true, None)));
        // The disk of the second directory is the one of the blocks directory it will be in.
        let second = room.join("blocks").join(NODE_DATADIR_NAME);
        let split = [line("datadir_cold", second.to_str().unwrap(), "-blocksdir")];
        assert_eq!(
            look(&split),
            (Ok(disks.clone()), texts(false, Some(&room.join("blocks"))))
        );
        std::fs::write(datadir.join("store").join("meta"), "").unwrap();
        assert_eq!(look(&[]), (Ok(disks), Vec::new()));
        std::fs::remove_dir_all(&room).unwrap();
    }

    fn line(key: &'static str, value: &str, source: &'static str) -> ConfLine {
        ConfLine {
            key,
            value: value.as_bytes().to_vec(),
            source,
        }
    }

    /// What the rehearsal says of `lines`: a warning with its word, a note without.
    fn rehearse(lines: &mut Vec<ConfLine>) -> Result<Vec<String>, String> {
        rehearse_with(lines, &[])
    }

    fn rehearse_with(
        lines: &mut Vec<ConfLine>,
        window: &[&'static str],
    ) -> Result<Vec<String>, String> {
        let table = NodeKeyTable::for_version("0.10.3").unwrap();
        let show = |(level, text): (Level, String)| match level {
            Level::Warning => format!("warning: {text}"),
            _ => text,
        };
        rehearse_binds(&table, lines, window, "rbitcoin-wallet")
            .map(|notes| notes.into_iter().map(show).collect())
            .map_err(|error| String::from_utf8(error).unwrap())
    }

    fn values(lines: &[ConfLine]) -> Vec<String> {
        let value = |line: &ConfLine| String::from_utf8(line.value.clone()).unwrap();
        lines.iter().map(value).collect()
    }

    /// A port that nothing listens on, for IPv4 or IPv6.
    fn free_port() -> u16 {
        let socket = TcpListener::bind("0.0.0.0:0").unwrap();
        socket.local_addr().unwrap().port()
    }

    /// Whether a socket on `[::]` takes IPv4 connections here: `None` without IPv6.
    fn any6_takes_ipv4() -> Option<bool> {
        let socket = TcpListener::bind("[::]:0").ok()?;
        Some(!sockopt::ipv6_v6only(&socket).unwrap())
    }

    /// The node's own servers. One that the window has set fails no start.
    #[test]
    fn a_server_gets_a_port_of_its_own_or_is_left_out() {
        let (electrum, esplora) = ("-rbwnode-electrum_listen", "-rbwnode-esplora_listen");
        let place = format!("127.0.0.1:{}", free_port());
        let other = format!("127.0.0.1:{}", free_port());
        let server = |place: &str| line("electrum_listen", place, electrum);
        let peers = line("listen", &place, "-bind");
        let second = line("esplora_listen", &other, esplora);

        let mut lines = vec![peers.clone(), server(&other)];
        assert_eq!(rehearse(&mut lines), Ok(Vec::new()));
        assert_eq!(lines.len(), 2);

        let clash = |first: &str, second: &str, place: &str| {
            Err(format!(
                "Cannot listen on {place} twice, for {first} and for {second}. Give one of the two a port of its own."
            ))
        };
        let mut lines = vec![peers.clone(), server(&place)];
        assert_eq!(rehearse(&mut lines), clash("-bind", electrum, &place));
        let mut lines = vec![server(&other), second.clone()];
        assert_eq!(rehearse(&mut lines), clash(electrum, esplora, &other));

        let left_out = |option: &str, place: &str| {
            Ok(vec![format!(
                "{option} is left out of this run: Unable to bind to {place} on this computer. rbitcoin-wallet is probably already running."
            )])
        };
        let mut lines = vec![peers.clone(), server(&place), second.clone()];
        assert_eq!(
            rehearse_with(&mut lines, &["electrum_listen", "esplora_listen"]),
            left_out(electrum, &place)
        );
        assert_eq!(lines, [peers.clone(), second.clone()]);
        // A port that another program has.
        let held = TcpListener::bind(&other).unwrap();
        let mut lines = vec![peers.clone(), second];
        assert_eq!(
            rehearse_with(&mut lines, &["esplora_listen"]),
            left_out(esplora, &other)
        );
        assert_eq!(lines, std::slice::from_ref(&peers));
        drop(held);
        // A path is no port.
        let mut lines = vec![peers, line("esplora_listen", "/run/e.sock", esplora)];
        assert_eq!(rehearse(&mut lines), Ok(Vec::new()));
        assert_eq!(lines.len(), 2);
    }

    #[test]
    fn a_busy_port_fails_the_rehearsal_with_cores_text() {
        // core:src/net.cpp:3436
        let held = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = held.local_addr().unwrap();
        let busy = format!(
            "Unable to bind to {address} on this computer. rbitcoin-wallet is probably already running."
        );
        // Every key that makes the node listen is rehearsed: its RPC, a P2P bind, an onion bind and a
        // bind with permissions.
        for (key, value) in [
            ("rpc_listen", address.to_string()),
            ("listen", address.to_string()),
            ("listen", format!("{address}=onion")),
            ("net_permission_bind", format!("noban@{address}")),
        ] {
            let mut lines = vec![line(key, &value, "-x")];
            assert_eq!(rehearse(&mut lines), Err(busy.clone()), "{key}={value}");
        }
        // What the node connects to is not bound, and neither is a port the kernel is to pick.
        let mut lines = vec![
            line("proxy", &address.to_string(), "-proxy"),
            line("tor_control", &address.to_string(), "-torcontrol"),
            line("health_listen", "127.0.0.1:0", "the launcher"),
            line("listen", "0", "-listen"),
            line("listen", "127.0.0.1:0", "-bind"),
        ];
        assert_eq!(rehearse(&mut lines), Ok(Vec::new()));
        assert_eq!(lines.len(), 5);
        drop(held);
        // The same address under two keys is one listener of the node.
        let mut lines = vec![
            line("listen", &address.to_string(), "-bind"),
            line(
                "net_permission_bind",
                &format!("noban@{address}"),
                "-whitebind",
            ),
        ];
        assert_eq!(rehearse(&mut lines), Ok(Vec::new()));
        assert_eq!(lines.len(), 2);
    }

    /// Core's bind on any address: the lines that are left are the ones the node can bind together.
    /// Which those are is the kernel's to say: with a `[::]` socket that takes IPv4 too, `[::]` alone;
    /// without IPv6, `0.0.0.0` alone; with both kept apart, both.
    #[test]
    fn the_bind_on_any_address_is_cut_to_what_the_node_can_bind() {
        let port = free_port();
        let (v6, v4) = (format!("[::]:{port}"), format!("0.0.0.0:{port}"));
        let mut lines = vec![
            line("listen", &v6, "-listen"),
            line("listen", &v4, "-listen"),
        ];
        let notes = rehearse(&mut lines).unwrap();
        let left = values(&lines);
        assert!(
            left == [v6.clone()] || left == [v4.clone()] || left == [v6.clone(), v4.clone()],
            "{left:?} {notes:?}"
        );
        assert_eq!(notes.len(), 2 - left.len(), "{left:?} {notes:?}");
        // What is left can be bound together, as the node will.
        let held: Vec<TcpListener> = left
            .iter()
            .map(|address| TcpListener::bind(address.as_str()).unwrap())
            .collect();
        // A `[::]` the user asked for with -bind is not let go of: a busy port is an error.
        let mut lines = vec![line("listen", &left[0], "-bind")];
        let error = rehearse(&mut lines).unwrap_err();
        assert!(error.starts_with("Unable to bind to "), "{error}");
        drop(held);
    }

    /// A `[::]` that somebody asked for and IPv4 addresses on its port: the plain ones go, in whichever order they
    /// came, and one with a purpose of its own stops the start. Where the kernel keeps the two apart, they all stay.
    #[test]
    fn an_ipv4_address_beside_any_ipv6_address_is_covered_or_an_error() {
        let dual = any6_takes_ipv4();
        let port = free_port();
        let (any6, any4) = (format!("[::]:{port}"), format!("0.0.0.0:{port}"));
        let local = format!("127.0.0.1:{port}");
        let warning = format!(
            "warning: The listener on {any6} takes connections to every IPv4 address of this machine too. That of Bitcoin Core takes IPv6 connections only."
        );
        let covered = |ip4: &str| {
            format!("No separate listener on {ip4}: the one on {any6} takes IPv4 connections too")
        };
        let bind = |values: &[&str]| -> Vec<ConfLine> {
            let bind = |value: &&str| line("listen", value, "-bind");
            values.iter().map(bind).collect()
        };
        // The listeners asked for, those left where `[::]` takes IPv4 too, and what is said of it.
        let cases: [(&[&str], &[&str], Vec<String>); 6] = [
            (&[&any6], &[&any6], vec![warning.clone()]),
            (&[&any6, &any4], &[&any6], vec![covered(&any4)]),
            (&[&any4, &any6], &[&any6], vec![covered(&any4)]),
            (
                &[&any6, &local],
                &[&any6],
                vec![covered(&local), warning.clone()],
            ),
            (
                &["127.0.0.2:PORT", &local, &any6],
                &[&any6],
                vec![
                    covered(&format!("127.0.0.2:{port}")),
                    covered(&local),
                    warning.clone(),
                ],
            ),
            (&[&local], &[&local], Vec::new()),
        ];
        for (asked, left, said) in cases {
            let asked: Vec<String> = asked
                .iter()
                .map(|value| value.replace("PORT", &port.to_string()))
                .collect();
            let asked: Vec<&str> = asked.iter().map(String::as_str).collect();
            let mut lines = bind(&asked);
            let found = rehearse(&mut lines);
            match dual {
                Some(true) => assert_eq!((values(&lines), found), (owned(left), Ok(said))),
                Some(false) => assert_eq!((values(&lines), found), (owned(&asked), Ok(Vec::new()))),
                // Nobody can bind `[::]`, and here somebody asked for it.
                None if asked.contains(&any6.as_str()) => assert!(found.is_err(), "{found:?}"),
                None => assert_eq!((values(&lines), found), (owned(left), Ok(said))),
            }
        }
        // The port of the first listener stays the first: here the node would else go by the one of `other`.
        let other = format!("127.0.0.1:{}", free_port());
        for (asked, left) in [
            ([&any4, &other, &any6], [&any6, &other]),
            ([&other, &any4, &any6], [&other, &any6]),
            ([&any6, &other, &any4], [&any6, &other]),
        ] {
            let mut lines = bind(&asked.map(String::as_str));
            let found = rehearse(&mut lines);
            match dual {
                Some(true) => assert_eq!(
                    (values(&lines), found),
                    (left.map(String::clone).to_vec(), Ok(vec![covered(&any4)]))
                ),
                Some(false) => assert_eq!(found, Ok(Vec::new())),
                None => assert!(found.is_err(), "{found:?}"),
            }
        }
        let clash = Err(format!(
            "Cannot listen on {local} beside {any6}: the listener of rbitcoin-node on {any6} takes IPv4 connections too. Give one of the two a port of its own."
        ));
        let onion = format!("{local}=onion");
        let (white4, white6) = (format!("noban@{local}"), format!("noban@{any6}"));
        for pair in [
            [("listen", &any6), ("listen", &onion)],
            [("listen", &onion), ("listen", &any6)],
            [("listen", &any6), ("net_permission_bind", &white4)],
            [("listen", &local), ("net_permission_bind", &white6)],
            [
                ("net_permission_bind", &white6),
                ("net_permission_bind", &white4),
            ],
        ] {
            let mut lines: Vec<ConfLine> = pair
                .iter()
                .map(|(key, value)| line(key, value, "-x"))
                .collect();
            let found = rehearse(&mut lines);
            match dual {
                Some(true) => assert_eq!(found, clash, "{pair:?}"),
                Some(false) => assert_eq!(found, Ok(Vec::new()), "{pair:?}"),
                None => assert!(found.is_err(), "{pair:?}: {found:?}"),
            }
        }
        if dual == Some(true) {
            let mut lines = vec![line("net_permission_bind", &white6, "-whitebind")];
            let said = format!(
                "warning: The listener on {any6} takes connections to every IPv4 address of this machine too and gives them its permissions. That of Bitcoin Core takes IPv6 connections only."
            );
            assert_eq!(rehearse(&mut lines), Ok(vec![said]));
        }
    }

    /// Another program has the IPv4 address: Core's text for it, whatever is held here.
    #[test]
    fn an_address_that_another_program_has_is_busy_beside_our_own() {
        let other = TcpListener::bind("127.0.0.1:0").unwrap();
        let busy = other.local_addr().unwrap();
        let any6 = format!("[::]:{}", busy.port());
        let text = |address: &str| {
            format!(
                "Unable to bind to {address} on this computer. rbitcoin-wallet is probably already running."
            )
        };
        // The socket of the other program keeps `[::]` from being bound where it would take IPv4 too: Core's own bind
        // goes without it, one that somebody asked for is an error.
        let mut lines = vec![
            line("listen", &any6, "-listen"),
            line("listen", &busy.to_string(), "-bind"),
        ];
        assert_eq!(rehearse(&mut lines), Err(text(&busy.to_string())));
        if any6_takes_ipv4() == Some(true) {
            let beside = format!("127.0.0.2:{}", busy.port());
            let mut lines = vec![
                line("listen", &beside, "-bind"),
                line("listen", &any6, "-bind"),
            ];
            assert_eq!(rehearse(&mut lines), Err(text(&any6)));
        }
    }

    fn owned(texts: &[&str]) -> Vec<String> {
        texts.iter().map(|text| (*text).to_owned()).collect()
    }

    /// `Hooks::node_conf_extra`: only a key of the node that no Core option gives, never a notify key (LA-071), and a
    /// value the node reads back as it is.
    #[test]
    fn a_builds_own_conf_lines_are_checked_before_they_are_written() {
        let table = NodeKeyTable::for_version("0.10.3").unwrap();
        let own = [line("log_level", "info", "-rbwnode-log_level")];
        let add_to = |lines: &[ConfLine], extra: &[(&str, &str)]| {
            add_hook_lines(&table, lines, b"rpc=1\n".to_vec(), extra)
                .map(|content| String::from_utf8(content).unwrap())
                .map_err(|error| String::from_utf8(error).unwrap())
        };
        let add = |extra: &[(&str, &str)]| add_to(&[], extra);
        assert_eq!(add(&[]), Ok("rpc=1\n".to_owned()));
        // The user's own option for it wins.
        let trace = [("log_level", "trace")];
        assert_eq!(add(&trace), Ok("rpc=1\nlog_level=trace\n".to_owned()));
        assert_eq!(add_to(&own, &trace), Ok("rpc=1\n".to_owned()));
        assert_eq!(
            add(&[("rpc_client_version", "320100")]),
            Ok("rpc=1\nrpc_client_version=320100\n".to_owned())
        );
        for (key, value) in [
            ("no_such_key", "1"),
            ("datadir", "/elsewhere"),
            ("rpc", "0"),
            ("startup_notify", "touch"),
            ("alert_notify", "touch"),
            ("rpc_client_version", ""),
            ("rpc_client_version", "1 2"),
            ("rpc_client_version", "1\nrpc=0"),
        ] {
            assert_eq!(
                add(&[(key, value)]),
                Err(format!(
                    "Cannot write the configuration of rbitcoin-node 0.10.3: this build's own line for the key {key} has no place in it"
                )),
                "{key}={value:?}"
            );
        }
    }
}
