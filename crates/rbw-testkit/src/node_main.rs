//! The fake `rbitcoin-node` as a process: everything `src/bin/rbitcoin-node.rs` does.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rbw_coreutil::hex_str;

use crate::fake_node::{Answer, FakeNode, publish_listener_addr};
use crate::health::FakeHealth;
use crate::script::NodeScript;

/// What `--version` prints after `rbitcoin-node ` unless a test says otherwise: a version no launcher
/// supports, so that a fake that ends up beside a real launcher is refused by the launcher's own
/// version check (`spec/07-launcher.md` LA-060).
pub const FAKE_NODE_DEFAULT_VERSION: &str = "0.0.0-fake";

/// The version `rbitcoin-node` reports at the commit the spec is pinned to (`rbitcoin:Cargo.toml:24`
/// at `9de2ab150`).
pub const PINNED_NODE_VERSION: &str = "0.10.3";

/// The file whose appearance in the datadir stops the fake. The fake does not remove it: left in
/// place, it stops the next start on that datadir as well, as soon as that start is up.
pub const STOP_FILE_NAME: &str = "fake-node.stop";

/// The file in the datadir where the fake writes what it was started with: one `pid <n>` line, one
/// `arg <argument>` line per argument after the program name, and one `env <NAME>` line per
/// environment variable (the name only).
pub const STARTED_FILE_NAME: &str = "fake-node.started";

/// The file in the datadir where the fake writes how it stopped: a line `reason signal <n>`,
/// `reason stop file` or `reason rpc stop` when it notices that it is to stop, and a line `exit <status>`
/// after the script's exit delay, just before the process ends with that status. A fake that is killed
/// outright writes neither.
pub const STOPPED_FILE_NAME: &str = "fake-node.stopped";

/// The signals the node takes as a request to stop: SIGTERM, SIGINT, SIGHUP, SIGUSR1 and SIGUSR2
/// (`rbitcoin:crates/rbitcoin-node/src/run.rs:182-241`).
const STOP_SIGNALS: [i32; 5] = [
    signal_hook::consts::SIGTERM,
    signal_hook::consts::SIGINT,
    signal_hook::consts::SIGHUP,
    signal_hook::consts::SIGUSR1,
    signal_hook::consts::SIGUSR2,
];

/// How often the fake looks for a reason to stop.
const POLL: Duration = Duration::from_millis(20);

/// Every key `apply_kv` knows at the pin (`rbitcoin:crates/rbitcoin-node/src/config.rs:1480-2160`),
/// as `spec/07-launcher.md` section 4.1 counts them: 117. The fake acts on seven and takes the rest
/// in silence; any other key is the node's fatal `unknown key`.
const CONF_KEYS: [&str; 117] = [
    "alert_notify",
    "always_relay",
    "api_log",
    "asmap",
    "block_filter_index",
    "block_min_tx_fee",
    "block_reserved_sigops",
    "block_version",
    "blocks_only",
    "bytes_per_sigop",
    "check_blocks",
    "cjdns_reachable",
    "connect",
    "datadir",
    "datadir_cold",
    "datadir_hdd",
    "discover_from_peers",
    "electrum_i2p",
    "electrum_idle_timeout",
    "electrum_listen",
    "electrum_max_sp_subs",
    "electrum_max_subs",
    "electrum_onion",
    "esplora_block_template",
    "esplora_i2p",
    "esplora_listen",
    "esplora_max_inflight",
    "esplora_min_drain_rate",
    "esplora_onion",
    "external_ip",
    "head_scale",
    "health_listen",
    "heavy_sh_creates",
    "i2p_accept_incoming",
    "i2p_sam",
    "inhibit_suspend",
    "limit_cluster_count",
    "limit_cluster_size",
    "listen",
    "listen_onion",
    "log_level",
    "max_inbound",
    "max_outbound",
    "max_run_secs",
    "max_sh_creates",
    "max_tip_age",
    "mempool_expiry",
    "mempool_size_mb",
    "metrics",
    "milestone",
    "min_chain_work",
    "min_relay_tx_fee",
    "mock_time",
    "net_permission",
    "net_permission_bind",
    "net_permission_force_relay",
    "net_permission_relay",
    "net_permissions",
    "network",
    "no_discover",
    "no_listen",
    "no_seeds",
    "onion",
    "only_net",
    "peer_timeout",
    "persist_mempool",
    "prefill_compact",
    "proxy",
    "proxy_randomize",
    "prune_seqsigwit",
    "prune_seqsigwit_ram_threshold_bytes",
    "regtest",
    "regtest_block_time",
    "regtest_pow_bits",
    "regtest_retarget_interval",
    "relay",
    "rest",
    "rpc",
    "rpc_client_version",
    "rpc_cookie_file",
    "rpc_cookie_perms",
    "rpc_listen",
    "rpc_socket",
    "rpc_token_file",
    "rpc_work_queue",
    "rpcpassword",
    "rpcuser",
    "seed_node",
    "sh_index",
    "signet",
    "signet_block_time",
    "signet_challenge",
    "sp_tweaks",
    "sp_tweaks_dust",
    "startup_notify",
    "store_read_budget",
    "sv2_tp_authority_sec",
    "sv2_tp_authority_sec_file",
    "sv2_tp_cert_validity",
    "sv2_tp_fee_delta",
    "sv2_tp_idle_timeout",
    "sv2_tp_listen",
    "sv2_tp_netgroup_sessions",
    "sv2_tp_stale_grace",
    "sv2_tp_template_interval",
    "test",
    "test_activation_height",
    "testnet",
    "testnet4",
    "testnet5",
    "tor_control",
    "tor_control_cookie",
    "tor_control_password",
    "trust_peer",
    "trusted",
    "trustpeer",
    "ua_comment",
];

/// The node's networks: its name for the `network` marker, Core's name for `getblockchaininfo`
/// (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:1200-1209`), the P2P message start as the marker
/// writes it, and the default RPC port (`rbitcoin:crates/rbitcoin-primitives/src/lib.rs:247-294`).
/// `testnet5` is not here: the fake refuses it.
const NETWORKS: [(&str, &str, &str, u16); 5] = [
    ("mainnet", "main", "f9beb4d9", 8332),
    ("testnet", "test", "0b110907", 18332),
    ("signet", "signet", "0a03cf40", 38332),
    ("testnet4", "testnet4", "1c163f28", 48332),
    ("regtest", "regtest", "fabfb5da", 18443),
];

/// The one place the fake writes to its standard streams. It is a stand-in for a program whose
/// interface is its stdout (`--version`) and stderr (errors, log), so it writes there itself; a
/// closed stream is not an error to it, as it is not to the node
/// (`rbitcoin:crates/rbitcoin-node/src/cli.rs:71-80`).
fn say(to_stdout: bool, line: &str) {
    let _ = if to_stdout {
        writeln!(io::stdout().lock(), "{line}")
    } else {
        writeln!(io::stderr().lock(), "{line}")
    };
}

/// How a run ends early: the stderr line and the exit status.
struct Exit(String, u8);

impl Exit {
    /// A configuration error as the node prints it: `error: ...`, status 2
    /// (`rbitcoin:crates/rbitcoin-node/src/cli.rs:43-46`, `rbitcoin:crates/rbitcoin-node/src/error.rs:33`).
    fn config(text: impl AsRef<str>) -> Self {
        Self(format!("error: configuration error: {}", text.as_ref()), 2)
    }

    /// A failure after the configuration was read: status 1.
    fn run(text: impl AsRef<str>) -> Self {
        Self(text.as_ref().to_owned(), 1)
    }
}

/// The conf keys the fake acts on.
#[derive(Debug, Default)]
struct Conf {
    datadir: Option<PathBuf>,
    /// An index into [`NETWORKS`]; the node's default is mainnet.
    network: usize,
    rpc: bool,
    rpc_socket: Option<PathBuf>,
    /// `Some(None)` is `rpc_listen=` with no address: loopback on the network's default port.
    rpc_listen: Option<Option<SocketAddr>>,
    rpc_token_file: Option<PathBuf>,
    health_listen: Option<SocketAddr>,
}

/// `parse_conf_bool` (`rbitcoin:crates/rbitcoin-node/src/config.rs:2236-2243`).
fn conf_bool(key: &str, val: &str) -> Result<bool, String> {
    match val.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("conf {key}: expected 0|1|true|false (got `{val}`)")),
    }
}

fn network_index(name: &str) -> Option<usize> {
    // `Network::parse` (`rbitcoin:crates/rbitcoin-primitives/src/lib.rs:258-270`)
    let name = match name.to_ascii_lowercase().as_str() {
        "main" | "mainnet" => "mainnet",
        "test" | "testnet" | "testnet3" => "testnet",
        "signet" => "signet",
        "testnet4" => "testnet4",
        "regtest" => "regtest",
        _ => return None,
    };
    NETWORKS.iter().position(|network| network.0 == name)
}

impl Conf {
    /// `apply_kv` for the keys the fake acts on (`rbitcoin:crates/rbitcoin-node/src/config.rs:1480-2160`).
    /// `Ok(false)` is an unknown key.
    fn apply(&mut self, key: &str, val: &str) -> Result<bool, String> {
        let key = key.to_ascii_lowercase().replace('-', "_");
        if !CONF_KEYS.contains(&key.as_str()) {
            return Ok(false);
        }
        let addr = |val: &str| {
            val.parse::<SocketAddr>()
                .map_err(|e| format!("conf {key}: {e}"))
        };
        let path = |val: &str| {
            if val.is_empty() {
                Err(format!("conf {key} requires a path"))
            } else {
                Ok(PathBuf::from(val))
            }
        };
        match key.as_str() {
            "datadir" => self.datadir = Some(PathBuf::from(val)),
            "network" => {
                self.network = network_index(val).ok_or_else(|| {
                    format!(
                        "conf network: unknown network `{}`",
                        val.to_ascii_lowercase()
                    )
                })?;
            }
            "regtest" | "signet" | "testnet" | "testnet4" => {
                // `conf_network_bool` (`rbitcoin:crates/rbitcoin-node/src/config.rs:2220-2228`): no value selects it.
                if val.is_empty() || conf_bool(&key, val)? {
                    self.network = network_index(&key).unwrap_or(self.network);
                }
            }
            "testnet5" => return Err("the fake rbitcoin-node has no testnet5".into()),
            "rpc" => self.rpc = conf_bool(&key, val)?,
            "rpc_socket" => {
                self.rpc_socket = Some(path(val)?);
                self.rpc = true;
            }
            "rpc_listen" => {
                self.rpc = true;
                self.rpc_listen = Some(if val.is_empty() {
                    None
                } else {
                    Some(addr(val)?)
                });
            }
            "rpc_token_file" => self.rpc_token_file = Some(path(val)?),
            "health_listen" => {
                self.health_listen = Some(if val.is_empty() {
                    // `DEFAULT_HEALTH_PORT` (`rbitcoin:crates/rbitcoin-primitives/src/lib.rs:109`)
                    SocketAddr::from(([127, 0, 0, 1], 9332))
                } else {
                    addr(val)?
                });
            }
            "rpcuser" | "rpcpassword" => {
                return Err(
                    "rpcuser/rpcpassword removed; unix socket --rpc, Bearer {datadir}/rpc.token, \
                     or Core cookie --rpc-cookie-file"
                        .into(),
                );
            }
            _ => {}
        }
        Ok(true)
    }

    /// `merge_conf_file` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1411-1475`): `key=value` lines,
    /// both sides trimmed; empty lines and lines that start with `#` or `;` skipped; a bare network
    /// name allowed; anything else, and any unknown key, fatal.
    fn read(path: &Path) -> Result<Self, Exit> {
        let text = fs::read_to_string(path)
            .map_err(|e| Exit::config(format!("read conf {}: {e}", path.display())))?;
        let mut conf = Self::default();
        for (index, raw) in text.lines().enumerate() {
            let at = format!("conf {}:{}", path.display(), index.saturating_add(1));
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let Some((key, val)) = line.split_once('=') else {
                // A bare `regtest`, `signet`, `testnet` or `testnet4` selects that network.
                let bare = line.to_ascii_lowercase();
                match network_index(&bare) {
                    Some(network) if NETWORKS.iter().any(|n| n.0 == bare && n.0 != "mainnet") => {
                        conf.network = network;
                        continue;
                    }
                    _ if bare == "testnet5" => {
                        let refused = "the fake rbitcoin-node has no testnet5";
                        return Err(Exit::config(format!("{at}: {refused}")));
                    }
                    _ => return Err(Exit::config(format!("{at}: expected key=value"))),
                }
            };
            let (key, val) = (key.trim(), val.trim());
            match conf.apply(key, val) {
                Ok(true) => {}
                Ok(false) => return Err(Exit::config(format!("{at}: unknown key `{key}`"))),
                Err(message) => return Err(Exit::config(format!("{at}: {message}"))),
            }
        }
        Ok(conf)
    }
}

/// Creates the datadir as `ensure_datadir` does: mode 0700 if it was not there, with `store/` and
/// `mempool/` in it (`rbitcoin:crates/rbitcoin-node/src/config.rs:1342-1359`).
fn ensure_datadir(datadir: &Path) -> io::Result<()> {
    if !datadir.exists() {
        fs::create_dir_all(datadir)?;
        fs::set_permissions(datadir, fs::Permissions::from_mode(0o700))?;
    }
    for sub in ["store", "mempool"] {
        DirBuilder::new()
            .recursive(true)
            .create(datadir.join(sub))?;
    }
    Ok(())
}

/// Takes the node's datadir lock: `<datadir>/.lock`, mode 0600, an exclusive BSD `flock` that does
/// not wait (`rbitcoin:crates/rbitcoin-node/src/lock.rs:27-55`, `:75-138`). The file must stay open.
fn lock_datadir(datadir: &Path) -> Result<File, Exit> {
    let failed = |e: io::Error| Exit::run(format!("datadir error at {}: {e}", datadir.display()));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(datadir.join(".lock"))
        .map_err(failed)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(Exit::run(format!(
            "Error: Cannot obtain a lock on directory {}. rbitcoin is probably already running.",
            datadir.display()
        ))),
        Err(TryLockError::Error(e)) => Err(failed(e)),
    }
}

/// Checks and writes the `network` marker: one line, the network's name and its message start
/// (`rbitcoin:crates/rbitcoin-node/src/run.rs:401-526`). The fake knows the five default networks
/// and not a custom signet's derived message start.
fn network_marker(datadir: &Path, network: usize) -> Result<(), Exit> {
    let (name, _, magic, _) = NETWORKS.get(network).copied().unwrap_or(NETWORKS[0]);
    let started = format!("{name} {magic}");
    let path = datadir.join("network");
    let stored = fs::read_to_string(&path).unwrap_or_default();
    let stored = stored.trim();
    if stored.is_empty() {
        return fs::write(&path, format!("{started}\n"))
            .map_err(|e| Exit::run(format!("datadir error at {}: {e}", path.display())));
    }
    if stored != started {
        return Err(Exit::run(format!(
            "Error: Wrong datadir for network? stored network {stored} does not match started \
             network {started}. Use a separate --datadir for each network."
        )));
    }
    Ok(())
}

/// The token of `path`, or a new one written there with mode 0600: 64 hex characters, no newline
/// (`rbitcoin:crates/rbitcoin-rpc/src/auth.rs:162-214`, `:292-301`). The node does this whenever any
/// RPC listener is on, the unix socket alone included (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:320`).
fn resolve_token(path: &Path) -> io::Result<String> {
    if let Ok(existing) = fs::read_to_string(path)
        && !existing.trim().is_empty()
    {
        return Ok(existing.trim().to_owned());
    }
    let mut random = [0u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    let token = hex_str(&random);
    let _ = fs::remove_file(path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(token.as_bytes())?;
    Ok(token)
}

/// Writes [`STARTED_FILE_NAME`].
fn write_started(datadir: &Path, args: &[OsString]) -> io::Result<()> {
    let mut text = format!("pid {}\n", std::process::id());
    for arg in args.iter().skip(1) {
        text.push_str(&format!("arg {}\n", arg.to_string_lossy()));
    }
    let mut names: Vec<String> = std::env::vars_os()
        .map(|(name, _)| name.to_string_lossy().into_owned())
        .collect();
    names.sort();
    for name in names {
        text.push_str(&format!("env {name}\n"));
    }
    fs::write(datadir.join(STARTED_FILE_NAME), text)
}

/// The path of the version file beside the program: `<argv[0]>.version`.
fn version_file(program: &OsString) -> PathBuf {
    let mut path = program.clone();
    path.push(".version");
    PathBuf::from(path)
}

/// The command line: `--version` and `-V` wherever they stand, `--conf FILE` and `--conf=FILE`. The
/// node takes a flag for every conf key as well; the launcher passes none (`spec/07-launcher.md`
/// D6), so the fake refuses them with the node's text for a flag it does not know
/// (`rbitcoin:crates/rbitcoin-node/src/cli.rs:85-135`, `:588-596`).
fn parse_args(args: &[OsString]) -> Result<Option<PathBuf>, Exit> {
    let mut conf = None;
    let mut rest = args.iter().skip(1);
    while let Some(arg) = rest.next() {
        let text = arg.to_string_lossy();
        if text == "--version" || text == "-V" {
            let version = args
                .first()
                .and_then(|program| fs::read_to_string(version_file(program)).ok())
                .map_or_else(
                    || FAKE_NODE_DEFAULT_VERSION.to_owned(),
                    |text| text.trim().to_owned(),
                );
            say(true, &format!("rbitcoin-node {version}"));
            return Ok(None);
        } else if text == "--conf" {
            match rest.next() {
                Some(path) => conf = Some(PathBuf::from(path)),
                None => return Err(Exit("error: --conf requires a path".into(), 2)),
            }
        } else if let Some(path) = text.strip_prefix("--conf=") {
            if path.is_empty() {
                return Err(Exit("error: --conf requires a path".into(), 2));
            }
            conf = Some(PathBuf::from(path));
        } else {
            return Err(Exit(format!("error: unknown argument `{text}`"), 2));
        }
    }
    match conf {
        Some(conf) => Ok(Some(conf)),
        None => Err(Exit(
            "error: the fake rbitcoin-node needs --conf FILE".into(),
            2,
        )),
    }
}

/// Sleeps for `wait`, unless `stop` says to stop first. True when it did.
fn pause(wait: Duration, stop: &dyn Fn() -> bool) -> bool {
    let until = Instant::now().checked_add(wait);
    loop {
        if stop() {
            return true;
        }
        let left = until.map_or(Duration::ZERO, |until| {
            until.saturating_duration_since(Instant::now())
        });
        if left.is_zero() {
            return false;
        }
        thread::sleep(left.min(POLL));
    }
}

/// Appends a line to [`STOPPED_FILE_NAME`].
fn note_stopped(datadir: &Path, line: &str) {
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .open(datadir.join(STOPPED_FILE_NAME));
    if let Ok(mut file) = file {
        let _ = writeln!(file, "{line}");
    }
}

/// Runs the node from its conf file to its exit status. `terminate` holds the number of the last signal
/// of [`STOP_SIGNALS`] that arrived, 0 while none has.
fn run(args: &[OsString], terminate: &AtomicUsize) -> Result<u8, Exit> {
    let Some(conf_path) = parse_args(args)? else {
        return Ok(0);
    };
    let conf = Conf::read(&conf_path)?;
    let Some(datadir) = conf.datadir.clone() else {
        return Err(Exit::config("the fake rbitcoin-node needs datadir="));
    };
    ensure_datadir(&datadir)
        .map_err(|e| Exit::run(format!("datadir error at {}: {e}", datadir.display())))?;
    let script = NodeScript::read_from(&datadir).map_err(|e| Exit(format!("error: {e}"), 2))?;
    let _ = write_started(&datadir, args);
    // What an earlier run on this datadir noted is not this run's.
    let _ = fs::remove_file(datadir.join(STOPPED_FILE_NAME));
    say(
        false,
        &format!("fake rbitcoin-node: started datadir={}", datadir.display()),
    );

    // The health listener comes first, before the lock and the store, as in the node
    // (`rbitcoin:crates/rbitcoin-node/src/run.rs:615-636`).
    let health = match conf.health_listen {
        None => None,
        Some(addr) => {
            let health = FakeHealth::start_at(addr).map_err(|e| {
                Exit::run(format!("configuration error: health listen {addr}: {e}"))
            })?;
            if let Some(reason) = &script.not_ready {
                health.set_not_ready(reason);
            }
            if let Some(progress) = &script.progress {
                health.set_progress(progress);
            }
            pause(script.health_delay, &|| {
                terminate.load(Ordering::SeqCst) != 0
            });
            let _ = health.publish(&datadir);
            Some(health)
        }
    };

    let _lock = lock_datadir(&datadir)?;
    network_marker(&datadir, conf.network)?;
    if let Some((line, code)) = &script.fail_start {
        return Err(Exit(line.clone(), *code));
    }

    let stop_file = datadir.join(STOP_FILE_NAME);
    let asked_to_stop = || terminate.load(Ordering::SeqCst) != 0 || stop_file.exists();

    let mut nodes: Vec<FakeNode> = Vec::new();
    if conf.rpc && !pause(script.rpc_delay, &asked_to_stop) {
        let failed = |e: io::Error| Exit::run(format!("configuration error: rpc start: {e}"));
        let (_, chain, _, port) = NETWORKS.get(conf.network).copied().unwrap_or(NETWORKS[0]);
        let token_path = conf
            .rpc_token_file
            .clone()
            .unwrap_or_else(|| datadir.join("rpc.token"));
        let token = resolve_token(&token_path).map_err(failed)?;
        // Both listeners are bound first and serve only once the script is in place: a client that
        // connects the moment the socket appears must not meet an unscripted fake.
        if let Some(listen) = conf.rpc_listen {
            let addr = listen.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], port)));
            nodes.push(FakeNode::held_tcp(addr, &token).map_err(failed)?);
        }
        // The default socket is 0600, one at a path of the operator's 0660
        // (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:415`).
        let node = match &conf.rpc_socket {
            Some(path) => FakeNode::held_unix(path, 0o660),
            None => FakeNode::held_unix(&datadir.join("rpc.sock"), 0o600),
        };
        nodes.push(node.map_err(failed)?);

        let info = format!(
            "{{\"blocks\":0,\"chain\":\"{chain}\",\"headers\":0,\"initialblockdownload\":false}}"
        );
        for node in &nodes {
            // The node leaves its socket file behind when it exits.
            node.keep_socket_file();
            node.set_reply_style(script.reply_style);
            node.on("getblockchaininfo", Answer::result(info.clone()));
            let mut answers: BTreeMap<&str, Vec<Answer>> = BTreeMap::new();
            for (method, answer) in &script.methods {
                answers.entry(method).or_default().push(answer.clone());
            }
            for (method, answers) in answers {
                let calls = AtomicUsize::new(0);
                node.on_call(method, move |_| {
                    let call = calls.fetch_add(1, Ordering::SeqCst);
                    let last = answers.len().saturating_sub(1);
                    // Never absent: a method is here with at least one answer.
                    answers
                        .get(call.min(last))
                        .cloned()
                        .unwrap_or_else(|| Answer::error(-1, "no answer"))
                });
            }
            for (fault, requests) in &script.faults {
                node.inject(fault.clone(), *requests);
            }
            node.release();
            if let Some(bound) = node.tcp_addr() {
                let _ = publish_listener_addr(&datadir, "rpc", bound);
            }
        }
        say(false, "fake rbitcoin-node: rpc listening");
    }

    let reason = loop {
        let signal = terminate.load(Ordering::SeqCst);
        if signal != 0 {
            break format!("signal {signal}");
        }
        if stop_file.exists() {
            break "stop file".to_owned();
        }
        if nodes.iter().any(FakeNode::stop_requested) {
            break "rpc stop".to_owned();
        }
        thread::sleep(POLL);
    };
    say(false, &format!("fake rbitcoin-node: stopping ({reason})"));
    note_stopped(&datadir, &format!("reason {reason}"));
    // The listeners stay up while the node takes its time, as the real one's do while it flushes. A
    // further signal changes nothing: the handlers stay in place.
    thread::sleep(script.exit_delay);
    drop(nodes);
    drop(health);
    note_stopped(&datadir, &format!("exit {}", script.exit_code));
    Ok(script.exit_code)
}

/// The whole of the fake `rbitcoin-node` binary: reads the process's arguments, runs, and gives the
/// exit status. `src/bin/rbitcoin-node.rs` is this call and nothing else, and so is the example that
/// another crate adds to have the binary built for its own tests (see the crate documentation).
pub fn fake_node_main() -> ExitCode {
    // The five signals the node takes as a request to stop set this to their number
    // (`rbitcoin:crates/rbitcoin-node/src/run.rs:182-241`). Before this line a signal ends the process
    // by its default action, as it ends the real node before its handler is installed.
    let terminate = Arc::new(AtomicUsize::new(0));
    for signal in STOP_SIGNALS {
        let number = usize::try_from(signal).unwrap_or(usize::MAX);
        if let Err(error) =
            signal_hook::flag::register_usize(signal, Arc::clone(&terminate), number)
        {
            say(false, &format!("error: signal {signal}: {error}"));
            return ExitCode::from(2);
        }
    }
    let args: Vec<OsString> = std::env::args_os().collect();
    match run(&args, &terminate) {
        Ok(code) => ExitCode::from(code),
        Err(Exit(line, code)) => {
            say(false, &line);
            ExitCode::from(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::CONF_KEYS;

    /// The fake knows exactly the keys of the node at the pin: the list that
    /// `conformance/tools/gen_node_keys.py` reads from the node's source, which is also the launcher's
    /// key table (`spec/07-launcher.md` LA-060). A pin bump that changes one list fails here until the
    /// other follows.
    #[test]
    fn the_conf_keys_are_the_generated_list_of_the_pin() {
        let generated: Vec<&str> =
            include_str!("../../../conformance/data/rbitcoin-9de2ab150/conf-keys.txt")
                .lines()
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .collect();
        assert_eq!(generated, CONF_KEYS);
    }
}
