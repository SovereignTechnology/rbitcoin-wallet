//! `rbw-node.conf`, the one thing the managed node is started with (`spec/07-launcher.md` decision D6;
//! LA-061, LA-063 to LA-065, LA-071), and the place of the node's unix socket.
//!
//! The node reads the file as UTF-8 text, line by line, splits each line at its first `=` and trims both
//! sides; an unknown key is fatal to it (`rbitcoin:crates/rbitcoin-node/src/config.rs:1411-1475`). So a
//! value is written only if the node will read back exactly what was meant: every key is one of the
//! release's table and has a type there, and every value is valid UTF-8, holds no CR, LF or NUL, does not
//! begin or end with white space, and fits its key's type. Anything else is an init error before the node
//! is started, in a text that names the option and never the value.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rbw_args::ChainType;

use crate::disposition::{Finding, Verdict, node_network_name};
use crate::node_keys::NodeKeyTable;

/// The keys the launcher sets itself, whatever the options say (LA-061, LA-063, LA-064, LA-065):
/// `rpc_socket` only when the default socket path is too long, `rpc_listen` only with `-rbwnoderpcport`, `metrics` only
/// for a graphical interface.
pub const LAUNCHER_KEYS: [&str; 7] = [
    "datadir",
    "network",
    "rpc",
    "rpc_socket",
    "rpc_listen",
    "health_listen",
    "metrics",
];

/// The name of the generated file in the chain's data directory (LA-061).
pub const NODE_CONF_NAME: &str = "rbw-node.conf";

/// The node's data directory in the chain's data directory (decision D5, LA-065).
pub const NODE_DATADIR_NAME: &str = "rbitcoin";

/// The longest path of a unix socket: `sun_path` has 108 bytes and holds the path and its final NUL
/// (`unix(7)`). The node binds the path as it is given and fails on a longer one
/// (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:411-432`).
pub const UNIX_SOCKET_PATH_MAX: usize = 107;

/// The first line of the file.
const HEADER: &str = "# The configuration of rbitcoin-node, written by the launcher at every start. Changes made here are lost.\n";

/// One line of the node's conf file before it is checked.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfLine {
    /// The node's conf key.
    pub key: &'static str,
    /// The value, as bytes: it can come from the command line, a configuration file or `settings.json`.
    pub value: Vec<u8>,
    /// What the value comes from, for an error text: an option with its dash, or words for a value of
    /// the launcher's own.
    pub source: &'static str,
}

impl std::fmt::Debug for ConfLine {
    /// The key and where the value comes from, never the value (LA-027).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (from {})", self.key, self.source)
    }
}

/// Where the node listens for the launcher's own processes, and what else it is told to open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeEndpoints<'a> {
    /// The node's data directory (LA-065).
    pub datadir: &'a Path,
    /// The socket's path when it is not the node's default `<datadir>/rpc.sock` (LA-063).
    pub socket_override: Option<&'a Path>,
    /// `-rbwnoderpcport`: the node's TCP RPC on loopback (LA-063).
    pub rpc_port: Option<u16>,
    /// Whether the health listener has `/metrics` too: the graphical interface shows what is there and in no RPC
    /// (`spec/08-gui.md` D11).
    pub metrics: bool,
}

/// The lines of the file, in order: the launcher's own keys, then one line per node conf line the
/// disposition engine found (`spec/07-launcher.md` section 3), in the order of the option table. The
/// node's `alert_notify` and `startup_notify` are never among them (LA-071): no option maps to them and
/// the table refuses them. `network` is written once: every chain option maps to the chain the launcher
/// selected.
pub fn conf_lines(
    endpoints: &NodeEndpoints<'_>,
    chain: ChainType,
    findings: &[Finding],
) -> Vec<ConfLine> {
    let own = |key: &'static str, value: &[u8], source: &'static str| ConfLine {
        key,
        value: value.to_vec(),
        source,
    };
    let path = |path: &Path| path.as_os_str().as_bytes().to_vec();
    let mut lines = vec![
        own("datadir", &path(endpoints.datadir), "the data directory"),
        own(
            "network",
            node_network_name(chain).as_bytes(),
            "the selected chain",
        ),
        // The node's unix socket and nothing else (decision D7).
        own("rpc", b"1", "the launcher"),
    ];
    if let Some(socket) = endpoints.socket_override {
        lines.push(own("rpc_socket", &path(socket), "the socket directory"));
    }
    if let Some(port) = endpoints.rpc_port {
        let listen = SocketAddr::from(([127, 0, 0, 1], port)).to_string();
        lines.push(own("rpc_listen", listen.as_bytes(), "-rbwnoderpcport"));
    }
    // Loopback, on a port the kernel picks: the node publishes it in `run/health.addr` (LA-064).
    lines.push(own("health_listen", b"127.0.0.1:0", "the launcher"));
    if endpoints.metrics {
        lines.push(own("metrics", b"1", "the graphical interface"));
    }
    for finding in findings {
        if let Verdict::NodeConf(conf) = &finding.verdict
            && conf.key != "network"
        {
            lines.push(ConfLine {
                key: conf.key,
                value: conf.value.clone(),
                source: finding.option.name,
            });
        }
    }
    lines
}

/// What is wrong with a line, in words that follow "the value": `None` when the node will read back
/// exactly this key and value (LA-061).
fn problem(table: &NodeKeyTable, line: &ConfLine) -> Option<&'static str> {
    let Some(key_type) = table.written_type(line.key) else {
        return Some("has no place in this release's configuration");
    };
    if line
        .value
        .iter()
        .any(|byte| matches!(byte, b'\r' | b'\n' | 0))
    {
        return Some("holds a line break or a NUL byte");
    }
    let Ok(text) = std::str::from_utf8(&line.value) else {
        return Some("is not valid UTF-8");
    };
    if text.trim() != text {
        return Some("starts or ends with white space");
    }
    key_type.problem(text)
}

/// `MAX_SUBVERSION_LENGTH` (`core:src/net.h:67`), which is the node's limit too
/// (`rbitcoin:crates/rbitcoin-primitives/src/lib.rs:95-100`).
const MAX_SUBVERSION_LENGTH: usize = 256;

/// The length of the user agent the node of `table` builds from the `ua_comment` lines:
/// `/rbitcoin:<version>(<comment>; <comment>)/` (`rbitcoin:crates/rbitcoin-primitives/src/lib.rs:71-102`).
/// `None` without a comment.
fn subversion_len(table: &NodeKeyTable, lines: &[ConfLine]) -> Option<usize> {
    let comments = lines.iter().filter(|line| line.key == "ua_comment");
    let (count, bytes) = comments.fold((0usize, 0usize), |(count, bytes), line| {
        (count + 1, bytes.saturating_add(line.value.len()))
    });
    let separators = count.checked_sub(1)?.saturating_mul("; ".len());
    let fixed = "/rbitcoin:".len() + table.version().len() + "()/".len();
    Some(fixed.saturating_add(bytes).saturating_add(separators))
}

/// The content of the file for `lines`, or the text of the init error for the first line that cannot be
/// written. The error names the option and the key and never the value: it can be the value of a
/// `SENSITIVE` option (LA-027). Core's limit on the user agent is checked here, with Core's text
/// (`core:src/init.cpp:1738-1742`; LA-043): its length depends on the node's version.
pub fn render(table: &NodeKeyTable, lines: &[ConfLine]) -> Result<Vec<u8>, Vec<u8>> {
    if let Some(len) = subversion_len(table, lines).filter(|len| *len > MAX_SUBVERSION_LENGTH) {
        let text = format!(
            "Total length of network version string ({len}) exceeds maximum length ({MAX_SUBVERSION_LENGTH}). Reduce the number or size of uacomments."
        );
        return Err(text.into_bytes());
    }
    let mut content = HEADER.as_bytes().to_vec();
    for line in lines {
        if let Some(problem) = problem(table, line) {
            let text = format!(
                "Cannot write the configuration of rbitcoin-node {}: the value of {} for the key {} {problem}",
                table.version(),
                line.source,
                line.key
            );
            return Err(text.into_bytes());
        }
        content.extend_from_slice(line.key.as_bytes());
        content.push(b'=');
        content.extend_from_slice(&line.value);
        content.push(b'\n');
    }
    Ok(content)
}

/// The TCP address the node is told to listen on by `line`, if it is: the node's RPC and health
/// listeners, each P2P `listen` line and each `net_permission_bind` ([`KeyType::listener`]; LA-072).
///
/// [`KeyType::listener`]: crate::KeyType::listener
pub fn listener_of(table: &NodeKeyTable, line: &ConfLine) -> Option<SocketAddr> {
    let text = std::str::from_utf8(&line.value).ok()?;
    table.written_type(line.key)?.listener(text)
}

/// The TCP addresses the node is told to listen on, for the test-bind of LA-072.
pub fn tcp_listeners(table: &NodeKeyTable, lines: &[ConfLine]) -> Vec<SocketAddr> {
    let address = |line: &ConfLine| listener_of(table, line);
    lines.iter().filter_map(address).collect()
}

/// `path` with `suffix` added to its file name.
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Writes `content` to `path` so that no reader ever sees part of it and no other user can read it
/// (LA-061): into a new file `<path>.tmp` of mode 0600, which is then renamed over `path`. A `.tmp` file
/// left by an earlier run is removed first, never written into, so that its mode cannot become the
/// file's.
pub fn write_private(path: &Path, content: &[u8]) -> io::Result<()> {
    let tmp = with_suffix(path, ".tmp");
    if let Err(error) = fs::remove_file(&tmp)
        && error.kind() != io::ErrorKind::NotFound
    {
        return Err(error);
    }
    let written = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(content)?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written
}

/// Makes sure the node's data directory exists and is the launcher's alone (LA-063, LA-065): created
/// with mode 0700 if it is missing, refused if it exists with any access for group or others. Nothing in
/// it is touched here; the one file of the node's that the launcher moves is its address book (LA-052). The
/// error is the text of the init error.
pub fn ensure_node_datadir(dir: &Path) -> Result<(), Vec<u8>> {
    let failed = |what: &str, error: &io::Error| {
        let reason = crate::files::sys_error_string(error);
        [
            what.as_bytes(),
            b" the node data directory '",
            dir.as_os_str().as_bytes(),
            b"': ",
            reason.as_bytes(),
        ]
        .concat()
    };
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(failed("Unable to create", &error)),
    }
    let metadata = fs::metadata(dir).map_err(|error| failed("Unable to read", &error))?;
    let mode = metadata.permissions().mode() & 0o777;
    if !metadata.is_dir() || mode & 0o077 != 0 {
        let found = if metadata.is_dir() {
            format!("' has mode {mode:04o}: it must be a directory no other user can enter (0700)")
        } else {
            "' is not a directory".to_owned()
        };
        return Err([
            b"The node data directory '".as_slice(),
            dir.as_os_str().as_bytes(),
            found.as_bytes(),
        ]
        .concat());
    }
    Ok(())
}

/// A directory the launcher made for the node's socket, and the socket's path in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SocketDir {
    /// The directory, mode 0700.
    pub dir: PathBuf,
    /// `<dir>/rpc.sock`.
    pub socket: PathBuf,
}

/// Whether a unix socket can be bound at `path`.
pub fn socket_path_fits(path: &Path) -> bool {
    path.as_os_str().len() <= UNIX_SOCKET_PATH_MAX
}

/// Eight hex digits no other process can guess: from the kernel, or from the clock where `/dev/urandom`
/// cannot be read. They only keep another user from taking the directory's name first.
pub(crate) fn nonce(attempt: u32) -> String {
    let mut random = [0u8; 4];
    let read = File::open("/dev/urandom").and_then(|mut file| file.read_exact(&mut random));
    if read.is_err() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.subsec_nanos());
        random = nanos.wrapping_add(attempt).to_be_bytes();
    }
    random.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Makes a private directory with a short path for the node's socket (LA-063), for when
/// `<node datadir>/rpc.sock` does not fit a unix socket path. It is made under `runtime_dir`
/// (`XDG_RUNTIME_DIR`) if that is given and a socket path in it fits, and under `/tmp` otherwise or if
/// it cannot be made there. The name is `rbw-<pid>-<8 hex digits>`; the directory is made with `mkdir`,
/// which neither follows a link nor takes over a name that exists, and with mode 0700, which is checked.
/// [`remove_socket_dir`] removes it.
pub fn make_socket_dir(runtime_dir: Option<&Path>) -> io::Result<SocketDir> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no directory to make it in");
    let mut attempt = 0u32;
    for base in runtime_dir.into_iter().chain([Path::new("/tmp")]) {
        for _ in 0..16 {
            attempt = attempt.wrapping_add(1);
            let dir = base.join(format!("rbw-{}-{}", std::process::id(), nonce(attempt)));
            let socket = dir.join("rpc.sock");
            if !socket_path_fits(&socket) {
                last = io::Error::new(io::ErrorKind::InvalidInput, "the path is too long");
                break;
            }
            match DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {
                    let metadata = fs::symlink_metadata(&dir)?;
                    if metadata.is_dir() && metadata.permissions().mode() & 0o777 == 0o700 {
                        return Ok(SocketDir { dir, socket });
                    }
                    let _ = fs::remove_dir(&dir);
                    last = io::Error::new(io::ErrorKind::PermissionDenied, "not mode 0700");
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => last = error,
                Err(error) => {
                    last = error;
                    break;
                }
            }
        }
    }
    Err(last)
}

/// Removes the socket the node left in the directory and then the directory, which must be empty by
/// then: nothing is removed that the launcher does not know.
pub fn remove_socket_dir(place: &SocketDir) -> io::Result<()> {
    if let Err(error) = fs::remove_file(&place.socket)
        && error.kind() != io::ErrorKind::NotFound
    {
        return Err(error);
    }
    fs::remove_dir(&place.dir)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::disposition::evaluate;
    use crate::options::register_options;
    use rbw_args::ArgsManager;

    fn table() -> NodeKeyTable {
        NodeKeyTable::for_version("0.10.5").unwrap()
    }

    fn findings(argv: &[&[u8]], chain: ChainType) -> Vec<Finding> {
        let mut args = ArgsManager::new();
        register_options(&mut args).unwrap();
        let mut full: Vec<Vec<u8>> = vec![b"bitcoind".to_vec()];
        full.extend(argv.iter().map(|arg| arg.to_vec()));
        args.parse_parameters(&full).unwrap();
        evaluate(&args, chain).unwrap()
    }

    fn endpoints(datadir: &Path) -> NodeEndpoints<'_> {
        NodeEndpoints {
            datadir,
            socket_override: None,
            rpc_port: None,
            metrics: false,
        }
    }

    fn rendered(argv: &[&[u8]], chain: ChainType) -> Result<String, String> {
        let lines = conf_lines(
            &endpoints(Path::new("/d/regtest/rbitcoin")),
            chain,
            &findings(argv, chain),
        );
        render(&table(), &lines)
            .map(|content| String::from_utf8(content).unwrap())
            .map_err(|error| String::from_utf8(error).unwrap())
    }

    #[test]
    fn a_default_start_writes_the_launchers_keys_and_cores_bind_on_any_address() {
        // LA-061, LA-063, LA-064, LA-065; LA-071: no notify key. Decision D12: Core's default -discover=1 and
        // its default listeners, on the chain's default port (core:src/kernel/chainparams.cpp:624, :153).
        assert_eq!(
            rendered(&[b"-regtest"], ChainType::Regtest).unwrap(),
            format!(
                "{HEADER}datadir=/d/regtest/rbitcoin\nnetwork=regtest\nrpc=1\nhealth_listen=127.0.0.1:0\ndiscover_from_peers=1\nlisten=[::]:18444\nlisten=0.0.0.0:18444\nlisten=127.0.0.1:18445=onion\n"
            )
        );
        let main = rendered(&[], ChainType::Main).unwrap();
        assert!(main.contains("\nnetwork=mainnet\n"), "{main}");
        assert!(
            main.ends_with(
                "\ndiscover_from_peers=1\nlisten=[::]:8333\nlisten=0.0.0.0:8333\nlisten=127.0.0.1:8334=onion\n"
            ),
            "{main}"
        );
        assert!(!main.contains("notify"), "{main}");
        // Not listening is said too: the node's own default is a loopback listener.
        let quiet = rendered(&[b"-regtest", b"-listen=0"], ChainType::Regtest).unwrap();
        assert!(
            quiet.ends_with("\nhealth_listen=127.0.0.1:0\nlisten=0\n"),
            "{quiet}"
        );
    }

    #[test]
    fn the_user_agent_is_held_to_cores_length() {
        // core:src/init.cpp:1738-1742 with the node's string, /rbitcoin:0.10.5(<comments>)/: 19 bytes
        // around the comments, and "; " between two.
        let comment = |len: usize| [b"-uacomment=".to_vec(), vec![b'a'; len]].concat();
        let fits = comment(237);
        assert!(rendered(&[&fits], ChainType::Regtest).is_ok());
        let long = comment(238);
        assert_eq!(
            rendered(&[&long], ChainType::Regtest).unwrap_err(),
            "Total length of network version string (257) exceeds maximum length (256). Reduce the number or size of uacomments."
        );
        let (one, two) = (comment(200), comment(36));
        assert_eq!(
            rendered(&[&one, &two], ChainType::Regtest).unwrap_err(),
            "Total length of network version string (257) exceeds maximum length (256). Reduce the number or size of uacomments."
        );
    }

    #[test]
    fn the_socket_override_and_the_tcp_port_are_written_when_given() {
        let place = NodeEndpoints {
            datadir: Path::new("/d/rbitcoin"),
            socket_override: Some(Path::new("/run/user/1000/rbw-1-00c0ffee/rpc.sock")),
            rpc_port: Some(18_443),
            metrics: true,
        };
        let lines = conf_lines(&place, ChainType::Signet, &[]);
        let content = String::from_utf8(render(&table(), &lines).unwrap()).unwrap();
        assert_eq!(
            content,
            format!(
                "{HEADER}datadir=/d/rbitcoin\nnetwork=signet\nrpc=1\nrpc_socket=/run/user/1000/rbw-1-00c0ffee/rpc.sock\nrpc_listen=127.0.0.1:18443\nhealth_listen=127.0.0.1:0\nmetrics=1\n"
            )
        );
        // LA-072: what is test-bound is the TCP listener with a port of its own.
        assert_eq!(
            tcp_listeners(&table(), &lines),
            ["127.0.0.1:18443".parse::<SocketAddr>().unwrap()]
        );
    }

    /// Each mapping that is plain data appears as the node key the table says
    /// (`spec/07-launcher.md` section 3; the mappings themselves are step S6's).
    #[test]
    fn every_data_mapping_appears_under_its_node_key() {
        // With a blank, and made up when the test runs.
        let password = format!("{} {}", nonce(0), nonce(0));
        let tor_password = format!("-torpassword={password}");
        let content = rendered(
            &[
                b"-regtest",
                b"-mempoolexpiry=10",
                b"-persistmempool=0",
                b"-cjdnsreachable",
                b"-discover=0",
                b"-dnsseed=0",
                b"-proxyrandomize=0",
                b"-seednode=1.2.3.4:8333",
                b"-seednode=1.2.3.5",
                tor_password.as_bytes(),
                b"-checkblocks=3",
                b"-maxtipage=100",
                b"-bytespersigop=50",
                b"-whitelistforcerelay",
                b"-whitelistrelay=0",
            ],
            ChainType::Regtest,
        )
        .unwrap();
        let body = content.strip_prefix(HEADER).unwrap();
        assert_eq!(
            body.lines().collect::<Vec<_>>(),
            [
                "datadir=/d/regtest/rbitcoin",
                "network=regtest",
                "rpc=1",
                "health_listen=127.0.0.1:0",
                "mempool_expiry=10",
                "persist_mempool=0",
                "cjdns_reachable=1",
                "no_discover=1",
                "no_seeds=1",
                "listen=[::]:18444",
                "listen=0.0.0.0:18444",
                "listen=127.0.0.1:18445=onion",
                "proxy_randomize=0",
                "seed_node=1.2.3.4:8333",
                "seed_node=1.2.3.5:18444",
                &format!("tor_control_password={password}"),
                "check_blocks=3",
                "max_tip_age=100",
                "bytes_per_sigop=50",
                "net_permission_force_relay=1",
                "net_permission_relay=0",
            ]
        );
    }

    #[test]
    fn a_value_the_node_would_not_read_back_is_refused_without_being_shown() {
        const START: &str = "Cannot write the configuration of rbitcoin-node 0.10.5: the value of ";
        let refused = |argv: &[&[u8]]| rendered(argv, ChainType::Regtest).unwrap_err();
        // A password that is made up when the test runs, between `before` and `after`.
        let word = nonce(0);
        let given = |before: &[u8], after: &[u8]| {
            [b"-torpassword=", before, word.as_bytes(), after].concat()
        };
        // LA-061: CR, LF and NUL. A command line value can hold LF, one of a configuration file CR.
        for after in [&b"\nstartup_notify=x"[..], b"\rb", b"\0b"] {
            assert_eq!(
                refused(&[&given(b"", after)]),
                format!(
                    "{START}-torpassword for the key tor_control_password holds a line break or a NUL byte"
                )
            );
        }
        assert_eq!(
            refused(&[&given(b"\xff\xfe", b"")]),
            format!("{START}-torpassword for the key tor_control_password is not valid UTF-8")
        );
        // The node trims what it reads (rbitcoin:crates/rbitcoin-node/src/config.rs:1422).
        for (before, after) in [(&b" "[..], &b""[..]), (b"", b"\t"), (b"\xc2\xa0", b"")] {
            assert_eq!(
                refused(&[&given(before, after)]),
                format!(
                    "{START}-torpassword for the key tor_control_password starts or ends with white space"
                )
            );
        }
        // LA-027: the text never holds the value, and neither does the line's debug form.
        let text = refused(&[&given(b"", b"\nx")]);
        assert!(!text.contains(&word), "{text}");
        let lines = conf_lines(
            &endpoints(Path::new("/d")),
            ChainType::Regtest,
            &findings(&[&given(b"", b"")], ChainType::Regtest),
        );
        assert!(!format!("{lines:?}").contains(&word), "{lines:?}");
        // A data directory whose path cannot be a conf value.
        let lines = conf_lines(&endpoints(Path::new("/d/a\nb")), ChainType::Regtest, &[]);
        assert_eq!(
            String::from_utf8(render(&table(), &lines).unwrap_err()).unwrap(),
            format!(
                "{START}the data directory for the key datadir holds a line break or a NUL byte"
            )
        );
        let lines = conf_lines(&endpoints(Path::new("relative")), ChainType::Regtest, &[]);
        assert_eq!(
            String::from_utf8(render(&table(), &lines).unwrap_err()).unwrap(),
            format!("{START}the data directory for the key datadir is not an absolute path")
        );
        // A key outside the table, and one the launcher has no type for (LA-071), cannot be written.
        for key in ["no_such_key", "startup_notify", "alert_notify"] {
            let line = ConfLine {
                key,
                value: b"x".to_vec(),
                source: "-x",
            };
            assert_eq!(
                String::from_utf8(render(&table(), &[line]).unwrap_err()).unwrap(),
                format!("{START}-x for the key {key} has no place in this release's configuration")
            );
        }
    }

    #[test]
    fn a_socket_path_fits_up_to_107_bytes() {
        let path = |len: usize| PathBuf::from(format!("/{}", "s".repeat(len.saturating_sub(1))));
        assert!(socket_path_fits(&path(107)));
        assert!(!socket_path_fits(&path(108)));
        assert_eq!(
            with_suffix(Path::new("/d/rbw-node.conf"), ".tmp"),
            Path::new("/d/rbw-node.conf.tmp")
        );
    }
}
