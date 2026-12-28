//! The edge's configuration from Core's options: the launcher's half of the RPC server options
//! (`spec/07-launcher.md` section 3.7, LA-211, LA-212; `spec/01-transport.md` TR-001, TR-002, TR-020 to
//! TR-026).
//!
//! The edge reads no option. Everything it is told is one `edge_config` message (`rbw_ipc::EdgeConfig`),
//! and [`rpc_options`] makes it: a function of the parsed arguments, of the random bytes it is handed
//! and of the [`Binder`] that binds the RPC server's addresses, with Core's checks, Core's error and
//! warning texts and Core's order. The binder is the one thing in it that touches the system: the
//! launcher binds the listeners itself, at the point of Core's start where Core binds its own, and
//! hands them to the edge (`listeners.rs`). [`EdgeSetup::with_node`] adds the one thing the options do
//! not say, where the node is; [`edge_config`] is the two together. They are apart because the
//! launcher checks the options and binds before it starts the node, as Core does both before it loads
//! anything, and knows the node's place only once the node is up. [`EdgeSetup::with_start_calls`] adds what the
//! options of the node leave to the edge.
//!
//! What follows which part of Core:
//!
//! * `CheckHostPortOptions` (`core:src/init.cpp:1288-1299`, `:1304-1326`) for `-rpcport` and `-rpcbind`:
//!   an init error with Core's own text.
//! * `InitHTTPAllowList`, `GetBindAddresses` and the bind loop of `InitHTTPServer`
//!   (`core:src/httpserver.cpp:90-114`, `:208-239`, `:1351-1394`): the subnets, the addresses,
//!   resolved without a name lookup and bound through the [`Binder`], and the limits.
//! * `InitRPCAuthentication` (`core:src/httprpc.cpp:248-337`): the cookie or the `-rpcuser` and
//!   `-rpcpassword` pair, the `-rpcauth` entries, the whitelists.
//!
//! Where Core's `AppInitServers` fails, its user sees one sentence, `Unable to start HTTP server. See
//! debug log for details.` (`core:src/init.cpp:1635-1636`), and the reason is a log line; Core's own
//! tests assert exactly that sentence (`core:test/functional/rpc_users.py:160-181`). [`RpcOptionsError`]
//! keeps the two kinds of failure apart.
//!
//! Secrets: `-rpcpassword`, the `-rpcauth` values, the salt and the cookie's password are held in
//! `rbw_ipc::Secret` from the moment they are read; no text built here holds one. What crosses to the edge of a plain
//! password, the cookie's too, is its salted hash (LA-212).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use bitcoin_hashes::{HashEngine, HmacEngine, sha256};
use rbw_args::{ArgsError, ArgsManager, ChainType};
use rbw_coreutil::{hex_str, split_host_port_parts};
use rbw_ipc::{
    AuthEntry, Chain, EdgeConfig, Limits, LogCategory, LogLevel, Secret, Subnet, WhitelistEntry,
};

use crate::cookie::{COOKIEAUTH_USER, CookieFile, interpret_perm_string};
use crate::disposition::{Finding, StartCall, Verdict};
use crate::files::sys_error_string;
use crate::listeners::{Binder, bind_endpoints};
use crate::log::{Categories, Level, LogConfig};
use crate::managed::NodeLink;
use crate::netaddr::{Allowed, lookup_subnet};
use crate::order::check_host_port_options;

/// What Core tells its user when the RPC server cannot be started (`core:src/init.cpp:1635-1636`). The
/// edge's `init_error` has the same text (LA-211).
pub const HTTP_SERVER_ERROR: &str = "Unable to start HTTP server. See debug log for details.";

/// Core's defaults (`core:src/httpserver.h:34`, `:40`, `:42`, `:47`).
const DEFAULT_HTTP_THREADS: i32 = 16;
const DEFAULT_HTTP_WORKQUEUE: i32 = 64;
const DEFAULT_HTTP_SERVER_TIMEOUT: i64 = 30;
pub(crate) const DEFAULT_MAX_HTTP_CONNECTIONS: i32 = 16;

/// One line for `debug.log`, with its level.
pub type LogLine = (Level, Vec<u8>);

/// The random bytes one start needs: Core's `GetRandBytes` for the cookie's password
/// (`core:src/rpc/request.cpp:109-111`) and `GetStrongRandBytes` for the salt of a plain password
/// (`core:src/httprpc.cpp:285-288`). `Debug` shows none of them.
#[derive(Clone)]
pub struct Entropy {
    /// The cookie's password before it is written as 64 hex digits.
    pub cookie: [u8; 32],
    /// The salt of the one plain password there is, the cookie's or `-rpcpassword`, before it is written as 32 hex digits.
    pub salt: [u8; 16],
}

impl std::fmt::Debug for Entropy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Entropy(<redacted>)")
    }
}

impl Entropy {
    /// Fresh bytes from the kernel's random source, the `getrandom` system call that Core's own
    /// generator reads too (`GetOSRand`, `core:src/random.cpp:286-304`). The error is the text of an
    /// init error: without them there is no credential worth the name.
    pub fn draw() -> Result<Self, Vec<u8>> {
        let mut entropy = Entropy {
            cookie: [0; 32],
            salt: [0; 16],
        };
        fill_random(&mut entropy.cookie)
            .and_then(|()| fill_random(&mut entropy.salt))
            .map_err(no_random)?;
        Ok(entropy)
    }
}

/// A password as the cookie's is, 256 random bits in 64 hex digits, and what the edge is told of it: the credential of
/// the graphical interface (TR-029).
pub(crate) fn draw_credential(user: &str) -> Result<(Secret, AuthEntry), Vec<u8>> {
    let entropy = Entropy::draw()?;
    let password = Secret::new(hex_str(&entropy.cookie));
    let entry = salted(Secret::new(user), &password, &entropy);
    Ok((password, entry))
}

fn no_random(errno: rustix::io::Errno) -> Vec<u8> {
    let reason = sys_error_string(&std::io::Error::from(errno));
    format!("Unable to get random bytes for the RPC credentials: {reason}").into_bytes()
}

/// Fills `buf` from `getrandom(2)`, which waits only until the kernel's generator is first seeded and
/// may return fewer bytes than asked for, or be interrupted by a signal.
fn fill_random(buf: &mut [u8]) -> Result<(), rustix::io::Errno> {
    let mut filled = 0;
    while let Some(rest) = buf.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match rustix::rand::getrandom(rest, rustix::rand::GetRandomFlags::empty()) {
            Ok(0) => return Err(rustix::io::Errno::IO),
            Ok(n) => filled = filled.saturating_add(n),
            Err(rustix::io::Errno::INTR) => {}
            Err(errno) => return Err(errno),
        }
    }
    Ok(())
}

/// Why the options give no configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RpcOptionsError {
    /// An init error with a text of its own, printed as `Error: <text>` (LA-011): a bad port
    /// (`core:src/init.cpp:1293-1297`, `:1320-1321`), or what a getter throws for a `settings.json`
    /// value of the wrong type.
    Init(Vec<u8>),
    /// Core's `AppInitServers` fails: what its user sees is [`HTTP_SERVER_ERROR`], after the lines of
    /// `log`, the last of which is the reason.
    HttpServer {
        /// The lines logged up to the failure, the reason last.
        log: Vec<LogLine>,
        /// A text Core also shows its user, on a line of its own before [`HTTP_SERVER_ERROR`]: the
        /// invalid `-rpcallowip` value, which Core reports through its message box
        /// (`core:src/httpserver.cpp:101-105`).
        shown: Option<Vec<u8>>,
    },
}

impl From<ArgsError> for RpcOptionsError {
    fn from(error: ArgsError) -> Self {
        RpcOptionsError::Init(error.as_bytes().to_vec())
    }
}

/// What the options make of the edge: its configuration, the cookie file to write once the sockets are
/// bound, and Core's log lines about the options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdgeSetup {
    /// The edge's configuration. Until [`EdgeSetup::with_node`] its node link is an empty path. Its `binds`
    /// are the addresses the [`Binder`] bound, in order.
    pub config: EdgeConfig,
    /// The cookie file, when a cookie is in use (TR-023): written by the launcher right after it has
    /// bound the sockets, before anything is started (LA-212).
    pub cookie_file: Option<CookieFile>,
    /// Core's lines about `-rpcbind` and `-rpcallowip` and about each address it binds, in Core's
    /// order (`core:src/httpserver.cpp:222`, `:225`, `:1367-1380`), to be logged when the options
    /// are read.
    pub bind_log: Vec<LogLine>,
    /// Core's lines about the credentials (`core:src/httprpc.cpp:269-278`, `:298`), to be logged once
    /// the cookie is written, as Core logs them after its own.
    pub auth_log: Vec<LogLine>,
    /// What the graphical interface that started the launcher calls the endpoint with, when one did (TR-029).
    pub gui_password: Option<Secret>,
}

impl EdgeSetup {
    /// The setup with the node's place in it: its RPC socket and its health listener (LA-067, LA-211).
    #[must_use]
    pub fn with_node(mut self, link: &NodeLink) -> Self {
        self.config.node = rbw_ipc::NodeLink::Unix {
            path: link.rpc_socket.clone(),
        };
        self.config.node_health = Some(link.health);
        self
    }

    /// The setup with what `findings` have for the edge to ask of the node when that starts to serve (LA-057).
    #[must_use]
    pub fn with_start_calls(mut self, findings: &[Finding]) -> Self {
        for finding in findings {
            match &finding.verdict {
                Verdict::StartCall(StartCall::SetMockTime(seconds)) => {
                    self.config.mock_time = Some(*seconds);
                }
                Verdict::StartCall(StartCall::AddNode(node)) => {
                    self.config.add_nodes.push(node.clone());
                }
                _ => {}
            }
        }
        self
    }
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn warning(text: &str) -> LogLine {
    (Level::Warning, text.as_bytes().to_vec())
}

fn info(text: &str) -> LogLine {
    (Level::Info, text.as_bytes().to_vec())
}

/// The lowercase hex of HMAC-SHA256 with the salt's bytes as key and the password as message:
/// `core:src/httprpc.cpp:290-293`, which is what `core:share/rpcauth/rpcauth.py:20-22` computes and what
/// the edge compares with (TR-022).
fn password_hmac(salt: &[u8], password: &[u8]) -> String {
    let mut engine = HmacEngine::<sha256::HashEngine>::new(salt);
    engine.input(password);
    hex_str(engine.finalize().as_ref())
}

/// The credential of a plain password as the edge gets it: hashed with a random salt of 16 bytes in hex before it is
/// kept, as Core does it (`core:src/httprpc.cpp:284-295`), here and not in the edge (LA-212).
fn salted(user: Secret, password: &Secret, entropy: &Entropy) -> AuthEntry {
    let salt = hex_str(&entropy.salt);
    let hash = password_hmac(salt.as_bytes(), password.expose());
    AuthEntry {
        user,
        salt: Secret::new(salt),
        hash: Secret::new(hash),
    }
}

/// A failure inside one part of the options: an error of its own, or a reason for
/// [`RpcOptionsError::HttpServer`].
enum Failure {
    Init(Vec<u8>),
    Http(LogLine),
    HttpShown(Vec<u8>),
}

impl From<ArgsError> for Failure {
    fn from(error: ArgsError) -> Self {
        Failure::Init(error.as_bytes().to_vec())
    }
}

/// `-rpcmaxconnections` below one is an init error whatever `-server` says: one of Core's checks in
/// `AppInitParameterInteraction` (`core:src/init.cpp:1079-1082`), which come before the data directory
/// is locked. The error is the text of the init error.
pub fn check_parameter_interaction(args: &ArgsManager) -> Result<(), Vec<u8>> {
    let connections = args
        .get_arg_as_or::<i32>("-rpcmaxconnections", DEFAULT_MAX_HTTP_CONNECTIONS)
        .map_err(|error| error.as_bytes().to_vec())?;
    if connections < 1 {
        return Err(
            b"-rpcmaxconnections must be greater than zero. Use -server=0 to disable HTTP."
                .to_vec(),
        );
    }
    Ok(())
}

/// The four limits, with Core's bounds: `-rpcthreads`, `-rpcworkqueue` and `-rpcmaxconnections` are
/// at least one (`core:src/httpserver.cpp:1361`, `:1391`, `:1399`), and an idle timeout of zero or less
/// is none (`:1173`).
fn limits(args: &ArgsManager) -> Result<Limits, ArgsError> {
    let at_least_one = |number: i32| u32::try_from(number.max(1)).unwrap_or(1);
    let timeout = args.get_int_arg_or("-rpcservertimeout", DEFAULT_HTTP_SERVER_TIMEOUT)?;
    Ok(Limits {
        rpc_threads: at_least_one(args.get_arg_as_or::<i32>("-rpcthreads", DEFAULT_HTTP_THREADS)?),
        rpc_work_queue: at_least_one(
            args.get_arg_as_or::<i32>("-rpcworkqueue", DEFAULT_HTTP_WORKQUEUE)?,
        ),
        rpc_server_timeout: u32::try_from(timeout.max(0)).unwrap_or(u32::MAX),
        rpc_max_connections: at_least_one(
            args.get_arg_as_or::<i32>("-rpcmaxconnections", DEFAULT_MAX_HTTP_CONNECTIONS)?,
        ),
    })
}

/// The categories that are on: those `-debug` and `-debugexclude` leave on (`core:src/init/common.cpp:81-107`), each
/// at the level `-loglevel` gives it, its own if it has one and else the global one, which is `debug` by default
/// (`core:src/init/common.cpp:62-79`; `core:src/logging.cpp:598-618`). A category whose level is `info` writes no
/// debug line (`core:src/logging.cpp:161-172`) and is on all the same: `logging` lists it as active, since Core's
/// list reads the categories and not their levels (`core:src/logging.cpp:156-159`, `:287-295`). The values were
/// checked when the launcher started its own logging.
fn log_categories(args: &ArgsManager) -> Result<Vec<LogCategory>, ArgsError> {
    let mut categories = Categories::default();
    categories.set_from_args(args)?;
    let level = |name: &[u8]| match name {
        b"info" => Some(LogLevel::Info),
        b"debug" => Some(LogLevel::Debug),
        b"trace" => Some(LogLevel::Trace),
        _ => None,
    };
    let mut global = LogLevel::Debug;
    let mut own: BTreeMap<Vec<u8>, LogLevel> = BTreeMap::new();
    for value in args.get_args("-loglevel")? {
        // `level_str.find_first_of(':', 3)`: a colon at the fourth byte or later
        if value.iter().skip(3).any(|&byte| byte == b':') {
            let mut parts = value.split(|&byte| byte == b':');
            if let (Some(category), Some(name), None) = (parts.next(), parts.next(), parts.next())
                && let Some(level) = level(name)
            {
                own.insert(category.to_vec(), level);
            }
        } else if let Some(level) = level(&value) {
            global = level;
        }
    }
    Ok(categories
        .enabled()
        .map(|name| LogCategory {
            name: name.to_owned(),
            level: own.get(name.as_bytes()).copied().unwrap_or(global),
        })
        .collect())
}

/// Whether Core counts CJDNS as reachable when it reads `-rpcallowip` (`core:src/init.cpp:1602-1626`):
/// `-cjdnsreachable` is set, to any value, and `-onlynet` gives no network or names `cjdns`.
fn cjdns_reachable(args: &ArgsManager) -> Result<bool, ArgsError> {
    let onlynets = args.get_args("-onlynet")?;
    let named = onlynets
        .iter()
        .any(|net| net.eq_ignore_ascii_case(b"cjdns"));
    Ok(args.is_arg_set("-cjdnsreachable") && (onlynets.is_empty() || named))
}

/// The `-rpcallowip` subnets: `InitHTTPAllowList` (`core:src/httpserver.cpp:90-114`). Loopback needs no
/// entry: the edge always allows it (TR-002).
fn allow_list(args: &ArgsManager) -> Result<Vec<Subnet>, Failure> {
    let cjdns = cjdns_reachable(args)?;
    let mut allow = Vec::new();
    for value in args.get_args("-rpcallowip")? {
        match lookup_subnet(&String::from_utf8_lossy(&value), cjdns) {
            Some(Allowed::Subnet(subnet)) => allow.push(subnet),
            Some(Allowed::Nobody) => {}
            None => {
                return Err(Failure::HttpShown(cat(&[
                    b"Invalid -rpcallowip subnet specification: ",
                    &value,
                    b". Valid values are a single IP (e.g. 1.2.3.4), a network/netmask (e.g. 1.2.3.4/255.255.255.0), a network/CIDR (e.g. 1.2.3.4/24), all ipv4 (0.0.0.0/0), or all ipv6 (::/0). RFC4193 is allowed only if -cjdnsreachable=0.",
                ])));
            }
        }
    }
    Ok(allow)
}

/// The addresses to listen on: `GetBindAddresses` (`core:src/httpserver.cpp:208-239`), each a host as
/// the option gave it and a port. Unless `-rpcallowip` and `-rpcbind` are both given the server is on
/// loopback alone, with Core's warning for the one that was given. The lookup of each and the bind
/// are [`bind_endpoints`]'s.
fn bind_addresses(
    args: &ArgsManager,
    chain: ChainType,
    log: &mut Vec<LogLine>,
) -> Result<Vec<(String, u16)>, Failure> {
    // `static_cast<uint16_t>`: the low sixteen bits.
    let rpc_port = args.get_int_arg_or("-rpcport", i64::from(chain.base_params().rpc_port()))?;
    let http_port = u16::try_from(rpc_port & 0xffff).unwrap_or(0);
    let allow_ips = args.get_args("-rpcallowip")?;
    let binds = args.get_args("-rpcbind")?;
    let mut endpoints: Vec<(String, u16)> = Vec::new();
    // To prevent misconfiguration and accidental exposure of the RPC interface, require -rpcallowip
    // and -rpcbind to both be specified together. If either is missing, ignore both values, bind to
    // localhost instead, and log warnings.
    if allow_ips.is_empty() || binds.is_empty() {
        endpoints.push(("::1".to_owned(), http_port));
        endpoints.push(("127.0.0.1".to_owned(), http_port));
        if !allow_ips.is_empty() {
            log.push(warning(
                "Option -rpcallowip was specified without -rpcbind; this doesn't usually make sense",
            ));
        }
        if !binds.is_empty() {
            log.push(warning(
                "Option -rpcbind was ignored because -rpcallowip was not specified, refusing to allow everyone to connect",
            ));
        }
    } else {
        // Specific bind addresses. Their ports were checked before.
        for bind in &binds {
            let parts = split_host_port_parts(&String::from_utf8_lossy(bind));
            endpoints.push((parts.host, parts.port.unwrap_or(http_port)));
        }
    }
    Ok(endpoints)
}

/// One `-rpcauth` value, `<user>:<salt>$<hash>`: split at every colon it must give two fields, and
/// the second split at every `$` two again (`core:src/httprpc.cpp:299-306`). Nothing else is asked of
/// the parts: any of them may be empty.
fn parse_rpcauth(value: &Secret) -> Option<AuthEntry> {
    let mut fields = value.expose().split(|&byte| byte == b':');
    let (user, salt_hmac) = (fields.next()?, fields.next()?);
    let mut salt_hmac = salt_hmac.split(|&byte| byte == b'$');
    let (salt, hash) = (salt_hmac.next()?, salt_hmac.next()?);
    (fields.next().is_none() && salt_hmac.next().is_none()).then(|| AuthEntry {
        user: Secret::new(user),
        salt: Secret::new(salt),
        hash: Secret::new(hash),
    })
}

/// The credentials and the whitelists: `InitRPCAuthentication` (`core:src/httprpc.cpp:248-337`).
fn authentication(
    args: &ArgsManager,
    entropy: &Entropy,
    setup: &mut EdgeSetup,
) -> Result<(), Failure> {
    let password = Secret::new(args.get_arg_or("-rpcpassword", "")?);
    if password.expose().is_empty() {
        let mut mode = None;
        if let Some(perms) = args.get_arg("-rpccookieperms")? {
            let Some(asked) = interpret_perm_string(&perms) else {
                return Err(Failure::Http((
                    Level::Error,
                    cat(&[
                        b"Invalid -rpccookieperms=",
                        &perms,
                        b"; must be one of 'owner', 'group', or 'all'.",
                    ]),
                )));
            };
            mode = Some(asked);
        }
        // `GetAuthCookieFile` (`core:src/rpc/request.cpp:91-101`): empty with `-norpccookiefile`.
        let name = args.get_path_arg("-rpccookiefile", Path::new(".cookie"))?;
        if name.as_os_str().is_empty() {
            setup.auth_log.push(info(
                "RPC authentication cookie file generation is disabled.",
            ));
        } else {
            let mut tmp = name.clone().into_os_string();
            tmp.push(".tmp");
            let cookie = Secret::new(hex_str(&entropy.cookie));
            let user = Secret::new(COOKIEAUTH_USER);
            setup.config.auth.push(salted(user, &cookie, entropy));
            setup.cookie_file = Some(CookieFile {
                path: args.abs_path_for_config_val(&name, true)?,
                tmp: args.abs_path_for_config_val(&PathBuf::from(tmp), true)?,
                mode,
                password: cookie,
            });
            setup
                .auth_log
                .push(info("Using random cookie authentication."));
        }
    } else {
        setup
            .auth_log
            .push(info("Using rpcuser/rpcpassword authentication."));
        setup.auth_log.push(warning(
            "The use of rpcuser/rpcpassword is less secure, because credentials are configured in plain text. It is recommended that locally-run instances switch to cookie-based auth, or otherwise to use hashed rpcauth credentials. See share/rpcauth in the source directory for more information.",
        ));
        let user = Secret::new(args.get_arg_or("-rpcuser", "")?);
        setup.config.auth.push(salted(user, &password, entropy));
    }

    let rpcauth = args.get_args("-rpcauth")?;
    if !rpcauth.is_empty() {
        setup.auth_log.push(info("Using rpcauth authentication."));
        for value in rpcauth {
            let Some(entry) = parse_rpcauth(&Secret::new(value)) else {
                return Err(Failure::Http(warning("Invalid -rpcauth argument.")));
            };
            setup.config.auth.push(entry);
        }
    }

    let lists = args.get_args("-rpcwhitelist")?;
    setup.config.whitelist_default =
        args.get_bool_arg_or("-rpcwhitelistdefault", !lists.is_empty())?;
    let mut whitelists: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>> = BTreeMap::new();
    for list in &lists {
        let colon = list.iter().position(|&byte| byte == b':');
        let user = list.get(..colon.unwrap_or(list.len())).unwrap_or_default();
        let intersect = whitelists.contains_key(user);
        let whitelist = whitelists.entry(user.to_vec()).or_default();
        if let Some(colon) = colon {
            let methods = list.get(colon.saturating_add(1)..).unwrap_or_default();
            let mut new_whitelist: BTreeSet<Vec<u8>> = methods
                .split(|&byte| byte == b',' || byte == b' ')
                .map(<[u8]>::to_vec)
                .collect();
            if intersect {
                new_whitelist = new_whitelist.intersection(whitelist).cloned().collect();
            }
            *whitelist = new_whitelist;
        }
    }
    setup.config.whitelist = whitelists
        .into_iter()
        .map(|(user, methods)| WhitelistEntry {
            user,
            methods: methods.into_iter().collect(),
        })
        .collect();
    Ok(())
}

/// The chain's name in what the launcher tells other processes.
pub(crate) fn ipc_chain(chain: ChainType) -> Chain {
    match chain {
        ChainType::Main => Chain::Main,
        ChainType::Testnet => Chain::Test,
        ChainType::Testnet4 => Chain::Testnet4,
        ChainType::Signet => Chain::Signet,
        ChainType::Regtest => Chain::Regtest,
    }
}

/// Everything the RPC server options say (`spec/07-launcher.md` section 3.7), checked as Core checks
/// them, and the addresses bound as Core binds them: the edge's configuration but for the node's
/// place, the cookie file to write, and Core's log lines. `args` are the merged arguments after
/// `-server` was soft-set (`core:src/bitcoind.cpp:186`), `chain` the selected chain, `client_name`
/// Core's `CLIENT_NAME`. `binder` binds each address between Core's checks of the allow list and of
/// the credentials, where `InitHTTPServer` does (`core:src/init.cpp:781-787`), and holds what it
/// bound; on an error the caller drops it, which closes them. With `-server=0` there is no address,
/// no credential and no cookie (`core:src/init.cpp:1633-1637`), nothing is bound, and of the checks
/// only the ports' remain, as in Core.
pub fn rpc_options(
    args: &ArgsManager,
    chain: ChainType,
    client_name: &str,
    entropy: &Entropy,
    binder: &mut dyn Binder,
) -> Result<EdgeSetup, RpcOptionsError> {
    let mut setup = EdgeSetup {
        config: EdgeConfig {
            chain: ipc_chain(chain),
            client_name: client_name.to_owned(),
            binds: Vec::new(),
            allow: Vec::new(),
            auth: Vec::new(),
            gui: None,
            whitelist: Vec::new(),
            whitelist_default: false,
            limits: limits(args)?,
            node: rbw_ipc::NodeLink::Unix {
                path: PathBuf::new(),
            },
            node_health: None,
            util: false,
            wallets: false,
            log: log_categories(args)?,
            // What Core reports as `getrpcinfo.logpath` (`core:src/rpc/server.cpp:240`): the option
            // made absolute, whether or not the file is written.
            log_path: LogConfig::from_args(args)?.file_path,
            log_ips: args.get_bool_arg_or("-logips", false)?,
            mock_time: None,
            add_nodes: Vec::new(),
        },
        cookie_file: None,
        bind_log: Vec::new(),
        auth_log: Vec::new(),
        gui_password: None,
    };
    let built = (|| {
        if let Some(text) = check_host_port_options(args)? {
            return Err(Failure::Init(text));
        }
        if !args.get_bool_arg_or("-server", false)? {
            return Ok(());
        }
        setup.config.allow = allow_list(args)?;
        let endpoints = bind_addresses(args, chain, &mut setup.bind_log)?;
        setup.config.binds = bind_endpoints(&endpoints, client_name, binder, &mut setup.bind_log)
            .map_err(Failure::Http)?;
        authentication(args, entropy, &mut setup)
    })();
    let reason = match built {
        Ok(()) => return Ok(setup),
        Err(Failure::Init(text)) => return Err(RpcOptionsError::Init(text)),
        Err(Failure::Http(line)) => (Some(line), None),
        Err(Failure::HttpShown(text)) => (None, Some(text)),
    };
    let mut log = setup.bind_log;
    log.append(&mut setup.auth_log);
    log.extend(reason.0);
    Err(RpcOptionsError::HttpServer {
        log,
        shown: reason.1,
    })
}

/// The edge's whole configuration: [`rpc_options`] with the node's place ([`EdgeSetup::with_node`]). A
/// function of the parsed arguments and of three inputs, the random bytes, the binder and the node link.
pub fn edge_config(
    args: &ArgsManager,
    chain: ChainType,
    client_name: &str,
    entropy: &Entropy,
    binder: &mut dyn Binder,
    link: &NodeLink,
) -> Result<EdgeSetup, RpcOptionsError> {
    Ok(rpc_options(args, chain, client_name, entropy, binder)?.with_node(link))
}
