//! The messages, and their one JSON encoding.
//!
//! Adding a message is four mechanical edits here and one in the tests: a variant of [`Message`] with a
//! doc comment (who sends it, when, what the receiver does), its tag in [`Message::TAGS`] and
//! [`Message::tag`], an arm in `to_value`, an arm in `from_payload`, and a sample in
//! `tests/codec.rs` (a test fails while a tag has no sample).

use std::error::Error;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use rbw_json::Value;

use crate::frame::{DecodeError, EncodeError, Problem, decode_one, encode_frame};
use crate::secret::Secret;
use crate::wallet::{
    FileAccess, FileStage, WalletConfig, WalletDirEntry, WalletPurpose, dir_entry_value,
    opt_flag_value, read_dir_entry, read_opt_flag, read_wallet_config, wallet_config_fields,
};
use crate::wire::{self, Fields, Obj, display_value, path_value};

/// The version of this protocol: the frame, the set of messages and their fields. A change to any of
/// them raises it. [`Message::Hello`] is the exception: its encoding never changes, so that two builds
/// can always tell each other apart.
/// The protocol version. 16 since the graphical interface has the last word on where the data is before a start goes on
/// (`gui.rs`, [`GuiNotice::Choose`](crate::gui::GuiNotice::Choose)); 15 since the launcher speaks with it and tells the
/// edge what that calls with ([`EdgeConfig::gui`]); 14 since the edge is told what to ask of the node when it
/// starts to serve ([`EdgeConfig::mock_time`], [`EdgeConfig::add_nodes`]); 13 since a logging category can be on at
/// [`LogLevel::Info`] ([`EdgeConfig::log`]); 12 was when the launcher began to bind the RPC listeners and hand them to
/// the edge (`listener`, and [`EdgeConfig::binds`] as the addresses bound); 11 when it began to open the paths of
/// `backupwallet`, `exportwatchonlywallet` and `restorewallet` for the wallet process. A peer that speaks 15 is
/// refused as every other mismatch is.
pub const PROTOCOL_VERSION: u32 = 16;

/// Which program a process is (`docs/m0-plan.md` section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// `rbw-launcher`, the parent.
    Launcher,
    /// `rbw-edge`.
    Edge,
    /// `rbw-chain`.
    Chain,
    /// `rbw-util`.
    Util,
    /// `rbw-walletd`.
    Wallet,
    /// `rbw-gui`, which has started the launcher.
    Gui,
}

impl Role {
    /// The name on the wire.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Launcher => "launcher",
            Self::Edge => "edge",
            Self::Chain => "chain",
            Self::Util => "util",
            Self::Wallet => "wallet",
            Self::Gui => "gui",
        }
    }

    pub(crate) fn parse(name: &str) -> Option<Self> {
        [
            Self::Launcher,
            Self::Edge,
            Self::Chain,
            Self::Util,
            Self::Wallet,
            Self::Gui,
        ]
        .into_iter()
        .find(|role| role.name() == name)
    }
}

/// The chain, by the name Core's `-chain` takes and `getblockchaininfo` reports
/// (`core:src/util/chaintype.cpp:12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chain {
    /// `main`
    Main,
    /// `test` (testnet3)
    Test,
    /// `testnet4`
    Testnet4,
    /// `signet`
    Signet,
    /// `regtest`
    Regtest,
}

impl Chain {
    /// Core's name for the chain, which is also the name on the wire.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Main => "main",
            Self::Test => "test",
            Self::Testnet4 => "testnet4",
            Self::Signet => "signet",
            Self::Regtest => "regtest",
        }
    }

    pub(crate) fn parse(name: &str) -> Option<Self> {
        [
            Self::Main,
            Self::Test,
            Self::Testnet4,
            Self::Signet,
            Self::Regtest,
        ]
        .into_iter()
        .find(|chain| chain.name() == name)
    }
}

/// The first message each side sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// The sender's [`PROTOCOL_VERSION`].
    pub protocol: u32,
    /// Which program the sender is.
    pub role: Role,
    /// The sender's build identity: an opaque string that two binaries share only if they were built
    /// together. This crate cannot make one (it would be the same in every build of one version), so
    /// the binaries pass their own.
    pub build: String,
}

/// Why a peer's [`Hello`] is not acceptable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloMismatch {
    /// The peer speaks another protocol version.
    Protocol {
        /// The peer's version.
        theirs: u32,
    },
    /// The peer is another program than the one this descriptor was made for.
    Role {
        /// What the peer says it is.
        theirs: Role,
    },
    /// The peer is from another build.
    Build {
        /// The peer's build identity.
        theirs: String,
    },
}

impl fmt::Display for HelloMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol { theirs } => write!(
                f,
                "peer speaks control protocol {theirs}, this build speaks {PROTOCOL_VERSION}"
            ),
            Self::Role { theirs } => {
                write!(f, "peer is {}, not the expected program", theirs.name())
            }
            Self::Build { theirs } => write!(f, "peer is from another build ({theirs:?})"),
        }
    }
}

impl Error for HelloMismatch {}

impl Hello {
    /// This build's hello.
    pub fn new(role: Role, build: impl Into<String>) -> Self {
        Self {
            protocol: PROTOCOL_VERSION,
            role,
            build: build.into(),
        }
    }

    /// Checks the peer's hello: its protocol version is ours, it is the program `expected`, and its
    /// build identity is `own_build`.
    pub fn check(&self, expected: Role, own_build: &str) -> Result<(), HelloMismatch> {
        if self.protocol != PROTOCOL_VERSION {
            return Err(HelloMismatch::Protocol {
                theirs: self.protocol,
            });
        }
        if self.role != expected {
            return Err(HelloMismatch::Role { theirs: self.role });
        }
        if self.build != own_build {
            return Err(HelloMismatch::Build {
                theirs: self.build.clone(),
            });
        }
        Ok(())
    }
}

/// A subnet of `-rpcallowip`, as the launcher resolved it (`spec/01-transport.md` TR-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subnet {
    /// The network address.
    pub addr: IpAddr,
    /// How many leading bits count: at most 32 for IPv4 and 128 for IPv6.
    pub prefix: u8,
}

/// One credential the edge accepts: Core's `g_rpcauth` entry (`core:src/httprpc.cpp:62-81`,
/// `spec/01-transport.md` TR-022). A request is authorized when its user equals `user` and the
/// lowercase hex of HMAC-SHA256(key = `salt`, message = the given password) equals `hash`.
///
/// All three are [`Secret`]: `-rpcuser` and `-rpcauth` are `SENSITIVE` options, whose values are never
/// logged (`spec/07-launcher.md` LA-027).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthEntry {
    /// The user name.
    pub user: Secret,
    /// The salt, as the bytes of the string in `-rpcauth`.
    pub salt: Secret,
    /// The hash, as the bytes of the string in `-rpcauth`. Core compares strings, so a hash in upper
    /// case never matches; it is passed on as given.
    pub hash: Secret,
}

/// The methods one user may call (`spec/01-transport.md` TR-026).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhitelistEntry {
    /// The user name, bytes as in the option.
    pub user: Vec<u8>,
    /// The method names, bytes as in the option. Empty for an entry without a colon.
    pub methods: Vec<Vec<u8>>,
}

/// The edge's limits, each already checked and clamped by the launcher as Core does it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// `-rpcthreads`: how many requests execute at once (`spec/01-transport.md` TR-013).
    pub rpc_threads: u32,
    /// `-rpcworkqueue`: how many requests may wait (TR-013).
    pub rpc_work_queue: u32,
    /// `-rpcservertimeout` in seconds; 0 disables the idle timeout (TR-011).
    pub rpc_server_timeout: u32,
    /// `-rpcmaxconnections` (TR-012).
    pub rpc_max_connections: u32,
}

/// Where the node's RPC is (`spec/01-transport.md` TR-100).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeLink {
    /// The node's unix socket. No credential exists (`spec/06-security.md` SE-040).
    Unix {
        /// The socket's path.
        path: PathBuf,
    },
    /// TCP with a Bearer token. The edge reads the token from its file itself and reads it again
    /// after a 401 (SE-041, TR-105); the token never travels on the control channel.
    Tcp {
        /// The node's RPC address.
        addr: SocketAddr,
        /// The file that holds the token.
        token_file: PathBuf,
    },
}

/// How much one logging category writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    /// None of its lines of Core's `LogDebug` or `LogTrace`: the category is on all the same, and `logging` says so,
    /// as Core's does (`core:src/logging.cpp:156-172`, `:287-295`).
    Info,
    /// Lines of Core's `LogDebug`.
    Debug,
    /// Those and the lines of Core's `LogTrace`.
    Trace,
}

impl LogLevel {
    const fn name(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        [Self::Info, Self::Debug, Self::Trace]
            .into_iter()
            .find(|level| level.name() == name)
    }
}

/// A logging category that is on, after the launcher applied `-debug`, `-debugexclude` and
/// `-loglevel`, at the level `-loglevel` gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogCategory {
    /// Core's name for the category (`http`, `rpc`, ...). The edge ignores names it has no lines for.
    pub name: String,
    /// How much of it is written.
    pub level: LogLevel,
}

/// Everything `rbw-edge` is told at start. It reads no option, file or environment variable of its
/// own for any of this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeConfig {
    /// The chain the launcher runs. The node's `getblockchaininfo.chain` must equal its name before
    /// the edge reports [`Message::NodeServing`] (`spec/07-launcher.md` LA-067).
    pub chain: Chain,
    /// `CLIENT_NAME`, for the texts Core builds from it: the `stop` reply `<name> stopping`
    /// (LA-009), `Unable to bind to %s on this computer. %s is probably already running.`
    pub client_name: String,
    /// The addresses the launcher bound and listens on, in order, with the kernel's port where 0 was asked: what is
    /// left of Core's `GetBindAddresses` from `-rpcbind`, `-rpcallowip` and `-rpcport` once the addresses that could
    /// not be bound are left out (`spec/01-transport.md` TR-001). One [`Message::Listener`] follows this message for
    /// each, in the same order. Empty with `-server=0`, but for the one that the graphical interface connects to.
    pub binds: Vec<SocketAddr>,
    /// The `-rpcallowip` subnets. Loopback peers are allowed without an entry (TR-002).
    pub allow: Vec<Subnet>,
    /// The credentials: every `-rpcauth` entry, and the `-rpcuser`/`-rpcpassword` pair already salted
    /// and hashed by the launcher, so that its plain text never leaves the launcher (TR-022, TR-024,
    /// TR-025).
    pub auth: Vec<AuthEntry>,
    /// The cookie's password, when a cookie is in use: 64 hex characters (TR-023). The edge salts it
    /// into one more entry for the user `__cookie__` as Core does (`core:src/httprpc.cpp:284-295`);
    /// the launcher writes the cookie file, after [`Message::ListenersBound`]
    /// (`docs/m0-plan.md` D9).
    pub cookie: Option<Secret>,
    /// The password of the graphical interface that started the launcher: 64 hex characters, one more entry for the
    /// user `__gui__`. Core's own interface calls inside the node, where no `-rpcwhitelist` is asked, so none is asked
    /// of who comes with this password (`spec/01-transport.md` TR-029).
    pub gui: Option<Secret>,
    /// The `-rpcwhitelist` sets, one entry per user: the launcher has intersected repeated options
    /// (TR-026).
    pub whitelist: Vec<WhitelistEntry>,
    /// `-rpcwhitelistdefault` as Core resolves it: true when unset and any whitelist is given.
    pub whitelist_default: bool,
    /// The limits.
    pub limits: Limits,
    /// Where the node's RPC is.
    pub node: NodeLink,
    /// The node's health listener, when there is one: `/progress` gives the text of the `-28` answer
    /// (TR-071).
    pub node_health: Option<SocketAddr>,
    /// Whether `rbw-util` runs: the next message is then the [`Message::WorkerLink`] to it, and the
    /// methods it answers are served. False in tests alone.
    pub util: bool,
    /// Whether there are wallet processes, which `-disablewallet` turns off. The wallet methods are then served, and the
    /// edge is in warmup until [`Message::WarmupFinished`], answered by [`Message::WarmupEnded`].
    pub wallets: bool,
    /// The logging categories that are on, each at its level: one at [`LogLevel::Info`] writes no debug line, and
    /// `logging` lists it as active.
    pub log: Vec<LogCategory>,
    /// The path of the launcher's `debug.log` as Core reports it in `getrpcinfo.logpath`
    /// (`core:src/rpc/server.cpp:240`, `spec/01-transport.md` TR-074): the value of
    /// `-debuglogfile` made absolute, which Core reports whether or not it writes the file. The
    /// edge answers with it and never opens it: its own lines go to its standard error.
    pub log_path: PathBuf,
    /// `-logips`: whether the edge's `ThreadRPCServer method=...` line names the peer
    /// (`core:src/rpc/request.cpp:242-247`).
    pub log_ips: bool,
    /// The time that the edge sets the node's clocks to, before it reports [`Message::NodeServing`] for the first time:
    /// `-mocktime` on regtest (`spec/07-launcher.md` LA-057). `None` leaves the clocks alone.
    pub mock_time: Option<u64>,
    /// The peers that the edge names to the node, in this order, after its first [`Message::NodeServing`]: those of
    /// `-addnode`, in the form that the node's `addnode` takes (LA-057).
    pub add_nodes: Vec<String>,
}

/// Everything `rbw-util` is told at start. It reads no option, file or environment variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UtilConfig {
    /// The chain the launcher runs: whose addresses and private keys are read and written.
    pub chain: Chain,
    /// How many calls run at once: the edge's [`Limits::rpc_threads`], which is as many as it can
    /// have waiting.
    pub threads: u32,
    /// `-txindex`: whether a transaction is found by its id alone when none of its outputs is unspent.
    /// The node finds it either way; Core does not without the option (`core:src/rpc/txoutproof.cpp:83-95`).
    pub tx_index: bool,
    /// Whether `-signer` is set. The link to the launcher then follows the other two.
    pub signer: bool,
}

/// Everything `rbw-chain` is told at start. It reads no option or environment variable, and no file but
/// the one the node link names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainConfig {
    /// The chain the launcher runs: the one the node has to be of.
    pub chain: Chain,
    /// Where the node's RPC is.
    pub node: NodeLink,
}

fn hash_text(text: &str) -> Option<String> {
    let digit = |c: u8| matches!(c, b'0'..=b'9' | b'a'..=b'f');
    (text.len() == 64 && text.bytes().all(digit)).then(|| text.to_owned())
}

/// A block's hash as text: 64 lowercase hex digits, and nothing else can be one. What the launcher puts
/// into an operator's command comes out of this type and [`TxidText`] (`spec/07` LA-121).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHashText(String);

impl BlockHashText {
    /// `text`, if it is a hash.
    pub fn new(text: &str) -> Option<Self> {
        hash_text(text).map(Self)
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A transaction's id as text, as [`BlockHashText`]. `Debug` does not show it: it is a wallet's.
#[derive(Clone, PartialEq, Eq)]
pub struct TxidText(String);

impl std::fmt::Debug for TxidText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TxidText(<redacted>)")
    }
}

impl TxidText {
    /// `text`, if it is an id.
    pub fn new(text: &str) -> Option<Self> {
        hash_text(text).map(Self)
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One message on the control channel between the launcher and a process it started.
///
/// The order on a new channel: the launcher sends [`Message::Hello`]; the child reads it, checks it
/// with [`Hello::check`] and answers with its own; the launcher checks that one and only then sends
/// configuration. A side that gets anything else first, or a hello that fails the check, closes the
/// channel: the launcher reports an init error, the child exits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// **Both directions**, first message of each side. The receiver checks it with [`Hello::check`]
    /// and closes the channel on a mismatch, so that a launcher never configures a child of another
    /// build and a child never takes configuration from another launcher.
    Hello(Hello),
    /// **Launcher to edge**, once, right after the hellos. A [`Message::Listener`] follows for each address of
    /// [`EdgeConfig::binds`], then the [`Message::WorkerLink`] to util; the edge then starts its server and answers
    /// with [`Message::ListenersBound`], or with [`Message::InitError`] if it cannot.
    EdgeConfig(Box<EdgeConfig>),
    /// **Launcher to util**, once, right after the hellos. The util process serves the calls that
    /// come on its [`Message::WorkerLink`]; it has nothing to answer here.
    UtilConfig(UtilConfig),
    /// **Launcher to chain**, once, right after the hellos. The chain process follows the node from
    /// then on and answers the questions that come on each [`Message::WorkerLink`]; it has nothing to
    /// answer here.
    ChainConfig(ChainConfig),
    /// **Launcher to wallet**, once, right after the hellos. The [`Message::WorkerLink`] to chain follows, and the one
    /// to the edge. The process opens its wallet, at once or when it is asked to, and answers with
    /// [`Message::WalletOpened`], or with [`Message::InitError`] if nobody asked.
    WalletConfig(Box<WalletConfig>),
    /// **Launcher to a child**, with a descriptor: the child's end of a socket pair whose other end
    /// the launcher hands to `peer` in the same way. Sent with
    /// [`write_worker_link`](crate::write_worker_link) and read with
    /// [`LinkReader`](crate::LinkReader), never without its descriptor. The edge gets the one to
    /// util right after its [`Message::Listener`]s and serves nothing before it has it; util gets the one
    /// to the edge right after [`Message::UtilConfig`], and then the one to chain; chain gets one for
    /// each process that asks it, at any time after [`Message::ChainConfig`]. A wallet process gets the one to chain
    /// and then the one to the edge; the edge gets its end right after [`Message::WalletStarted`]. With `-signer`, util
    /// and a wallet process get one more behind these, whose peer is the launcher: what is asked of the signer
    /// (`spec/07` LA-121).
    WorkerLink {
        /// The program at the other end.
        peer: Role,
    },
    /// **Launcher to any child**: stop. The edge stops accepting, answers new requests 503, finishes
    /// the replies in progress and exits 0 (`spec/01-transport.md` TR-015); the launcher waits for the
    /// exit. The end of the channel means the same to a child: its launcher is gone.
    Shutdown,
    /// **Launcher to edge**, with a descriptor: a TCP socket the launcher bound to `addr` and listens on, for the edge
    /// to accept on (`spec/01-transport.md` TR-001). One for each address of [`EdgeConfig::binds`], in that order,
    /// right after [`Message::EdgeConfig`]. Sent with [`write_listener`](crate::write_listener) and read with
    /// [`LinkReader`](crate::LinkReader), never without its descriptor. The launcher keeps a copy of each for the run
    /// and never accepts on it (`spec/06-security.md` SE-023).
    Listener {
        /// The address the socket is bound to: the same as its place in [`EdgeConfig::binds`].
        addr: SocketAddr,
    },
    /// **Edge to launcher**, once, when its server runs: the addresses it accepts on, those of its
    /// [`Message::Listener`]s as the sockets report them. The launcher then writes the cookie file
    /// (`docs/m0-plan.md` D9) and counts the endpoint as up.
    ListenersBound {
        /// The addresses, in the order of [`EdgeConfig::binds`].
        addrs: Vec<SocketAddr>,
    },
    /// **Child to launcher**: start-up failed. The text is Core's message without the `Error: `
    /// prefix. For the edge it is what Core shows its user, `Unable to start HTTP server. See debug
    /// log for details.` (`core:src/init.cpp:1635-1636`); the reason, `Unable to bind any endpoint
    /// for RPC server`, is a line of the edge's log (`core:src/httpserver.cpp:1385`). The launcher
    /// prints `Error: <text>` on stderr, logs it, shuts down and exits 1 (`spec/07-launcher.md`
    /// LA-008, LA-011). The child exits after sending it.
    InitError {
        /// Core's message.
        text: String,
    },
    /// **Edge to launcher**, each time the node starts to answer: a `getblockchaininfo` over the node
    /// link succeeded and its `chain` is [`EdgeConfig::chain`] (LA-067). The launcher logs it; in
    /// managed mode this is the moment the node counts as started.
    NodeServing,
    /// **Edge to launcher**: a client called `stop`, and the reply is written. The launcher starts
    /// its shutdown (`spec/07-launcher.md` LA-009, LA-010) and will send [`Message::Shutdown`].
    StopRequested,
    /// **Chain to launcher**: a new tip, one for each block Core runs `-blocknotify` for
    /// (`core:src/validation.cpp:3435`). The launcher runs the command, if there is one.
    ChainTip {
        /// The block.
        hash: BlockHashText,
        /// Its height.
        height: u32,
        /// Whether the node was in its initial block download, when the command is not run
        /// (`core:src/init.cpp:2088`).
        initial_download: bool,
    },
    /// **Chain to launcher**: a warning the node has and did not have when it was asked before
    /// (`core:src/node/kernel_notifications.cpp:79-84`). The launcher runs `-alertnotify`, if there is
    /// one.
    ChainWarning {
        /// The node's text.
        text: String,
    },
    /// **Edge to launcher**: a client called `createwallet`, `loadwallet` or `restorewallet` (`spec/07-launcher.md` LA-203). The
    /// launcher starts a wallet process and answers with [`Message::WalletStarted`] or [`Message::WalletStartFailed`].
    WalletStart {
        /// The edge's number for this request, which the answer repeats. Not 0.
        id: u64,
        /// The wallet's name, as the client gave it.
        wallet: Vec<u8>,
        /// Create, load or restore.
        purpose: WalletPurpose,
        /// For a restore whose backup file is text, that text. The launcher opens it with [`FileAccess::Read`] and hands
        /// the process the descriptor, or the refusal, under this request's number before [`Message::WalletStarted`]
        /// (`spec/06-security.md` SE-053). The edge sends the call with that number.
        file: Option<Vec<u8>>,
    },
    /// **Launcher to edge**: the process runs, and the [`Message::WorkerLink`] to it is the next message. For a wallet
    /// opened at startup it is open already; otherwise the edge sends the client's call to it.
    WalletStarted {
        /// The number of the request; 0 for a wallet opened at startup.
        id: u64,
        /// The wallet's name.
        wallet: Vec<u8>,
    },
    /// **Launcher to edge**: no process could be started. The text is for the client and the log.
    WalletStartFailed {
        /// The number of the request.
        id: u64,
        /// Why.
        text: String,
    },
    /// **Launcher to edge**: the process of a wallet ended and nobody had asked it to (LA-206). The edge takes the wallet
    /// off its table.
    WalletGone {
        /// The wallet's name.
        wallet: Vec<u8>,
    },
    /// **Edge to launcher**: a client called `listwalletdir`.
    WalletDirQuery {
        /// The edge's number for this request. Not 0.
        id: u64,
    },
    /// **Launcher to edge**: the wallets in the wallet directory (`core:src/wallet/db.cpp:24-71`).
    WalletDirAnswer {
        /// The number of the request.
        id: u64,
        /// In Core's order.
        wallets: Vec<WalletDirEntry>,
    },
    /// **Launcher to edge**, once, with [`EdgeConfig::wallets`]: every wallet that is opened at startup is open. The edge
    /// ends its warmup (`core:src/init.cpp:2409`) and answers with [`Message::WarmupEnded`].
    WarmupFinished,
    /// **Edge to launcher**, once, in answer to [`Message::WarmupFinished`]: the edge has ended its warmup, so no call
    /// answers -28 with the warmup status any more (`spec/07-launcher.md` LA-211).
    WarmupEnded,
    /// **Edge to launcher**: a client called `backupwallet` or `exportwatchonlywallet` of a loaded wallet, with a path
    /// (`spec/06-security.md` SE-053). The launcher opens the path as `access` says, a relative one against its own working
    /// directory as Core would, and gives the wallet's process [`Message::FileHandle`] or [`Message::FileRefused`]
    /// under this number. Then it answers [`Message::FileReady`], and the edge sends the call with the number. The
    /// launcher takes this from the edge alone: a wallet process never names a path.
    FileOpen {
        /// The edge's number for this request, which the answer repeats. Not 0.
        id: u64,
        /// The wallet whose process gets the descriptor: its name, as the edge has it loaded.
        wallet: Vec<u8>,
        /// The path, bytes as in the call.
        path: Vec<u8>,
        /// How it is opened.
        access: FileAccess,
    },
    /// **Launcher to wallet**, with a descriptor: the file the launcher opened for the call of number `id`, always a
    /// regular file. Sent with [`write_file_handle`](crate::write_file_handle) and read with
    /// [`LinkReader`](crate::LinkReader), never without its descriptor. The process keeps it for that call alone, and
    /// closes it when the call ends.
    FileHandle {
        /// The number of the edge's request.
        id: u64,
    },
    /// **Launcher to wallet**: the path of the call of number `id` could not be opened. The process makes Core's error of
    /// it.
    FileRefused {
        /// The number of the edge's request.
        id: u64,
        /// The system's error number.
        errno: u32,
        /// Where the attempt stopped.
        stage: FileStage,
    },
    /// **Launcher to edge**: the answer to [`Message::FileOpen`], and to [`Message::FileClose`]. To the first, what there
    /// is for the call is in the process's channel, unless no process of that wallet is open; to the second, the file is
    /// gone if it was to go.
    FileReady {
        /// The number of the request.
        id: u64,
    },
    /// **Edge to launcher**, after the call of a [`Message::FileOpen`] with [`FileAccess::Create`]: whether the file the
    /// launcher made for it is to be removed, because the call failed. The launcher removes it only while the path is
    /// still the file it made; `false` forgets it. Answered with [`Message::FileReady`] of the same number, which the edge
    /// waits for before the client has its answer.
    FileClose {
        /// The number of the request.
        id: u64,
        /// Whether the call failed.
        remove: bool,
    },
    /// **Wallet to launcher**, once: the wallet is open. The launcher brings the `wallet` list of `settings.json` up to
    /// date and answers with [`Message::SettingsUpdated`].
    WalletOpened {
        /// What the call says about opening the wallet at startup; nothing leaves the list as it is
        /// (`core:src/wallet/wallet.cpp:119-132`).
        load_on_startup: Option<bool>,
    },
    /// **Wallet to launcher**, once: the wallet is closed because a client called `unloadwallet`. The launcher frees its
    /// name, brings the list up to date and answers with [`Message::SettingsUpdated`]; the process exits after it has
    /// answered the call.
    WalletClosed {
        /// As in [`Message::WalletOpened`].
        load_on_startup: Option<bool>,
    },
    /// **Wallet to launcher**, when `-walletnotify` is set: a transaction came in or changed
    /// (`core:src/wallet/wallet.cpp:1172-1199`). The launcher makes the command and runs it.
    WalletTransaction {
        /// The transaction.
        txid: TxidText,
        /// The block it is in, and its height.
        block: Option<(BlockHashText, u32)>,
    },
    /// **Launcher to wallet**: the answer to [`Message::WalletOpened`] and [`Message::WalletClosed`].
    SettingsUpdated {
        /// Whether the file could be written, or did not have to be.
        ok: bool,
    },
    /// **Wallet or edge to launcher**, before the reply to a call that logged: the lines the process wrote are to be in
    /// `debug.log` before the reply goes, as Core's are (`spec/07-launcher.md` LA-214).
    LogSync {
        /// The question's number, which the answer repeats.
        seq: u64,
    },
    /// **Launcher to wallet or edge**: the answer to [`Message::LogSync`], once what the process wrote before it is in the
    /// log.
    LogSynced {
        /// The question's number.
        seq: u64,
    },
    /// **Child to launcher**: a warning. The launcher writes it to `debug.log` as a warning line;
    /// nothing goes to its stderr (LA-007). Ordinary log lines do not travel here: they are the
    /// child's stderr.
    Warning {
        /// The warning, one line.
        text: String,
    },
}

impl Message {
    /// The `type` tag of every message, in the order of the variants.
    pub const TAGS: [&'static str; 34] = [
        "hello",
        "edge_config",
        "util_config",
        "chain_config",
        "wallet_config",
        "worker_link",
        "shutdown",
        "listener",
        "listeners_bound",
        "init_error",
        "node_serving",
        "stop_requested",
        "chain_tip",
        "chain_warning",
        "wallet_start",
        "wallet_started",
        "wallet_start_failed",
        "wallet_gone",
        "wallet_dir_query",
        "wallet_dir_answer",
        "warmup_finished",
        "warmup_ended",
        "file_open",
        "file_handle",
        "file_refused",
        "file_ready",
        "file_close",
        "wallet_opened",
        "wallet_closed",
        "wallet_transaction",
        "settings_updated",
        "log_sync",
        "log_synced",
        "warning",
    ];

    /// This message's `type` tag.
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::Hello(_) => "hello",
            Self::EdgeConfig(_) => "edge_config",
            Self::UtilConfig(_) => "util_config",
            Self::ChainConfig(_) => "chain_config",
            Self::WalletConfig(_) => "wallet_config",
            Self::WorkerLink { .. } => "worker_link",
            Self::Shutdown => "shutdown",
            Self::Listener { .. } => "listener",
            Self::ListenersBound { .. } => "listeners_bound",
            Self::InitError { .. } => "init_error",
            Self::NodeServing => "node_serving",
            Self::StopRequested => "stop_requested",
            Self::ChainTip { .. } => "chain_tip",
            Self::ChainWarning { .. } => "chain_warning",
            Self::WalletStart { .. } => "wallet_start",
            Self::WalletStarted { .. } => "wallet_started",
            Self::WalletStartFailed { .. } => "wallet_start_failed",
            Self::WalletGone { .. } => "wallet_gone",
            Self::WalletDirQuery { .. } => "wallet_dir_query",
            Self::WalletDirAnswer { .. } => "wallet_dir_answer",
            Self::WarmupFinished => "warmup_finished",
            Self::WarmupEnded => "warmup_ended",
            Self::FileOpen { .. } => "file_open",
            Self::FileHandle { .. } => "file_handle",
            Self::FileRefused { .. } => "file_refused",
            Self::FileReady { .. } => "file_ready",
            Self::FileClose { .. } => "file_close",
            Self::WalletOpened { .. } => "wallet_opened",
            Self::WalletClosed { .. } => "wallet_closed",
            Self::WalletTransaction { .. } => "wallet_transaction",
            Self::SettingsUpdated { .. } => "settings_updated",
            Self::LogSync { .. } => "log_sync",
            Self::LogSynced { .. } => "log_synced",
            Self::Warning { .. } => "warning",
        }
    }

    /// The message as one frame: the length prefix and the payload.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        encode_frame(&self.to_payload())
    }

    /// The message in `frame`, which must be exactly one frame. For a stream use
    /// [`Decoder`](crate::Decoder).
    pub fn decode(frame: &[u8]) -> Result<Self, DecodeError> {
        decode_one(frame)
    }

    /// The payload: the JSON object, compact.
    pub(crate) fn to_payload(&self) -> Vec<u8> {
        self.to_value().write()
    }

    fn to_value(&self) -> Value {
        let obj = Obj::new().text("type", self.tag());
        match self {
            Self::Hello(hello) => obj
                .uint("protocol", hello.protocol)
                .text("role", hello.role.name())
                .text("build", &hello.build),
            Self::EdgeConfig(config) => edge_config_fields(obj, config),
            Self::UtilConfig(config) => obj
                .text("chain", config.chain.name())
                .uint("threads", config.threads)
                .flag("tx_index", config.tx_index)
                .flag("signer", config.signer),
            Self::ChainConfig(config) => obj
                .text("chain", config.chain.name())
                .put("node", node_link_value(&config.node)),
            Self::WalletConfig(config) => wallet_config_fields(obj, config),
            Self::WorkerLink { peer } => obj.text("peer", peer.name()),
            Self::Shutdown
            | Self::NodeServing
            | Self::StopRequested
            | Self::WarmupFinished
            | Self::WarmupEnded => obj,
            Self::WalletStart {
                id,
                wallet,
                purpose,
                file,
            } => obj
                .uint("id", *id)
                .bytes("wallet", wallet)
                .text("purpose", purpose.name())
                .put(
                    "file",
                    file.as_ref()
                        .map_or(Value::NULL, |path| Value::str(wire::hex(path))),
                ),
            Self::WalletStarted { id, wallet } => obj.uint("id", *id).bytes("wallet", wallet),
            Self::WalletStartFailed { id, text } => obj.uint("id", *id).text("text", text),
            Self::WalletGone { wallet } => obj.bytes("wallet", wallet),
            Self::WalletDirQuery { id } | Self::FileHandle { id } | Self::FileReady { id } => {
                obj.uint("id", *id)
            }
            Self::FileOpen {
                id,
                wallet,
                path,
                access,
            } => obj
                .uint("id", *id)
                .bytes("wallet", wallet)
                .bytes("path", path)
                .text("access", access.name()),
            Self::FileRefused { id, errno, stage } => obj
                .uint("id", *id)
                .uint("errno", *errno)
                .text("stage", stage.name()),
            Self::FileClose { id, remove } => obj.uint("id", *id).flag("remove", *remove),
            Self::WalletDirAnswer { id, wallets } => {
                obj.uint("id", *id)
                    .list("wallets", wallets, dir_entry_value)
            }
            Self::WalletOpened { load_on_startup } | Self::WalletClosed { load_on_startup } => {
                obj.put("load_on_startup", opt_flag_value(*load_on_startup))
            }
            Self::WalletTransaction { txid, block } => obj.text("txid", txid.as_str()).put(
                "block",
                block.as_ref().map_or(Value::NULL, |(hash, height)| {
                    Obj::new()
                        .text("hash", hash.as_str())
                        .uint("height", *height)
                        .done()
                }),
            ),
            Self::SettingsUpdated { ok } => obj.flag("ok", *ok),
            Self::LogSync { seq } | Self::LogSynced { seq } => obj.uint("seq", *seq),
            Self::Listener { addr } => obj.put("addr", display_value(addr)),
            Self::ListenersBound { addrs } => obj.list("addrs", addrs, display_value),
            Self::ChainTip {
                hash,
                height,
                initial_download,
            } => obj
                .text("hash", hash.as_str())
                .uint("height", *height)
                .flag("initial_download", *initial_download),
            Self::InitError { text } | Self::ChainWarning { text } | Self::Warning { text } => {
                obj.text("text", text)
            }
        }
        .done()
    }

    /// Reads a payload. Strict: an unknown tag, a missing, extra, repeated or mistyped member, or a
    /// payload that is not byte for byte what [`Self::to_payload`] writes is an error.
    pub(crate) fn from_payload(payload: &[u8]) -> Result<Self, DecodeError> {
        let value = Value::read(payload).map_err(|e| DecodeError::NotJson { offset: e.offset })?;
        if !value.is_object() {
            return Err(DecodeError::NotAnObject);
        }
        let mut f = Fields::new(&value, "type")?;
        let tag = f.text("type")?;
        let message = match tag.as_str() {
            "hello" => Self::Hello(Hello {
                protocol: f.uint("protocol")?,
                role: f.parsed("role", Role::parse)?,
                build: f.text("build")?,
            }),
            "edge_config" => Self::EdgeConfig(Box::new(read_edge_config(&mut f)?)),
            "util_config" => Self::UtilConfig(UtilConfig {
                chain: f.parsed("chain", Chain::parse)?,
                threads: f.uint("threads")?,
                tx_index: f.flag("tx_index")?,
                signer: f.flag("signer")?,
            }),
            "chain_config" => Self::ChainConfig(ChainConfig {
                chain: f.parsed("chain", Chain::parse)?,
                node: read_node_link(&mut f)?,
            }),
            "wallet_config" => Self::WalletConfig(Box::new(read_wallet_config(&mut f)?)),
            "worker_link" => Self::WorkerLink {
                peer: f.parsed("peer", Role::parse)?,
            },
            "shutdown" => Self::Shutdown,
            "listener" => Self::Listener {
                addr: f.parsed("addr", |text| text.parse().ok())?,
            },
            "listeners_bound" => Self::ListenersBound {
                addrs: f.list("addrs", socket_addr)?,
            },
            "init_error" => Self::InitError {
                text: f.text("text")?,
            },
            "node_serving" => Self::NodeServing,
            "stop_requested" => Self::StopRequested,
            "chain_tip" => Self::ChainTip {
                hash: f.parsed("hash", BlockHashText::new)?,
                height: f.uint("height")?,
                initial_download: f.flag("initial_download")?,
            },
            "chain_warning" => Self::ChainWarning {
                text: f.text("text")?,
            },
            "wallet_start" => Self::WalletStart {
                id: f.uint("id")?,
                wallet: f.bytes("wallet")?,
                purpose: f.parsed("purpose", WalletPurpose::parse)?,
                file: f.opt("file", wire::bytes)?,
            },
            "wallet_started" => Self::WalletStarted {
                id: f.uint("id")?,
                wallet: f.bytes("wallet")?,
            },
            "wallet_start_failed" => Self::WalletStartFailed {
                id: f.uint("id")?,
                text: f.text("text")?,
            },
            "wallet_gone" => Self::WalletGone {
                wallet: f.bytes("wallet")?,
            },
            "wallet_dir_query" => Self::WalletDirQuery { id: f.uint("id")? },
            "file_open" => Self::FileOpen {
                id: f.uint("id")?,
                wallet: f.bytes("wallet")?,
                path: f.bytes("path")?,
                access: f.parsed("access", FileAccess::parse)?,
            },
            "file_handle" => Self::FileHandle { id: f.uint("id")? },
            "file_refused" => Self::FileRefused {
                id: f.uint("id")?,
                errno: f.uint("errno")?,
                stage: f.parsed("stage", FileStage::parse)?,
            },
            "file_ready" => Self::FileReady { id: f.uint("id")? },
            "file_close" => Self::FileClose {
                id: f.uint("id")?,
                remove: f.flag("remove")?,
            },
            "wallet_dir_answer" => Self::WalletDirAnswer {
                id: f.uint("id")?,
                wallets: f.list("wallets", read_dir_entry)?,
            },
            "warmup_finished" => Self::WarmupFinished,
            "warmup_ended" => Self::WarmupEnded,
            "wallet_opened" => Self::WalletOpened {
                load_on_startup: read_opt_flag(&mut f, "load_on_startup")?,
            },
            "wallet_closed" => Self::WalletClosed {
                load_on_startup: read_opt_flag(&mut f, "load_on_startup")?,
            },
            "wallet_transaction" => Self::WalletTransaction {
                txid: f.parsed("txid", TxidText::new)?,
                block: f.opt("block", |value, field| {
                    let mut block = Fields::new(value, field)?;
                    let read = (
                        block.parsed("hash", BlockHashText::new)?,
                        block.uint("height")?,
                    );
                    block.finish()?;
                    Ok(read)
                })?,
            },
            "settings_updated" => Self::SettingsUpdated { ok: f.flag("ok")? },
            "log_sync" => Self::LogSync {
                seq: f.uint("seq")?,
            },
            "log_synced" => Self::LogSynced {
                seq: f.uint("seq")?,
            },
            "warning" => Self::Warning {
                text: f.text("text")?,
            },
            _ => return Err(DecodeError::UnknownType(wire::clip(tag.as_bytes()))),
        };
        f.finish()?;
        if message.to_payload() != payload {
            return Err(DecodeError::NotCanonical);
        }
        Ok(message)
    }
}

fn socket_addr(value: &Value, field: &'static str) -> Result<SocketAddr, DecodeError> {
    wire::parsed(value, field, |text| text.parse().ok())
}

pub(crate) fn log_category_value(category: &LogCategory) -> Value {
    Obj::new()
        .text("name", &category.name)
        .text("level", category.level.name())
        .done()
}

pub(crate) fn read_log_category(
    value: &Value,
    field: &'static str,
) -> Result<LogCategory, DecodeError> {
    let mut c = Fields::new(value, field)?;
    let category = LogCategory {
        name: c.text("name")?,
        level: c.parsed("level", LogLevel::parse)?,
    };
    c.finish()?;
    Ok(category)
}

fn secret_value(secret: &Secret) -> Value {
    Value::str(wire::hex(secret.expose()))
}

fn node_link_value(node: &NodeLink) -> Value {
    match node {
        NodeLink::Unix { path } => Obj::new()
            .text("kind", "unix")
            .put("path", path_value(path)),
        NodeLink::Tcp { addr, token_file } => Obj::new()
            .text("kind", "tcp")
            .put("addr", display_value(addr))
            .put("token_file", path_value(token_file)),
    }
    .done()
}

fn read_node_link(f: &mut Fields<'_>) -> Result<NodeLink, DecodeError> {
    let mut n = f.object("node")?;
    let node = match n.text("kind")?.as_str() {
        "unix" => NodeLink::Unix {
            path: n.path("path")?,
        },
        "tcp" => NodeLink::Tcp {
            addr: n.parsed("addr", |text| text.parse().ok())?,
            token_file: n.path("token_file")?,
        },
        _ => return Err(DecodeError::field("kind", Problem::BadValue)),
    };
    n.finish()?;
    Ok(node)
}

fn edge_config_fields(obj: Obj, config: &EdgeConfig) -> Obj {
    let limits = &config.limits;
    obj.text("chain", config.chain.name())
        .text("client_name", &config.client_name)
        .list("binds", &config.binds, display_value)
        .list("allow", &config.allow, |subnet| {
            Obj::new()
                .put("addr", display_value(&subnet.addr))
                .uint("prefix", subnet.prefix)
                .done()
        })
        .list("auth", &config.auth, |entry| {
            Obj::new()
                .put("user", secret_value(&entry.user))
                .put("salt", secret_value(&entry.salt))
                .put("hash", secret_value(&entry.hash))
                .done()
        })
        .put(
            "cookie",
            config.cookie.as_ref().map_or(Value::NULL, secret_value),
        )
        .put("gui", config.gui.as_ref().map_or(Value::NULL, secret_value))
        .list("whitelist", &config.whitelist, |entry| {
            Obj::new()
                .bytes("user", &entry.user)
                .list("methods", &entry.methods, |method| {
                    Value::str(wire::hex(method))
                })
                .done()
        })
        .flag("whitelist_default", config.whitelist_default)
        .put(
            "limits",
            Obj::new()
                .uint("rpc_threads", limits.rpc_threads)
                .uint("rpc_work_queue", limits.rpc_work_queue)
                .uint("rpc_server_timeout", limits.rpc_server_timeout)
                .uint("rpc_max_connections", limits.rpc_max_connections)
                .done(),
        )
        .put("node", node_link_value(&config.node))
        .put(
            "node_health",
            config
                .node_health
                .as_ref()
                .map_or(Value::NULL, display_value),
        )
        .flag("util", config.util)
        .flag("wallets", config.wallets)
        .list("log", &config.log, log_category_value)
        .put("log_path", path_value(&config.log_path))
        .flag("log_ips", config.log_ips)
        .put(
            "mock_time",
            config.mock_time.map_or(Value::NULL, Value::uint),
        )
        .list("add_nodes", &config.add_nodes, |node| {
            Value::str(node.as_str())
        })
}

fn read_secret(value: &Value, field: &'static str) -> Result<Secret, DecodeError> {
    wire::bytes(value, field).map(Secret::new)
}

fn read_edge_config(f: &mut Fields<'_>) -> Result<EdgeConfig, DecodeError> {
    let chain = f.parsed("chain", Chain::parse)?;
    let client_name = f.text("client_name")?;
    let binds = f.list("binds", socket_addr)?;
    let allow = f.list("allow", |value, field| {
        let mut s = Fields::new(value, field)?;
        let addr: IpAddr = s.parsed("addr", |text| text.parse().ok())?;
        let prefix: u8 = s.uint("prefix")?;
        s.finish()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(DecodeError::field("prefix", Problem::BadValue));
        }
        Ok(Subnet { addr, prefix })
    })?;
    let auth = f.list("auth", |value, field| {
        let mut a = Fields::new(value, field)?;
        let entry = AuthEntry {
            user: Secret::new(a.bytes("user")?),
            salt: Secret::new(a.bytes("salt")?),
            hash: Secret::new(a.bytes("hash")?),
        };
        a.finish()?;
        Ok(entry)
    })?;
    let cookie = f.opt("cookie", read_secret)?;
    let gui = f.opt("gui", read_secret)?;
    let whitelist = f.list("whitelist", |value, field| {
        let mut w = Fields::new(value, field)?;
        let entry = WhitelistEntry {
            user: w.bytes("user")?,
            methods: w.list("methods", wire::bytes)?,
        };
        w.finish()?;
        Ok(entry)
    })?;
    let whitelist_default = f.flag("whitelist_default")?;

    let mut l = f.object("limits")?;
    let limits = Limits {
        rpc_threads: l.uint("rpc_threads")?,
        rpc_work_queue: l.uint("rpc_work_queue")?,
        rpc_server_timeout: l.uint("rpc_server_timeout")?,
        rpc_max_connections: l.uint("rpc_max_connections")?,
    };
    l.finish()?;

    let node = read_node_link(f)?;

    let node_health = f.opt("node_health", socket_addr)?;
    let util = f.flag("util")?;
    let wallets = f.flag("wallets")?;
    let log = f.list("log", read_log_category)?;
    let log_path = f.path("log_path")?;
    let log_ips = f.flag("log_ips")?;
    let mock_time = f.opt("mock_time", wire::uint)?;
    let add_nodes = f.list("add_nodes", wire::text)?;

    Ok(EdgeConfig {
        chain,
        client_name,
        binds,
        allow,
        auth,
        cookie,
        gui,
        whitelist,
        whitelist_default,
        limits,
        node,
        node_health,
        util,
        wallets,
        log,
        log_path,
        log_ips,
        mock_time,
        add_nodes,
    })
}
