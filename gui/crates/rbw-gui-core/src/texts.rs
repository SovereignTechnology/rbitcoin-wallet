//! Every text of the program, one module for each context.
//!
//! `tests/texts.rs` holds each of them against Core's English catalogue, and those of [`own`] against the opposite:
//! what Bitcoin-Qt has a text for is said with it. The few that Qt itself has are in neither ([`QT`]).

#[expect(unused_imports, reason = "for the documentation")]
use crate::text::QT;
use crate::text::{Msg, OWN};

/// `NAME = "text";`, with `(n)` after a text that counts and `["comment"]` after one that has Qt's comment.
macro_rules! texts {
    ($($(#[$doc:meta])* $module:ident, $context:expr => {
        $($name:ident = $text:literal $(($n:ident))? $([$comment:literal])?;)*
    })*) => {
        $(
            $(#[$doc])*
            pub mod $module {
                use super::Msg;
                $(
                    #[doc = $text]
                    pub const $name: Msg = Msg::new($context, $text)$(.counted_by(stringify!($n)))?$(.comment($comment))?;
                )*
                pub(super) const ALL: &[Msg] = &[$($name),*];
            }
        )*
        /// All of them.
        pub fn all() -> impl Iterator<Item = &'static Msg> {
            [$($module::ALL),*].into_iter().flatten()
        }
    };
}

texts! {
    /// The helpers of `core:src/qt/guiutil.cpp`, which call `QObject::tr`.
    object, "QObject" => {
        UNROUTABLE = "Unroutable";
        IPV4 = "IPv4" ["network name"];
        IPV6 = "IPv6" ["network name"];
        ONION = "Onion" ["network name"];
        I2P = "I2P" ["network name"];
        CJDNS = "CJDNS" ["network name"];
        INBOUND = "Inbound";
        OUTBOUND = "Outbound";
        FULL_RELAY = "Full Relay";
        BLOCK_RELAY = "Block Relay";
        MANUAL = "Manual";
        FEELER = "Feeler";
        ADDRESS_FETCH = "Address Fetch";
        PRIVATE_BROADCAST = "Private Broadcast";
        DAYS = "%1 d";
        HOURS = "%1 h";
        MINUTES = "%1 m";
        SECONDS = "%1 s";
        MILLISECONDS = "%1 ms";
        NOT_AVAILABLE = "N/A";
        NONE = "None";
        UNKNOWN = "unknown";
        N_SECONDS = "%n second(s)" (n);
        N_MINUTES = "%n minute(s)" (n);
        N_HOURS = "%n hour(s)" (n);
        N_DAYS = "%n day(s)" (n);
        N_WEEKS = "%n week(s)" (n);
        N_YEARS = "%n year(s)" (n);
        AND = "%1 and %2";
        BYTES = "%1 B";
        KILOBYTES = "%1 kB";
        MEGABYTES = "%1 MB";
        GIGABYTES = "%1 GB";
        AMOUNT = "Amount";
    }
    /// The node window, `core:src/qt/rpcconsole.cpp` and its form.
    node_window, "RPCConsole" => {
        TITLE = "Node window";
        TITLE_ON = "Node window - [%1]";
        TAB_INFORMATION = "&Information";
        TAB_INFORMATION_KEYS = "Ctrl+I";
        TAB_CONSOLE = "&Console";
        TAB_CONSOLE_KEYS = "Ctrl+T";
        TAB_TRAFFIC = "&Network Traffic";
        TAB_TRAFFIC_KEYS = "Ctrl+N";
        TAB_PEERS = "&Peers";
        TAB_PEERS_KEYS = "Ctrl+P";
        GENERAL = "General";
        CLIENT_VERSION = "Client version";
        USER_AGENT = "User Agent";
        DATADIR = "Datadir";
        DATADIR_TIP = "To specify a non-default location of the data directory use the '%1' option.";
        BLOCKSDIR = "Blocksdir";
        BLOCKSDIR_TIP = "To specify a non-default location of the blocks directory use the '%1' option.";
        STARTUP_TIME = "Startup time";
        NETWORK = "Network";
        NAME = "Name";
        CONNECTIONS = "Number of connections";
        CONNECTIONS_IN = "In:";
        CONNECTIONS_OUT = "Out:";
        NETWORK_DISABLED = "Network activity disabled";
        LOCAL_ADDRESSES = "Local Addresses";
        LOCAL_ADDRESSES_TIP = "Network addresses that your Bitcoin node is currently using to communicate with other nodes.";
        BLOCK_CHAIN = "Block chain";
        BLOCK_HEIGHT = "Current block height";
        LAST_BLOCK_TIME = "Last block time";
        MEMORY_POOL = "Memory Pool";
        TRANSACTIONS = "Current number of transactions";
        MEMORY_USAGE = "Memory usage";
        DEBUG_LOG = "Debug log file";
        OPEN = "&Open";
        OPEN_TIP = "Open the %1 debug log file from the current data directory. This can take a few seconds for large log files.";
        NOT_AVAILABLE = "N/A";
        UNKNOWN = "Unknown";
        YES = "Yes";
        NO = "No";
        NONE = "None";
        NEVER = "Never";
        WALLET = "Wallet: ";
        NO_WALLET = "(none)";
        SMALLER = "Decrease font size";
        SMALLER_KEYS = "Ctrl+-";
        SMALLER_KEYS_TOO = "Ctrl+_";
        BIGGER = "Increase font size";
        BIGGER_KEYS = "Ctrl++";
        BIGGER_KEYS_TOO = "Ctrl+=";
        CLEAR = "Clear console";
        EXECUTING = "Executing…";
        WITH_WALLET = "Executing command using \"%1\" wallet";
        WITHOUT_WALLET = "Executing command without any wallet";
        WELCOME = "Welcome to the %1 RPC console.\nUse up and down arrows to navigate history, and %2 to clear screen.\nUse %3 and %4 to increase or decrease the font size.\nType %5 for an overview of available commands.\nFor more information on using this console, type %6.\n\n%7WARNING: Scammers have been active, telling users to type commands here, stealing their wallet contents. Do not use this console without fully understanding the ramifications of a command.%8";
        RESET = "&Reset";
        TOTALS = "Totals";
        RECEIVED = "Received";
        SENT = "Sent";
        SELECT_A_PEER = "Select a peer to view detailed information.";
        PEER_NUMBER = "(peer: %1)";
        PEER_VIA = "via %1";
        HIDE_DETAIL = "Hide Peers Detail";
        HIDE_DETAIL_KEYS = "Ctrl+X";
        PERMISSIONS = "Permissions";
        DIRECTION_TYPE = "Direction/Type";
        DIRECTION_TYPE_TIP = "The direction and type of peer connection: %1";
        IS_INBOUND = "Inbound: initiated by peer";
        IS_FULL_RELAY = "Outbound Full Relay: default";
        IS_BLOCK_RELAY = "Outbound Block Relay: does not relay transactions or addresses";
        IS_MANUAL = "Outbound Manual: added using RPC %1 or %2/%3 configuration options";
        IS_FEELER = "Outbound Feeler: short-lived, for testing addresses";
        IS_ADDRESS_FETCH = "Outbound Address Fetch: short-lived, for soliciting addresses";
        IS_PRIVATE_BROADCAST = "Private broadcast: short-lived, for broadcasting privacy-sensitive transactions";
        TRANSPORT = "Transport";
        TRANSPORT_TIP = "The transport layer version: %1";
        IS_DETECTING = "detecting: peer could be v1 or v2";
        IS_V1 = "v1: unencrypted, plaintext transport protocol";
        IS_V2 = "v2: BIP324 encrypted transport protocol";
        SESSION_ID = "Session ID";
        SESSION_ID_TIP = "The BIP324 session ID string in hex.";
        NETWORK_TIP = "The network protocol this peer is connected through: IPv4, IPv6, Onion, I2P, or CJDNS.";
        VERSION = "Version";
        SERVICES = "Services";
        TRANSACTION_RELAY = "Transaction Relay";
        TRANSACTION_RELAY_TIP = "Whether we relay transactions to this peer.";
        HIGH_BANDWIDTH = "High Bandwidth";
        HIGH_BANDWIDTH_TIP = "High bandwidth BIP152 compact block relay: %1";
        HIGH_BANDWIDTH_TO = "To";
        HIGH_BANDWIDTH_FROM = "From";
        IS_HIGH_BANDWIDTH_TO = "we selected the peer for high bandwidth relay";
        IS_HIGH_BANDWIDTH_FROM = "the peer selected us for high bandwidth relay";
        IS_NOT_HIGH_BANDWIDTH = "no high bandwidth relay selected";
        SYNCED_HEADERS = "Synced Headers";
        SYNCED_BLOCKS = "Synced Blocks";
        CONNECTION_TIME = "Connection Time";
        LAST_BLOCK = "Last Block";
        LAST_BLOCK_TIP = "Elapsed time since a novel block passing initial validity checks was received from this peer.";
        LAST_TRANSACTION = "Last Transaction";
        LAST_TRANSACTION_TIP = "Elapsed time since a novel transaction accepted into our mempool was received from this peer.";
        LAST_SEND = "Last Send";
        LAST_RECEIVE = "Last Receive";
        PING_TIME = "Ping Time";
        PING_WAIT = "Ping Wait";
        PING_WAIT_TIP = "The duration of a currently outstanding ping.";
        MIN_PING = "Min Ping";
        TIME_OFFSET = "Time Offset";
        MAPPED_AS = "Mapped AS";
        MAPPED_AS_TIP = "The mapped Autonomous System used for diversifying peer selection.";
        ADDRESS_RELAY = "Address Relay";
        ADDRESS_RELAY_TIP = "Whether we relay addresses to this peer.";
        ADDRESSES_PROCESSED = "Addresses Processed";
        ADDRESSES_PROCESSED_TIP = "The total number of addresses received from this peer that were processed (excludes addresses that were dropped due to rate-limiting).";
        ADDRESSES_LIMITED = "Addresses Rate-Limited";
        ADDRESSES_LIMITED_TIP = "The total number of addresses received from this peer that were dropped (not processed) due to rate-limiting.";
        COPY_ADDRESS = "&Copy address";
        DISCONNECT = "&Disconnect";
        BAN_FOR = "Ban for";
        ONE_HOUR = "1 &hour";
        ONE_DAY = "1 d&ay";
        ONE_WEEK = "1 &week";
        ONE_YEAR = "1 &year";
        BANNED_PEERS = "Banned peers";
        COPY_NETMASK = "&Copy IP/Netmask";
        UNBAN = "&Unban";
    }
    /// The columns of the peers table, `core:src/qt/peertablemodel.h`.
    peer_table, "PeerTableModel" => {
        PEER = "Peer";
        AGE = "Age";
        ADDRESS = "Address";
        DIRECTION = "Direction";
        TYPE = "Type";
        NETWORK = "Network";
        PING = "Ping";
        SENT = "Sent";
        RECEIVED = "Received";
        USER_AGENT = "User Agent";
        INBOUND = "Inbound";
        OUTBOUND = "Outbound";
    }
    /// The columns of the table of banned peers, `core:src/qt/bantablemodel.cpp`.
    ban_table, "BanTableModel" => {
        NETMASK = "IP/Netmask";
        BANNED_UNTIL = "Banned Until";
    }
    /// The traffic graph, `core:src/qt/trafficgraphwidget.cpp`.
    traffic, "TrafficGraphWidget" => {
        KILOBYTES_PER_SECOND = "kB/s";
    }
    /// The sync overlay, `core:src/qt/modaloverlay.cpp` and its form.
    overlay, "ModalOverlay" => {
        SYNCING = "%1 is currently syncing.  It will download headers and blocks from peers and validate them until reaching the tip of the block chain.";
        BLOCKS_LEFT = "Number of blocks left";
        LAST_BLOCK_TIME = "Last block time";
        PROGRESS = "Progress";
        PROGRESS_PER_HOUR = "Progress increase per hour";
        TIME_LEFT = "Estimated time left until synced";
        UNKNOWN = "Unknown…";
        CALCULATING = "calculating…";
        SYNCING_HEADERS = "Unknown. Syncing Headers (%1, %2%)…";
        PRESYNCING_HEADERS = "Unknown. Pre-syncing Headers (%1, %2%)…";
        HIDE = "Hide";
    }
    /// The main window, `core:src/qt/bitcoingui.cpp`.
    main_window, "BitcoinGUI" => {
        CONNECTIONS = "%n active connection(s) to Bitcoin network." (n);
        NETWORK_DISABLED = "Network activity disabled.";
        MORE_ACTIONS = "Click for more actions.";
        SHOW_PEERS = "Show Peers tab";
        DISABLE_NETWORK = "Disable network activity";
        ENABLE_NETWORK = "Enable network activity";
        SYNCING_HEADERS = "Syncing Headers (%1%)…";
        PRESYNCING_HEADERS = "Pre-syncing Headers (%1%)…";
        SYNCHRONIZING = "Synchronizing with network…";
        INDEXING = "Indexing blocks on disk…";
        PROCESSING = "Processing blocks on disk…";
        CONNECTING = "Connecting to peers…";
        PROCESSED = "Processed %n block(s) of transaction history." (n);
        UP_TO_DATE = "Up to date";
        BEHIND = "%1 behind";
        CATCHING_UP = "Catching up…";
        LAST_BLOCK_AGO = "Last received block was generated %1 ago.";
        NOT_YET_VISIBLE = "Transactions after this will not yet be visible.";
        PROXY = "Proxy is <b>enabled</b>: %1";
        FILE = "&File";
        OPEN_URI = "Open &URI…";
        EXIT = "E&xit";
        EXIT_KEYS = "Ctrl+Q";
        EXIT_TIP = "Quit application";
        SETTINGS = "&Settings";
        OPTIONS = "&Options…";
        WINDOW = "&Window";
        MINIMIZE = "&Minimize";
        MINIMIZE_KEYS = "Ctrl+M";
        HELP = "&Help";
        COMMAND_LINE = "&Command-line options";
        COMMAND_LINE_TIP = "Show the %1 help message to get a list with possible Bitcoin command-line options";
        ABOUT = "&About %1";
        ABOUT_TIP = "Show information about %1";
        ERROR = "Error";
        ERROR_IS = "Error: %1";
    }
    /// The dialogs of the `&Help` menu, `core:src/qt/utilitydialog.cpp`.
    help, "HelpMessageDialog" => {
        ABOUT = "About %1";
        VERSION = "version";
        COMMAND_LINE = "Command-line options";
    }
    /// What the program says when it is broken, `core:src/qt/bitcoin.cpp`.
    application, "BitcoinApplication" => {
        RUNAWAY = "Runaway exception";
        FATAL = "A fatal error occurred. %1 can no longer continue safely and will quit.";
    }
    /// The buttons of a dialog, Qt's own `src/gui/kernel/qplatformtheme.cpp`.
    button, "QPlatformTheme" => {
        OK = "OK";
        CLOSE = "Close";
    }
    /// The menu of a line to type in, Qt's own `src/widgets/widgets/qlineedit.cpp`.
    line_edit, "QLineEdit" => {
        UNDO = "&Undo";
        REDO = "&Redo";
        CUT = "Cu&t";
        COPY = "&Copy";
        PASTE = "&Paste";
        DELETE = "Delete";
        SELECT_ALL = "Select All";
    }
    /// What Bitcoin-Qt has no text for, because a node of Core's never needs it.
    own, super::OWN => {
        VIRTUAL_SIZE = "Size (virtual bytes)";
        VIRTUAL_SIZE_TIP = "This node reports the transactions' virtual size, not memory.";
        SAME_AS_DATADIR = "same as Datadir";
        NOT_CAUGHT_UP = "Not available until the node has caught up.";
        NO_BAN_LIST = "This node has no ban list.";
        NO_NETWORK_SWITCH = "This node cannot switch network activity off.";
        NO_ANSWER = "The node does not answer: %1";
        NO_CONNECTION = "Could not connect to %1 (%2)";
        NO_COOKIE = "The cookie file %1 cannot be read (%2)";
        A_STRANGER = "The program at %1 belongs to another user (number %2): nothing was sent there";
        WHOSE = "Who listens at %1 cannot be found out (%2)";
        NO_CREDENTIAL = "The node writes no cookie file, and its configuration file has no rpcpassword";
        COOKIE_REFUSED = "The cookie in %1 was refused";
        PASSWORD_REFUSED = "The user name and password were refused";
        NO_REPLY_IN_TIME = "No reply came in time";
        CONNECTION_BROKE = "The connection broke (%1)";
        BAD_REPLY = "The reply cannot be read (%1)";
        NO_JSON_RPC = "The reply is not one of a node";
        SERVER_SAYS = "The server says: %1";
        HTTP_STATUS = "HTTP status %1";
        NOT_HERE = "%1 is not an address of this machine";
        STAGE = "%1: %2%";
        STAGE_LEFT = "%1: %2% (about %3 left)";
        SYNCED_BLOCKS_TIP = "This node reports the peer's best height when the peer is on our chain.";
        THIS_NODE = "This node";
        STATE = "State";
        READY = "Ready";
        STAGE_NOW = "Working on";
        STAGE_BEFORE = "Finished last";
        NODE_MEMORY = "Memory of the node";
        PEERS_BY_NETWORK = "Peers by network";
        LOWEST_FEE = "Lowest fee rate the memory pool takes";
        FEE_RATE = "%1 sat/vB";
        ORPHANS = "Transactions whose parents are missing";
        UNBROADCAST = "Own transactions no peer has asked for";
        ACCEPTED = "Transactions taken since the start";
        REJECTED = "Transactions refused since the start";
        TIP_AGE = "Age of the last block";
        ADDRESS_INDEX_LAG = "Blocks the address index is behind";
        ELECTRUM_REQUESTS = "Electrum requests";
        ESPLORA_REQUESTS = "Esplora requests";
        REQUESTS = "%1 (%2 s)";
        BLOCKS_SERVED = "Blocks given to peers";
        ABOUT_TOOLKIT = "About the &toolkit";
        ABOUT_TOOLKIT_TIP = "Show what the program is made of";
        NOTICE = "This is experimental software. It is not part of Bitcoin Core or rbitcoin, and their developers neither make nor endorse it: do not use it with real funds.";
        LICENCE = "Distributed under the MIT software license or the Apache License 2.0, see the accompanying files LICENSE-MIT and LICENSE-APACHE.";
        NODE_NAME = "The node calls itself %1.";
        NO_WALLETS = "This version has no wallet windows yet.";
        NO_OPTIONS = "This version has no options to change yet.";
        NO_THREAD = "The system gives the program no more threads";
        NO_LOG = "%1 is not a file of this machine";
        NO_OPENER = "xdg-open cannot open it (%1)";
    }
}
