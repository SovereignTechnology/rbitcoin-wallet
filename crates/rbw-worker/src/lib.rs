//! Calls from the edge to a process that answers them (`rbw-util`; each wallet process from M1), over the
//! socket pair the launcher made for the two (`spec/06-security.md` SE-013, SE-023). Built in step S18 of
//! `docs/m0-plan.md`.
//!
//! A [`Call`] is a method, its `params` as the JSON bytes the client sent, and the envelope: which user, from
//! where, for which wallet, and for the three wallet methods that name a path, the number of the file the launcher
//! handed the process for it (`spec/06-security.md` SE-053). The edge reads nothing in `params` but those paths. A [`Reply`] is the JSON text of the result, or
//! an error's code and message.
//!
//! # The frame
//!
//! ```text
//! +----------------------+---------------------------+
//! | length: u32, big end | payload: `length` bytes   |
//! +----------------------+---------------------------+
//! ```
//!
//! | Payload | Fields, in order |
//! |---|---|
//! | call, at most [`MAX_CALL_LEN`] bytes | id: u64, not 0; method: bytes; user: bytes; peer: option; wallet: option; file: `0`, or `1` and a u64; params: the rest |
//! | interruption, from the end that calls | 0: u64, and nothing else |
//! | reply, at most [`MAX_REPLY_LEN`] bytes | id: u64; `0`, then the result: the rest; or `1`, the code: i32, then the message: the rest |
//!
//! Integers are big-endian. `bytes` is a u32 length and that many bytes. `option` is `0`, or `1` and `bytes`.
//! The parameters and the result are not put into JSON again, so that a number keeps its text and 32 MiB of
//! parameters are copied and not parsed on their way.
//!
//! Replies come in any order: the id says which call a reply is for. An id is used once.
//!
//! # The two ends
//!
//! [`Client`] is the edge's: any thread calls, and waits for its own reply. [`serve`] is the process's: a
//! thread reads the calls and a fixed number of threads run them; when all are busy, calls wait in the socket
//! and then in the edge. A handler that panics is answered `Internal error`, and the next call is served.
//!
//! A caller need not wait for ever: [`Client::begin_within`] and [`Client::begin_while`] hand a call over, and [`Pending`] is
//! waited for as long as the caller likes. A call that was given up keeps its id until its reply came, which is then
//! dropped; a process that has 1024 calls to answer gets no more of those that can be given up. When the process has taken only a part of a frame by the end of its caller's time, a thread writes the rest,
//! and the frames of others go behind it.
//!
//! An interruption is Core's `InterruptRPC` for the process: a call that takes long looks whether one came, as Core's
//! calls do at their interruption points (`core:src/rpc/server.cpp:683-686`), and ends. The end of the stream is one.
//!
//! # Untrusted input
//!
//! The edge parses the network, so the process must bear any bytes from it; and the edge serves other users
//! when this process misbehaves. Neither end panics on what the other sends, and neither allocates from a
//! length it was told: memory is taken as bytes arrive, up to the limit. The first malformed frame ends the
//! connection, for nothing says where the next one starts.

/// The methods `rbw-util` answers, in the order of the method table: what the edge sends it, and what it has a
/// handler for.
pub const UTIL_METHODS: &[&str] = &[
    "analyzepsbt",
    "combinepsbt",
    "combinerawtransaction",
    "converttopsbt",
    "createmultisig",
    "createpsbt",
    "createrawtransaction",
    "decodepsbt",
    "deriveaddresses",
    "descriptorprocesspsbt",
    "enumeratesigners",
    "finalizepsbt",
    "getdescriptoractivity",
    "getdescriptorinfo",
    "gettxoutproof",
    "joinpsbts",
    "scanblocks",
    "scantxoutset",
    "signmessagewithprivkey",
    "signrawtransactionwithkey",
    "utxoupdatepsbt",
    "validateaddress",
    "verifymessage",
    "verifytxoutproof",
];

/// The methods the node answers and `rbw-util` prepares: each can carry a descriptor, which is never sent to the node
/// (`spec/01-transport.md` TR-081). The result of a call is the JSON text of an array, the positional parameters to
/// ask the node with, in which the descriptor's script stands in its place.
pub const CONVERTED_METHODS: &[&str] = &["generateblock", "generatetodescriptor"];

/// Core's wallet methods that a wallet process answers, in the order of the method table. The edge answers `listwallets`
/// and `listwalletdir` besides. The process also answers `rbw_rpc_model::own_methods`.
pub const WALLET_METHODS: &[&str] = &[
    "abandontransaction",
    "abortrescan",
    "addhdkey",
    "backupwallet",
    "bumpfee",
    "createwallet",
    "createwalletdescriptor",
    "derivehdkey",
    "encryptwallet",
    "exportwatchonlywallet",
    "fundrawtransaction",
    "getaddressesbylabel",
    "getaddressinfo",
    "getbalance",
    "getbalances",
    "gethdkeys",
    "getnewaddress",
    "getrawchangeaddress",
    "getreceivedbyaddress",
    "getreceivedbylabel",
    "gettransaction",
    "getwalletinfo",
    "importdescriptors",
    "importprunedfunds",
    "keypoolrefill",
    "listaddressgroupings",
    "listdescriptors",
    "listlabels",
    "listlockunspent",
    "listreceivedbyaddress",
    "listreceivedbylabel",
    "listsinceblock",
    "listtransactions",
    "listunspent",
    "loadwallet",
    "lockunspent",
    "psbtbumpfee",
    "removeprunedfunds",
    "rescanblockchain",
    "restorewallet",
    "send",
    "sendall",
    "sendmany",
    "sendtoaddress",
    "setlabel",
    "setwalletflag",
    "signmessage",
    "signrawtransactionwithwallet",
    "simulaterawtransaction",
    "unloadwallet",
    "walletcreatefundedpsbt",
    "walletdisplayaddress",
    "walletlock",
    "walletpassphrase",
    "walletpassphrasechange",
    "walletprocesspsbt",
];

mod client;
mod frame;
mod server;

pub use client::{CallError, Client, Pending};
pub use frame::{Call, FrameError, MAX_CALL_LEN, MAX_REPLY_LEN, Reply};
pub use server::{Handler, ServeError, serve};
