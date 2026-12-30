//! Control frames between the launcher and the processes it starts, over an inherited socket pair. Built in
//! step S8 of `docs/m0-plan.md`.
//!
//! `rbw-launcher` creates one `AF_UNIX` stream socket pair per child before it starts the child, and the
//! child gets one end. Everything the child is told travels over it, secrets included (`-rpcauth`
//! entries, the cookie password): nothing secret is ever on a child's argv or in its environment
//! (`spec/07-launcher.md` LA-027). The child reports back over the same channel.
//!
//! # The frame
//!
//! ```text
//! +----------------------+----------------------------------------+
//! | length: u32, big end | payload: `length` bytes, at most 16 MiB |
//! +----------------------+----------------------------------------+
//! ```
//!
//! The payload is one JSON object, written and read with `rbw-json`, compact, whose first member
//! `type` names the message: `{"type":"listeners_bound","addrs":["127.0.0.1:8332"]}`. One message has
//! exactly one encoding, and reading is strict: an unknown `type`, a missing, extra, repeated or
//! mistyped member, or any byte that differs from what this crate writes for the message is an error
//! ([`DecodeError`]), never a default. The field forms are in the table of this crate's `wire` module:
//! numbers as digits, text as strings, bytes (paths, user names, secrets) as lowercase hex.
//!
//! # The parts
//!
//! * [`Message`] and the types it carries; [`Message::encode`], [`Message::decode`].
//! * [`Decoder`]: bytes in, messages out, no I/O.
//! * [`MessageReader`], [`write_message`] and, for a child, [`write_to_launcher`]: blocking, over
//!   `std::os::unix::net::UnixStream`.
//! * [`LinkReader`], [`write_worker_link`], [`write_file_handle`] and [`write_listener`]: the same for a child that
//!   is handed descriptors (below).
//! * [`child`]: how a child finds its channel and writes its log.
//! * [`gui`]: the channel between the launcher and the graphical interface that started it, with messages of its own.
//! * [`Secret`]: bytes whose `Debug` is a placeholder. Every credential in a message is one, so a
//!   message can be logged with `{:?}`.
//!
//! # Untrusted input
//!
//! The launcher reads what a child sends, and the edge is the process that parses the network. No
//! input makes this crate panic, recurse on its depth or allocate from a number it holds: the decoder
//! buffers only bytes that arrived, checks the length prefix against its limit first
//! ([`MAX_FRAME_LEN`]; [`CHILD_FRAME_LIMIT`] on the launcher's side), and `rbw-json` reads without
//! recursion to a depth of 512.
//!
//! # Descriptors
//!
//! Three messages come with a descriptor: [`Message::WorkerLink`], by which the launcher hands a child its
//! end of a socket pair to another child (`spec/06-security.md` SE-023), [`Message::FileHandle`], by
//! which it hands a wallet process a file it opened for a call that names a path (SE-053), and
//! [`Message::Listener`], by which it hands the edge a socket it bound and listens on for the RPC server
//! (`spec/01-transport.md` TR-001). The descriptor travels as ancillary data of the frame (`SCM_RIGHTS`,
//! through `rustix`, whose calls are safe). It goes one way, from the launcher to a child: the launcher
//! reads with [`MessageReader`], whose plain reads make the kernel close any descriptor a child would
//! attach.
//!
//! The order of descriptors is the order of their messages, and a descriptor is there once the first
//! byte of its frame is: it is attached to the write that begins with that byte, and `unix(7)` ends a
//! read after the bytes it came with. So [`LinkReader`] keeps descriptors in a queue and takes one for
//! each of those three messages. A message without its descriptor, a descriptor without its message and
//! more than one descriptor on a message are errors that end the channel.
//!
//! # What is not here
//!
//! This crate does not turn an inherited descriptor number into a `UnixStream`: the standard library has
//! no safe call for it and this workspace forbids `unsafe`. The callers hand it a stream.

mod channel;
pub mod child;
mod frame;
pub mod gui;
mod link;
mod message;
mod secret;
mod wallet;
mod wire;

pub use channel::{
    MessageReader, RecvError, SendError, write_message, write_message_now, write_to_launcher,
};
pub use frame::{
    CHILD_FRAME_LIMIT, DecodeError, Decoder, EncodeError, HEADER_LEN, MAX_FRAME_LEN, Problem,
};
pub use link::{LinkReader, write_file_handle, write_listener, write_worker_link};
pub use message::{
    AuthEntry, BlockHashText, Chain, ChainConfig, EdgeConfig, Hello, HelloMismatch, Limits,
    LogCategory, LogLevel, Message, NodeLink, PROTOCOL_VERSION, Role, Subnet, TxidText, UtilConfig,
    WhitelistEntry,
};
pub use secret::Secret;
pub use wallet::{
    FileAccess, FileStage, WalletConfig, WalletDirEntry, WalletOption, WalletPlace, WalletPurpose,
    WalletStatus,
};

/// The build identity a binary puts in its `hello` and expects in its peer's
/// (`spec/06-security.md` SE-018; `spec/07-launcher.md` LA-217). It is here, in the one crate every
/// program on a control channel links, so that the launcher and each of its children take it from
/// one place: two binaries carry the same one exactly when they were built together.
///
/// The value is `RBW_BUILD_ID` as the compiler finds it when the workspace is built: the release
/// build passes the commit id of the source tree, which differs between commits, is the same in
/// every binary of one build and leaves the build reproducible. A build that passes nothing gets
/// the workspace's package version, which tells versions apart and not builds. The variable is read
/// by the compiler, never by a running program.
pub const BUILD_IDENTITY: &str = match option_env!("RBW_BUILD_ID") {
    Some(id) => id,
    None => env!("CARGO_PKG_VERSION"),
};
