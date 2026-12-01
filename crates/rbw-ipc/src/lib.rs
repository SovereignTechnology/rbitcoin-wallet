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
//! * [`Decoder`]: bytes in, messages out, no I/O. `rbw-edge` drives it from its event loop.
//! * [`MessageReader`] and [`write_message`]: blocking, over `std::os::unix::net::UnixStream`, for the
//!   launcher's threads.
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
//! # What is not here
//!
//! Descriptors are not passed over the channel (`SCM_RIGHTS`): the standard library has no stable
//! call for it and this workspace forbids `unsafe`. Nor does this crate turn an inherited descriptor
//! number into a `UnixStream`, for the same reason: the callers hand it a stream.

mod channel;
mod frame;
mod message;
mod secret;
mod wire;

pub use channel::{MessageReader, RecvError, SendError, write_message};
pub use frame::{
    CHILD_FRAME_LIMIT, DecodeError, Decoder, EncodeError, HEADER_LEN, MAX_FRAME_LEN, Problem,
};
pub use message::{
    AuthEntry, Chain, EdgeConfig, Hello, HelloMismatch, Limits, LogCategory, LogLevel, Message,
    NodeLink, PROTOCOL_VERSION, Role, Subnet, WhitelistEntry,
};
pub use secret::Secret;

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
