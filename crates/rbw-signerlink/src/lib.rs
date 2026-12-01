//! What a wallet process and `rbw-util` ask the launcher's exec broker to have the external signer do (`-signer`;
//! `spec/07-launcher.md` LA-121, LA-125; `spec/06-security.md` SE-011): the requests, the replies, and their bytes on the
//! socket pair the launcher made for the two. The pair exists when `-signer` is set, and for nothing else.
//!
//! A [`Request`] is one of the four calls Core makes of a signer (`core:src/external_signer.cpp:27-127`), with the
//! fingerprint, the descriptor, the account number or the PSBT the call is about. No request has a command, an argument,
//! a program or the name of a chain in it: the launcher has those, and makes the command line. A [`Reply`] is the first line of
//! what the program wrote, or the text of Core's exception (`core:src/common/run_command.cpp:16-44`), which names the command
//! as Core's does. Nobody reads the line before it is with the asker: the launcher parses nothing the signer wrote.
//!
//! # The frame
//!
//! A frame is the length of its payload, `u32`, and the payload. Integers are big-endian, the fingerprint is its eight
//! characters.
//!
//! | Request, at most [`MAX_REQUEST_LEN`] bytes | Fields, in order |
//! |---|---|
//! | 1, enumerate | |
//! | 2, display an address | fingerprint, descriptor: the rest |
//! | 3, the descriptors of an account | fingerprint, account: u32 |
//! | 4, sign a transaction | fingerprint, PSBT: the rest |
//!
//! | Reply, at most [`MAX_REPLY_LEN`] bytes | Fields, in order |
//! |---|---|
//! | 1, the line | line: the rest |
//! | 2, the line of enumerate | length of the command: u32, command, line: the rest |
//! | 3, no line | text: the rest |
//!
//! There is one call at a time on a link: the reply to a request comes before the next request is read.
//!
//! # Untrusted input
//!
//! The launcher must bear any bytes from an asker, and an asker any line. Neither end panics on what the other sends, and
//! neither allocates from a length it was told: memory is taken as bytes arrive. The first malformed frame ends the link.
//!
//! # What is never shown
//!
//! No `Debug` and no `Display` here shows a fingerprint, a descriptor, a PSBT, a command or a line (`spec/06` SE-001).

mod client;
mod frame;
mod request;

pub use client::{AskError, Signer, SignerClient};
pub use frame::{
    LinkError, MAX_REPLY_LEN, MAX_REQUEST_LEN, Received, RequestReader, reply_frame, request_frame,
};
pub use request::{DESCRIPTOR_MAX, Fingerprint, Reply, Request};
