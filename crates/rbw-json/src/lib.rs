//! Bitcoin Core's UniValue JSON reader and writer, ported byte for byte, with a span scanner.
//!
//! "Valid JSON" on a Core RPC endpoint means "what `UniValue::read` accepts", and a number keeps the text it
//! arrived with. This crate is that definition; nothing else in the workspace parses JSON.
//!
//! * [`Value`] is `class UniValue`: [`Value::read`], [`Value::write`], the typed getters with Core's error
//!   texts, and the builders. Strings and keys are bytes, as they are in Core.
//! * [`scan_top`] and [`scan_members`] run the same grammar and return byte spans instead of a tree, for
//!   code that passes parts of a document on untouched.
//!
//! The source is Bitcoin Core v32.1, `src/univalue/`; doc comments cite it as `core:<path>:<line>`. The
//! port keeps what Core does where that is not what a JSON library would do. The ones a caller can meet:
//!
//! * a lone `-` is a number when it is the last byte of the input (`core:src/univalue/lib/univalue_read.cpp:141`);
//! * strings are not checked to be UTF-8 so much as filtered: overlong forms are re-encoded, code points up
//!   to 0x1FFFFF pass, and half of all surrogate pairs combine to the wrong character
//!   (`core:src/univalue/include/univalue_utffilter.h:13`, and this crate's `utf8` module);
//! * [`Value::num_str`] checks only that its argument STARTS with a number
//!   (`core:src/univalue/lib/univalue.cpp:38`);
//! * the pretty printer puts a newline inside empty arrays and objects
//!   (`core:src/univalue/lib/univalue_write.cpp:70`).
//!
//! No input makes this crate panic or recurse without bound: the reader and the writer keep their own
//! stacks on the heap, and the reader's is capped at [`MAX_JSON_DEPTH`].

mod num;
mod read;
mod scan;
mod token;
mod utf8;
mod value;
mod write;

pub use num::JsonInt;
pub use read::{MAX_JSON_DEPTH, ReadError};
pub use scan::{Member, Span, Top, scan_members, scan_top};
pub use value::{GetError, TypeError, VType, Value};
