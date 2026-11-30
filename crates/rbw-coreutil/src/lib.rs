//! Bitcoin Core's string, number and encoding helpers, ported byte for byte.
//!
//! Every public function here is a port of one function of Bitcoin Core v32.1 and names it. The point is not
//! convenience: the wallet front has to accept and reject exactly what Core accepts and rejects, down to which
//! whitespace is trimmed and which integer strings parse.
//!
//! Source locations are written `core:src/util/strencodings.cpp:40`: a path and line in the v32.1 tree.
//!
//! # Bytes and `&str`
//!
//! Core's `std::string` is a byte string with no encoding. Where a function here takes `&str`, Core's result
//! for input that is not UTF-8 is either a plain failure (no hex, base64 or integer string holds a byte above
//! `0x7f`), so `std::str::from_utf8(bytes).ok().and_then(f)` gives Core's answer, or the function has a
//! `_bytes` twin ([`trim_bytes`], [`trim_bytes_with`], [`sanitize_bytes`]). For the rest the standard library
//! already is the port: `<[u8]>::to_ascii_lowercase` is [`to_lower`] and `<[u8]>::split` is [`split`].
//!
//! # Panics
//!
//! No function in this crate panics, whatever its input.

mod ascii;
mod base64;
mod hex;
mod hostport;
mod int;
mod line;
mod time;
mod timing;
mod url;

pub use ascii::{
    SafeChars, capitalize, format_paragraph, replace_all, sanitize_bytes, sanitize_string, split,
    split_any, to_lower, to_upper, trim_bytes, trim_bytes_with, trim_string, trim_string_with,
};
pub use base64::{decode_base64, encode_base64};
pub use hex::{hex_str, is_hex, try_parse_hex};
pub use hostport::{HostPortParts, split_host_port, split_host_port_parts};
pub use int::{CoreInt, locale_independent_atoi, parse_fixed_point, to_integral, to_integral_hex};
pub use line::{LineReader, LineTooLong, NotEnoughData};
pub use time::{format_iso8601_date_time, format_rfc1123_date_time};
pub use timing::timing_resistant_equal;
pub use url::url_decode;
