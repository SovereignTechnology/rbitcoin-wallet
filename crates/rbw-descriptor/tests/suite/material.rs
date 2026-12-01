//! Keys for the tests, made from a fixed pattern at run time, and their texts.

use rbw_coreutil::hex_str;
use rbw_descriptor::{Descriptor, FlatSigningProvider, ParseError, parse};
use rbw_keys::hash::sha256;
use rbw_keys::key_io::{encode_ext_key, encode_ext_pub_key, encode_secret};
use rbw_keys::params::MAIN;
use rbw_keys::{ExtKey, Key, PubKey, XOnlyPubKey};

/// Key number `n`.
pub fn key(n: u8) -> Key {
    Key::from_slice(&sha256(&[n, 0x5a, n]), true).unwrap()
}

/// Key number `n` with an uncompressed public key.
pub fn uncompressed(n: u8) -> Key {
    Key::from_slice(&sha256(&[n, 0x5a, n]), false).unwrap()
}

/// Extended key number `n`.
pub fn ext_key(n: u8) -> ExtKey {
    ExtKey::from_seed(&sha256(&[n, 0xa5, n])).unwrap()
}

pub fn wif(n: u8) -> String {
    encode_secret(&key(n), &MAIN).expose().to_owned()
}

pub fn pub_key(n: u8) -> PubKey {
    key(n).pub_key()
}

pub fn pub_hex(n: u8) -> String {
    hex_str(pub_key(n).as_bytes())
}

pub fn x_only(n: u8) -> XOnlyPubKey {
    XOnlyPubKey::from_pub_key(&pub_key(n)).unwrap()
}

pub fn x_only_hex(n: u8) -> String {
    hex_str(&x_only(n).0)
}

pub fn xprv(n: u8) -> String {
    encode_ext_key(&ext_key(n), &MAIN).expose().to_owned()
}

pub fn xpub(n: u8) -> String {
    encode_ext_pub_key(&ext_key(n).neuter(), &MAIN)
        .unwrap()
        .expose()
        .to_owned()
}

/// The descriptors of a text, and the private keys in it.
pub fn parse_all(text: &str) -> (Result<Vec<Descriptor>, ParseError>, FlatSigningProvider) {
    let mut keys = FlatSigningProvider::new();
    let parsed = parse(text, &MAIN, &mut keys, /* require_checksum */ false);
    (parsed, keys)
}

/// The only descriptor of a text, and the private keys in it.
pub fn parse_one(text: &str) -> (Descriptor, FlatSigningProvider) {
    let (parsed, keys) = parse_all(text);
    match parsed {
        Ok(mut list) => {
            assert_eq!(list.len(), 1, "{text}");
            (list.remove(0), keys)
        }
        Err(error) => panic!("{text}: {}", error.message()),
    }
}

/// The text of a descriptor without its checksum.
pub fn body(text: &str) -> &str {
    text.split_once('#').unwrap().0
}
