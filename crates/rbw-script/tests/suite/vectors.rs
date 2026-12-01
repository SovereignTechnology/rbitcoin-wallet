//! The vector files: `tests/data/core-32.1/test-data/` here (its `PROVENANCE.md` has the Core commit they are from) and in
//! `rbw-keys`, and small helpers to read them.

use std::fs;
use std::path::PathBuf;

use rbw_coreutil::{hex_str, try_parse_hex};
use rbw_json::Value;
use rbw_keys::hash::sha256;

/// Every file: whether it is this crate's copy, and its sha256 in Core's v32.1 tree.
const FILES: [(&str, bool, &str); 4] = [
    (
        "bip341_wallet_vectors.json",
        false,
        "403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f",
    ),
    (
        "script_tests.json",
        true,
        "ae33396cb90b14bf7b85b3a4ed7dd3aea2b75cb728c4cab673d26cd2baad603f",
    ),
    (
        "tx_invalid.json",
        false,
        "0c02ce44ff3a880458f9569a25589315a07f924fcaadac828613d4615776ca52",
    ),
    (
        "tx_valid.json",
        false,
        "f8a9e275c581aa24650695bd2b1c718d30f948452934accee83cb32331a9a7a0",
    ),
];

fn directory(own: bool) -> PathBuf {
    let crate_directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let owner = if own {
        crate_directory
    } else {
        crate_directory.join("../rbw-keys")
    };
    owner.join("tests/data/core-32.1/test-data")
}

/// A file's JSON, after its sha256 has been checked.
pub fn load(name: &str) -> Value {
    let (_, own, expected) = FILES
        .iter()
        .find(|(file, _, _)| *file == name)
        .expect("a file of the list");
    let bytes = fs::read(directory(*own).join(name)).expect("a vendored file");
    assert_eq!(hex_str(&sha256(&bytes)), *expected, "{name} is not Core's");
    Value::read(&bytes).expect("JSON")
}

/// The elements of an array.
pub fn elements(value: &Value) -> &[Value] {
    assert!(value.is_array());
    value.values()
}

/// A string member.
pub fn text(value: &Value) -> &str {
    value.get_str().expect("a string")
}

/// Hexadecimal bytes.
pub fn hex(text: &str) -> Vec<u8> {
    try_parse_hex(text).expect("hexadecimal")
}

/// Hexadecimal bytes of a known number.
pub fn array<const N: usize>(text: &str) -> [u8; N] {
    hex(text).try_into().expect("a known length")
}

#[test]
fn the_directory_holds_the_listed_files_and_nothing_else() {
    let mut found: Vec<String> = fs::read_dir(directory(true))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    found.sort();
    let mut expected: Vec<&str> = FILES
        .iter()
        .filter(|(_, own, _)| *own)
        .map(|(name, _, _)| *name)
        .collect();
    expected.push("PROVENANCE.md");
    expected.sort_unstable();
    assert_eq!(found, expected);
    for (name, _, _) in FILES {
        load(name);
    }
}
