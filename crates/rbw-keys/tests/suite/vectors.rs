//! The vector files in `tests/data/core-32.1/test-data/` (its `PROVENANCE.md` has the Core commit they are from), and
//! small helpers to read them.

use std::fs;
use std::path::PathBuf;

use rbw_coreutil::{hex_str, try_parse_hex};
use rbw_json::Value;
use rbw_keys::hash::sha256;

/// Every file and its sha256 in Core's v32.1 tree.
const FILES: [(&str, &str); 7] = [
    (
        "base58_encode_decode.json",
        "20d51011f49339714c28b9244cc5238f4c78bb9206dc8fc61500aed6fc2682ca",
    ),
    (
        "bip341_wallet_vectors.json",
        "403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f",
    ),
    (
        "key_io_invalid.json",
        "c3ca74ddad7c01faaca7c26063537feb73ff2be03eb7fc83a42a655d2979261d",
    ),
    (
        "key_io_valid.json",
        "90bd1d35d12763e0d00c5400b2c9fe551e532a821e1e466c20cad3aced70a7fe",
    ),
    (
        "sighash.json",
        "52cf23c2076e7f129c71d5508631d3e5ae3be1b1cb0585c0e23bbb4bb373e924",
    ),
    (
        "tx_invalid.json",
        "0c02ce44ff3a880458f9569a25589315a07f924fcaadac828613d4615776ca52",
    ),
    (
        "tx_valid.json",
        "f8a9e275c581aa24650695bd2b1c718d30f948452934accee83cb32331a9a7a0",
    ),
];

fn directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/core-32.1/test-data")
}

/// A file's JSON, after its sha256 has been checked.
pub fn load(name: &str) -> Value {
    let expected = FILES
        .iter()
        .find(|(file, _)| *file == name)
        .map(|(_, sum)| *sum)
        .expect("a file of the list");
    let bytes = fs::read(directory().join(name)).expect("a vendored file");
    assert_eq!(hex_str(&sha256(&bytes)), expected, "{name} is not Core's");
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
    let mut found: Vec<String> = fs::read_dir(directory())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    found.sort();
    let mut expected: Vec<&str> = FILES.iter().map(|(name, _)| *name).collect();
    expected.push("PROVENANCE.md");
    expected.sort_unstable();
    assert_eq!(found, expected);
    for (name, _) in FILES {
        load(name);
    }
}
