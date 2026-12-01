//! The vector file in `tests/data/core-32.1/functional-data/` (its `PROVENANCE.md` has the Core commit it is from), and
//! small helpers to read it.

use std::fs;
use std::path::PathBuf;

use rbw_coreutil::hex_str;
use rbw_json::Value;
use rbw_keys::hash::sha256;

/// The file and its sha256 in Core's v32.1 tree.
const FILE: (&str, &str) = (
    "rpc_psbt.json",
    "ec2ad6233093ac84389af075157a60c6f341f9a760f3f8a63039034a19937075",
);

fn directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/core-32.1/functional-data")
}

/// The file's JSON, after its sha256 has been checked.
pub fn load() -> Value {
    let (name, expected) = FILE;
    let bytes = fs::read(directory().join(name)).expect("a vendored file");
    assert_eq!(hex_str(&sha256(&bytes)), expected, "{name} is not Core's");
    Value::read(&bytes).expect("JSON")
}

/// A member that is a list of texts.
pub fn texts(value: &Value) -> Vec<&str> {
    assert!(value.is_array() && !value.values().is_empty());
    value.values().iter().map(text).collect()
}

/// A text.
pub fn text(value: &Value) -> &str {
    value.get_str().expect("a string")
}

/// Every PSBT of the file that is valid, the results of the roles among them.
pub fn valid() -> Vec<String> {
    let vectors = load();
    let mut all: Vec<String> = texts(vectors.find_value("valid"))
        .into_iter()
        .map(str::to_owned)
        .collect();
    for (list, members) in [
        ("creator", &["result"][..]),
        ("signer", &["psbt", "result"]),
        ("combiner", &["result"]),
        ("finalizer", &["finalize", "result"]),
        ("extractor", &["extract"]),
    ] {
        for case in vectors.find_value(list).values() {
            for member in members {
                all.push(text(case.find_value(member)).to_owned());
            }
            if list == "combiner" {
                let parts = texts(case.find_value("combine"));
                all.extend(parts.into_iter().map(str::to_owned));
            }
        }
    }
    all
}

#[test]
fn the_directory_holds_the_file_and_nothing_else() {
    let mut found: Vec<String> = fs::read_dir(directory())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    found.sort();
    assert_eq!(found, ["PROVENANCE.md", FILE.0]);
    load();
}
