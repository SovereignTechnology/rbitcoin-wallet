//! The generated method table against the recordings of the Bitcoin Core 32.1 release binary.
//!
//! Test data, none of it copied into this crate except the two small generated files:
//!
//! * `conformance/probes/core-32.1/results/help.json`: `help` and `help <method>` of every method, as
//!   `conformance/probes/core-32.1/probe.py` recorded them from the release binary. The probe masked
//!   key-shaped runs of the texts (`<KEY>`, `<addr>`, `[<fpr>`, `#<chk>`).
//! * `tests/data/core-32.1-help-restored.tsv`: written by `conformance/tools/gen_rpc_model.py`; one row
//!   per masked run with the text put back and the line of Core's source it was taken from.
//! * `spec/02-rpc-overlay.toml` and `openrpc.json`, by hash only.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};

use rbw_json::Value;
use rbw_rpc_model::{
    Arg, ArgKind, Method, Milestone, Owner, PROVENANCE, help, method, methods,
    methods_in_help_order,
};

const HELP_JSON: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../conformance/probes/core-32.1/results/help.json"
));
const OPENRPC_JSON: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../conformance/probes/core-32.1/results/openrpc.json"
));
const OVERLAY_TOML: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../spec/02-rpc-overlay.toml"
));
const RESTORED_TSV: &str = include_str!("data/core-32.1-help-restored.tsv");

/// The name `core-32.1-help-restored.tsv` gives the answer of `help` without an argument.
const LISTING: &str = ":listing";

/// One masked run of a recorded text and what the generator put back.
struct Restored {
    offset: usize,
    token: &'static str,
    original: &'static str,
    source: &'static str,
}

/// The rows of `core-32.1-help-restored.tsv`, by recorded text.
fn restored_runs() -> BTreeMap<&'static str, Vec<Restored>> {
    let mut by_text: BTreeMap<&str, Vec<Restored>> = BTreeMap::new();
    for line in RESTORED_TSV.lines().filter(|l| !l.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [text, offset, token, original, source] = fields[..] else {
            panic!("row with {} fields: {line}", fields.len());
        };
        by_text.entry(text).or_default().push(Restored {
            offset: offset.parse().unwrap(),
            token,
            original,
            source,
        });
    }
    by_text
}

/// `recorded` with each masked run replaced by its restored text. Fails if a row does not sit on its
/// token, or if a masked run of `recorded` has no row.
fn restore(name: &str, recorded: &str, rows: &[Restored]) -> String {
    let mut out = String::new();
    let mut cursor = 0;
    for row in rows {
        assert!(row.offset >= cursor, "{name}: rows out of order");
        out.push_str(&recorded[cursor..row.offset]);
        assert!(
            recorded[row.offset..].starts_with(row.token),
            "{name}: no {} at byte {}",
            row.token,
            row.offset
        );
        out.push_str(row.original);
        cursor = row.offset + row.token.len();
    }
    out.push_str(&recorded[cursor..]);
    let masked: usize = ["<KEY>", "<addr>", "<fpr>", "<chk>", "<HEX>"]
        .iter()
        .map(|token| recorded.matches(token).count())
        .sum();
    assert_eq!(masked, rows.len(), "{name}: masked runs without a row");
    out
}

/// What each rule of the probe's `mask` (`conformance/probes/core-32.1/probe.py`) requires of the run it
/// replaced. A restored text that fails this could not have been masked to its token.
fn fits_token(token: &str, original: &str) -> bool {
    let base58 = |c: char| c.is_ascii_alphanumeric() && !"0OIl".contains(c);
    let lower = |c: char| c.is_ascii_digit() || c.is_ascii_lowercase();
    let hex = |c: char| c.is_ascii_digit() || ('a'..='f').contains(&c);
    match token {
        "<KEY>" => original.len() >= 24 && original.chars().all(base58),
        "<addr>" => ["bcrt1", "tb1", "bc1"].iter().any(|hrp| {
            original
                .strip_prefix(hrp)
                .is_some_and(|rest| rest.len() >= 20 && rest.chars().all(lower))
        }),
        "[<fpr>" => original
            .strip_prefix('[')
            .is_some_and(|rest| rest.len() == 8 && rest.chars().all(hex)),
        "#<chk>" => original
            .strip_prefix('#')
            .is_some_and(|rest| rest.len() == 8 && rest.chars().all(lower)),
        _ => false,
    }
}

fn recording() -> Value {
    Value::read(HELP_JSON).unwrap()
}

#[test]
fn the_table_has_core_32_1s_176_methods_sorted_by_name() {
    assert_eq!(methods().len(), 176);
    for pair in methods().windows(2) {
        assert!(
            pair[0].name.as_bytes() < pair[1].name.as_bytes(),
            "{} then {}",
            pair[0].name,
            pair[1].name
        );
    }
    for m in methods() {
        assert!(std::ptr::eq(method(m.name).unwrap(), m), "{}", m.name);
        assert!(std::ptr::eq(method(m.name.as_bytes()).unwrap(), m));
    }
    // `mapCommands.find` is an exact match on bytes (core:src/rpc/server.cpp:869).
    for unknown in [
        "",
        "getinfo",
        "GetBlock",
        "getblock ",
        " getblock",
        "getblock\0",
        "rpc_discover",
    ] {
        assert!(method(unknown).is_none(), "{unknown:?}");
    }
    assert!(method(b"\xff".as_slice()).is_none());
    assert_eq!(method("rpc.discover").unwrap().category, "control");
}

#[test]
fn every_recorded_method_is_present_in_its_category() {
    let recording = recording();
    let recorded: BTreeSet<&str> = recording
        .find_value("help")
        .keys()
        .iter()
        .map(|k| std::str::from_utf8(k).unwrap())
        .collect();
    let table: BTreeSet<&str> = methods().iter().map(|m| m.name).collect();
    assert_eq!(recorded.len(), 176);
    assert_eq!(recorded, table);

    // `categories` is the probe's reading of `help` (public methods) plus its list of hidden ones.
    let categories = recording.find_value("categories");
    let mut seen = 0;
    for (category, names) in categories.keys().iter().zip(categories.values()) {
        let category = std::str::from_utf8(category).unwrap().to_ascii_lowercase();
        for name in names.values() {
            let m = method(name.get_str().unwrap()).unwrap();
            assert_eq!(m.category, category, "{}", m.name);
            assert_eq!(m.is_hidden(), category == "hidden");
            seen += 1;
        }
    }
    assert_eq!(seen, 176);
    // `help_counts` of conformance/probes/core-32.1/results/results.json
    let count = |category: &str| methods().iter().filter(|m| m.category == category).count();
    let expected = [
        ("blockchain", 38),
        ("control", 8),
        ("mining", 7),
        ("network", 15),
        ("rawtransactions", 21),
        ("signer", 1),
        ("util", 8),
        ("wallet", 58),
        ("zmq", 1),
        ("hidden", 19),
    ];
    for (category, n) in expected {
        assert_eq!(count(category), n, "{category}");
    }
}

#[test]
fn help_texts_equal_the_recording_with_the_masked_runs_restored() {
    let recording = recording();
    let recorded = recording.find_value("help");
    let runs = restored_runs();
    let mut total = 0;
    for m in methods() {
        let text = recorded.find_value(m.name).get_str().unwrap();
        let rows = runs.get(m.name).map_or(&[][..], Vec::as_slice);
        assert_eq!(restore(m.name, text, rows), m.help, "{}", m.name);
        // RPCMethod::ToString starts with the name (core:src/rpc/util.cpp:784).
        assert!(m.usage() == m.name || m.usage().starts_with(&format!("{} ", m.name)));
        total += rows.len();
    }
    let listing = runs.get(LISTING).map_or(&[][..], Vec::as_slice);
    total += listing.len();
    assert_eq!(total, PROVENANCE.restored_runs);
    assert_eq!(total, runs.values().map(Vec::len).sum::<usize>());
    for (text, rows) in &runs {
        assert!(*text == LISTING || method(text).is_some(), "{text}");
        for row in rows {
            assert!(
                fits_token(row.token, row.original),
                "{text}: {} {}",
                row.token,
                row.original
            );
            assert!(
                *text == LISTING || row.source.starts_with("core:src/"),
                "{}",
                row.source
            );
        }
    }
}

#[test]
fn help_without_an_argument_equals_the_recording() {
    let recording = recording();
    let recorded = recording.find_value("listing").get_str().unwrap();
    let runs = restored_runs();
    let rows = runs.get(LISTING).map_or(&[][..], Vec::as_slice);
    // The masked runs of the listing are method names; the names come from the table.
    for row in rows {
        assert!(
            methods().iter().any(|m| m.name.starts_with(row.original)),
            "{}",
            row.original
        );
    }
    let expected = restore(LISTING, recorded, rows);
    assert_eq!(String::from_utf8(help(b"", |_| true)).unwrap(), expected);
    // Today the recording differs from the answer in three method names, and in nothing else.
    assert_eq!(recorded.matches("<KEY>").count(), rows.len());
    assert!(rows.len() <= 3);
}

#[test]
fn help_order_is_category_then_name() {
    let order: Vec<&Method> = methods_in_help_order().collect();
    assert_eq!(order.len(), 176);
    let names: BTreeSet<&str> = order.iter().map(|m| m.name).collect();
    assert_eq!(names.len(), 176);
    // core:src/rpc/server.cpp:85-87 sorts the string `category + name`.
    let key = |m: &Method| format!("{}{}", m.category, m.name).into_bytes();
    for pair in order.windows(2) {
        assert!(
            key(pair[0]) < key(pair[1]),
            "{} then {}",
            pair[0].name,
            pair[1].name
        );
    }
    assert_eq!(order[0].name, "dumptxoutset");
    assert_eq!(order[175].name, "getzmqnotifications");
}

#[test]
fn owners_and_milestones_follow_the_overlay() {
    for m in methods() {
        assert_eq!(
            m.milestone.is_none(),
            m.owner == Owner::NodeAbsent,
            "{}",
            m.name
        );
    }
    // The rewrite list of spec/01-transport.md TR-086: answered locally, never forwarded.
    for name in ["help", "getrpcinfo", "stop", "validateaddress"] {
        let m = method(name).unwrap();
        assert_eq!(
            (m.owner, m.milestone),
            (Owner::Local, Some(Milestone::M0)),
            "{name}"
        );
    }
    assert_eq!(method("getbalance").unwrap().owner, Owner::Wallet);
    assert_eq!(method("getblockhash").unwrap().owner, Owner::Proxy);
    assert_eq!(
        method("sendrawtransaction").unwrap().owner,
        Owner::ProxyObserved
    );
    assert_eq!(
        method("createrawtransaction").unwrap().owner,
        Owner::Gapfill
    );
    assert_eq!(method("echoipc").unwrap().owner, Owner::NodeAbsent);
    assert!(methods().iter().all(|m| m.owner != Owner::Rewrite));
    for owner in [
        Owner::Wallet,
        Owner::Gapfill,
        Owner::Local,
        Owner::Rewrite,
        Owner::Proxy,
        Owner::ProxyObserved,
        Owner::NodeAbsent,
    ] {
        assert!(
            OVERLAY_TOML
                .windows(owner.as_str().len())
                .any(|w| w == owner.as_str().as_bytes())
        );
    }
}

fn arg<'a>(m: &'a Method, names: &str) -> &'a Arg {
    m.args
        .iter()
        .find(|a| a.names == names)
        .unwrap_or_else(|| panic!("{}: no {names}", m.name))
}

fn member<'a>(a: &'a Arg, names: &str) -> &'a Arg {
    a.members
        .iter()
        .find(|m| m.names == names)
        .unwrap_or_else(|| panic!("no member {names}"))
}

/// Facts read directly in Core's source, at the cited lines, that no recording carries.
#[test]
fn arguments_match_cores_source_where_no_recording_does() {
    // core:src/rpc/server.cpp:166: `{"wait", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, ..., {.hidden=true}}`
    let stop = method("stop").unwrap();
    assert_eq!(stop.args.len(), 1);
    let wait = arg(stop, "wait");
    assert_eq!(
        (wait.kind, wait.optional, wait.hidden),
        (ArgKind::Num, true, true)
    );
    assert!(!stop.help.contains("wait"));

    // core:src/rpc/server.cpp:133 and :577
    let command = arg(method("help").unwrap(), "command");
    assert_eq!(
        (command.kind, command.optional, command.hidden),
        (ArgKind::Str, true, false)
    );
    let show_hidden = arg(method("getopenrpcinfo").unwrap(), "show_hidden");
    assert_eq!(
        (show_hidden.kind, show_hidden.optional),
        (ArgKind::Bool, true)
    );

    // core:src/rpc/node.cpp:285-304, :319-320: `echo` and `echojson` are one definition
    for name in ["echo", "echojson"] {
        let m = method(name).unwrap();
        assert!(m.is_hidden());
        let names: Vec<&str> = m.args.iter().map(|a| a.names).collect();
        assert_eq!(
            names,
            [
                "arg0", "arg1", "arg2", "arg3", "arg4", "arg5", "arg6", "arg7", "arg8", "arg9"
            ]
        );
        assert!(
            m.args
                .iter()
                .all(|a| a.kind == ArgKind::Str && a.optional && a.skip_type_check)
        );
    }

    // core:src/rpc/blockchain.cpp:845 and core:src/rpc/rawtransaction.cpp:274: the only aliases
    for name in ["getblock", "getrawtransaction"] {
        let verbosity = arg(method(name).unwrap(), "verbosity|verbose");
        assert_eq!(verbosity.first_name(), "verbosity");
        assert_eq!(
            verbosity.all_names().collect::<Vec<_>>(),
            ["verbosity", "verbose"]
        );
        assert_eq!(
            (verbosity.kind, verbosity.skip_type_check),
            (ArgKind::Num, true)
        );
    }
    let aliased = methods()
        .iter()
        .flat_map(|m| m.args)
        .filter(|a| a.names.contains('|'))
        .count();
    assert_eq!(aliased, 2);

    // core:src/rpc/blockchain.cpp:1997-2003: NUM in the source, "string or numeric" in the help
    let hash_or_height = arg(method("getblockstats").unwrap(), "hash_or_height");
    assert_eq!(
        (hash_or_height.kind, hash_or_height.skip_type_check),
        (ArgKind::Num, true)
    );

    // core:src/wallet/rpc/spend.cpp:1185-1241: `send`
    let send = method("send").unwrap();
    let names: Vec<&str> = send.args.iter().map(|a| a.names).collect();
    assert_eq!(
        names,
        [
            "outputs",
            "conf_target",
            "estimate_mode",
            "fee_rate",
            "options",
            "version"
        ]
    );
    assert!(arg(send, "outputs").skip_type_check);
    assert_eq!(arg(send, "fee_rate").kind, ArgKind::Amount);
    let options = arg(send, "options");
    assert_eq!(
        (options.kind, options.optional),
        (ArgKind::ObjNamedParams, true)
    );
    // :1209, and FundTxDoc at :441-443: the members that share a name with a positional argument
    for shared in ["fee_rate", "conf_target", "estimate_mode"] {
        assert!(member(options, shared).also_positional, "{shared}");
    }
    assert!(!member(options, "add_inputs").also_positional);
    assert_eq!(member(options, "solving_data").kind, ArgKind::Obj);
    assert_eq!(options.members.len(), 20);

    // core:src/wallet/rpc/spend.cpp:1013: `psbt_version` only when the method is `psbtbumpfee`
    let bump = arg(method("bumpfee").unwrap(), "options");
    let psbt_bump = arg(method("psbtbumpfee").unwrap(), "options");
    assert!(bump.members.iter().all(|m| m.names != "psbt_version"));
    assert_eq!(member(psbt_bump, "psbt_version").kind, ArgKind::Num);
    assert_eq!(psbt_bump.members.len(), bump.members.len() + 1);
}

#[test]
fn every_kind_occurs_and_members_belong_to_options_objects_only() {
    let mut census: BTreeMap<String, usize> = BTreeMap::new();
    for a in methods().iter().flat_map(|m| m.args) {
        *census.entry(format!("{:?}", a.kind)).or_default() += 1;
        assert_eq!(
            a.members.is_empty(),
            a.kind != ArgKind::ObjNamedParams,
            "{}",
            a.names
        );
        assert!(!a.names.is_empty() && !a.also_positional, "{}", a.names);
        for m in a.members {
            assert!(
                m.members.is_empty() && !m.hidden && !m.names.is_empty(),
                "{}",
                m.names
            );
            assert!(m.optional, "{}: a required named-only parameter", m.names);
        }
    }
    assert_eq!(census.len(), ArgKind::ALL.len());
    assert_eq!(census.values().sum::<usize>(), 348);
    assert_eq!(census["ObjNamedParams"], 15);
    assert_eq!(census["Range"], 1);
    let hidden: Vec<&str> = methods()
        .iter()
        .flat_map(|m| {
            m.args
                .iter()
                .filter(|a| a.hidden)
                .map(|a| (m.name, a.names))
        })
        .map(|(m, _)| m)
        .collect();
    assert_eq!(hidden, ["stop"]);
}

// ---------------------------------------------------------------------------------------------------------
// The generated file is not stale
// ---------------------------------------------------------------------------------------------------------

#[rustfmt::skip]
const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// SHA-256 (FIPS 180-4), as lowercase hex. Here so that the staleness test needs neither Python nor a
/// dependency.
fn sha256_hex(data: &[u8]) -> String {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&(data.len() as u64 * 8).to_be_bytes());
    let (blocks, rest) = message.as_chunks::<64>();
    assert!(rest.is_empty());
    for block in blocks {
        let mut w = [0u32; 64];
        for (slot, word) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for (k, w) in SHA256_K.iter().zip(w) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(*k)
                .wrapping_add(w);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            (h, g, f, e, d, c, b, a) = (g, f, e, d.wrapping_add(t1), c, b, a, t1.wrapping_add(t2));
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }
    state.iter().map(|word| format!("{word:08x}")).collect()
}

#[test]
fn sha256_known_answers() {
    // FIPS 180-4 examples
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

/// `table_gen.rs` records the sha256 of each input it was generated from. If an input inside this
/// repository has changed since, the table is stale: run `conformance/tools/gen_rpc_model.py`.
#[test]
fn the_generated_table_is_not_stale() {
    let inputs: [(&str, &[u8]); 3] = [
        ("conformance/probes/core-32.1/results/help.json", HELP_JSON),
        (
            "conformance/probes/core-32.1/results/openrpc.json",
            OPENRPC_JSON,
        ),
        ("spec/02-rpc-overlay.toml", OVERLAY_TOML),
    ];
    assert_eq!(PROVENANCE.repo_inputs.len(), inputs.len());
    for ((path, recorded), (expected_path, bytes)) in PROVENANCE.repo_inputs.iter().zip(inputs) {
        assert_eq!(*path, expected_path);
        assert_eq!(
            *recorded,
            sha256_hex(bytes),
            "{path} changed: regenerate table_gen.rs"
        );
    }
    // Core's own files are not in this repository; the generator's `--check` covers them.
    assert!(
        PROVENANCE
            .core_inputs
            .iter()
            .any(|(path, _)| *path == "src/rpc/server.cpp")
    );
    assert!(
        PROVENANCE
            .core_inputs
            .iter()
            .all(|(_, hash)| hash.len() == 64)
    );
}
