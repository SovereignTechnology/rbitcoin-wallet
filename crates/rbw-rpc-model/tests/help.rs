//! The `help` method: `CRPCTable::help`, the `served` filter, and `help dump_all_command_conversions`.
//!
//! That `help` without an argument and `help <method>` equal the recording of the release binary is in
//! `tests/table.rs`. Here: the rules of `core:src/rpc/server.cpp:77-125` one by one, and Core's own
//! `core:test/functional/rpc_help.py` for the argument map, with `vRPCConvertParams` of
//! `core:src/rpc/client.cpp` vendored as `tests/data/core-32.1-convert-params.tsv` by
//! `conformance/tools/gen_rpc_model.py` (the file's header has the hash of its source).
//!
//! The argument map itself was not recorded from the binary. It is built from the table, whose argument
//! kinds come from Core's source; what ties it to the binary is that Core's test asserts the same
//! equality against a running node.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};

use rbw_json::Value;
use rbw_rpc_model::{
    ArgMapEntry, DUMP_ALL_COMMAND_CONVERSIONS, Method, Owner, RpcErrorCode, arg_map, dump_arg_map,
    help, help_result, method, methods, own_methods,
};

const CONVERT_TSV: &str = include_str!("data/core-32.1-convert-params.tsv");

fn all(_: &Method) -> bool {
    true
}

/// What the edge serves before M1 (`docs/m0-plan.md`, design note 3.3): everything but the wallet's
/// methods, the external signer's and the ones neither the node nor the front has.
fn before_m1(m: &Method) -> bool {
    !matches!(m.owner, Owner::Wallet | Owner::NodeAbsent) && m.category != "signer"
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap()
}

/// `titles` of `core:test/functional/rpc_help.py:136`.
fn titles(listing: &str) -> Vec<&str> {
    listing
        .lines()
        .filter(|line| line.starts_with("=="))
        .map(|line| &line[3..line.len() - 3])
        .collect()
}

/// `core:src/rpc/server.cpp:93-119` with a command: the whole help text, hidden methods included.
#[test]
fn help_for_a_method_is_its_help_text() {
    for m in methods() {
        assert_eq!(
            help(m.name.as_bytes(), all),
            m.help.as_bytes(),
            "{}",
            m.name
        );
    }
    // Core adds a newline and removes the last character (`:118`, `:123`), so the text is returned
    // whole, with the newline its last section ends in.
    let help_of_help = text(help(b"help", all));
    assert_eq!(
        help_of_help,
        "help ( \"command\" )\n\nList all commands, or get help for a specified command.\n\nArguments:\n1. command    (string, optional, default=all commands) The command to get help on\n\nResult:\n\"str\"    (string) The help text\n"
    );
    assert!(method("echoipc").unwrap().is_hidden());
    assert!(
        text(help(b"echoipc", all)).starts_with("echoipc \"arg\"\n\nEcho back the input argument")
    );
    // rpc_named_arguments.py:20
    assert!(help(b"getblockchaininfo", all).starts_with(b"getblockchaininfo\n"));
}

/// `core:src/rpc/server.cpp:121-123`; rpc_help.py:134 asserts the first.
#[test]
fn help_of_an_unknown_command() {
    assert_eq!(help(b"foo", all), b"help: unknown command: foo");
    assert_eq!(help(b"GetBlock", all), b"help: unknown command: GetBlock");
    assert_eq!(help(b"getblock ", all), b"help: unknown command: getblock ");
    assert_eq!(help(b" ", all), b"help: unknown command:  ");
    // The command's bytes are copied, whatever they are.
    assert_eq!(
        help(b"a\nb\xff\0", all),
        b"help: unknown command: a\nb\xff\0"
    );
    // The dump is a matter of the RPC's body, not of CRPCTable::help.
    assert_eq!(
        help(DUMP_ALL_COMMAND_CONVERSIONS.as_bytes(), all),
        b"help: unknown command: dump_all_command_conversions"
    );
}

/// `core:src/rpc/server.cpp:85-116`, and the `test_categories` and `dump_help` halves of rpc_help.py
/// (`:136-149`, `:151-160`).
#[test]
fn the_listing_has_cores_shape() {
    let listing = text(help(b"", all));
    // command titles
    let components = [
        "Blockchain",
        "Control",
        "Mining",
        "Network",
        "Rawtransactions",
        "Util",
        "Wallet",
        "Signer",
        "Zmq",
    ];
    let mut sorted = components.to_vec();
    sorted.sort_unstable();
    assert_eq!(titles(&listing), sorted);

    // dump_help: every line that is not a title starts with a method `help` knows.
    let calls: Vec<&str> = listing
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with("=="))
        .map(|line| line.split(' ').next().unwrap())
        .collect();
    assert_eq!(calls.len(), 157);
    for call in &calls {
        let m = method(call).unwrap_or_else(|| panic!("{call}"));
        assert!(!m.is_hidden(), "{call}");
        assert!(!help(call.as_bytes(), all).starts_with(b"help: unknown command"));
    }
    let listed: BTreeSet<&str> = calls.iter().copied().collect();
    let public: BTreeSet<&str> = methods()
        .iter()
        .filter(|m| !m.is_hidden())
        .map(|m| m.name)
        .collect();
    assert_eq!(listed, public);

    // One empty line between categories, none at either end, and each usage on one line.
    assert!(listing.starts_with("== Blockchain ==\ndumptxoutset \"path\" ( \"type\" {\"rollback\":n,\"in_memory\":bool,...} )\ngetbestblockhash\n"));
    assert!(listing.ends_with("\n\n== Zmq ==\ngetzmqnotifications"));
    assert_eq!(listing.matches("\n\n").count(), 8);
    assert!(!listing.contains("\n\n\n"));
    // Within a category the order is bytewise by name: `rpc.discover` sorts between `logging` and `stop`.
    let control: Vec<&str> = listing
        .split("\n\n")
        .find(|block| block.starts_with("== Control =="))
        .unwrap()
        .lines()
        .skip(1)
        .map(|line| line.split(' ').next().unwrap())
        .collect();
    assert_eq!(
        control,
        [
            "getmemoryinfo",
            "getopenrpcinfo",
            "getrpcinfo",
            "help",
            "logging",
            "rpc.discover",
            "stop",
            "uptime"
        ]
    );
}

/// A method the listener does not serve is neither listed nor known, as in a Core build without it.
#[test]
fn the_served_filter() {
    let listing = text(help(b"", before_m1));
    // rpc_help.py:138-149 for a build without the wallet and without the external signer.
    assert_eq!(
        titles(&listing),
        [
            "Blockchain",
            "Control",
            "Mining",
            "Network",
            "Rawtransactions",
            "Util",
            "Zmq"
        ]
    );
    for line in listing
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with("=="))
    {
        let m = method(line.split(' ').next().unwrap()).unwrap();
        assert!(before_m1(m) && !m.is_hidden(), "{}", m.name);
    }
    let expected = methods()
        .iter()
        .filter(|m| before_m1(m) && !m.is_hidden())
        .count();
    assert_eq!(
        listing
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with("=="))
            .count(),
        expected
    );
    assert!(!listing.contains("\n\n\n") && !listing.ends_with('\n'));

    assert_eq!(
        help(b"getbalance", before_m1),
        b"help: unknown command: getbalance"
    );
    assert_eq!(
        help(b"echoipc", before_m1),
        b"help: unknown command: echoipc"
    );
    assert_eq!(
        help(b"getblockhash", before_m1),
        method("getblockhash").unwrap().help.as_bytes()
    );
    // A hidden method that is served is still found by name.
    assert_eq!(
        help(b"echo", before_m1),
        method("echo").unwrap().help.as_bytes()
    );

    // One category.
    let only_zmq = text(help(b"", |m| m.category == "zmq"));
    assert_eq!(only_zmq, "== Zmq ==\ngetzmqnotifications");
    // Only hidden methods, or nothing at all: the listing is empty, and Core's text for "produced
    // nothing" follows (`:121-122`), with the empty command.
    assert_eq!(help(b"", |m| m.is_hidden()), b"help: unknown command: ");
    assert_eq!(help(b"", |_| false), b"help: unknown command: ");
    assert_eq!(help(b"help", |_| false), b"help: unknown command: help");
}

/// The body of the `help` RPC (`core:src/rpc/server.cpp:143-152`).
#[test]
fn help_result_is_the_rpc_body() {
    let listing = Value::str(help(b"", all));
    assert_eq!(help_result(None, all), listing);
    assert_eq!(help_result(Some(b""), all), listing);
    assert_eq!(
        help_result(Some(b"stop"), all),
        Value::str(method("stop").unwrap().help)
    );
    assert_eq!(
        help_result(Some(b"foo"), all),
        Value::str("help: unknown command: foo")
    );
    let dump = help_result(Some(b"dump_all_command_conversions"), all);
    assert!(dump.is_array());
    assert_eq!(dump, dump_arg_map(all));
    // Only the exact word.
    assert!(help_result(Some(b"dump_all_command_conversions "), all).is_str());

    // The call that leads here goes through the same checks as any other.
    let command = |params: &str| -> Option<Vec<u8>> {
        let params = Value::read(params).unwrap();
        let prepared = method("help").unwrap().prepare(&params).unwrap();
        let first = prepared.at(0);
        (!first.is_null()).then(|| first.get_str_bytes().unwrap().to_vec())
    };
    assert_eq!(command("[]"), None);
    assert_eq!(command("[null]"), None);
    assert_eq!(command("{}"), None);
    assert_eq!(
        command(r#"{"command": "stop"}"#).as_deref(),
        Some(b"stop".as_slice())
    );
    assert_eq!(
        command(r#"["dump_all_command_conversions"]"#).as_deref(),
        Some(DUMP_ALL_COMMAND_CONVERSIONS.as_bytes())
    );
    let error = method("help")
        .unwrap()
        .prepare(&Value::read(r#"["foo", "bar"]"#).unwrap())
        .unwrap_err();
    assert_eq!(
        (error.code, error.message.as_slice()),
        (
            RpcErrorCode::MiscError,
            method("help").unwrap().help.as_bytes()
        )
    );
}

/// `RPCMethod::GetArgMap` (`core:src/rpc/util.cpp:842-872`) and `dumpArgMap`
/// (`core:src/rpc/server.cpp:986-1001`).
#[test]
fn the_argument_map() {
    let row = |name_of_method, position, name, is_string| ArgMapEntry {
        method: name_of_method,
        position,
        name,
        is_string,
    };
    // A hidden argument is in the map; `{ "stop", 0, "wait" }` is in core:src/rpc/client.cpp for it.
    assert_eq!(
        arg_map(method("stop").unwrap()),
        [row("stop", 0, "wait", false)]
    );
    assert_eq!(arg_map(method("getblockcount").unwrap()), []);
    // Every alias has a row.
    assert_eq!(
        arg_map(method("getblock").unwrap()),
        [
            row("getblock", 0, "blockhash", true),
            row("getblock", 1, "verbosity", false),
            row("getblock", 1, "verbose", false),
        ]
    );
    // An options object is followed by its members, at its own position.
    let send = arg_map(method("send").unwrap());
    assert_eq!(send.len(), 26);
    assert_eq!(
        send[..6],
        [
            row("send", 0, "outputs", false),
            row("send", 1, "conf_target", false),
            row("send", 2, "estimate_mode", true),
            row("send", 3, "fee_rate", false),
            row("send", 4, "options", false),
            row("send", 4, "add_inputs", false),
        ]
    );
    assert_eq!(send[25], row("send", 5, "version", false));
    assert!(send[5..25].iter().all(|r| r.position == 4));
    assert!(send.contains(&row("send", 4, "change_address", true)));

    let dump = dump_arg_map(all);
    assert_eq!(dump.len(), 453);
    assert_eq!(
        String::from_utf8(dump.at(0).write()).unwrap(),
        r#"["abandontransaction",0,"txid",true]"#
    );
    let flat: Vec<ArgMapEntry> = methods().iter().flat_map(arg_map).collect();
    assert_eq!(flat.len(), dump.len());
    for (value, entry) in dump.values().iter().zip(&flat) {
        let expected = format!(
            r#"["{}",{},"{}",{}]"#,
            entry.method, entry.position, entry.name, entry.is_string
        );
        assert_eq!(String::from_utf8(value.write()).unwrap(), expected);
    }
    // Filtered like `help`.
    let served = dump_arg_map(before_m1);
    assert!(served.len() < dump.len());
    assert!(
        served
            .values()
            .iter()
            .all(|r| before_m1(method(r.at(0).get_str().unwrap()).unwrap()))
    );
    assert!(dump_arg_map(|_| false).is_empty());
}

/// `(method, position, argument name)`, the tuples Core's test compares.
type Mapping = Vec<(String, i64, String)>;

/// `process_mapping` (`core:test/functional/rpc_help.py:20-55`), over the vendored table: the rows to
/// convert (`JSON`, `JSON_OR_STRING`) and the rows marked `STRING`.
fn process_mapping() -> (Mapping, Mapping) {
    let (mut cmds, mut string_params) = (Vec::new(), Vec::new());
    for line in CONVERT_TSV.lines().filter(|l| !l.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [name, idx, argname, format] = fields[..] else {
            panic!("row with {} fields: {line}", fields.len());
        };
        let entry = (name.to_owned(), idx.parse().unwrap(), argname.to_owned());
        match format {
            "STRING" => string_params.push(entry),
            "JSON" | "JSON_OR_STRING" => cmds.push(entry),
            other => panic!("unknown format {other}"),
        }
    }
    (cmds, string_params)
}

/// `self.nodes[0].help("dump_all_command_conversions")` as Python sees it: `[name, idx, argname, bool]`.
fn mapping_server() -> Vec<(String, i64, String, bool)> {
    help_result(Some(b"dump_all_command_conversions"), all)
        .values()
        .iter()
        .map(|m| {
            (
                m.at(0).get_str().unwrap().to_owned(),
                m.at(1).get_int::<i64>().unwrap(),
                m.at(2).get_str().unwrap().to_owned(),
                m.at(3).get_bool().unwrap(),
            )
        })
        .collect()
}

/// `test_client_conversion_table` (`core:test/functional/rpc_help.py:68-94`).
#[test]
fn rpc_help_py_test_client_conversion_table() {
    let (mapping_client, _) = process_mapping();
    assert_eq!(mapping_client.len(), 296);
    // Ignore echojson in client table
    let mut mapping_client: Mapping = mapping_client
        .into_iter()
        .filter(|m| m.0 != "echojson")
        .collect();

    let mapping_server = mapping_server();
    // Filter all RPCs whether they need conversion
    let mut mapping_server_conversion: Mapping = mapping_server
        .iter()
        .filter(|m| !m.3)
        .map(|m| (m.0.clone(), m.1, m.2.clone()))
        .collect();

    mapping_client.sort();
    mapping_server_conversion.sort();
    assert_eq!(
        mapping_client, mapping_server_conversion,
        "RPC client conversion table and RPC server named arguments mismatch!"
    );

    // Check for conversion difference by argument name.
    // It is preferable for API consistency that arguments with the same name
    // have the same conversion, so bin by argument name.
    let mut converts_by_argname: BTreeMap<&str, Vec<bool>> = BTreeMap::new();
    for m in &mapping_server {
        converts_by_argname
            .entry(m.2.as_str())
            .or_default()
            .push(m.3);
    }
    for (argname, convert) in converts_by_argname {
        if convert.iter().all(|&c| c) != convert.iter().any(|&c| c) {
            // Only allow dummy and psbt to fail consistency check
            assert!(
                ["dummy", "psbt"].contains(&argname),
                "conversion mismatch for argument named {argname}"
            );
        }
    }
}

/// `test_client_string_conversion_table` (`core:test/functional/rpc_help.py:96-116`).
#[test]
fn rpc_help_py_test_client_string_conversion_table() {
    let (_, string_params_client) = process_mapping();
    assert_eq!(string_params_client.len(), 45);
    let server_tuples: BTreeSet<(String, i64, String)> = mapping_server()
        .into_iter()
        .map(|m| (m.0, m.1, m.2))
        .collect();

    // Check that every entry in string parameters exists on the server
    let stale_entries: Vec<_> = string_params_client
        .iter()
        .filter(|entry| !server_tuples.contains(entry))
        .collect();
    assert!(
        stale_entries.is_empty(),
        "String parameters contains entries not present on the server: {stale_entries:?}"
    );
    // Validate that all entries are legitimate server parameters: in Core's test this is the same set
    // again; here it also says that each of them is a string on the server.
    for (name, idx, argname) in &string_params_client {
        let entries = arg_map(method(name).unwrap());
        assert!(
            entries
                .iter()
                .any(|e| e.position as i64 == *idx && e.name == argname && e.is_string),
            "{name} {idx} {argname}"
        );
    }
}

/// The methods Core does not have: `help` and the parameter checks know them by name, and no list has them, so that
/// every list is Core's.
#[test]
fn the_methods_of_our_own_are_in_no_list() {
    let own = own_methods();
    assert!(own.windows(2).all(|pair| pair[0].name < pair[1].name));
    let listing = text(help(b"", all));
    let map = dump_arg_map(all);
    for m in own {
        assert!(m.name.starts_with("rbw_"), "{}", m.name);
        assert!(std::ptr::eq(method(m.name).unwrap(), m));
        assert!(!methods().iter().any(|core| core.name == m.name));
        assert!(m.is_hidden());
        assert!(!listing.contains(m.name), "{}", m.name);
        assert!(
            !map.values()
                .iter()
                .any(|row| row.at(0) == &Value::str(m.name))
        );

        // The text has the arguments of the table, in their order.
        assert_eq!(help(m.name.as_bytes(), all), m.help.as_bytes());
        let none = help(m.name.as_bytes(), |_| false);
        assert_eq!(
            none,
            format!("help: unknown command: {}", m.name).as_bytes()
        );
        let usage = m.usage().strip_prefix(m.name).unwrap();
        assert_eq!(usage.split_whitespace().count(), m.args.len(), "{usage}");
        for (n, arg) in (1..).zip(m.args) {
            let line = format!("\n{n}. {} ", arg.names);
            assert!(m.help.contains(&line), "{} {}", m.name, arg.names);
        }
        assert!(m.help.contains("\nThis is not a method of Bitcoin Core.\n"));
        assert!(m.help.ends_with('\n') && !m.help.ends_with("\n\n"));
    }
}
