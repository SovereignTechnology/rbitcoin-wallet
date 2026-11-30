//! The `help` method: ports of `CRPCTable::help` (`core:src/rpc/server.cpp:77-125`), of the body of the
//! `help` RPC (`:143-152`), and of `CRPCTable::dumpArgMap` with `RPCMethod::GetArgMap`
//! (`:986-1001`, `core:src/rpc/util.cpp:842-872`).
//!
//! Each function takes `served`, the caller's answer to "is this method registered on this listener".
//! Core's table holds only the methods compiled in, so a build without the wallet neither lists
//! `getbalance` nor knows it: `help getbalance` is `help: unknown command: getbalance` there. A method
//! that `served` rejects is treated the same way.

use rbw_coreutil::capitalize;
use rbw_json::Value;

use crate::table::{ArgKind, Method, method, methods, methods_in_help_order};

/// The argument that makes `help` return the argument map instead of text
/// (`core:src/rpc/server.cpp:146`). Core calls it "used for testing only, undocumented"; its own
/// `rpc_help.py` depends on it.
pub const DUMP_ALL_COMMAND_CONVERSIONS: &str = "dump_all_command_conversions";

/// `CRPCTable::help(strCommand)` (`core:src/rpc/server.cpp:77-125`).
///
/// * An empty `command` lists every served method that is not hidden: methods sorted bytewise by
///   category followed by name (`:85-87`), a `== <Category> ==` line before the first of each category
///   with the category's first letter capitalized, an empty line between categories, and of each help
///   text only its first line (`:105-116`).
/// * Any other `command` gives that method's whole help text, hidden methods included (`:95`).
/// * If that produced nothing, the text is `help: unknown command: <command>` (`:121-122`), with the
///   command's bytes as they came. An empty `command` with no method served gets it too.
///
/// The final newline is removed (`:123`).
pub fn help(command: &[u8], served: impl Fn(&Method) -> bool) -> Vec<u8> {
    let mut ret: Vec<u8> = Vec::new();
    if command.is_empty() {
        let mut category = "";
        for m in methods_in_help_order() {
            if m.is_hidden() || !served(m) {
                continue;
            }
            if category != m.category {
                if !category.is_empty() {
                    ret.push(b'\n');
                }
                category = m.category;
                ret.extend_from_slice(b"== ");
                ret.extend_from_slice(capitalize(category).as_bytes());
                ret.extend_from_slice(b" ==\n");
            }
            ret.extend_from_slice(m.usage().as_bytes());
            ret.push(b'\n');
        }
    } else if let Some(m) = method(command).filter(|m| served(m)) {
        ret.extend_from_slice(m.help.as_bytes());
        ret.push(b'\n');
    }
    if ret.is_empty() {
        ret.extend_from_slice(b"help: unknown command: ");
        ret.extend_from_slice(command);
        ret.push(b'\n');
    }
    ret.pop();
    ret
}

/// One row of `RPCMethod::GetArgMap` (`core:src/rpc/util.cpp:846-854`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArgMapEntry {
    /// The method's name.
    pub method: &'static str,
    /// The zero-based position of the argument. A member of an options object has the position of the
    /// options object.
    pub position: usize,
    /// One accepted name of the argument or of the member.
    pub name: &'static str,
    /// Whether the kind is `STR` or `STR_HEX`, which a client passes on as text; `false` means the
    /// client must parse the command-line word as JSON.
    pub is_string: bool,
}

/// `RPCMethod::GetArgMap()` (`core:src/rpc/util.cpp:842-872`): a row for every name of every argument,
/// hidden ones included, each followed by a row for every name of every member when the argument is an
/// options object.
pub fn arg_map(m: &'static Method) -> Vec<ArgMapEntry> {
    let mut rows = Vec::new();
    for (position, arg) in m.args.iter().enumerate() {
        for name in arg.all_names() {
            rows.push(ArgMapEntry {
                method: m.name,
                position,
                name,
                is_string: arg.kind.is_string(),
            });
            if arg.kind == ArgKind::ObjNamedParams {
                for member in arg.members {
                    rows.extend(member.all_names().map(|name| ArgMapEntry {
                        method: m.name,
                        position,
                        name,
                        is_string: member.kind.is_string(),
                    }));
                }
            }
        }
    }
    rows
}

/// `CRPCTable::dumpArgMap` (`core:src/rpc/server.cpp:986-1001`), the result of
/// `help dump_all_command_conversions`: an array of `[method, position, name, is_string]` rows, the
/// served methods in the order of `mapCommands` (bytewise by name) and each method's rows in
/// [`arg_map`]'s order.
pub fn dump_arg_map(served: impl Fn(&Method) -> bool) -> Value {
    let mut ret = Value::array();
    for m in methods().iter().filter(|m| served(m)) {
        for row in arg_map(m) {
            let mut map = Value::array();
            // Both are arrays, the only thing `push` checks.
            let _ = map.push(Value::str(row.method));
            let _ = map.push(Value::uint(u64::try_from(row.position).unwrap_or(u64::MAX)));
            let _ = map.push(Value::str(row.name));
            let _ = map.push(Value::bool(row.is_string));
            let _ = ret.push(map);
        }
    }
    ret
}

/// The body of the `help` RPC (`core:src/rpc/server.cpp:143-152`), given its `command` argument after
/// [`Method::prepare`]: `None` when it was omitted or null. `dump_all_command_conversions` returns
/// [`dump_arg_map`]; anything else returns the text of [`help`] as a JSON string.
pub fn help_result(command: Option<&[u8]>, served: impl Fn(&Method) -> bool) -> Value {
    match command {
        Some(command) if command == DUMP_ALL_COMMAND_CONVERSIONS.as_bytes() => dump_arg_map(served),
        _ => Value::str(help(command.unwrap_or_default(), served)),
    }
}
