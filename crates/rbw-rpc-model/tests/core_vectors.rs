//! Bitcoin Core v32.1's own test cases for what `rbw-rpc-model` ports.
//!
//! Part 1 is `core:src/test/rpc_tests.cpp`: one Rust test per Core test case that concerns named
//! arguments, argument checks or amounts, under Core's name in snake case, with Core's inputs and
//! expected values in Core's order. Where a Core assertion needs something this crate does not have, a
//! comment at its place says what was left out and why.
//!
//! Not ported at all, because they exercise method bodies or code that is not this crate's:
//! `rpc_remove_command_cleans_up_empty_entry` (the table here is a constant; nothing is removed from it),
//! `rpc_togglenetwork`, `rpc_rawsign`, `rpc_createraw_op_return`, `rpc_ban` (method bodies),
//! `rpc_convert_values_generatetoaddress` (`RPCConvertValues`, the client-side conversion of
//! `bitcoin-cli`), `rpc_getblockstats_calculate_percentiles_by_weight` (a helper of `getblockstats`),
//! `help_example` (`HelpExampleCli` and friends build help text; here the help text is the recorded one).
//!
//! Part 2 is the assertions of Core's Python functional tests that the checks before a method body
//! decide: `rpc_named_arguments.py`, `interface_bitcoin_cli.py`, `rpc_help.py`, and the type-error
//! assertions of a dozen others. `assert_raises_rpc_error(code, text, ...)` there means "this code, and a
//! message that contains this text".

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rbw_json::Value;
use rbw_rpc_model::{
    Arg, ArgKind, ArgName, COIN, RpcError, RpcErrorCode, amount_from_value, check_arguments, help,
    method, methods, transform_named_arguments, value_from_amount,
};

// ---------------------------------------------------------------------------------------------------------
// Part 1: core:src/test/rpc_tests.cpp
// ---------------------------------------------------------------------------------------------------------

/// `JSON` (`core:src/test/rpc_tests.cpp:25`).
fn json(text: &str) -> Value {
    Value::read(text).unwrap()
}

/// `HasJSON` (`core:src/test/rpc_tests.cpp:32`): the thrown error object, written compactly.
fn error_json(result: Result<impl std::fmt::Debug, RpcError>) -> String {
    String::from_utf8(result.unwrap_err().to_value().write()).unwrap()
}

fn written(value: &Value) -> String {
    String::from_utf8(value.write()).unwrap()
}

/// `RPCTestingSetup::TransformParams` (`core:src/test/rpc_tests.cpp:54`): what a method registered with
/// `arg_names` receives when `table.execute` is given `params`. As in `ExecuteCommand`
/// (`core:src/rpc/server.cpp:884-888`), only an object is transformed.
fn transform_params(params: &Value, arg_names: &[(&str, bool)]) -> Result<Value, RpcError> {
    let arg_names: Vec<ArgName<'_>> = arg_names
        .iter()
        .map(|&(names, named_only)| ArgName { names, named_only })
        .collect();
    if params.is_object() {
        transform_named_arguments(params, &arg_names)
    } else {
        Ok(params.clone())
    }
}

/// `core:src/test/rpc_tests.cpp:90`.
#[test]
fn rpc_namedparams() {
    let arg_names = [
        ("arg1", false),
        ("arg2", false),
        ("arg3", false),
        ("arg4", false),
        ("arg5", false),
    ];
    let transform = |text: &str| transform_params(&json(text), &arg_names);

    // Make sure named arguments are transformed into positional arguments in correct places separated by nulls
    assert_eq!(
        written(&transform(r#"{"arg2": 2, "arg4": 4}"#).unwrap()),
        "[null,2,null,4]"
    );

    // Make sure named argument specified multiple times raises an exception
    assert_eq!(
        error_json(transform(r#"{"arg2": 2, "arg2": 4}"#)),
        r#"{"code":-8,"message":"Parameter arg2 specified multiple times"}"#
    );

    // Make sure named and positional arguments can be combined.
    assert_eq!(
        written(&transform(r#"{"arg5": 5, "args": [1, 2], "arg4": 4}"#).unwrap()),
        "[1,2,null,4,5]"
    );

    // Make sure a unknown named argument raises an exception
    assert_eq!(
        error_json(transform(r#"{"arg2": 2, "unknown": 6}"#)),
        r#"{"code":-8,"message":"Unknown named parameter unknown"}"#
    );

    // Make sure an overlap between a named argument and positional argument raises an exception
    assert_eq!(
        error_json(transform(r#"{"args": [1,2,3], "arg4": 4, "arg2": 2}"#)),
        r#"{"code":-8,"message":"Parameter arg2 specified twice both as positional and named argument"}"#
    );

    // Make sure extra positional arguments can be passed through to the method implementation, as long
    // as they don't overlap with named arguments.
    assert_eq!(
        written(&transform(r#"{"args": [1,2,3,4,5,6,7,8,9,10]}"#).unwrap()),
        "[1,2,3,4,5,6,7,8,9,10]"
    );
    assert_eq!(
        written(&transform("[1,2,3,4,5,6,7,8,9,10]").unwrap()),
        "[1,2,3,4,5,6,7,8,9,10]"
    );
}

/// `core:src/test/rpc_tests.cpp:117`.
#[test]
fn rpc_namedonlyparams() {
    let arg_names = [
        ("arg1", false),
        ("arg2", false),
        ("opt1", true),
        ("opt2", true),
        ("options", false),
    ];
    let transform = |text: &str| transform_params(&json(text), &arg_names);

    // Make sure optional parameters are really optional.
    assert_eq!(
        written(&transform(r#"{"arg1": 1, "arg2": 2}"#).unwrap()),
        "[1,2]"
    );

    // Make sure named-only parameters are passed as options.
    assert_eq!(
        written(&transform(r#"{"arg1": 1, "arg2": 2, "opt1": 10, "opt2": 20}"#).unwrap()),
        r#"[1,2,{"opt1":10,"opt2":20}]"#
    );

    // Make sure options can be passed directly.
    assert_eq!(
        written(
            &transform(r#"{"arg1": 1, "arg2": 2, "options":{"opt1": 10, "opt2": 20}}"#).unwrap()
        ),
        r#"[1,2,{"opt1":10,"opt2":20}]"#
    );

    // Make sure options and named parameters conflict.
    assert_eq!(
        error_json(transform(
            r#"{"arg1": 1, "arg2": 2, "opt1": 10, "options":{"opt1": 10}}"#
        )),
        r#"{"code":-8,"message":"Parameter options conflicts with parameter opt1"}"#
    );

    // Make sure options object specified through args array conflicts.
    assert_eq!(
        error_json(transform(r#"{"args": [1, 2, {"opt1": 10}], "opt2": 20}"#)),
        r#"{"code":-8,"message":"Parameter options specified twice both as positional and named argument"}"#
    );
}

/// `CallRPC` (`core:src/test/rpc_tests.cpp:68`) as far as the method body: `params` is what
/// `RPCConvertValues` makes of the command line, written out by hand from `vRPCConvertParams`
/// (`core:src/rpc/client.cpp`). `Err` is the `std::runtime_error` Core's `CallRPC` throws.
fn call_rpc_until_body(name: &str, params: &str) -> Result<(), RpcError> {
    method(name).unwrap().prepare(&json(params)).map(|_| ())
}

/// `core:src/test/rpc_tests.cpp:172`. Ported: the assertions decided before the method body runs. The
/// others fail (or pass) inside the body or inside `bitcoin-cli`'s conversion, noted at each.
#[test]
fn rpc_rawparams() {
    let rawtx = "0100000001a15d57094aa7a21a28cb20b59aab8fc7d1149a3bdbcddba9c622e4f5f6a99ece010000006c493046022100f93bb0e7d8db7bd46e40132d1f8242026e045f03a0efe71bbb8e3f475e970d790221009337cd7f1f929f00cc6ff01f03729b069a7c21b59b1736ddfee5db5946c5da8c0121033b9b137ee87d5a812d6f506efdd37f0affa7ffc310711c06c7f3e097c9447c52ffffffff0100e1f505000000001976a9140389035a9225b3839e2bbf32d826a1e222031fd888ac00000000";

    assert!(call_rpc_until_body("getrawtransaction", "[]").is_err());
    // Not ported: "getrawtransaction not_hex" (ParseHashV in the body) and "... not_int" (the client
    // fails to parse `not_int` as JSON).

    assert!(call_rpc_until_body("createrawtransaction", "[]").is_err());
    assert!(call_rpc_until_body("createrawtransaction", "[null, null]").is_err());
    // Not ported: "createrawtransaction not_array" (client-side JSON parse).
    assert!(call_rpc_until_body("createrawtransaction", "[{}, {}]").is_err());
    // "createrawtransaction [] {}" does not throw: here, the checks before the body pass.
    assert!(call_rpc_until_body("createrawtransaction", "[[], {}]").is_ok());
    // Not ported: "createrawtransaction [] {} extra" (client-side JSON parse of `extra`).

    assert!(call_rpc_until_body("decoderawtransaction", "[]").is_err());
    // Not ported: "decoderawtransaction null" and "... DEADBEEF" (the string fails to decode in the
    // body), the decoded fields of `rawtx` (body), and "<rawtx> extra" (client-side JSON parse).
    assert!(call_rpc_until_body("decoderawtransaction", &format!(r#"["{rawtx}"]"#)).is_ok());
    assert!(call_rpc_until_body("decoderawtransaction", &format!(r#"["{rawtx}", false]"#)).is_ok());
    assert!(
        call_rpc_until_body(
            "decoderawtransaction",
            &format!(r#"["{rawtx}", false, "extra"]"#)
        )
        .is_err()
    );

    // Only check failure cases for sendrawtransaction, there's no network to send to...
    assert!(call_rpc_until_body("sendrawtransaction", "[]").is_err());
    // Not ported: "sendrawtransaction null", "... DEADBEEF" (body) and "<rawtx> extra" (client-side).
}

/// `core:src/test/rpc_tests.cpp:263`.
#[test]
fn rpc_format_monetary_values() {
    let write = |amount: i64| written(&value_from_amount(amount));
    assert!(write(0) == "0.00000000");
    assert!(write(1) == "0.00000001");
    assert!(write(17622195) == "0.17622195");
    assert!(write(50000000) == "0.50000000");
    assert!(write(89898989) == "0.89898989");
    assert!(write(100000000) == "1.00000000");
    assert!(write(2099999999999990) == "20999999.99999990");
    assert!(write(2099999999999999) == "20999999.99999999");

    assert_eq!(write(0), "0.00000000");
    assert_eq!(write((COIN / 10000) * 123456789), "12345.67890000");
    assert_eq!(write(-COIN), "-1.00000000");
    assert_eq!(write(-COIN / 10), "-0.10000000");

    assert_eq!(write(COIN * 100000000), "100000000.00000000");
    assert_eq!(write(COIN * 10000000), "10000000.00000000");
    assert_eq!(write(COIN * 1000000), "1000000.00000000");
    assert_eq!(write(COIN * 100000), "100000.00000000");
    assert_eq!(write(COIN * 10000), "10000.00000000");
    assert_eq!(write(COIN * 1000), "1000.00000000");
    assert_eq!(write(COIN * 100), "100.00000000");
    assert_eq!(write(COIN * 10), "10.00000000");
    assert_eq!(write(COIN), "1.00000000");
    assert_eq!(write(COIN / 10), "0.10000000");
    assert_eq!(write(COIN / 100), "0.01000000");
    assert_eq!(write(COIN / 1000), "0.00100000");
    assert_eq!(write(COIN / 10000), "0.00010000");
    assert_eq!(write(COIN / 100000), "0.00001000");
    assert_eq!(write(COIN / 1000000), "0.00000100");
    assert_eq!(write(COIN / 10000000), "0.00000010");
    assert_eq!(write(COIN / 100000000), "0.00000001");

    assert_eq!(write(i64::MAX), "92233720368.54775807");
    assert_eq!(write(i64::MAX - 1), "92233720368.54775806");
    assert_eq!(write(i64::MAX - 2), "92233720368.54775805");
    assert_eq!(write(i64::MAX - 3), "92233720368.54775804");
    // ...
    assert_eq!(write(i64::MIN + 3), "-92233720368.54775805");
    assert_eq!(write(i64::MIN + 2), "-92233720368.54775806");
    assert_eq!(write(i64::MIN + 1), "-92233720368.54775807");
    assert_eq!(write(i64::MIN), "-92233720368.54775808");
}

/// `ValueFromString` (`core:src/test/rpc_tests.cpp:308`).
fn value_from_string(text: &str) -> Value {
    Value::num_str(text).unwrap()
}

/// `core:src/test/rpc_tests.cpp:315`.
#[test]
fn rpc_parse_monetary_values() {
    let amount = |text: &str| amount_from_value(&value_from_string(text));
    assert!(amount("-0.00000001").is_err());
    assert_eq!(amount("0").unwrap(), 0);
    assert_eq!(amount("0.00000000").unwrap(), 0);
    assert_eq!(amount("0.00000001").unwrap(), 1);
    assert_eq!(amount("0.17622195").unwrap(), 17622195);
    assert_eq!(amount("0.5").unwrap(), 50000000);
    assert_eq!(amount("0.50000000").unwrap(), 50000000);
    assert_eq!(amount("0.89898989").unwrap(), 89898989);
    assert_eq!(amount("1.00000000").unwrap(), 100000000);
    assert_eq!(amount("20999999.9999999").unwrap(), 2099999999999990);
    assert_eq!(amount("20999999.99999999").unwrap(), 2099999999999999);

    assert_eq!(amount("1e-8").unwrap(), COIN / 100000000);
    assert_eq!(amount("0.1e-7").unwrap(), COIN / 100000000);
    assert_eq!(amount("0.01e-6").unwrap(), COIN / 100000000);
    assert_eq!(
        amount("0.00000000000000000000000000000000000001e+30").unwrap(),
        1
    );
    assert_eq!(
        amount(
            "0.0000000000000000000000000000000000000000000000000000000000000000000000000001e+68"
        )
        .unwrap(),
        COIN / 100000000
    );
    assert_eq!(
        amount("10000000000000000000000000000000000000000000000000000000000000000e-64").unwrap(),
        COIN
    );
    assert_eq!(
        amount("0.000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000e64").unwrap(),
        COIN
    );

    assert!(amount("1e-9").is_err()); //should fail
    assert!(amount("0.000000019").is_err()); //should fail
    assert_eq!(amount("0.00000001000000").unwrap(), 1); //should pass, cut trailing 0
    assert!(amount("19e-9").is_err()); //should fail
    assert_eq!(amount("0.19e-6").unwrap(), 19); //should pass, leading 0 is present
    // should fail, no leading 0. Core passes a `const char*` here, which makes a JSON string.
    assert_eq!(
        error_json(amount_from_value(&Value::str(".19e-6"))),
        r#"{"code":-3,"message":"Invalid amount"}"#
    );

    assert!(amount("92233720368.54775808").is_err()); //overflow error
    assert!(amount("1e+11").is_err()); //overflow error
    assert!(amount("1e11").is_err()); //overflow error signless
    assert!(amount("93e+9").is_err()); //overflow error
}

/// The checks of `RPCMethod`'s constructor on parameter names (`core:src/rpc/util.cpp:563-589`): `Err`
/// where Core's `CHECK_NONFATAL` fails. This crate has no constructor, since its table is generated; the
/// rule is here so that Core's cases can run against it, and then the rule runs against the table.
fn check_param_names(args: &[Arg]) -> Result<(), String> {
    const POSITIONAL: u8 = 1;
    const NAMED: u8 = 2;
    const NAMED_ONLY: u8 = 4;
    let mut param_names: std::collections::BTreeMap<&str, u8> = std::collections::BTreeMap::new();
    for arg in args {
        for name in arg.all_names() {
            let param_type = param_names.entry(name).or_default();
            if *param_type & (POSITIONAL | NAMED_ONLY) != 0 {
                return Err(format!(
                    "{name} is positional twice, or named-only and positional"
                ));
            }
            *param_type |= POSITIONAL;
        }
        if arg.kind == ArgKind::ObjNamedParams {
            for inner in arg.members {
                for inner_name in inner.all_names() {
                    let param_type = param_names.entry(inner_name).or_default();
                    if (*param_type & POSITIONAL != 0 && !inner.also_positional)
                        || *param_type & (NAMED | NAMED_ONLY) != 0
                    {
                        return Err(format!(
                            "{inner_name} is named twice, or positional without also_positional"
                        ));
                    }
                    *param_type |= if inner.also_positional {
                        NAMED
                    } else {
                        NAMED_ONLY
                    };
                }
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
enum ParamType {
    Positional,
    Named,
    NamedOnly,
}

/// `make_rpc` (`core:src/test/rpc_tests.cpp:545`): the argument list Core's test builds from
/// `(name, type)` pairs, checked by the constructor's rule.
fn make_rpc(param_names: &[(&'static str, ParamType)]) -> Result<(), String> {
    const NO_ARGS: &[Arg] = &[];
    let num = |names: &'static str, also_positional: bool| Arg {
        names,
        kind: ArgKind::Num,
        optional: true,
        hidden: false,
        skip_type_check: false,
        also_positional,
        members: NO_ARGS,
    };
    let mut params: Vec<Arg> = Vec::new();
    let mut options: Vec<Arg> = Vec::new();
    let push_options = |params: &mut Vec<Arg>, options: &mut Vec<Arg>| {
        if !options.is_empty() {
            let name: &'static str = format!("options{}", params.len()).leak();
            let members: &'static [Arg] = std::mem::take(options).leak();
            params.push(Arg {
                kind: ArgKind::ObjNamedParams,
                members,
                ..num(name, false)
            });
        }
    };
    for &(param_name, param_type) in param_names {
        if param_type == ParamType::Positional {
            push_options(&mut params, &mut options);
            params.push(num(param_name, false));
        } else {
            options.push(num(param_name, param_type == ParamType::Named));
        }
    }
    push_options(&mut params, &mut options);
    check_param_names(&params)
}

/// `core:src/test/rpc_tests.cpp:542`: make sure errors are triggered appropriately if parameters have
/// the same names. Core's `BOOST_CHECK_THROW(..., NonFatalCheckError)` is `is_err()` here.
#[test]
fn check_dup_param_names() {
    use ParamType::{Named, NamedOnly, Positional};
    // No errors if parameter names are unique.
    make_rpc(&[("p1", Positional), ("p2", Positional)]).unwrap();
    make_rpc(&[("p1", Positional), ("p2", Named)]).unwrap();
    make_rpc(&[("p1", Positional), ("p2", NamedOnly)]).unwrap();
    make_rpc(&[("p1", Named), ("p2", Positional)]).unwrap();
    make_rpc(&[("p1", Named), ("p2", Named)]).unwrap();
    make_rpc(&[("p1", Named), ("p2", NamedOnly)]).unwrap();
    make_rpc(&[("p1", NamedOnly), ("p2", Positional)]).unwrap();
    make_rpc(&[("p1", NamedOnly), ("p2", Named)]).unwrap();
    make_rpc(&[("p1", NamedOnly), ("p2", NamedOnly)]).unwrap();

    // Error if parameter names are duplicates, unless one parameter is
    // positional and the other is named and .also_positional is true.
    assert!(make_rpc(&[("p1", Positional), ("p1", Positional)]).is_err());
    make_rpc(&[("p1", Positional), ("p1", Named)]).unwrap();
    assert!(make_rpc(&[("p1", Positional), ("p1", NamedOnly)]).is_err());
    make_rpc(&[("p1", Named), ("p1", Positional)]).unwrap();
    assert!(make_rpc(&[("p1", Named), ("p1", Named)]).is_err());
    assert!(make_rpc(&[("p1", Named), ("p1", NamedOnly)]).is_err());
    assert!(make_rpc(&[("p1", NamedOnly), ("p1", Positional)]).is_err());
    assert!(make_rpc(&[("p1", NamedOnly), ("p1", Named)]).is_err());
    assert!(make_rpc(&[("p1", NamedOnly), ("p1", NamedOnly)]).is_err());

    // Make sure duplicate aliases are detected too.
    assert!(make_rpc(&[("p1", Positional), ("p2|p1", NamedOnly)]).is_err());

    // Not in Core's test: every method of the table passes the constructor's rule, as it must, since
    // Core constructed each of them.
    for m in methods() {
        check_param_names(m.args).unwrap_or_else(|e| panic!("{}: {e}", m.name));
    }
}

/// `core:src/test/rpc_tests.cpp:636`. Ported: `CheckRpc` reaches the method body for both parameter
/// sets, that is, the count and type checks pass with nulls for the arguments that have a default or
/// are optional. Not ported: the comparisons of `self.Arg<T>` and `self.MaybeArg<T>` with the request's
/// values; those accessors belong to method bodies and are not part of this crate.
#[test]
fn rpc_arg_helper() {
    let arg = |names: &'static str, kind: ArgKind, optional: bool| Arg {
        names,
        kind,
        optional,
        hidden: false,
        skip_type_check: false,
        also_positional: false,
        members: &[],
    };
    // Parameters with which the RPCMethod is instantiated
    let params = [
        // Required arg
        arg("req_int", ArgKind::Num, false),
        arg("req_str", ArgKind::Str, false),
        // Default arg
        arg("def_uint64_t", ArgKind::Num, true),
        arg("def_string", ArgKind::Str, true),
        arg("def_bool", ArgKind::Bool, true),
        // Optional arg without default
        arg("opt_double", ArgKind::Num, true),
        arg("opt_string", ArgKind::Str, true),
    ];
    let check_rpc = |args: &str| check_arguments(&params, "dummy help", &json(args));
    check_rpc(r#"[5, "hello", null, null, null, null, null]"#).unwrap();
    check_rpc(r#"[5, "hello", 4, "test", true, 1.23, "world"]"#).unwrap();
}

// ---------------------------------------------------------------------------------------------------------
// Part 2: core:test/functional/*.py, the assertions decided before a method body
// ---------------------------------------------------------------------------------------------------------

/// `assert_raises_rpc_error(code, text, method, ...)` up to the method body: the call fails with `code`
/// and a message containing `text`.
#[track_caller]
fn assert_raises_rpc_error(code: i32, text: &str, name: &str, params: &str) {
    let error = method(name).unwrap().prepare(&json(params)).unwrap_err();
    let message = String::from_utf8(error.message.clone()).unwrap();
    assert_eq!(error.code.code(), code, "{name} {params}: {message}");
    assert!(message.contains(text), "{name} {params}: {message}");
}

/// What the method body receives, written compactly.
fn positional(name: &str, params: &str) -> String {
    written(&method(name).unwrap().prepare(&json(params)).unwrap())
}

/// `core:test/functional/rpc_named_arguments.py:18-35`. The test framework sends keyword arguments as a
/// `params` object and puts positional ones given beside them under `args`
/// (`core:test/functional/test_framework/authproxy.py`).
#[test]
fn rpc_named_arguments_py() {
    assert_eq!(
        positional("help", r#"{"command": "getblockchaininfo"}"#),
        r#"["getblockchaininfo"]"#
    );
    assert!(help(b"getblockchaininfo", |_| true).starts_with(b"getblockchaininfo\n"));

    assert_raises_rpc_error(
        -8,
        "Unknown named parameter",
        "help",
        r#"{"random": "getblockchaininfo"}"#,
    );

    assert_eq!(positional("getblockhash", r#"{"height": 0}"#), "[0]");
    assert_eq!(
        positional("getblock", r#"{"blockhash": "00"}"#),
        r#"["00"]"#
    );

    assert_eq!(positional("echojson", "[]"), "[]");
    assert_eq!(
        positional("echojson", r#"{"arg0": 0, "arg9": 9}"#),
        "[0,null,null,null,null,null,null,null,null,9]"
    );
    assert_eq!(positional("echojson", r#"{"arg1": 1}"#), "[null,1]");
    assert_eq!(
        positional("echojson", r#"{"arg9": null}"#),
        "[null,null,null,null,null,null,null,null,null,null]"
    );
    assert_eq!(
        positional("echojson", r#"{"arg0": 0, "arg3": 3, "arg9": 9}"#),
        "[0,null,null,3,null,null,null,null,null,9]"
    );
    assert_eq!(
        positional("echojson", r#"{"args": [0, 1], "arg3": 3, "arg5": 5}"#),
        "[0,1,null,3,null,5]"
    );
    let twice = "Parameter arg1 specified twice both as positional and named argument";
    assert_raises_rpc_error(-8, twice, "echojson", r#"{"args": [0, 1], "arg1": 1}"#);
    assert_raises_rpc_error(
        -8,
        twice,
        "echojson",
        r#"{"args": [0, null, 2], "arg1": 1}"#,
    );
}

/// `core:test/functional/interface_bitcoin_cli.py:130-136`: what `bitcoin-cli -named` sends for those
/// command lines (`RPCConvertNamedValues`, `core:src/rpc/client.cpp`). `echo` is not in the client's
/// conversion table, so every word is a string; positional words go under `args`, appended after the
/// named ones, and a later `name=` overwrites an earlier one in the client.
#[test]
fn interface_bitcoin_cli_py() {
    // echo 0 1 arg3=3 arg5=5
    assert_eq!(
        positional("echo", r#"{"arg3": "3", "arg5": "5", "args": ["0", "1"]}"#),
        r#"["0","1",null,"3",null,"5"]"#
    );
    let twice = "Parameter arg1 specified twice both as positional and named argument";
    // echo 0 1 arg1=1
    assert_raises_rpc_error(-8, twice, "echo", r#"{"arg1": "1", "args": ["0", "1"]}"#);
    // echo 0 <None> 2 arg1=1: whatever word the framework writes for None, it is the second of three
    assert_raises_rpc_error(
        -8,
        twice,
        "echo",
        r#"{"arg1": "1", "args": ["0", "null", "2"]}"#,
    );
    // echo arg0=0 arg1=1 arg2=2 arg1=3
    assert_eq!(
        positional("echo", r#"{"arg0": "0", "arg1": "3", "arg2": "2"}"#),
        r#"["0","3","2"]"#
    );
    // echo args=[0,1,2,3] 4 5 6: the client appends its own `args` without looking for one (`pushKVEnd`)
    assert_raises_rpc_error(
        -8,
        "Parameter args specified multiple times",
        "echo",
        r#"{"args": "[0,1,2,3]", "args": ["4", "5", "6"]}"#,
    );
}

/// `core:test/functional/rpc_help.py:124-134` (`test_categories`), and its `test_client_*` halves are in
/// `tests/help.rs`.
#[test]
fn rpc_help_py_wrong_arguments() {
    // wrong argument count
    assert_raises_rpc_error(-1, "help", "help", r#"["foo", "bar"]"#);
    // invalid argument
    assert_raises_rpc_error(
        -3,
        "JSON value of type number is not of expected type string",
        "help",
        "[0]",
    );
    // help of unknown command
    assert_eq!(help(b"foo", |_| true), b"help: unknown command: foo");
}

/// Type-error assertions of Core's functional tests, each with its file and line.
#[test]
fn functional_type_errors() {
    // rpc_blockchain.py:489-499, the whole message
    let error = method("getnetworkhashps")
        .unwrap()
        .prepare(&json(r#"["a", []]"#))
        .unwrap_err();
    assert_eq!(error.code, RpcErrorCode::TypeError);
    assert_eq!(
        String::from_utf8(error.message).unwrap(),
        "Wrong type passed:\n{\n    \"Position 1 (nblocks)\": \"JSON value of type string is not of expected type number\",\n    \"Position 2 (height)\": \"JSON value of type array is not of expected type number\"\n}"
    );

    let string_not_number = "JSON value of type string is not of expected type number";
    let number_not_string = "JSON value of type number is not of expected type string";
    let string_not_array = "JSON value of type string is not of expected type array";
    let string_not_bool = "JSON value of type string is not of expected type bool";
    let txid = "00";
    // mempool_accept.py:98
    assert_raises_rpc_error(
        -3,
        string_not_array,
        "testmempoolaccept",
        r#"{"rawtxs": "ff00baar"}"#,
    );
    // mining_prioritisetransaction.py:224, :228
    assert_raises_rpc_error(
        -3,
        string_not_number,
        "prioritisetransaction",
        &format!(r#"["{txid}", "foo", 0]"#),
    );
    assert_raises_rpc_error(
        -3,
        string_not_number,
        "prioritisetransaction",
        &format!(r#"{{"txid": "{txid}", "fee_delta": "foo"}}"#),
    );
    // rpc_getblockfrompeer.py:73-74
    assert_raises_rpc_error(-3, number_not_string, "getblockfrompeer", "[1234, 0]");
    assert_raises_rpc_error(-3, string_not_number, "getblockfrompeer", r#"["00", "0"]"#);
    // rpc_invalid_address_message.py:105
    assert_raises_rpc_error(
        -3,
        "JSON value of type null is not of expected type string",
        "validateaddress",
        "[null]",
    );
    // rpc_blockchain.py:306, :311
    assert_raises_rpc_error(-3, string_not_number, "getchaintxstats", r#"[""]"#);
    assert_raises_rpc_error(
        -3,
        number_not_string,
        "getchaintxstats",
        r#"{"blockhash": 0}"#,
    );
    // rpc_estimatefee.py:27-30, :36
    assert_raises_rpc_error(-3, string_not_number, "estimatesmartfee", r#"["foo"]"#);
    assert_raises_rpc_error(-3, string_not_number, "estimaterawfee", r#"["foo"]"#);
    assert_raises_rpc_error(-3, number_not_string, "estimatesmartfee", "[1, 1]");
    assert_raises_rpc_error(-3, string_not_number, "estimaterawfee", r#"[1, "foo"]"#);
    // rpc_getdescriptorinfo.py:40
    assert_raises_rpc_error(-3, number_not_string, "getdescriptorinfo", "[1]");
    // rpc_rawtransaction.py:163
    assert_raises_rpc_error(
        -3,
        "JSON value of type bool is not of expected type string",
        "getrawtransaction",
        &format!(r#"{{"txid": "{txid}", "blockhash": true}}"#),
    );
    // rpc_rawtransaction.py:266, :312, :317
    assert_raises_rpc_error(
        -3,
        string_not_array,
        "createrawtransaction",
        r#"["foo", {}]"#,
    );
    assert_raises_rpc_error(
        -3,
        string_not_number,
        "createrawtransaction",
        r#"[[], {}, "foo"]"#,
    );
    assert_raises_rpc_error(
        -3,
        string_not_bool,
        "createrawtransaction",
        r#"[[], {}, 0, "foo"]"#,
    );
    // rpc_net.py:365
    assert_raises_rpc_error(
        -3,
        string_not_bool,
        "addpeeraddress",
        r#"{"address": "1.2.3.4", "tried": "True", "port": 1234}"#,
    );

    // Not ported, because the checks before the body pass and the body raises the error:
    // rpc_blockchain.py:722 (`getblock`'s verbosity has skip_type_check), rpc_rawtransaction.py:267-268
    // and :293 (inside `inputs` and `outputs`), and every "... for field <name> ..." text, which is
    // RPCTypeCheckObj inside a body.
    assert!(
        method("getblock")
            .unwrap()
            .prepare(&json(r#"["00", "2"]"#))
            .is_ok()
    );
    assert!(
        method("createrawtransaction")
            .unwrap()
            .prepare(&json(r#"[[], "foo"]"#))
            .is_ok()
    );
}

/// Unknown-name assertions of Core's functional tests: rpc_estimatefee.py:42, wallet_basic.py:310,
/// wallet_fundrawtransaction.py:297 and :301.
#[test]
fn functional_unknown_named_parameters() {
    assert_raises_rpc_error(
        -8,
        "Unknown named parameter fee_rate_estimator",
        "estimatesmartfee",
        r#"{"args": [1], "fee_rate_estimator": true}"#,
    );
    assert_raises_rpc_error(
        -8,
        "Unknown named parameter feeRate",
        "sendtoaddress",
        r#"{"address": "a", "amount": 1, "fee_rate": 1, "feeRate": 1}"#,
    );
    assert_raises_rpc_error(
        -8,
        "Unknown named parameter foo",
        "fundrawtransaction",
        r#"{"args": ["00"], "foo": "bar"}"#,
    );
    assert_raises_rpc_error(
        -8,
        "Unknown named parameter reserveChangeKey",
        "fundrawtransaction",
        r#"{"hexstring": "00", "reserveChangeKey": true}"#,
    );
}
