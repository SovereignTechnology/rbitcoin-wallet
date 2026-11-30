//! Named arguments, argument counts and argument types: every error text of `spec/01-transport.md`
//! TR-040, TR-041 and TR-042, then this crate's own edge cases.
//!
//! Expected values come from two places, and each test says which. "Recorded" means an answer of the
//! Bitcoin Core 32.1 release binary in `conformance/probes/core-32.1/results/results.json`, read from
//! that file here. Everything else is what Core's source says at the cited line; Core's own test cases
//! for the same code are in `tests/core_vectors.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::borrow::Cow;

use rbw_json::{VType, Value};
use rbw_rpc_model::{
    Arg, ArgKind, ArgName, RpcError, RpcErrorCode, Slot, arg_names, check_arguments,
    is_valid_num_args, method, methods, plan_named_arguments, transform_named_arguments,
};

const RESULTS_JSON: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../conformance/probes/core-32.1/results/results.json"
));

fn json(text: &str) -> Value {
    Value::read(text).unwrap()
}

fn written(value: &Value) -> String {
    String::from_utf8(value.write()).unwrap()
}

fn message(error: &RpcError) -> &str {
    std::str::from_utf8(&error.message).unwrap()
}

/// One recorded exchange of the probe's `transport` section: `(HTTP status, body)`. The requests are in
/// `conformance/probes/core-32.1/probe.py`, `p_transport`.
fn recorded_transport(key: &str) -> (i64, String) {
    let results = Value::read(RESULTS_JSON).unwrap();
    let case = results.find_value("transport").find_value(key);
    assert!(case.is_object(), "no transport case {key}");
    let body = case.find_value("body");
    let body = if body.is_null() {
        ""
    } else {
        body.get_str().unwrap()
    };
    (
        case.find_value("http").get_int::<i64>().unwrap(),
        body.to_owned(),
    )
}

const fn arg(names: &'static str, kind: ArgKind, optional: bool) -> Arg {
    Arg {
        names,
        kind,
        optional,
        hidden: false,
        skip_type_check: false,
        also_positional: false,
        members: &[],
    }
}

fn names(list: &[(&'static str, bool)]) -> Vec<ArgName<'static>> {
    list.iter()
        .map(|&(names, named_only)| ArgName { names, named_only })
        .collect()
}

fn transform(params: &str, list: &[(&'static str, bool)]) -> Result<String, RpcError> {
    transform_named_arguments(&json(params), &names(list)).map(|v| written(&v))
}

fn invalid_parameter(text: &str) -> RpcError {
    RpcError::new(RpcErrorCode::InvalidParameter, text)
}

/// What the body of `name` would receive, written compactly, or the error.
fn prepare(name: &str, params: &str) -> Result<String, RpcError> {
    method(name)
        .unwrap()
        .prepare(&json(params))
        .map(|v| written(&v))
}

const ABC: &[(&str, bool)] = &[("a", false), ("b", false), ("c", false)];
const WITH_OPTIONS: &[(&str, bool)] = &[
    ("a", false),
    ("o1", true),
    ("o2|o2alias", true),
    ("options", false),
    ("z", false),
];

// ---------------------------------------------------------------------------------------------------------
// TR-040: the four errors of transformNamedArguments
// ---------------------------------------------------------------------------------------------------------

/// `core:src/rpc/server.cpp:757`.
#[test]
fn tr040_a_repeated_key() {
    let expected = Err(invalid_parameter("Parameter b specified multiple times"));
    assert_eq!(transform(r#"{"b": 1, "b": 2}"#, ABC), expected);
    assert_eq!(
        transform(r#"{"a": 0, "b": 1, "c": 2, "b": 1}"#, ABC),
        expected
    );
    // It is found before anything else is looked at, and for names no parameter has.
    assert_eq!(
        transform(r#"{"zzz": 1, "nope": 1, "nope": 2, "b": 1, "b": 1}"#, ABC),
        Err(invalid_parameter("Parameter nope specified multiple times"))
    );
    assert_eq!(
        transform(r#"{"": 1, "": 2}"#, ABC),
        Err(invalid_parameter("Parameter  specified multiple times"))
    );
}

/// `core:src/rpc/server.cpp:815`: `<key given> conflicts with parameter <first option key given>`.
#[test]
fn tr040_an_option_given_under_two_names() {
    assert_eq!(
        transform(r#"{"options": {"o1": 1}, "o1": 2}"#, WITH_OPTIONS),
        Err(invalid_parameter(
            "Parameter options conflicts with parameter o1"
        ))
    );
    // The first of the named-only parameters in the METHOD's order, under the key the request used.
    assert_eq!(
        transform(r#"{"o2alias": 1, "o1": 2, "options": {}}"#, WITH_OPTIONS),
        Err(invalid_parameter(
            "Parameter options conflicts with parameter o1"
        ))
    );
    assert_eq!(
        transform(r#"{"o2alias": 1, "options": null}"#, WITH_OPTIONS),
        Err(invalid_parameter(
            "Parameter options conflicts with parameter o2alias"
        ))
    );
    // On a real method: core:src/wallet/rpc/spend.cpp:1197-1241
    assert_eq!(
        prepare(
            "send",
            r#"{"outputs": [], "options": {"add_inputs": true}, "locktime": 5}"#
        ),
        Err(invalid_parameter(
            "Parameter options conflicts with parameter locktime"
        ))
    );
}

/// `core:src/rpc/server.cpp:831-833`: the message carries the parameter's whole name pattern.
#[test]
fn tr040_positional_and_named() {
    let twice = |name: &str| {
        Err(invalid_parameter(&format!(
            "Parameter {name} specified twice both as positional and named argument"
        )))
    };
    assert_eq!(transform(r#"{"args": [1], "a": 1}"#, ABC), twice("a"));
    assert_eq!(transform(r#"{"args": [1, 2], "b": 1}"#, ABC), twice("b"));
    assert_eq!(
        transform(r#"{"args": [1, 2, 3, 4], "c": 1}"#, ABC),
        twice("c")
    );
    // The FIRST parameter given by name decides, even when a later one is the one overlapped.
    assert_eq!(
        transform(r#"{"args": [1, 2, 3], "c": 1, "b": 1}"#, ABC),
        twice("b")
    );
    // Exactly reaching it is not an overlap.
    assert_eq!(
        transform(r#"{"args": [1, 2], "c": 3}"#, ABC),
        Ok("[1,2,3]".to_owned())
    );
    assert_eq!(
        transform(r#"{"args": [1], "c": 3}"#, ABC),
        Ok("[1,null,3]".to_owned())
    );
    // An alias in the request, the whole pattern in the message.
    assert_eq!(
        prepare("getblock", r#"{"args": ["00", 1], "verbose": 2}"#),
        twice("verbosity|verbose")
    );
    // Named-only parameters count as their options object.
    assert_eq!(
        transform(r#"{"args": [1, {}], "o1": 1}"#, WITH_OPTIONS),
        twice("options")
    );
    assert_eq!(
        prepare(
            "send",
            r#"{"args": [[], 6, "economical", 1, {"psbt": true}], "add_inputs": true}"#
        ),
        twice("options")
    );
}

/// `core:src/rpc/server.cpp:842-844`. Recorded: `named_unknown_key`.
#[test]
fn tr040_an_unknown_name() {
    assert_eq!(
        transform(r#"{"a": 1, "nope": 2}"#, ABC),
        Err(invalid_parameter("Unknown named parameter nope"))
    );
    assert_eq!(
        transform(r#"{"A": 1}"#, ABC),
        Err(invalid_parameter("Unknown named parameter A"))
    );
    // A member of an options object is not a name of its own inside another object, and the reverse.
    assert_eq!(
        transform(r#"{"o2": 1, "o2alias": 2}"#, WITH_OPTIONS),
        Err(invalid_parameter("Unknown named parameter o2alias"))
    );

    // Recorded from the binary: getblockhash {"height": 0, "bogus": 1}
    let error = prepare("getblockhash", r#"{"height": 0, "bogus": 1}"#).unwrap_err();
    let (http, body) = recorded_transport("named_unknown_key");
    assert_eq!(
        body,
        format!(
            "{{\"result\":null,\"error\":{},\"id\":1}}\n",
            written(&error.to_value())
        )
    );
    assert_eq!(i64::from(error.http_status()), http);
    assert_eq!(error, invalid_parameter("Unknown named parameter bogus"));
}

/// The one place this crate is not Core (see the crate documentation): with several unknown names Core
/// reports the first of an unordered map. Here it is the last in the request.
#[test]
fn several_unknown_names_report_the_last_one() {
    assert_eq!(
        transform(r#"{"x": 1, "a": 0, "y": 2}"#, ABC),
        Err(invalid_parameter("Unknown named parameter y"))
    );
    assert_eq!(
        prepare("getblockcount", r#"{"x": 1, "args": [], "y": 2}"#),
        Err(invalid_parameter("Unknown named parameter y"))
    );
}

/// The order in which Core finds the errors (`core:src/rpc/server.cpp:754-844`): repeated key, then
/// conflict, then overlap with `args`, then unknown name.
#[test]
fn tr040_order_of_the_errors() {
    assert_eq!(
        transform(
            r#"{"args": [1, 2], "a": 1, "o1": 1, "options": {}, "nope": 1}"#,
            WITH_OPTIONS
        ),
        Err(invalid_parameter(
            "Parameter options conflicts with parameter o1"
        ))
    );
    assert_eq!(
        transform(r#"{"args": [1, 2], "a": 1, "nope": 1}"#, WITH_OPTIONS),
        Err(invalid_parameter(
            "Parameter a specified twice both as positional and named argument"
        ))
    );
    // Arity and types come after all of them (core:src/rpc/server.cpp:885).
    assert_eq!(
        prepare("getblockhash", r#"{"height": "abc", "nope": 1}"#),
        Err(invalid_parameter("Unknown named parameter nope"))
    );
}

// ---------------------------------------------------------------------------------------------------------
// TR-040: what the transformation produces
// ---------------------------------------------------------------------------------------------------------

/// Recorded: `named_ok` and `named_args_mix` answered 200 with the same result.
#[test]
fn recorded_named_calls_reach_the_body() {
    assert_eq!(
        prepare("getblockhash", r#"{"height": 0}"#),
        Ok("[0]".to_owned())
    );
    assert_eq!(
        prepare("getblockhash", r#"{"args": [0]}"#),
        Ok("[0]".to_owned())
    );
    let (ok_http, ok_body) = recorded_transport("named_ok");
    let (mix_http, mix_body) = recorded_transport("named_args_mix");
    assert_eq!((ok_http, mix_http), (200, 200));
    assert_eq!(ok_body, mix_body);
}

/// `core:src/rpc/server.cpp:796-808`: nulls between given parameters, none after the last.
#[test]
fn gaps_are_null_and_trailing_gaps_are_absent() {
    assert_eq!(transform("{}", ABC), Ok("[]".to_owned()));
    assert_eq!(transform(r#"{"a": 1}"#, ABC), Ok("[1]".to_owned()));
    assert_eq!(transform(r#"{"b": 1}"#, ABC), Ok("[null,1]".to_owned()));
    assert_eq!(
        transform(r#"{"c": 1}"#, ABC),
        Ok("[null,null,1]".to_owned())
    );
    assert_eq!(
        transform(r#"{"c": 3, "a": 1}"#, ABC),
        Ok("[1,null,3]".to_owned())
    );
    // An explicit null is a given parameter: it is kept, and gaps before it are filled.
    assert_eq!(
        transform(r#"{"c": null}"#, ABC),
        Ok("[null,null,null]".to_owned())
    );
    assert_eq!(transform(r#"{"a": null}"#, ABC), Ok("[null]".to_owned()));
    // Values are copied whole, with a number's text as it came.
    assert_eq!(
        transform(r#"{"b": {"k": [1.50, "x", {"n": null}]}, "a": 1e3}"#, ABC),
        Ok(r#"[1e3,{"k":[1.50,"x",{"n":null}]}]"#.to_owned())
    );
    assert_eq!(transform("{}", &[]), Ok("[]".to_owned()));
}

/// `core:src/rpc/server.cpp:782-794`, `:820-823`.
#[test]
fn named_only_parameters_become_the_options_object() {
    assert_eq!(
        transform(r#"{"o1": 1}"#, WITH_OPTIONS),
        Ok(r#"[null,{"o1":1}]"#.to_owned())
    );
    // Members keep the METHOD's order and the request's key, alias or not.
    assert_eq!(
        transform(r#"{"o2alias": 2, "o1": 1, "z": 9}"#, WITH_OPTIONS),
        Ok(r#"[null,{"o1":1,"o2alias":2},9]"#.to_owned())
    );
    assert_eq!(
        transform(r#"{"o2": null}"#, WITH_OPTIONS),
        Ok(r#"[null,{"o2":null}]"#.to_owned())
    );
    // Given directly, the options object is copied as it is, whatever is in it.
    assert_eq!(
        transform(r#"{"options": {"anything": 1, "o1": 2}}"#, WITH_OPTIONS),
        Ok(r#"[null,{"anything":1,"o1":2}]"#.to_owned())
    );
    // Named-only parameters with no positional one after them are dropped (the loop ends first).
    assert_eq!(
        transform(r#"{"o": 1}"#, &[("a", false), ("o", true)]),
        Ok("[]".to_owned())
    );

    // On real methods. `send`: core:src/wallet/rpc/spend.cpp:1185-1241.
    assert_eq!(
        prepare("send", r#"{"outputs": [], "add_inputs": true}"#),
        Ok(r#"[[],null,null,null,{"add_inputs":true}]"#.to_owned())
    );
    assert_eq!(
        prepare(
            "send",
            r#"{"args": [[]], "replaceable": true, "inputs": []}"#
        ),
        Ok(r#"[[],null,null,null,{"inputs":[],"replaceable":true}]"#.to_owned())
    );
    assert_eq!(
        prepare("send", r#"{"outputs": [], "version": 3, "psbt": true}"#),
        Ok(r#"[[],null,null,null,{"psbt":true},3]"#.to_owned())
    );
    // `fundrawtransaction`: the options object sits between two positional parameters.
    assert_eq!(
        prepare(
            "fundrawtransaction",
            r#"{"hexstring": "00", "feeRate": 1, "iswitness": true}"#
        ),
        Ok(r#"["00",{"feeRate":1},true]"#.to_owned())
    );
    assert_eq!(
        prepare(
            "fundrawtransaction",
            r#"{"hexstring": "00", "iswitness": true}"#
        ),
        Ok(r#"["00",null,true]"#.to_owned())
    );
}

/// `also_positional` (`core:src/rpc/util.h:174-182`): where a positional parameter has the member's
/// name, the name is in `argNames` twice and the entry that comes first claims a named value. In Core
/// 32.1 that is the positional parameter. `FundTxDoc` (`core:src/wallet/rpc/spend.cpp:441-443`) sets the
/// flag for every method that uses it, also those without the positional twin.
#[test]
fn a_name_shared_with_an_option_goes_to_the_position() {
    assert_eq!(
        prepare("send", r#"{"outputs": [], "conf_target": 6}"#),
        Ok("[[],6]".to_owned())
    );
    assert_eq!(
        prepare("send", r#"{"outputs": [], "fee_rate": 1.5}"#),
        Ok("[[],null,null,1.5]".to_owned())
    );
    assert_eq!(
        prepare("sendall", r#"{"recipients": [], "conf_target": 6}"#),
        Ok("[[],6]".to_owned())
    );
    // No positional `conf_target` here: the flag is set, and the value is an ordinary member.
    assert_eq!(
        prepare(
            "fundrawtransaction",
            r#"{"hexstring": "00", "conf_target": 6}"#
        ),
        Ok(r#"["00",{"conf_target":6}]"#.to_owned())
    );
    assert_eq!(
        prepare(
            "walletcreatefundedpsbt",
            r#"{"outputs": [], "estimate_mode": "x"}"#
        ),
        Ok(r#"[null,[],null,{"estimate_mode":"x"}]"#.to_owned())
    );
    let (mut with_twin, mut without) = (Vec::new(), Vec::new());
    for m in methods() {
        for (at, options) in m.args.iter().enumerate() {
            for member in options
                .members
                .iter()
                .filter(|member| member.also_positional)
            {
                match m.args.iter().position(|a| a.names == member.names) {
                    Some(position) => {
                        assert!(position < at, "{}: {}", m.name, member.names);
                        with_twin.push(m.name);
                    }
                    None => without.push(m.name),
                }
            }
        }
    }
    assert_eq!(
        with_twin,
        ["send", "send", "send", "sendall", "sendall", "sendall"]
    );
    assert_eq!(
        without,
        [
            "fundrawtransaction",
            "fundrawtransaction",
            "walletcreatefundedpsbt",
            "walletcreatefundedpsbt"
        ]
    );
}

/// `core:src/rpc/server.cpp:773-780`: the first alias of the pattern that the request has is taken; a
/// second one is then a name nobody claims.
#[test]
fn aliases() {
    assert_eq!(
        prepare("getblock", r#"{"blockhash": "00", "verbosity": 2}"#),
        Ok(r#"["00",2]"#.to_owned())
    );
    assert_eq!(
        prepare("getblock", r#"{"blockhash": "00", "verbose": 2}"#),
        Ok(r#"["00",2]"#.to_owned())
    );
    assert_eq!(
        prepare(
            "getblock",
            r#"{"blockhash": "00", "verbose": 2, "verbosity": 1}"#
        ),
        Err(invalid_parameter("Unknown named parameter verbose"))
    );
    assert_eq!(
        prepare("getrawtransaction", r#"{"txid": "00", "verbose": true}"#),
        Ok(r#"["00",true]"#.to_owned())
    );
    let list = [("first|second|third", false)];
    assert_eq!(transform(r#"{"third": 3}"#, &list), Ok("[3]".to_owned()));
    assert_eq!(
        transform(r#"{"third": 3, "second": 2}"#, &list),
        Err(invalid_parameter("Unknown named parameter third"))
    );
    // The pattern as a whole is not a name.
    assert_eq!(
        transform(r#"{"first|second|third": 1}"#, &list),
        Err(invalid_parameter(
            "Unknown named parameter first|second|third"
        ))
    );
}

/// `core:src/rpc/server.cpp:825-840`.
#[test]
fn the_args_member() {
    assert_eq!(
        transform(r#"{"args": [1, 2, 3]}"#, ABC),
        Ok("[1,2,3]".to_owned())
    );
    assert_eq!(transform(r#"{"args": []}"#, ABC), Ok("[]".to_owned()));
    assert_eq!(
        transform(r#"{"args": [], "b": 2}"#, ABC),
        Ok("[null,2]".to_owned())
    );
    assert_eq!(
        transform(r#"{"b": 2, "args": [null]}"#, ABC),
        Ok("[null,2]".to_owned())
    );
    // More positional values than parameters pass through; the count check comes later.
    assert_eq!(
        transform(r#"{"args": [1, 2, 3, 4, 5]}"#, ABC),
        Ok("[1,2,3,4,5]".to_owned())
    );
    assert_eq!(
        prepare("getblock", r#"{"args": ["00", 1, 2]}"#)
            .unwrap_err()
            .code,
        RpcErrorCode::MiscError
    );
    // An `args` that is not an array is dropped without a word (`:829-830`).
    for dropped in ["5", "null", r#"{"a": 1}"#, r#""x""#, "true"] {
        assert_eq!(
            transform(&format!(r#"{{"args": {dropped}, "b": 2}}"#), ABC),
            Ok("[null,2]".to_owned()),
            "{dropped}"
        );
    }
    assert_eq!(
        prepare("getblock", r#"{"args": 5, "blockhash": "00"}"#),
        Ok(r#"["00"]"#.to_owned())
    );
    // Unless the method has a parameter called `args`, which then claims it.
    let own = [("x", false), ("args", false)];
    assert_eq!(
        transform(r#"{"args": [7, 8]}"#, &own),
        Ok("[null,[7,8]]".to_owned())
    );
    assert_eq!(
        transform(r#"{"args": 5, "x": 1}"#, &own),
        Ok("[1,5]".to_owned())
    );
}

/// [`plan_named_arguments`] says where each value comes from, by member index.
#[test]
fn the_plan_names_its_sources() {
    let plan = |params: &str, list: &[(&'static str, bool)]| {
        plan_named_arguments(&json(params), &names(list)).unwrap()
    };
    assert_eq!(plan("{}", ABC), []);
    assert_eq!(
        plan(r#"{"c": 1, "a": 2}"#, ABC),
        [Slot::Member(1), Slot::Null, Slot::Member(0)]
    );
    assert_eq!(
        plan(
            r#"{"z": 0, "o2alias": 1, "args": [5], "o1": 2}"#,
            WITH_OPTIONS
        ),
        [
            Slot::Positional(0),
            Slot::Options(vec![3, 1]),
            Slot::Member(0)
        ]
    );
    assert_eq!(
        plan(r#"{"args": [5, 6, 7, 8, 9]}"#, ABC),
        [0, 1, 2, 3, 4].map(Slot::Positional)
    );
    assert_eq!(plan(r#"{"args": 5}"#, ABC), []);
}

/// Core calls `transformNamedArguments` for an object only; `getKeys` would throw for anything else
/// (`core:src/univalue/lib/univalue_get.cpp:46`), which `ExecuteCommand` reports as -3.
#[test]
fn anything_but_an_object_is_not_transformed() {
    for (params, got) in [
        ("[1, 2]", "array"),
        ("null", "null"),
        ("1", "number"),
        (r#""a""#, "string"),
    ] {
        let expected = RpcError::new(
            RpcErrorCode::TypeError,
            format!("JSON value of type {got} is not of expected type object"),
        );
        assert_eq!(transform(params, ABC), Err(expected.clone()));
        assert_eq!(
            plan_named_arguments(&json(params), &names(ABC)),
            Err(expected)
        );
    }
    // `prepare` passes an array on as it is, without copying it.
    let params = json(r#"["00", 1]"#);
    let prepared = method("getblock").unwrap().prepare(&params).unwrap();
    assert!(matches!(prepared, Cow::Borrowed(p) if std::ptr::eq(p, &params)));
    let named = json(r#"{"blockhash": "00"}"#);
    assert!(matches!(
        method("getblock").unwrap().prepare(&named).unwrap(),
        Cow::Owned(_)
    ));
}

/// `Method::arg_names` is `GetArgNames` (`core:src/rpc/util.cpp:754-767`): members first, then their
/// options object.
#[test]
fn arg_names_put_members_before_their_options_object() {
    let list = method("fundrawtransaction").unwrap().arg_names();
    let position = |name: &str| list.iter().position(|a| a.names == name).unwrap();
    assert_eq!(position("hexstring"), 0);
    assert!(!list[0].named_only);
    let options = position("options");
    assert!(list[1..options].iter().all(|a| a.named_only));
    assert!(position("feeRate") < options && position("solving_data") < options);
    assert!(!list[options].named_only);
    assert_eq!(position("iswitness"), options + 1);
    assert_eq!(list.len(), options + 2);
    assert_eq!(
        arg_names(method("stop").unwrap().args),
        names(&[("wait", false)])
    );
    assert_eq!(method("getblockcount").unwrap().arg_names(), []);
}

// ---------------------------------------------------------------------------------------------------------
// TR-041 and TR-042: count
// ---------------------------------------------------------------------------------------------------------

const REQ_OPT_REQ_OPT: [Arg; 4] = [
    arg("a", ArgKind::Str, false),
    arg("b", ArgKind::Num, true),
    arg("c", ArgKind::Bool, false),
    arg("d", ArgKind::Arr, true),
];

/// `core:src/rpc/util.cpp:742-752`.
#[test]
fn is_valid_num_args_counts_up_to_the_last_required_argument() {
    let valid: Vec<bool> = (0..=6)
        .map(|n| is_valid_num_args(&REQ_OPT_REQ_OPT, n))
        .collect();
    assert_eq!(valid, [false, false, false, true, true, false, false]);
    assert!(is_valid_num_args(&[], 0));
    assert!(!is_valid_num_args(&[], 1));
    let optional_only = [arg("x", ArgKind::Str, true), arg("y", ArgKind::Str, true)];
    assert_eq!(
        (0..=3)
            .map(|n| is_valid_num_args(&optional_only, n))
            .collect::<Vec<_>>(),
        [true, true, true, false]
    );
    assert!(!is_valid_num_args(&optional_only, usize::MAX));
    // On the table: `prioritisetransaction` has an optional argument before its last required one.
    let m = method("prioritisetransaction").unwrap();
    assert_eq!(
        (0..=4).map(|n| m.is_valid_num_args(n)).collect::<Vec<_>>(),
        [false, false, false, true, false]
    );
}

/// `core:src/rpc/util.cpp:653-655`, reported by `core:src/rpc/server.cpp:891-892`: -1 with the whole
/// help text. Core's rpc_help.py asserts it for `help foo bar` (in `tests/core_vectors.rs`).
#[test]
fn tr042_a_wrong_count_answers_the_help_text() {
    for m in methods() {
        let too_many = Value::read(format!("[{}null]", "null,".repeat(m.args.len()))).unwrap();
        assert_eq!(too_many.len(), m.args.len() + 1);
        let error = m.prepare(&too_many).unwrap_err();
        assert_eq!(
            error,
            RpcError::new(RpcErrorCode::MiscError, m.help),
            "{}",
            m.name
        );
        assert_eq!(error.http_status(), 500);
    }
    let getblock = method("getblock").unwrap();
    for params in [
        "[]",
        "{}",
        r#"{"args": []}"#,
        r#"["00", 1, 2]"#,
        r#"{"args": ["00", 1, 2]}"#,
    ] {
        assert_eq!(
            getblock.prepare(&json(params)),
            Err(RpcError::new(RpcErrorCode::MiscError, getblock.help)),
            "{params}"
        );
    }
    assert!(
        getblock
            .help
            .starts_with("getblock \"blockhash\" ( verbosity )\n\n")
    );
    assert_eq!(
        check_arguments(&REQ_OPT_REQ_OPT, "the help", &json("[]")),
        Err(RpcError::new(RpcErrorCode::MiscError, "the help"))
    );
}

/// TR-041: a null counts as a value (`core:src/rpc/util.cpp:653`, `request.params.size()`), and a hidden
/// argument counts as an argument (`:751`, `m_args.size()`).
#[test]
fn tr041_nulls_and_hidden_arguments_count() {
    // Recorded: `null_positional`, getnewaddress [null, null], answered without an error.
    assert_eq!(
        prepare("getnewaddress", "[null, null]"),
        Ok("[null,null]".to_owned())
    );
    assert_eq!(
        prepare("getnewaddress", "[null, null, null]")
            .unwrap_err()
            .code,
        RpcErrorCode::MiscError
    );
    assert_eq!(
        prepare("getblockcount", "[null]").unwrap_err().code,
        RpcErrorCode::MiscError
    );
    // `stop` documents no argument and takes one (core:src/rpc/server.cpp:166).
    assert_eq!(prepare("stop", "[]"), Ok("[]".to_owned()));
    assert_eq!(prepare("stop", "[1000]"), Ok("[1000]".to_owned()));
    assert_eq!(prepare("stop", "[null]"), Ok("[null]".to_owned()));
    assert_eq!(prepare("stop", r#"{"wait": 5}"#), Ok("[5]".to_owned()));
    assert_eq!(
        prepare("stop", "[1000, 1]").unwrap_err().code,
        RpcErrorCode::MiscError
    );
    // A gap the transformation filled is a null like any other.
    assert_eq!(
        prepare("prioritisetransaction", r#"{"txid": "00", "fee_delta": 5}"#),
        Ok(r#"["00",null,5]"#.to_owned())
    );
    // Leaving out a trailing required argument by name is a count error, not a type error.
    assert_eq!(
        prepare("prioritisetransaction", r#"{"txid": "00"}"#)
            .unwrap_err()
            .code,
        RpcErrorCode::MiscError
    );
}

// ---------------------------------------------------------------------------------------------------------
// TR-041 and TR-042: types
// ---------------------------------------------------------------------------------------------------------

/// Recorded: `v1_type_error` (HTTP 500) and `v2_type_error` (HTTP 200, the envelope's choice), the
/// answers to getblockhash ["abc"].
#[test]
fn tr042_the_recorded_type_error() {
    let error = prepare("getblockhash", r#"["abc"]"#).unwrap_err();
    assert_eq!(error.code, RpcErrorCode::TypeError);
    assert_eq!(
        message(&error),
        "Wrong type passed:\n{\n    \"Position 1 (height)\": \"JSON value of type string is not of expected type number\"\n}"
    );
    let (v1_http, v1_body) = recorded_transport("v1_type_error");
    assert_eq!(
        v1_body,
        format!(
            "{{\"result\":null,\"error\":{},\"id\":1}}\n",
            written(&error.to_value())
        )
    );
    assert_eq!(i64::from(error.http_status()), v1_http);
    let (v2_http, v2_body) = recorded_transport("v2_type_error");
    assert_eq!(
        v2_body,
        format!(
            "{{\"jsonrpc\":\"2.0\",\"error\":{},\"id\":1}}\n",
            written(&error.to_value())
        )
    );
    assert_eq!(v2_http, 200);
}

/// `core:src/rpc/util.cpp:656-666`: every mismatch is listed, in argument order, under
/// `Position <n> (<names>)`; the object is printed with an indent of 4.
#[test]
fn tr042_all_mismatches_are_listed_in_order() {
    let args = [
        arg("first", ArgKind::Str, false),
        arg("second|alias", ArgKind::Num, true),
        arg("third", ArgKind::Bool, true),
        arg("fourth", ArgKind::Obj, true),
    ];
    let error = check_arguments(&args, "help", &json(r#"[1, "x", null, []]"#)).unwrap_err();
    assert_eq!(error.code, RpcErrorCode::TypeError);
    assert_eq!(
        message(&error),
        concat!(
            "Wrong type passed:\n",
            "{\n",
            "    \"Position 1 (first)\": \"JSON value of type number is not of expected type string\",\n",
            "    \"Position 2 (second|alias)\": \"JSON value of type string is not of expected type number\",\n",
            "    \"Position 4 (fourth)\": \"JSON value of type array is not of expected type object\"\n",
            "}"
        )
    );
    // A missing trailing value is checked as null: optional ones pass.
    assert_eq!(check_arguments(&args, "help", &json(r#"["s"]"#)), Ok(()));
}

/// `ExpectedType` and `MatchesType` (`core:src/rpc/util.cpp:874-919`): every kind against every JSON
/// type, required and optional, checked and unchecked.
#[test]
fn every_kind_against_every_json_type() {
    // core:src/rpc/util.cpp:877-904, written out
    let expected = |kind: ArgKind| match kind {
        ArgKind::Obj | ArgKind::ObjNamedParams | ArgKind::ObjUserKeys => Some(VType::Obj),
        ArgKind::Arr => Some(VType::Arr),
        ArgKind::Str | ArgKind::StrHex => Some(VType::Str),
        ArgKind::Num => Some(VType::Num),
        ArgKind::Bool => Some(VType::Bool),
        ArgKind::Amount | ArgKind::Range => None,
    };
    let values = [
        ("null", VType::Null),
        ("{}", VType::Obj),
        ("[]", VType::Arr),
        (r#""s""#, VType::Str),
        ("1", VType::Num),
        ("true", VType::Bool),
        ("false", VType::Bool),
        ("-1.5e3", VType::Num),
        (r#"{"a": [1]}"#, VType::Obj),
    ];
    let mut checked = 0;
    for kind in ArgKind::ALL {
        assert_eq!(kind.expected_type(), expected(kind));
        for optional in [false, true] {
            for skip_type_check in [false, true] {
                let argument = Arg {
                    skip_type_check,
                    ..arg("x|y", kind, optional)
                };
                for (text, vtype) in values {
                    let value = json(text);
                    assert_eq!(value.vtype(), vtype);
                    let passes = skip_type_check
                        || (optional && vtype == VType::Null)
                        || expected(kind).is_none_or(|want| want == vtype);
                    let result = check_arguments(&[argument], "help", &json(&format!("[{text}]")));
                    assert_eq!(
                        argument.matches_type(&value).is_ok(),
                        passes,
                        "{kind:?} {text}"
                    );
                    if passes {
                        assert_eq!(result, Ok(()), "{kind:?} {optional} {text}");
                    } else {
                        let want = expected(kind).unwrap();
                        let text = format!(
                            "Wrong type passed:\n{{\n    \"Position 1 (x|y)\": \"JSON value of type {} is not of expected type {}\"\n}}",
                            vtype.name(),
                            want.name()
                        );
                        assert_eq!(result, Err(RpcError::new(RpcErrorCode::TypeError, text)));
                    }
                    checked += 1;
                }
            }
        }
    }
    assert_eq!(checked, 10 * 2 * 2 * 9);
    // The names Core's texts use for the six JSON types (core:src/univalue/lib/univalue.cpp:217).
    let names: Vec<&str> = [
        VType::Null,
        VType::Bool,
        VType::Obj,
        VType::Arr,
        VType::Str,
        VType::Num,
    ]
    .iter()
    .map(|t| t.name())
    .collect();
    assert_eq!(
        names,
        ["null", "bool", "object", "array", "string", "number"]
    );
}

/// TR-041 (`core:src/rpc/util.cpp:911`): null passes for an optional argument in every position, and
/// for a required one only where the kind is not checked.
#[test]
fn tr041_null_in_every_position() {
    let null_error = |position: usize, name: &str, want: &str| {
        RpcError::new(
            RpcErrorCode::TypeError,
            format!(
                "Wrong type passed:\n{{\n    \"Position {position} ({name})\": \"JSON value of type null is not of expected type {want}\"\n}}"
            ),
        )
    };
    let check = |params: &str| check_arguments(&REQ_OPT_REQ_OPT, "help", &json(params));
    assert_eq!(check(r#"["a", 1, true, []]"#), Ok(()));
    assert_eq!(
        check(r#"[null, 1, true, []]"#),
        Err(null_error(1, "a", "string"))
    );
    assert_eq!(check(r#"["a", null, true, []]"#), Ok(()));
    assert_eq!(
        check(r#"["a", 1, null, []]"#),
        Err(null_error(3, "c", "bool"))
    );
    assert_eq!(check(r#"["a", 1, true, null]"#), Ok(()));
    assert_eq!(check(r#"["a", null, true, null]"#), Ok(()));
    assert_eq!(check(r#"["a", null, true]"#), Ok(()));

    // On the table. A required string: rpc_invalid_address_message.py:105 is in tests/core_vectors.rs.
    assert_eq!(
        prepare("sendtoaddress", r#"[null, 1]"#),
        Err(null_error(1, "address", "string"))
    );
    // A required AMOUNT is not checked here at all: null, a bool and a string all reach the body, where
    // AmountFromValue answers (tests/amount.rs).
    for amount in ["null", "true", r#""1""#, "1", "[]"] {
        assert!(
            prepare("sendtoaddress", &format!(r#"["a", {amount}]"#)).is_ok(),
            "{amount}"
        );
    }
    // The one RANGE of the table, optional: core:src/rpc/output_script.cpp, `deriveaddresses`.
    for range in ["null", r#""x""#, "{}", "[0, 2]", "5"] {
        assert!(
            prepare("deriveaddresses", &format!(r#"["d", {range}]"#)).is_ok(),
            "{range}"
        );
    }
    // An optional argument before a required one may be null; the required one may not.
    assert_eq!(
        prepare("prioritisetransaction", r#"["00", null, 5]"#),
        Ok(r#"["00",null,5]"#.to_owned())
    );
    assert_eq!(
        prepare("prioritisetransaction", r#"["00", null, null]"#),
        Err(null_error(3, "fee_delta", "number"))
    );
    assert_eq!(
        prepare("sendmany", r#"[null, {}]"#),
        Ok("[null,{}]".to_owned())
    );
    assert_eq!(
        prepare("sendmany", r#"{"amounts": {}}"#),
        Ok("[null,{}]".to_owned())
    );
    // skip_type_check: `getblockstats hash_or_height` takes anything, null included, though required.
    for anything in ["null", "[]", "{}", "true", r#""00""#, "7"] {
        assert!(
            prepare("getblockstats", &format!("[{anything}]")).is_ok(),
            "{anything}"
        );
    }
    // A named call that leaves out a leading required argument: the gap is a null of the wrong type.
    assert_eq!(
        prepare("getblock", r#"{"verbosity": 1}"#),
        Err(null_error(1, "blockhash", "string"))
    );
}

// ---------------------------------------------------------------------------------------------------------
// Bytes, size and privacy
// ---------------------------------------------------------------------------------------------------------

/// Parameters can hold private keys: no message may carry a value. Core's texts carry names and types.
#[test]
fn no_error_message_contains_a_parameter_value() {
    let secret = "PRIVATE-KEY-MATERIAL-THAT-MUST-NOT-BE-ECHOED";
    let cases = [
        (
            "signrawtransactionwithkey",
            format!(r#"["{secret}", "{secret}"]"#),
        ),
        (
            "signrawtransactionwithkey",
            format!(r#"{{"hexstring": "00", "privkeys": "{secret}"}}"#),
        ),
        ("importdescriptors", format!(r#"["{secret}"]"#)),
        (
            "importdescriptors",
            format!(r#"{{"requests": "{secret}", "bogus": "{secret}"}}"#),
        ),
        ("importdescriptors", format!(r#"[[], "{secret}"]"#)),
        ("walletpassphrase", format!(r#"[["{secret}"], "{secret}"]"#)),
        (
            "walletpassphrase",
            format!(r#"{{"passphrase": "{secret}", "passphrase": "{secret}"}}"#),
        ),
        (
            "send",
            format!(r#"{{"args": ["{secret}"], "outputs": "{secret}"}}"#),
        ),
        (
            "send",
            format!(r#"{{"options": "{secret}", "psbt": "{secret}"}}"#),
        ),
    ];
    for (name, params) in cases {
        let error = method(name).unwrap().prepare(&json(&params)).unwrap_err();
        assert!(!message(&error).contains(secret), "{name} {params}");
        assert!(!format!("{error}").contains(secret));
        assert!(!error.message.windows(7).any(|w| w == b"PRIVATE"));
        assert!(!written(&error.to_value()).contains(secret));
    }
}

/// Keys are bytes in Core and are copied into the message as they are.
#[test]
fn a_key_that_is_not_utf8_is_reported_in_bytes() {
    let mut params = Value::object();
    params
        .push_kv_end(vec![0xff, 0xfe, b'k'], Value::int(1))
        .unwrap();
    let error = method("getblockcount")
        .unwrap()
        .prepare(&params)
        .unwrap_err();
    assert_eq!(error.code, RpcErrorCode::InvalidParameter);
    assert_eq!(error.message, b"Unknown named parameter \xff\xfek");
    assert_eq!(
        format!("{error}"),
        "-8: Unknown named parameter \u{fffd}\u{fffd}k"
    );
    params
        .push_kv_end(vec![0xff, 0xfe, b'k'], Value::int(2))
        .unwrap();
    let error = method("getblockcount")
        .unwrap()
        .prepare(&params)
        .unwrap_err();
    assert_eq!(
        error.message,
        b"Parameter \xff\xfek specified multiple times"
    );
    // A key with a NUL, a quote and a newline: `to_value` escapes for JSON, the message does not.
    let odd = json(r#"{"a\u0000\"\n": 1}"#);
    let error = method("getblockcount").unwrap().prepare(&odd).unwrap_err();
    assert_eq!(error.message, b"Unknown named parameter a\0\"\n");
    assert_eq!(
        written(&error.to_value()),
        r#"{"code":-8,"message":"Unknown named parameter a\u0000\"\n"}"#
    );
}

/// Nothing here is quadratic in the request or recurses on it.
#[test]
fn large_requests() {
    let n = 100_000;
    let mut params = Value::object();
    for i in 0..n {
        params
            .push_kv_end(format!("key{i}"), Value::int(i))
            .unwrap();
    }
    let error = method("send").unwrap().prepare(&params).unwrap_err();
    assert_eq!(
        error,
        invalid_parameter(&format!("Unknown named parameter key{}", n - 1))
    );
    params.push_kv_end("key0", Value::NULL).unwrap();
    let error = method("send").unwrap().prepare(&params).unwrap_err();
    assert_eq!(
        error,
        invalid_parameter("Parameter key0 specified multiple times")
    );

    let mut positional = Value::array();
    positional.push_all((0..n).map(Value::int)).unwrap();
    let mut with_args = Value::object();
    with_args.push_kv_end("args", positional.clone()).unwrap();
    let plan = plan_named_arguments(&with_args, &method("echo").unwrap().arg_names()).unwrap();
    assert_eq!(plan.len(), 100_000);
    assert_eq!(
        method("echo")
            .unwrap()
            .prepare(&with_args)
            .unwrap_err()
            .code,
        RpcErrorCode::MiscError
    );
    assert_eq!(
        method("echo")
            .unwrap()
            .prepare(&positional)
            .unwrap_err()
            .code,
        RpcErrorCode::MiscError
    );
}

/// Every method accepts its own shortest valid call shape or rejects it with a type error, never with
/// anything else, and never panics: a smoke run of `prepare` over the whole table.
#[test]
fn every_method_handles_empty_and_null_calls() {
    for m in methods() {
        let (no_params, no_members) = (json("[]"), json("{}"));
        let empty = m.prepare(&no_params);
        let named_empty = m.prepare(&no_members);
        let required = m
            .args
            .iter()
            .rposition(|a| !a.optional)
            .map_or(0, |i| i + 1);
        if required == 0 {
            assert_eq!(empty.as_deref().map(|v| v.len()), Ok(0), "{}", m.name);
            assert_eq!(named_empty.as_deref().map(|v| v.len()), Ok(0), "{}", m.name);
        } else {
            assert_eq!(empty.unwrap_err().message, m.help.as_bytes(), "{}", m.name);
            assert_eq!(
                named_empty.unwrap_err().message,
                m.help.as_bytes(),
                "{}",
                m.name
            );
        }
        let all_null = json(&format!("[{}]", vec!["null"; m.args.len()].join(",")));
        match m.prepare(&all_null) {
            Ok(_) => {}
            Err(error) => {
                assert_eq!(error.code, RpcErrorCode::TypeError, "{}", m.name);
                assert!(message(&error).starts_with("Wrong type passed:\n{\n    \"Position "));
            }
        }
    }
}
