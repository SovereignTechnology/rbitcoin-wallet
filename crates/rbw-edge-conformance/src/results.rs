//! Core's description of every method's result, and a result held against it: Core's `-rpcdoccheck`
//! (`core:src/rpc/util.cpp:671-690`), which its functional tests start every node with
//! (`spec/09-conformance.md` CF-050).
//!
//! The descriptions are the OpenRPC document that `getopenrpcinfo` of the pinned release gives, which holds of a
//! result what `RPCResult::MatchesType` (`core:src/rpc/util.cpp:1152-1216`) looks at: the type of every value, the
//! members an object must have, the ones it may have and no others (`core:src/rpc/server.cpp:441-528`).

use rbw_json::{VType, Value};

/// `getopenrpcinfo` of Bitcoin Core 32.1, as the probe stored it (`conformance/probes/core-32.1/probe.py`).
const OPENRPC: &str = include_str!("../../../conformance/probes/core-32.1/results/openrpc.json");

/// What a value may be.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Schema {
    /// Anything.
    Any,
    /// A string, a number, a boolean or null.
    Of(VType),
    /// `false`, the other shape of a member that is an object (`scanning` of `getwalletinfo`).
    False,
    /// An array. Past the last description that one is used again.
    Array(Vec<Schema>),
    /// An object with these members: the name, whether it must be there, and what it may be.
    Object(Vec<(Vec<u8>, bool, Schema)>),
    /// An object with any names and one kind of value.
    Map(Box<Schema>),
    /// One of these.
    OneOf(Vec<Schema>),
}

impl Schema {
    /// Reads a schema of the document; `None` for one it does not write.
    fn read(json: &Value) -> Option<Self> {
        let all = |list: &Value| {
            list.values()
                .iter()
                .map(Self::read)
                .collect::<Option<Vec<_>>>()
        };
        let one_of = json.find_value("oneOf");
        if one_of.is_array() {
            return all(one_of).map(Self::OneOf);
        }
        if json.exists("const") {
            return json.find_value("const").is_false().then_some(Self::False);
        }
        let named = json.find_value("type");
        if named.is_null() {
            // `{}`: `Type::ANY`. Anything else without a type is not known here.
            let empty = json.is_object() && json.keys().iter().all(|key| key == b"description");
            return empty.then_some(Self::Any);
        }
        Some(match named.get_str().ok()? {
            "string" => Self::Of(VType::Str),
            "number" => Self::Of(VType::Num),
            "boolean" => Self::Of(VType::Bool),
            "null" => Self::Of(VType::Null),
            "array" => {
                let items = json.find_value("items");
                Self::Array(if items.is_array() {
                    all(items)?
                } else {
                    vec![Self::read(items)?]
                })
            }
            "object" => {
                let others = json.find_value("additionalProperties");
                if others.is_object() {
                    return Self::read(others).map(|inner| Self::Map(Box::new(inner)));
                }
                if !others.is_false() {
                    return None;
                }
                let required = json.find_value("required");
                let properties = json.find_value("properties");
                Self::Object(
                    properties
                        .keys()
                        .iter()
                        .zip(properties.values())
                        .map(|(key, inner)| {
                            let must = required.values().iter().any(|name| name.val_bytes() == key);
                            Some((key.clone(), must, Self::read(inner)?))
                        })
                        .collect::<Option<Vec<_>>>()?,
                )
            }
            _ => return None,
        })
    }

    /// The type to name when the value is of another one.
    fn vtype(&self) -> Option<VType> {
        match self {
            Self::Any | Self::OneOf(_) => None,
            Self::Of(vtype) => Some(*vtype),
            Self::False => Some(VType::Bool),
            Self::Array(_) => Some(VType::Arr),
            Self::Object(_) | Self::Map(_) => Some(VType::Obj),
        }
    }

    /// Port of `RPCResult::MatchesType`: nothing when `value` is what is described, else what is not, by place. The
    /// answer names members and types and holds no value.
    fn mismatch(&self, value: &Value) -> Option<Value> {
        if let Some(wanted) = self.vtype().filter(|wanted| *wanted != value.vtype()) {
            return Some(Value::str(format!(
                "returned type is {}, but declared as {} in doc",
                value.vtype().name(),
                wanted.name()
            )));
        }
        let mut errors = Value::object();
        // `errors` is an object, the only thing `push_kv_end` checks.
        let mut note = |key: &[u8], error: Value| {
            let _ = errors.push_kv_end(key, error);
        };
        match self {
            Self::Any | Self::Of(_) => {}
            Self::False => {
                if !value.is_false() {
                    return Some(Value::str("returned true, but declared as false in doc"));
                }
            }
            Self::Array(inner) => {
                for (i, item) in value.values().iter().enumerate() {
                    let described = inner.get(i).or_else(|| inner.last());
                    if let Some(error) = described.and_then(|inner| inner.mismatch(item)) {
                        note(i.to_string().as_bytes(), error);
                    }
                }
            }
            Self::Map(inner) => {
                for (key, item) in value.keys().iter().zip(value.values()) {
                    if let Some(error) = inner.mismatch(item) {
                        note(key, error);
                    }
                }
            }
            Self::Object(members) => {
                for (i, key) in value.keys().iter().enumerate() {
                    if !members.iter().any(|(name, _, _)| name == key) {
                        note(key, Value::str("key returned that was not in doc"));
                    } else if value.keys().iter().take(i).any(|earlier| earlier == key) {
                        // Not a check of Core's, whose map of the members keeps one of the two.
                        note(key, Value::str("key returned twice"));
                    }
                }
                for (name, must, inner) in members {
                    if !value.exists(name) {
                        if *must {
                            note(
                                name,
                                Value::str("key missing, despite not being optional in doc"),
                            );
                        }
                    } else if let Some(error) = inner.mismatch(value.find_value(name)) {
                        note(name, error);
                    }
                }
            }
            Self::OneOf(choices) => {
                let mut tried = Value::array();
                for choice in choices {
                    // `tried` is an array, the only thing `push` checks.
                    let _ = tried.push(choice.mismatch(value)?);
                }
                return Some(tried);
            }
        }
        (!errors.is_empty()).then_some(errors)
    }
}

/// The descriptions, by method.
pub(crate) struct Results {
    methods: Vec<(Vec<u8>, Schema)>,
}

impl Results {
    /// Reads the stored document; `None` when it is not what the release writes.
    pub(crate) fn of_core() -> Option<Self> {
        let document = Value::read(OPENRPC).ok()?;
        let methods = document
            .find_value("methods")
            .values()
            .iter()
            .map(|method| {
                let name = method.find_value("name").get_str_bytes().ok()?.to_vec();
                if name == b"help" {
                    // Its second description, anything at all, is for `dump_all_command_conversions` and hidden
                    // (`core:src/rpc/server.cpp:135-141`): the document has only the first.
                    return Some((name, Schema::Any));
                }
                let schema = Schema::read(method.find_value("result").find_value("schema"))?;
                Some((name, schema))
            })
            .collect::<Option<Vec<_>>>()?;
        (!methods.is_empty()).then_some(Self { methods })
    }

    fn schema(&self, method: &str) -> Option<&Schema> {
        self.methods
            .iter()
            .find(|(name, _)| name == method.as_bytes())
            .map(|(_, schema)| schema)
    }

    /// Core's text for a result that is not what the method's description says
    /// (`core:src/rpc/util.cpp:683-689`), without the lines that ask to report it to Core. `None` when it is, and for a
    /// method Core's document leaves out: the hidden ones.
    pub(crate) fn mismatch(&self, method: &str, result: &[u8]) -> Option<String> {
        let schema = self.schema(method)?;
        let explain = match Value::read(result) {
            Ok(value) => schema.mismatch(&value)?,
            Err(_) => Value::str("returned something that is no JSON"),
        };
        Some(format!(
            "Internal bug detected: RPC call \"{method}\" returned incorrect type:\n{}",
            String::from_utf8_lossy(&explain.write_pretty(4))
        ))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::{Results, Schema};
    use rbw_json::{VType, Value};

    fn schema(json: &str) -> Schema {
        Schema::read(&Value::read(json).unwrap()).unwrap()
    }

    fn mismatch(schema: &Schema, json: &str) -> Option<String> {
        schema
            .mismatch(&Value::read(json).unwrap())
            .map(|error| String::from_utf8(error.write()).unwrap())
    }

    /// Every method of the document is read, and the shapes Core has are the ones known here.
    #[test]
    fn the_stored_document_is_read_whole() {
        let results = Results::of_core().unwrap();
        assert_eq!(results.methods.len(), 157);
        assert_eq!(
            results.schema("getblockcount"),
            Some(&Schema::Of(VType::Num))
        );
        assert_eq!(results.schema("walletlock"), Some(&Schema::Of(VType::Null)));
        assert_eq!(results.schema("nosuchmethod"), None);
        for unknown in [
            r#"{"type":"integer"}"#,
            r#"{"type":["string","null"]}"#,
            r#"{"const":true}"#,
            r#"{"type":"object"}"#,
            r#"{"type":"array"}"#,
            r#"{"enum":[1]}"#,
            "7",
        ] {
            let read = Schema::read(&Value::read(unknown).unwrap());
            assert_eq!(read, None, "{unknown}");
        }
    }

    /// Every method that a wallet answers has a description.
    #[test]
    fn the_methods_the_front_answers_are_described() {
        use rbw_rpc_model::Owner;
        let results = Results::of_core().unwrap();
        let missing: Vec<&str> = rbw_rpc_model::methods()
            .iter()
            .filter(|method| {
                matches!(
                    method.owner,
                    Owner::Wallet | Owner::Gapfill | Owner::Local | Owner::Rewrite
                )
            })
            .map(|method| method.name)
            .filter(|name| results.schema(name).is_none())
            .collect();
        assert_eq!(missing, ["syncwithvalidationinterfacequeue"]);
    }

    #[test]
    fn a_value_is_held_against_its_description() {
        let object = schema(
            r#"{"type":"object","properties":{"a":{"type":"number"},"b":{"type":"string"}},"additionalProperties":false,"required":["a"]}"#,
        );
        for fits in [r#"{"a":1}"#, r#"{"b":"x","a":-0.5}"#] {
            assert_eq!(mismatch(&object, fits), None, "{fits}");
        }
        for (value, error) in [
            (
                "[]",
                r#""returned type is array, but declared as object in doc""#,
            ),
            (
                "{}",
                r#"{"a":"key missing, despite not being optional in doc"}"#,
            ),
            (
                r#"{"a":"1"}"#,
                r#"{"a":"returned type is string, but declared as number in doc"}"#,
            ),
            (
                r#"{"a":1,"c":null}"#,
                r#"{"c":"key returned that was not in doc"}"#,
            ),
            (r#"{"a":1,"a":2}"#, r#"{"a":"key returned twice"}"#),
        ] {
            assert_eq!(mismatch(&object, value).unwrap(), error, "{value}");
        }

        let list = schema(r#"{"type":"array","items":{"type":"string"}}"#);
        assert_eq!(mismatch(&list, "[]"), None);
        assert_eq!(mismatch(&list, r#"["a","b"]"#), None);
        assert_eq!(
            mismatch(&list, r#"["a",1]"#).unwrap(),
            r#"{"1":"returned type is number, but declared as string in doc"}"#
        );
        let fixed = schema(r#"{"type":"array","items":[{"type":"string"},{"type":"number"}]}"#);
        assert_eq!(mismatch(&fixed, r#"["a",1,2]"#), None);
        assert_eq!(
            mismatch(&fixed, r#"["a",1,"b"]"#).unwrap(),
            r#"{"2":"returned type is string, but declared as number in doc"}"#
        );

        let map = schema(r#"{"type":"object","additionalProperties":{"type":"boolean"}}"#);
        assert_eq!(mismatch(&map, r#"{"x":true,"y":false}"#), None);
        assert_eq!(
            mismatch(&map, r#"{"x":true,"y":0}"#).unwrap(),
            r#"{"y":"returned type is number, but declared as bool in doc"}"#
        );

        let either = schema(r#"{"oneOf":[{"type":"null"},{"const":false},{"type":"number"}]}"#);
        for fits in ["null", "false", "7"] {
            assert_eq!(mismatch(&either, fits), None, "{fits}");
        }
        assert!(mismatch(&either, "true").unwrap().starts_with('['));
        assert_eq!(mismatch(&schema("{}"), r#"{"any":["thing"]}"#), None);
    }

    /// The error a caller gets, in Core's words.
    #[test]
    fn the_text_is_cores() {
        let results = Results::of_core().unwrap();
        assert_eq!(results.mismatch("getblockcount", b"7"), None);
        assert_eq!(results.mismatch("echo", b"[\"a\"]"), None);
        // `help` gives a text, or for `dump_all_command_conversions` a list.
        assert_eq!(results.mismatch("help", b"\"a\""), None);
        assert_eq!(results.mismatch("help", b"[[\"a\",0,\"b\",true]]"), None);
        assert_eq!(
            results.mismatch("syncwithvalidationinterfacequeue", b"7"),
            None
        );
        assert_eq!(
            results.mismatch("getblockcount", b"\"7\"").unwrap(),
            "Internal bug detected: RPC call \"getblockcount\" returned incorrect type:\n\
             \"returned type is string, but declared as number in doc\""
        );
        assert!(
            results
                .mismatch("getblockcount", b"{")
                .unwrap()
                .contains("no JSON")
        );
        let balances = r#"{"mine":{"trusted":0.1,"untrusted_pending":0,"immature":0,"nonmempool":0},"lastprocessedblock":{"hash":"00","height":"7"}}"#;
        assert!(
            results
                .mismatch("getbalances", balances.as_bytes())
                .unwrap()
                .ends_with(
                    "{\n    \"lastprocessedblock\": {\n        \"height\": \"returned type is string, but declared as number in doc\"\n    }\n}"
                )
        );
    }
}
