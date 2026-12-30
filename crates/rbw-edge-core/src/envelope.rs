//! The JSON-RPC envelope: Core's `JSONRPCRequest::parse`, `JSONRPCReplyObj` and `JSONRPCError`
//! (`core:src/rpc/request.cpp:56-81`, `:201-257`; `core:src/rpc/request.h:54-69`) and the status
//! rule of `JSONErrorReply` (`core:src/httprpc.cpp:41-58`). Requirements: `spec/01-transport.md`
//! TR-032 to TR-035.
//!
//! Core reads the whole body into a tree. Here the body stays bytes: `rbw_json::scan_top` and
//! `scan_members` say where the members are, and only `id`, `jsonrpc` and `method` are read into
//! values. `params` is a span, so that a forwarded call can copy each parameter from its source
//! bytes (TR-063, TR-083). The scanner runs the grammar of `Value::read`, so "valid JSON" is the same
//! question either way.

use rbw_coreutil::{SafeChars, sanitize_bytes};
use rbw_http::StatusCode;
use rbw_json::{Member, Span, VType, Value, scan_members};
use rbw_rpc_model::{RpcError, RpcErrorCode};

use crate::log::{Category, Log};

/// Core's `JSONRPCVersion` (`core:src/rpc/request.h:18-21`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Version {
    /// `V1_LEGACY`: no `jsonrpc` member, or `"1.0"`.
    V1Legacy,
    /// `V2`: `"jsonrpc":"2.0"`.
    V2,
}

/// Where a request's `params` are (`core:src/rpc/request.cpp:249-256`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Params {
    /// Absent or `null`: Core makes it an empty array.
    Empty,
    /// An array, at this span of the body.
    Array(Span),
    /// An object, at this span of the body.
    Object(Span),
}

/// An error object and its code: what Core throws as a `UniValue` and `JSONErrorReply` reads the
/// `code` of (`core:src/httprpc.cpp:50`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ErrorObject {
    /// The object's JSON text: `{"code":<int>,"message":<string>}` for an error of the edge, the
    /// node's own bytes for an error of the node (TR-084).
    pub(crate) json: Vec<u8>,
    /// Its `code` member.
    pub(crate) code: i32,
}

impl ErrorObject {
    /// The object of `JSONRPCError` (`core:src/rpc/request.cpp:75-81`) for any code.
    pub(crate) fn new(code: i32, message: impl Into<Vec<u8>>) -> Self {
        let mut error = Value::object();
        // `error` is an object, the only thing `push_kv` checks.
        let _ = error.push_kv("code", Value::int(code.into()));
        let _ = error.push_kv("message", Value::str(message));
        Self {
            json: error.write(),
            code,
        }
    }
}

impl From<RpcError> for ErrorObject {
    fn from(error: RpcError) -> Self {
        Self::new(error.code.code(), error.message)
    }
}

/// What one call came to: Core's `result` or the error it threw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The JSON text of the result.
    Result(Vec<u8>),
    /// The error.
    Error(ErrorObject),
}

impl From<RpcError> for Outcome {
    fn from(error: RpcError) -> Self {
        Self::Error(error.into())
    }
}

/// `JSONRPCError(RPC_INVALID_REQUEST, message)`.
fn invalid_request(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::InvalidRequest, message)
}

/// The status `JSONErrorReply` gives an error by its code (`core:src/httprpc.cpp:49-55`): 400 for
/// `RPC_INVALID_REQUEST`, 404 for `RPC_METHOD_NOT_FOUND`, 500 for every other (TR-034).
pub(crate) const fn error_status(code: i32) -> StatusCode {
    match RpcErrorCode::from_code(code) {
        Some(RpcErrorCode::InvalidRequest) => StatusCode::BAD_REQUEST,
        Some(RpcErrorCode::MethodNotFound) => StatusCode::NOT_FOUND,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// Who is asking, for the line `JSONRPCRequest::parse` logs.
pub(crate) struct Caller<'a> {
    /// The process's log.
    pub(crate) log: &'a Log,
    /// Core's `authUser`: the user name of the request's credentials.
    pub(crate) user: &'a [u8],
    /// Whether it is the graphical interface that started the launcher, which no whitelist holds for (TR-029).
    pub(crate) gui: bool,
    /// Core's `peerAddr`, when `-logips` is on (`core:src/rpc/request.cpp:242`).
    pub(crate) peer: Option<&'a str>,
    /// The wallet the path names, decoded (TR-050); `None` on `/`.
    pub(crate) wallet: Option<&'a [u8]>,
}

/// The part of Core's `JSONRPCRequest` that `parse` fills (`core:src/rpc/request.h:54-69`). One
/// value lives for a whole HTTP request, so in a batch an item that fails to parse is answered with
/// what the items before it left here (TR-035).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JsonRequest {
    /// The compact JSON text of `id`; `None` when the request has none. Core's default is a null
    /// that is present (`core:src/rpc/request.h:57`).
    pub(crate) id: Option<Vec<u8>>,
    /// `m_json_version`; version 1 until a request says otherwise (`core:src/rpc/request.h:65`).
    pub(crate) version: Version,
    /// `strMethod`, bytes as Core's string is.
    pub(crate) method: Vec<u8>,
    /// `params`.
    pub(crate) params: Params,
}

/// The first member called `key`, which is the one `UniValue::find_value` returns
/// (`core:src/univalue/lib/univalue.cpp:232-240`).
fn first<'a>(members: &'a [Member], key: &[u8]) -> Option<&'a Member> {
    members.iter().find(|member| member.key == key)
}

/// The value at a span the scanner gave. Such a span always reads; should it not, the value is null.
fn read(body: &[u8], span: Span) -> Value {
    span.get(body)
        .and_then(|bytes| Value::read(bytes).ok())
        .unwrap_or_default()
}

impl JsonRequest {
    /// A request before anything was parsed: `id` null, version 1.
    pub(crate) fn new() -> Self {
        Self {
            id: Some(b"null".to_vec()),
            version: Version::V1Legacy,
            method: Vec::new(),
            params: Params::Empty,
        }
    }

    /// Core's `IsNotification` (`core:src/rpc/request.h:68`).
    pub(crate) fn is_notification(&self) -> bool {
        self.id.is_none() && self.version == Version::V2
    }

    /// Port of `JSONRPCRequest::parse` (`core:src/rpc/request.cpp:201-257`) for the item of a batch
    /// at `item`: anything but an object is refused before a field of `self` is touched.
    pub(crate) fn parse_item(
        &mut self,
        body: &[u8],
        item: Span,
        vtype: VType,
        caller: &Caller<'_>,
    ) -> Result<(), RpcError> {
        if vtype != VType::Obj {
            return Err(invalid_request("Invalid Request object"));
        }
        // The scanner found an object there, so its members scan.
        let members = scan_members(body, item).unwrap_or_default();
        self.parse(body, &members, caller)
    }

    /// Port of `JSONRPCRequest::parse` (`core:src/rpc/request.cpp:206-256`) from the members of the
    /// request object, in Core's order (TR-032): `id`, `jsonrpc`, `method`, the log line, `params`.
    /// Whatever was set before an error stays set. Members Core does not name are ignored, and of a
    /// name that comes twice the first counts.
    pub(crate) fn parse(
        &mut self,
        body: &[u8],
        members: &[Member],
        caller: &Caller<'_>,
    ) -> Result<(), RpcError> {
        // Parse id now so errors from here on will have the id
        let id = first(members, b"id").map(|member| read(body, member.value));
        self.id = id.as_ref().map(Value::write);

        // Check for JSON-RPC 2.0 (default 1.1)
        self.version = Version::V1Legacy;
        if let Some(jsonrpc) = first(members, b"jsonrpc")
            && jsonrpc.vtype != VType::Null
        {
            if jsonrpc.vtype != VType::Str {
                return Err(invalid_request("jsonrpc field must be a string"));
            }
            self.version = match read(body, jsonrpc.value).val_bytes() {
                b"1.0" => Version::V1Legacy,
                b"2.0" => Version::V2,
                _ => return Err(invalid_request("JSON-RPC version not supported")),
            };
        }

        // Parse method
        let method = match first(members, b"method") {
            None => return Err(invalid_request("Missing method")),
            Some(method) if method.vtype == VType::Null => {
                return Err(invalid_request("Missing method"));
            }
            Some(method) if method.vtype != VType::Str => {
                return Err(invalid_request("Method must be a string"));
            }
            Some(method) => read(body, method.value),
        };
        self.method = method.val_bytes().to_vec();
        caller.log.debug(Category::Rpc, || {
            // `id->getValStr()`: a string's bytes, a number's text, `1` for true, else nothing.
            let log_id = id.as_ref().map_or_else(String::new, |id| {
                sanitize_bytes(id.val_bytes(), SafeChars::Default)
            });
            let mut line = format!(
                "ThreadRPCServer method={} user=",
                sanitize_bytes(&self.method, SafeChars::Default)
            )
            .into_bytes();
            line.extend_from_slice(caller.user);
            if let Some(peer) = caller.peer {
                line.extend_from_slice(format!(" peeraddr={peer}").as_bytes());
            }
            line.extend_from_slice(format!(" id={log_id}").as_bytes());
            line
        });

        // Parse params
        self.params = match first(members, b"params") {
            None => Params::Empty,
            Some(params) => match params.vtype {
                VType::Arr => Params::Array(params.value),
                VType::Obj => Params::Object(params.value),
                VType::Null => Params::Empty,
                _ => return Err(invalid_request("Params must be an array or object")),
            },
        };
        Ok(())
    }

    /// Port of `JSONRPCReplyObj` (`core:src/rpc/request.cpp:56-73`) for this request's id and
    /// version, written compact as `UniValue::write` writes it and appended to `out` (TR-033): a
    /// version 2 reply names its version and carries the result or the error; a version 1 reply
    /// carries both, one of them null; `id` is there when the request had one.
    pub(crate) fn reply_obj(&self, outcome: &Outcome, out: &mut Vec<u8>) {
        out.push(b'{');
        // Add JSON-RPC version number field in v2 only.
        if self.version == Version::V2 {
            out.extend_from_slice(b"\"jsonrpc\":\"2.0\",");
        }
        // Add both result and error fields in v1, even though one will be null.
        // Omit the null field in v2.
        match outcome {
            Outcome::Result(result) => {
                out.extend_from_slice(b"\"result\":");
                out.extend_from_slice(result);
                if self.version == Version::V1Legacy {
                    out.extend_from_slice(b",\"error\":null");
                }
            }
            Outcome::Error(error) => {
                if self.version == Version::V1Legacy {
                    out.extend_from_slice(b"\"result\":null,");
                }
                out.extend_from_slice(b"\"error\":");
                out.extend_from_slice(&error.json);
            }
        }
        if let Some(id) = &self.id {
            out.extend_from_slice(b",\"id\":");
            out.extend_from_slice(id);
        }
        out.push(b'}');
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbw_json::{Top, scan_top};

    fn caller(log: &Log) -> Caller<'_> {
        Caller {
            log,
            user: b"u",
            gui: false,
            peer: None,
            wallet: None,
        }
    }

    /// Parses `body` as a singleton into a fresh request.
    fn parse(body: &str) -> (JsonRequest, Result<(), RpcError>) {
        let log = Log::new();
        let mut jreq = JsonRequest::new();
        let Ok(Top::Object(members)) = scan_top(body.as_bytes()) else {
            panic!("not an object: {body}");
        };
        let result = jreq.parse(body.as_bytes(), &members, &caller(&log));
        (jreq, result)
    }

    fn error_of(body: &str) -> (i32, String) {
        let error = parse(body).1.expect_err(body);
        (error.code.code(), String::from_utf8(error.message).unwrap())
    }

    fn reply(jreq: &JsonRequest, outcome: &Outcome) -> String {
        let mut out = Vec::new();
        jreq.reply_obj(outcome, &mut out);
        String::from_utf8(out).unwrap()
    }

    fn error(code: RpcErrorCode, message: &str) -> Outcome {
        RpcError::new(code, message).into()
    }

    /// Every row of TR-032 (`core:src/rpc/request.cpp:204-256`).
    #[test]
    fn the_request_object_is_parsed_in_cores_order() {
        // step 2: `id` is any JSON value, null included; absent means absent
        for (body, id) in [
            (r#"{"method":"m","id":1}"#, Some("1")),
            (r#"{"method":"m","id":null}"#, Some("null")),
            (r#"{"method":"m","id":"abc"}"#, Some("\"abc\"")),
            (
                r#"{"method":"m","id":[1,{"a":null}]}"#,
                Some(r#"[1,{"a":null}]"#),
            ),
            (r#"{"method":"m","id":1.0e0}"#, Some("1.0e0")),
            (r#"{"method":"m"}"#, None),
            // of two, the first
            (r#"{"id":1,"method":"m","id":2}"#, Some("1")),
        ] {
            let (jreq, result) = parse(body);
            assert_eq!(result, Ok(()), "{body}");
            assert_eq!(jreq.id.as_deref(), id.map(str::as_bytes), "{body}");
        }

        // step 3: the version
        for (body, version) in [
            (r#"{"method":"m"}"#, Version::V1Legacy),
            (r#"{"jsonrpc":null,"method":"m"}"#, Version::V1Legacy),
            (r#"{"jsonrpc":"1.0","method":"m"}"#, Version::V1Legacy),
            (r#"{"jsonrpc":"2.0","method":"m"}"#, Version::V2),
            // `core:test/functional/interface_rpc.py:32-33`: other members are ignored
            (r#"{"version":"1.1","method":"m"}"#, Version::V1Legacy),
        ] {
            let (jreq, result) = parse(body);
            assert_eq!(result, Ok(()), "{body}");
            assert_eq!(jreq.version, version, "{body}");
        }
        for body in [
            r#"{"jsonrpc":2,"method":"m"}"#,
            r#"{"jsonrpc":2.0,"method":"m"}"#,
            r#"{"jsonrpc":true,"method":"m"}"#,
            r#"{"jsonrpc":["2.0"],"method":"m"}"#,
            r#"{"jsonrpc":{},"method":"m"}"#,
        ] {
            assert_eq!(
                error_of(body),
                (-32600, "jsonrpc field must be a string".to_owned())
            );
        }
        for body in [
            r#"{"jsonrpc":"1.1","method":"m"}"#,
            r#"{"jsonrpc":"2.1","method":"m"}"#,
            r#"{"jsonrpc":"3.0","method":"m"}"#,
            r#"{"jsonrpc":"","method":"m"}"#,
            r#"{"jsonrpc":"2.0 ","method":"m"}"#,
            r#"{"jsonrpc":"2","method":"m"}"#,
        ] {
            assert_eq!(
                error_of(body),
                (-32600, "JSON-RPC version not supported".to_owned())
            );
        }

        // step 4: the method
        for body in [r#"{}"#, r#"{"method":null}"#, r#"{"pizza":"sausage"}"#] {
            assert_eq!(error_of(body), (-32600, "Missing method".to_owned()));
        }
        for body in [
            r#"{"method":1}"#,
            r#"{"method":true}"#,
            r#"{"method":["m"]}"#,
            r#"{"method":{"m":1}}"#,
        ] {
            assert_eq!(
                error_of(body),
                (-32600, "Method must be a string".to_owned())
            );
        }
        let (jreq, result) = parse(r#"{"method":"getblock\né","method":"second"}"#);
        assert_eq!(result, Ok(()));
        assert_eq!(jreq.method, "getblock\n\u{e9}".as_bytes());

        // step 5: the parameters
        for (body, want) in [
            (r#"{"method":"m"}"#, "empty"),
            (r#"{"method":"m","params":null}"#, "empty"),
            (r#"{"method":"m","params":[]}"#, "[]"),
            (r#"{"method":"m","params": [1, "a"] }"#, r#"[1, "a"]"#),
            (r#"{"method":"m","params":{"a":[1]}}"#, r#"{"a":[1]}"#),
        ] {
            let (jreq, result) = parse(body);
            assert_eq!(result, Ok(()), "{body}");
            let got = match jreq.params {
                Params::Empty => "empty",
                Params::Array(span) | Params::Object(span) => {
                    std::str::from_utf8(span.get(body.as_bytes()).unwrap()).unwrap()
                }
            };
            assert_eq!(got, want, "{body}");
            assert_eq!(
                matches!(jreq.params, Params::Object(_)),
                want.starts_with('{')
            );
        }
        for body in [
            r#"{"method":"m","params":1}"#,
            r#"{"method":"m","params":"[]"}"#,
            r#"{"method":"m","params":true}"#,
            r#"{"method":"m","params":false}"#,
        ] {
            assert_eq!(
                error_of(body),
                (-32600, "Params must be an array or object".to_owned())
            );
        }
    }

    /// `core:src/rpc/request.cpp:208-216`: what an error leaves behind is what the reply is built
    /// with. The id is set first and the version reset before it is read, so an error at the
    /// version answers in version 1, and one at the method or the parameters in the request's.
    #[test]
    fn an_error_leaves_the_fields_parsed_before_it() {
        let (jreq, result) = parse(r#"{"jsonrpc":"2.0","id":7}"#);
        assert!(result.is_err());
        assert_eq!(
            (jreq.id.as_deref(), jreq.version),
            (Some(&b"7"[..]), Version::V2)
        );
        assert!(!jreq.is_notification());

        let (jreq, result) = parse(r#"{"jsonrpc":"2.0","method":"m","params":1}"#);
        assert!(result.is_err());
        assert_eq!((jreq.id.as_deref(), jreq.version), (None, Version::V2));
        assert!(jreq.is_notification());

        let (jreq, result) = parse(r#"{"jsonrpc":"2.1","id":"x"}"#);
        assert!(result.is_err());
        assert_eq!(
            (jreq.id.as_deref(), jreq.version),
            (Some(&b"\"x\""[..]), Version::V1Legacy)
        );

        // A second parse resets id and version; a non-object does not get that far (TR-035).
        let log = Log::new();
        let mut jreq = JsonRequest::new();
        assert_eq!(jreq.id.as_deref(), Some(&b"null"[..]));
        let body = br#"[{"jsonrpc":"2.0","id":7,"method":"m"},5,{"method":"m"},"x"]"#;
        let Ok(Top::Array(items)) = scan_top(body) else {
            panic!("not an array");
        };
        let mut seen = Vec::new();
        for (item, vtype) in items {
            let result = jreq.parse_item(body, item, vtype, &caller(&log));
            seen.push((result.is_ok(), jreq.id.clone(), jreq.version));
        }
        assert_eq!(
            seen,
            [
                (true, Some(b"7".to_vec()), Version::V2),
                (false, Some(b"7".to_vec()), Version::V2),
                (true, None, Version::V1Legacy),
                (false, None, Version::V1Legacy),
            ]
        );
    }

    /// TR-033 (`core:src/rpc/request.cpp:56-81`), against the bodies the 32.1 binary sent
    /// (`conformance/probes/core-32.1/results/results.json`, `transport`: `v1_ok_raw`, `v2_ok_raw`,
    /// `v1_unknown_method`, `v2_unknown_method`, `v1_no_id`, `string_id_echo`, `parse_error`).
    #[test]
    fn a_reply_is_cores_bytes() {
        let not_found = error(RpcErrorCode::MethodNotFound, "Method not found");
        let result = Outcome::Result(b"106".to_vec());

        let (v1, _) = parse(r#"{"method": "getblockcount", "params": [], "id": 1}"#);
        assert_eq!(reply(&v1, &result), r#"{"result":106,"error":null,"id":1}"#);
        assert_eq!(
            reply(&v1, &not_found),
            r#"{"result":null,"error":{"code":-32601,"message":"Method not found"},"id":1}"#
        );

        let (v2, _) =
            parse(r#"{"method": "getblockcount", "params": [], "id": 1, "jsonrpc": "2.0"}"#);
        assert_eq!(
            reply(&v2, &result),
            r#"{"jsonrpc":"2.0","result":106,"id":1}"#
        );
        assert_eq!(
            reply(&v2, &not_found),
            r#"{"jsonrpc":"2.0","error":{"code":-32601,"message":"Method not found"},"id":1}"#
        );

        let (no_id, _) = parse(r#"{"method": "getblockcount", "params": []}"#);
        assert_eq!(reply(&no_id, &result), r#"{"result":106,"error":null}"#);
        let (string_id, _) = parse(r#"{"method":"getblockcount","params":[],"id":"abc"}"#);
        assert_eq!(
            reply(&string_id, &result),
            r#"{"result":106,"error":null,"id":"abc"}"#
        );

        assert_eq!(
            reply(
                &JsonRequest::new(),
                &error(RpcErrorCode::ParseError, "Parse error")
            ),
            r#"{"result":null,"error":{"code":-32700,"message":"Parse error"},"id":null}"#
        );
    }

    /// The id is parsed and written again, as Core does, not copied: its spacing and escapes go.
    #[test]
    fn the_id_is_written_as_core_writes_it() {
        let (jreq, _) = parse(
            "{\"method\":\"m\",\"id\": { \"k\" : [ 1 , 2.50 , \"\\u0041\\/\\u00e9\\u0007\" ] } }",
        );
        assert_eq!(
            jreq.id.as_deref().map(String::from_utf8_lossy).unwrap(),
            "{\"k\":[1,2.50,\"A/\u{e9}\\u0007\"]}"
        );
    }

    /// `core:src/httprpc.cpp:49-55`.
    #[test]
    fn the_status_follows_the_code() {
        assert_eq!(error_status(-32600), StatusCode::BAD_REQUEST);
        assert_eq!(error_status(-32601), StatusCode::NOT_FOUND);
        for code in [-32700, -32602, -32603, -1, -3, -8, -28, 0, 1, 404, i32::MIN] {
            assert_eq!(error_status(code), StatusCode::INTERNAL_SERVER_ERROR);
        }
    }
}
