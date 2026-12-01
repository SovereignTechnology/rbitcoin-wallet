//! The JSON text of a request and what is read of a reply.

use std::fmt;

use rbw_json::{Member, Top, VType, Value, scan_members, scan_top};

use crate::error::NodeError;

/// The positional parameters of a call: the JSON text of an array, built value by value.
///
/// What the node is told is block hashes, heights, txids, outpoints, fee targets and the transactions that are sent
/// (`spec/04` CS-083); a descriptor, a key or an address is never put here. `Debug` shows no value.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Params {
    /// The values, joined with commas, without the brackets.
    json: Vec<u8>,
}

impl Params {
    /// No parameters.
    pub fn new() -> Self {
        Self::default()
    }

    fn push(mut self, value: &Value) -> Self {
        if !self.json.is_empty() {
            self.json.push(b',');
        }
        value.write_into(&mut self.json);
        self
    }

    /// Adds a string.
    #[must_use]
    pub fn text(self, text: &str) -> Self {
        self.push(&Value::str(text))
    }

    /// Adds an integer.
    #[must_use]
    pub fn int(self, number: i64) -> Self {
        self.push(&Value::int(number))
    }

    /// Adds `true` or `false`.
    #[must_use]
    pub fn flag(self, flag: bool) -> Self {
        self.push(&Value::bool(flag))
    }

    /// Adds `null`, which the node takes for a parameter that was left out.
    #[must_use]
    pub fn null(self) -> Self {
        self.push(&Value::NULL)
    }

    /// Adds an array of outputs, each with its txid and index.
    #[must_use]
    pub fn out_points(mut self, outputs: impl IntoIterator<Item = (String, u32)>) -> Self {
        if !self.json.is_empty() {
            self.json.push(b',');
        }
        self.json.push(b'[');
        for (n, (txid, vout)) in outputs.into_iter().enumerate() {
            self.json.extend_from_slice(if n == 0 {
                b"{\"txid\":"
            } else {
                b",{\"txid\":"
            });
            Value::str(txid).write_into(&mut self.json);
            self.json.extend_from_slice(b",\"vout\":");
            Value::int(i64::from(vout)).write_into(&mut self.json);
            self.json.push(b'}');
        }
        self.json.push(b']');
        self
    }
}

impl fmt::Debug for Params {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Params").finish_non_exhaustive()
    }
}

/// One call of a node method. `Debug` shows the method and no parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    method: &'static str,
    params: Params,
    read_only: bool,
}

impl Request {
    /// A call that changes nothing at the node, which may therefore be sent a second time when its
    /// connection is lost (`spec/01` TR-103).
    pub fn read(method: &'static str, params: Params) -> Self {
        Self {
            method,
            params,
            read_only: true,
        }
    }

    /// A call that may change something: once it was written it is never sent again.
    pub fn write(method: &'static str, params: Params) -> Self {
        Self {
            read_only: false,
            ..Self::read(method, params)
        }
    }

    /// The method's name.
    pub fn method(&self) -> &'static str {
        self.method
    }

    /// Whether the call changes nothing at the node.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Appends the request object: version 2, as the node's own clients send (`spec/01` TR-082). A version
    /// 2 reply is HTTP 200 whatever the call came to
    /// (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1161-1175`).
    fn write_into(&self, id: u64, out: &mut Vec<u8>) {
        out.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":");
        out.extend_from_slice(id.to_string().as_bytes());
        out.extend_from_slice(b",\"method\":");
        Value::str(self.method).write_into(out);
        out.extend_from_slice(b",\"params\":[");
        out.extend_from_slice(&self.params.json);
        out.extend_from_slice(b"]}");
    }
}

/// The body of a request with one call.
pub(crate) fn single_body(request: &Request, id: u64) -> Vec<u8> {
    let mut body = Vec::new();
    request.write_into(id, &mut body);
    body
}

/// The body of a batch. The calls have the ids `first_id`, `first_id + 1` and so on.
pub(crate) fn batch_body(requests: &[Request], first_id: u64) -> Vec<u8> {
    let mut body = vec![b'['];
    for (request, id) in requests.iter().zip(first_id..) {
        if body.len() > 1 {
            body.push(b',');
        }
        request.write_into(id, &mut body);
    }
    body.push(b']');
    body
}

/// What the node answered to one call: the bytes of `result` as it sent them, or its error.
pub type Answer = Result<Vec<u8>, NodeError>;

fn find<'a>(members: &'a [Member], key: &[u8]) -> Option<&'a Member> {
    members.iter().find(|member| member.key == key)
}

/// The node's error object: an integer `code` is required, a `message` is kept when it is a string.
fn node_error(body: &[u8], error: &Member) -> Option<NodeError> {
    let members = scan_members(body, error.value).ok()?;
    let code = find(&members, b"code").filter(|member| member.vtype == VType::Num)?;
    let code = Value::read(code.value.get(body)?)
        .ok()?
        .get_int::<i32>()
        .ok()?;
    let message = match find(&members, b"message").filter(|member| member.vtype == VType::Str) {
        Some(member) => Value::read(member.value.get(body)?)
            .ok()?
            .val_bytes()
            .to_vec(),
        None => Vec::new(),
    };
    Some(NodeError::new(code, message))
}

/// The answer in a reply object with these members. `None` when it is no JSON-RPC reply: an `error` that
/// is neither `null` nor an object with an integer `code`, or neither member.
fn answer_of(body: &[u8], members: &[Member]) -> Option<Answer> {
    if let Some(error) = find(members, b"error")
        && error.vtype != VType::Null
    {
        return node_error(body, error).map(Err);
    }
    let result = find(members, b"result")?.value;
    Some(Ok(result.get(body)?.to_vec()))
}

/// The answer to the call `id` in a reply to one call; `None` for any other reply.
pub(crate) fn read_single(body: &[u8], id: u64) -> Option<Answer> {
    let Ok(Top::Object(members)) = scan_top(body) else {
        return None;
    };
    if find(&members, b"id")?.value.get(body)? != id.to_string().as_bytes() {
        return None;
    }
    answer_of(body, &members)
}

/// The answers of a batch of `count` calls in the order of the calls. The entries are matched by their id,
/// in whatever order they come. `None` unless there is exactly one entry for each call and nothing else.
pub(crate) fn read_batch(body: &[u8], first_id: u64, count: usize) -> Option<Vec<Answer>> {
    let Ok(Top::Array(items)) = scan_top(body) else {
        return None;
    };
    let mut answers: Vec<Option<Answer>> = (0..count).map(|_| None).collect();
    for (span, vtype) in &items {
        if *vtype != VType::Obj {
            return None;
        }
        let members = scan_members(body, *span).ok()?;
        let id = find(&members, b"id").filter(|member| member.vtype == VType::Num)?;
        let id = std::str::from_utf8(id.value.get(body)?).ok()?;
        let place = id.parse::<u64>().ok()?.checked_sub(first_id)?;
        let slot = answers.get_mut(usize::try_from(place).ok()?)?;
        if slot.is_some() {
            return None;
        }
        *slot = Some(answer_of(body, &members)?);
    }
    answers.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::{Params, Request, batch_body, read_batch, read_single, single_body};

    fn request() -> Request {
        Request::read("gettxout", Params::new().text("ab\"c").int(-1).flag(true))
    }

    #[test]
    fn the_request_is_version_2_with_positional_parameters() {
        assert_eq!(
            String::from_utf8(single_body(&request(), 7)).unwrap(),
            r#"{"jsonrpc":"2.0","id":7,"method":"gettxout","params":["ab\"c",-1,true]}"#
        );
        assert_eq!(
            String::from_utf8(batch_body(
                &[request(), Request::write("stop", Params::new())],
                7
            ))
            .unwrap(),
            concat!(
                r#"[{"jsonrpc":"2.0","id":7,"method":"gettxout","params":["ab\"c",-1,true]},"#,
                r#"{"jsonrpc":"2.0","id":8,"method":"stop","params":[]}]"#
            )
        );
        assert!(request().is_read_only());
        assert!(!Request::write("stop", Params::new()).is_read_only());
    }

    #[test]
    fn debug_shows_the_method_and_no_parameter() {
        let shown = format!("{:?}", request());
        assert!(
            shown.contains("gettxout") && !shown.contains("ab"),
            "{shown}"
        );
    }

    #[test]
    fn the_result_is_handed_over_byte_for_byte() {
        // Amounts and spacing as no writer of ours would put them.
        let body = br#"{"jsonrpc":"2.0","result":{"value" : 1.00000000, "n":1e0},"id":4}"#;
        assert_eq!(
            read_single(body, 4).unwrap().unwrap(),
            br#"{"value" : 1.00000000, "n":1e0}"#
        );
        // `null` is a result.
        let body = br#"{"result":null,"error":null,"id":4}"#;
        assert_eq!(read_single(body, 4).unwrap().unwrap(), b"null");
    }

    #[test]
    fn the_nodes_error_keeps_its_code_and_message() {
        let body = br#"{"jsonrpc":"2.0","error":{"code":-8,"message":"a \"b\" \u00e9"},"id":4}"#;
        let error = read_single(body, 4).unwrap().unwrap_err();
        assert_eq!(error.code(), -8);
        assert_eq!(error.message(), "a \"b\" \u{e9}".as_bytes());
        let body = br#"{"error":{"code":-8},"id":4}"#;
        assert_eq!(read_single(body, 4).unwrap().unwrap_err().message(), b"");
    }

    #[test]
    fn anything_else_is_no_reply_to_the_call() {
        for body in [
            &b""[..],
            b"[]",
            b"12",
            b"{}",
            br#"{"result":1}"#,
            br#"{"result":1,"id":5}"#,
            br#"{"result":1,"id":"4"}"#,
            br#"{"id":4}"#,
            br#"{"error":"x","id":4}"#,
            br#"{"error":{"message":"x"},"id":4}"#,
            br#"{"error":{"code":"-1"},"id":4}"#,
            br#"{"error":{"code":1.5},"id":4}"#,
            br#"{"error":{"code":99999999999},"id":4}"#,
            br#"{"result":1,"id":4"#,
        ] {
            assert!(read_single(body, 4).is_none(), "{body:?}");
        }
    }

    #[test]
    fn a_batch_is_matched_by_id() {
        let body = br#"[{"result":2,"id":8},{"error":{"code":-5,"message":"m"},"id":9},{"result":1,"id":7}]"#;
        let answers = read_batch(body, 7, 3).unwrap();
        assert_eq!(answers[0].as_deref(), Ok(&b"1"[..]));
        assert_eq!(answers[1].as_deref(), Ok(&b"2"[..]));
        assert_eq!(answers[2].as_ref().unwrap_err().code(), -5);
        for body in [
            &br#"{"error":{"code":-32700,"message":"Parse error"},"id":null}"#[..],
            br#"[{"result":1,"id":7}]"#,
            br#"[{"result":1,"id":7},{"result":1,"id":7}]"#,
            br#"[{"result":1,"id":7},{"result":1,"id":9}]"#,
            br#"[{"result":1,"id":7},{"result":1,"id":6}]"#,
            br#"[{"result":1,"id":7},{"result":1,"id":8},{"result":1,"id":null}]"#,
            br#"[{"result":1,"id":7},5]"#,
            br#"[{"result":1,"id":7},{"id":8}]"#,
        ] {
            assert!(read_batch(body, 7, 2).is_none(), "{body:?}");
        }
    }
}
