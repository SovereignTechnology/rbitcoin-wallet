//! The bytes of a reply: as the real node's HTTP library writes them, or in two other spellings.

use rbw_coreutil::format_rfc1123_date_time;
use rbw_http::{Request, StatusCode};

/// How the fakes spell and frame their replies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReplyStyle {
    /// As `rbitcoin-node` at the spec's pin writes them, which is what hyper 1.12.0 writes for axum
    /// 0.8.9 (the versions its `Cargo.lock` holds), read from `hyper-1.12.0/src/proto/h1/role.rs`
    /// (`Server::encode`, `encode_headers`) and `axum-core-0.5.6/src/response/into_response.rs`:
    ///
    /// ```text
    /// HTTP/1.1 200 OK\r\n
    /// content-type: application/json\r\n
    /// content-length: 39\r\n
    /// date: Mon, 30 Nov 2026 12:00:00 GMT\r\n
    /// \r\n
    /// {"jsonrpc":"2.0","result":123,"id":1}\n
    /// ```
    ///
    /// Header names in lower case; the handler's headers first, in the order axum set them, then
    /// `content-length`, then `date`; never chunked for a JSON-RPC reply, whose length is known; no
    /// `content-length` on a 204; no `connection` header unless the node sets `connection: close`
    /// (its 401), after which it closes.
    #[default]
    Node,
    /// As `rbw_http::Request::write_reply` writes them, which is Bitcoin Core's spelling:
    /// `Content-Type`, `Date`, `Content-Length`, a `Connection: close` that follows the request.
    /// For checking that a client does not depend on the node's spelling.
    TitleCase,
    /// [`ReplyStyle::Node`] with `transfer-encoding: chunked` in place of `content-length` and the
    /// body in two chunks. The node does not do this for JSON-RPC; a client behind a proxy may see it.
    Chunked,
}

/// The reason phrase hyper writes: `http::StatusCode::canonical_reason`, or `<none>`
/// (`hyper-1.12.0/src/proto/h1/role.rs:455-463`).
fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "<none>",
    }
}

/// Whether hyper gives a reply of this status a body and a length
/// (`hyper-1.12.0/src/proto/h1/role.rs:524-547`).
fn has_body(status: u16) -> bool {
    status >= 200 && status != 204 && status != 304
}

fn head(status: u16, headers: &[(&str, &str)]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status} {}\r\n", reason(status)).into_bytes();
    for (name, value) in headers {
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    out
}

/// A whole reply in [`ReplyStyle::Node`]. `headers` are the ones the node's handler sets, names in
/// lower case, in order.
pub(crate) fn node(status: u16, headers: &[(&str, &str)], body: &[u8], now: i64) -> Vec<u8> {
    let mut out = head(status, headers);
    if has_body(status) {
        out.extend_from_slice(format!("content-length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(format!("date: {}\r\n\r\n", format_rfc1123_date_time(now)).as_bytes());
    if has_body(status) {
        out.extend_from_slice(body);
    }
    out
}

/// A whole reply in [`ReplyStyle::Chunked`].
fn chunked(status: u16, headers: &[(&str, &str)], body: &[u8], now: i64) -> Vec<u8> {
    if !has_body(status) {
        return node(status, headers, body, now);
    }
    let mut out = head(status, headers);
    out.extend_from_slice(b"transfer-encoding: chunked\r\n");
    out.extend_from_slice(format!("date: {}\r\n\r\n", format_rfc1123_date_time(now)).as_bytes());
    let (first, second) = body.split_at(body.len() / 2);
    for chunk in [first, second] {
        if !chunk.is_empty() {
            out.extend_from_slice(format!("{:X}\r\n", chunk.len()).as_bytes());
            out.extend_from_slice(chunk);
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

/// `content-type` as `Content-Type`, and `www-authenticate` as Core spells it.
fn title_case(name: &str) -> String {
    if name == "www-authenticate" {
        return "WWW-Authenticate".into();
    }
    name.split('-')
        .map(|word| {
            let mut chars = word.chars();
            chars.next().map_or_else(String::new, |first| {
                first.to_ascii_uppercase().to_string() + chars.as_str()
            })
        })
        .collect::<Vec<_>>()
        .join("-")
}

/// A whole reply to `request` in `style`.
pub(crate) fn styled(
    style: ReplyStyle,
    request: &mut Request,
    status: u16,
    headers: &[(&str, &str)],
    body: &[u8],
    now: i64,
) -> Vec<u8> {
    match style {
        ReplyStyle::Node => node(status, headers, body, now),
        ReplyStyle::Chunked => chunked(status, headers, body, now),
        ReplyStyle::TitleCase => {
            for (name, value) in headers {
                request.write_header(title_case(name), *value);
            }
            request
                .write_reply(StatusCode(i32::from(status)), body.len(), now)
                .to_bytes(body)
        }
    }
}
