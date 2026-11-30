//! The reply head: a port of `struct HTTPResponse` (`core:src/httpserver.h:144`).

use crate::headers::Headers;
use crate::status::{StatusCode, Version};

/// The status line and headers of a reply. Port of `struct HTTPResponse` (`core:src/httpserver.h:144`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The version of the status line: the request's (`core:src/httpserver.cpp:543`).
    pub version: Version,
    /// The status. Core's default is `HTTP_INTERNAL_SERVER_ERROR` (`core:src/httpserver.h:146`).
    pub status: StatusCode,
    /// The header lines, in the order they are sent.
    pub headers: Headers,
}

impl Default for Response {
    fn default() -> Self {
        Self {
            version: Version::default(),
            status: StatusCode::INTERNAL_SERVER_ERROR,
            headers: Headers::new(),
        }
    }
}

impl Response {
    /// The reply up to and including the empty line: `HTTP/<major>.<minor> <code> <reason>\r\n`, then
    /// the headers. Port of `HTTPResponse::StringifyHeaders` (`core:src/httpserver.cpp:368`). For a code
    /// without a reason phrase the line still has the space after the code, as Core's `%d %s` gives.
    pub fn stringify_headers(&self) -> Vec<u8> {
        let mut out = format!(
            "HTTP/{}.{} {} {}\r\n",
            self.version.major,
            self.version.minor,
            self.status.0,
            self.status.reason(),
        )
        .into_bytes();
        out.extend_from_slice(&self.headers.stringify());
        out
    }
}

/// What `HTTPRequest::WriteReply` hands to `HTTPRemoteClient::Send` (`core:src/httpserver.cpp:602`):
/// the reply head and whether the connection stays open after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// Status line and headers.
    pub response: Response,
    /// Core's `keep_alive` argument of `Send`, which becomes the connection's `m_keep_alive`
    /// (`core:src/httpserver.cpp:608`): when false, Core closes the connection once its send buffer has
    /// been written out (`core:src/httpserver.cpp:1333`).
    pub keep_alive: bool,
}

impl Reply {
    /// The bytes before the body: [`Response::stringify_headers`].
    pub fn head(&self) -> Vec<u8> {
        self.response.stringify_headers()
    }

    /// The whole reply as `HTTPRemoteClient::Send` puts it in the send buffer: the head, then
    /// `reply_body` (`core:src/httpserver.cpp:611-624`). The body is appended whatever the status is,
    /// also for 204; pass the body whose length was given to `write_reply`.
    pub fn to_bytes(&self, reply_body: &[u8]) -> Vec<u8> {
        let mut out = self.head();
        out.extend_from_slice(reply_body);
        out
    }
}
