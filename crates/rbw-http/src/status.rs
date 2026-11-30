//! Status codes with Core's reason phrases, and the protocol version.

/// An HTTP status code. Port of `enum HTTPStatusCode : int` (`core:src/rpc/protocol.h:12`).
///
/// Core's enum has ten names, the constants below, but is an `int` underneath and `WriteReply` treats it
/// as one (`core:src/httpserver.cpp:550`), so this is a number too. A code Core has no name for prints
/// with an empty reason phrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StatusCode(pub i32);

impl StatusCode {
    /// `HTTP_OK`
    pub const OK: Self = Self(200);
    /// `HTTP_NO_CONTENT`
    pub const NO_CONTENT: Self = Self(204);
    /// `HTTP_BAD_REQUEST`
    pub const BAD_REQUEST: Self = Self(400);
    /// `HTTP_UNAUTHORIZED`
    pub const UNAUTHORIZED: Self = Self(401);
    /// `HTTP_FORBIDDEN`
    pub const FORBIDDEN: Self = Self(403);
    /// `HTTP_NOT_FOUND`
    pub const NOT_FOUND: Self = Self(404);
    /// `HTTP_BAD_METHOD`
    pub const BAD_METHOD: Self = Self(405);
    /// `HTTP_CONTENT_TOO_LARGE`
    pub const CONTENT_TOO_LARGE: Self = Self(413);
    /// `HTTP_INTERNAL_SERVER_ERROR`
    pub const INTERNAL_SERVER_ERROR: Self = Self(500);
    /// `HTTP_SERVICE_UNAVAILABLE`
    pub const SERVICE_UNAVAILABLE: Self = Self(503);

    /// The reason phrase of the status line. Port of `HTTPStatusReasonString`
    /// (`core:src/rpc/protocol.h:28`): Core's own table, where 413 is `Content too large` in lower case,
    /// and the empty string for every other code.
    pub const fn reason(self) -> &'static str {
        match self.0 {
            200 => "OK",
            204 => "No Content",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            413 => "Content too large",
            500 => "Internal Server Error",
            503 => "Service Unavailable",
            // Reason phrases are optional and may be replaced by local variants.
            _ => "",
        }
    }

    /// Whether a reply with this status has a body: not 204 and not 1xx. Port of the `needs_body` test
    /// of `HTTPRequest::WriteReply` (`core:src/httpserver.cpp:550`).
    pub const fn needs_body(self) -> bool {
        self.0 != Self::NO_CONTENT.0 && (self.0 < 100 || self.0 >= 200)
    }
}

/// An HTTP version. Port of `struct HTTPVersion` (`core:src/httpserver.h:133`).
///
/// The default is 1.1, which is what an error reply carries when the request line could not be read
/// (`core:src/httpserver.h:135`). A parsed request always has major 1 and minor 0 to 9
/// (`core:src/httpserver.cpp:419`), and the reply echoes it (`core:src/httpserver.cpp:543`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version {
    /// The digit before the dot.
    pub major: u8,
    /// The digit after the dot.
    pub minor: u8,
}

impl Default for Version {
    fn default() -> Self {
        Self { major: 1, minor: 1 }
    }
}
