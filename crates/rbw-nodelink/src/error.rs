//! What a call can come to other than a result.
//!
//! None of these values shows, in its `Display` or its `Debug`, anything a call carried or the node
//! said: no parameter, no reply byte, no error text (`spec/06` SE-001, `spec/04` CS-007). A node's
//! error message can repeat what it was sent, so it is kept ([`NodeError::message`]) and handed out only
//! to a caller who asks for it.

use std::fmt;

/// Core's code for a node that is still warming up (`core:src/rpc/protocol.h:75`). The pinned node has no
/// such answer (`spec/04` section 1, "Availability"); one that came would mean the same as a refused
/// connection.
pub const RPC_IN_WARMUP: i32 = -28;

/// An error object of the node, with its code and its message as they came.
#[derive(Clone, PartialEq, Eq)]
pub struct NodeError {
    code: i32,
    message: Vec<u8>,
}

impl NodeError {
    pub(crate) fn new(code: i32, message: Vec<u8>) -> Self {
        Self { code, message }
    }

    /// The node's error code.
    pub fn code(&self) -> i32 {
        self.code
    }

    /// The node's message, byte for byte as its JSON string decodes; empty when it sent none. It can
    /// repeat the parameters of the call: for the authenticated caller, never for a log
    /// (`spec/06` SE-001).
    pub fn message(&self) -> &[u8] {
        &self.message
    }
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the node answered error {}", self.code)
    }
}

impl fmt::Debug for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeError")
            .field("code", &self.code)
            .finish_non_exhaustive()
    }
}

impl std::error::Error for NodeError {}

/// Why a call gave no result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkError {
    /// The node is not there: the connection was refused, there is no socket, or no connection could be
    /// made (`spec/01` TR-104). Nothing was sent.
    NotServing,
    /// The node's work queue stayed full, or every connection of the budget stayed in use, until the
    /// call's deadline (`spec/04` CS-064: the overload answer). The call did not run.
    Overloaded,
    /// No whole reply came in time: by the call's deadline, or within [`crate::Limits::reply_timeout`].
    /// A call that is not read-only may have run.
    TimedOut,
    /// The connection was lost after the request was written. A call that is not read-only may have run;
    /// a read-only one was sent once more first.
    Lost,
    /// The node refused the credentials, read from their file again, as unauthorized (`spec/01` TR-105).
    Credentials,
    /// The reply is larger than [`crate::Limits::reply_max`].
    TooLarge,
    /// What came back is not the JSON-RPC reply to this call (`spec/01` TR-106); the HTTP status, when
    /// there was one.
    Unexpected(Option<u16>),
    /// [`crate::NodeLink::interrupt`] was called. A call that is not read-only may have run.
    Interrupted,
    /// A batch of more than [`crate::Limits::batch_max`] calls. Nothing was sent.
    BatchTooLarge,
    /// The node ran the call and answered with an error.
    Node(NodeError),
}

impl LinkError {
    /// Whether the node is there but does not serve, or is not there: what a wallet RPC reports as Core's
    /// `-28` (`spec/04` section 8).
    pub fn is_not_serving(&self) -> bool {
        match self {
            Self::NotServing => true,
            Self::Node(error) => error.code() == RPC_IN_WARMUP,
            _ => false,
        }
    }

    /// The node's error, when that is what the call came to.
    pub fn node_error(&self) -> Option<&NodeError> {
        match self {
            Self::Node(error) => Some(error),
            _ => None,
        }
    }
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotServing => f.write_str("the node is not serving"),
            Self::Overloaded => f.write_str("the node is overloaded"),
            Self::TimedOut => f.write_str("the node did not answer in time"),
            Self::Lost => f.write_str("the connection to the node was lost"),
            Self::Credentials => f.write_str("the node refused the credentials"),
            Self::TooLarge => f.write_str("the node's reply is too large"),
            Self::Unexpected(Some(status)) => {
                write!(
                    f,
                    "the node's reply (HTTP {status}) is not the one expected"
                )
            }
            Self::Unexpected(None) => f.write_str("the node's reply is not HTTP"),
            Self::Interrupted => f.write_str("interrupted"),
            Self::BatchTooLarge => f.write_str("too many calls in one batch"),
            Self::Node(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for LinkError {}

impl From<NodeError> for LinkError {
    fn from(error: NodeError) -> Self {
        Self::Node(error)
    }
}

#[cfg(test)]
mod tests {
    use super::{LinkError, NodeError};

    #[test]
    fn a_node_error_keeps_its_text_and_shows_none_of_it() {
        let error = NodeError::new(-5, b"invalid address: CANARY".to_vec());
        assert_eq!(error.code(), -5);
        assert_eq!(error.message(), b"invalid address: CANARY");
        for shown in [
            error.to_string(),
            format!("{error:?}"),
            LinkError::Node(error.clone()).to_string(),
            format!("{:?}", LinkError::Node(error.clone())),
            format!("{:#?}", LinkError::Node(error)),
        ] {
            assert!(!shown.contains("CANARY"), "{shown}");
            assert!(shown.contains("-5"), "{shown}");
        }
    }

    #[test]
    fn warmup_is_not_serving_and_keeps_code_and_message() {
        let warmup = LinkError::Node(NodeError::new(-28, b"Loading block index".to_vec()));
        assert!(warmup.is_not_serving());
        let kept = warmup.node_error().unwrap();
        assert_eq!(
            (kept.code(), kept.message()),
            (-28, &b"Loading block index"[..])
        );
        assert!(LinkError::NotServing.is_not_serving());
        assert!(LinkError::NotServing.node_error().is_none());
        assert!(!LinkError::Overloaded.is_not_serving());
        assert!(!LinkError::Node(NodeError::new(-1, Vec::new())).is_not_serving());
    }
}
