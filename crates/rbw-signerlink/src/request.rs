//! The requests and the replies.

use std::fmt;

use rbw_coreutil::is_hex;

/// The longest descriptor that is displayed. One of a key is some hundred bytes, the longest of a script tree some ten
/// thousand; Linux takes no argument of more than 128 KiB (`MAX_ARG_STRLEN`, `execve(2)`).
pub const DESCRIPTOR_MAX: usize = 128 * 1024;

/// How many characters a fingerprint has.
pub(crate) const FINGERPRINT_LEN: usize = 8;

/// The fingerprint of a signer's master key, as the signer wrote it: 8 hex characters of either case
/// (`core:src/external_signer.cpp:51-54`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Fingerprint([u8; FINGERPRINT_LEN]);

impl Fingerprint {
    /// The fingerprint of these characters, if they are one.
    pub fn new(text: &[u8]) -> Option<Self> {
        let bytes = text.try_into().ok()?;
        std::str::from_utf8(text)
            .is_ok_and(is_hex)
            .then_some(Self(bytes))
    }

    /// Its characters.
    pub fn as_str(&self) -> &str {
        // What was found to be hex is text.
        std::str::from_utf8(&self.0).unwrap_or_default()
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Fingerprint(<redacted>)")
    }
}

/// One of Core's calls of a signer.
#[derive(Clone, PartialEq, Eq)]
pub enum Request {
    /// `enumerate` (`core:src/external_signer.cpp:27-32`).
    Enumerate,
    /// `displayaddress` (`core:src/external_signer.cpp:70-73`).
    DisplayAddress {
        /// Of which signer.
        fingerprint: Fingerprint,
        /// The descriptor of the address: printable ASCII, at most [`DESCRIPTOR_MAX`] bytes.
        descriptor: String,
    },
    /// `getdescriptors` (`core:src/external_signer.cpp:75-78`).
    GetDescriptors {
        /// Of which signer.
        fingerprint: Fingerprint,
        /// The account.
        account: u32,
    },
    /// `signtx` (`core:src/external_signer.cpp:80-105`).
    SignTransaction {
        /// Of which signer.
        fingerprint: Fingerprint,
        /// The PSBT, its bytes.
        psbt: Vec<u8>,
    },
}

impl Request {
    /// What the launcher calls it in its own lines.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Enumerate => "enumerate",
            Self::DisplayAddress { .. } => "displayaddress",
            Self::GetDescriptors { .. } => "getdescriptors",
            Self::SignTransaction { .. } => "signtx",
        }
    }
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}(<redacted>)", self.name())
    }
}

/// What a request came to.
#[derive(Clone, PartialEq, Eq)]
pub enum Reply {
    /// The program ended well: the first line of its standard output, without its line feed.
    Line(Vec<u8>),
    /// The same of [`Request::Enumerate`], with the value of `-signer`, which Core has in its texts about what
    /// comes next (`core:src/external_signer.cpp:33-54`).
    Enumerated {
        /// `-signer`.
        command: Vec<u8>,
        /// The line.
        line: Vec<u8>,
    },
    /// It did not: the text for the caller of the RPC.
    Failed(Vec<u8>),
}

impl fmt::Debug for Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Line(_) => "Line(<redacted>)",
            Self::Enumerated { .. } => "Enumerated(<redacted>)",
            Self::Failed(_) => "Failed(<redacted>)",
        })
    }
}
