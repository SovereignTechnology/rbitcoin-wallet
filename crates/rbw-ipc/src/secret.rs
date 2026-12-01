//! Bytes that must never be printed.

use std::fmt;

/// Bytes that are a credential or part of one: an `-rpcauth` user, salt or hash, the cookie password.
///
/// `Debug` prints a placeholder, so a derived `Debug` on anything that holds a `Secret` is safe to log.
/// There is no `Display`. [`Secret::expose`] is the only way to the bytes, which keeps the places that
/// read them easy to find.
///
/// What this type does not do: it does not wipe its memory when dropped, and neither do the buffers a
/// secret passes through on its way over the control channel (the frame, the JSON tree). The workspace
/// forbids `unsafe`, and `zeroize`, which would wipe it, is a dependency of `rbw-keys` and not of this crate.
/// A process that receives a secret holds it for its whole life anyway
/// (`spec/06-security.md` section 3: the edge "holds client credentials").
#[derive(Clone)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// Wraps the bytes.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// The bytes. Never pass the result to a log line, an error text, argv or an environment variable
    /// (`spec/07-launcher.md` LA-027).
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl PartialEq for Secret {
    /// Compares every byte whatever the first difference is, so that `==` on two secrets of one length
    /// takes the same time whether they match or not. Authentication still goes through
    /// `rbw_coreutil::timing_resistant_equal`, which is Core's function; this is here so that a careless
    /// `==` is not a timing oracle.
    fn eq(&self, other: &Self) -> bool {
        if self.0.len() != other.0.len() {
            return false;
        }
        let difference = self
            .0
            .iter()
            .zip(&other.0)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        difference == 0
    }
}

impl Eq for Secret {}
