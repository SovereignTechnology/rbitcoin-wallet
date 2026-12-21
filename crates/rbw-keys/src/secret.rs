//! Buffers that hold a secret, in memory locked where the kernel allows it, and wipe it (`spec/06-security.md` §7).

use std::fmt;

use rbw_coreutil::timing_resistant_equal;
use rbw_sandbox::LockedBytes;
use zeroize::{Zeroize, Zeroizing};

/// `Debug` as the type's name and `<redacted>`, for types that hold key material.
macro_rules! redacted_debug {
    ($($ty:ty => $name:literal),* $(,)?) => {$(
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!($name, "(<redacted>)"))
            }
        }
    )*};
}
pub(crate) use redacted_debug;

/// Bytes that are a private key or hold one. In memory locked where the kernel allows it (best effort,
/// `spec/06-security.md` §7), overwritten when dropped, compared without regard to where they differ, and never
/// printed: [`SecretBytes::expose`] is the only way to them.
#[derive(Clone)]
pub struct SecretBytes(LockedBytes);

impl SecretBytes {
    /// Wraps the bytes, wiping the vector they came from: an earlier copy of that vector is not wiped.
    pub fn new(mut bytes: Vec<u8>) -> Self {
        let own = Self(LockedBytes::from_slice(&bytes));
        bytes.zeroize();
        own
    }

    /// The bytes. Never pass them to a log line, an error text, argv or an environment variable.
    pub fn expose(&self) -> &[u8] {
        self.0.expose()
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        timing_resistant_equal(self.0.expose(), other.0.expose())
    }
}

impl Eq for SecretBytes {}

/// Text that is a private key or is handled as one: a WIF key, an extended key, a descriptor. The rules of
/// [`SecretBytes`].
#[derive(Clone)]
pub struct SecretString(LockedBytes);

impl SecretString {
    /// Wraps the text, wiping the text it came from: an earlier copy of that text is not wiped.
    pub fn new(mut text: Zeroizing<String>) -> Self {
        let own = Self(LockedBytes::from_slice(text.as_bytes()));
        text.zeroize();
        own
    }

    /// The text. Only an answer to the authenticated caller may hold it.
    ///
    /// The bytes are read as UTF-8 again on each call: taking them as text unchecked needs unsafe code, which only
    /// `rbw-sandbox` may have (SE-050). They are always UTF-8, as [`SecretString::new`] takes a `String` and nothing
    /// writes the buffer after it; a debug build, which the tests are, stops on bytes that are not, where a release
    /// build answers "".
    pub fn expose(&self) -> &str {
        let text = std::str::from_utf8(self.0.expose());
        debug_assert!(text.is_ok(), "a SecretString holds UTF-8");
        text.unwrap_or_default()
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        timing_resistant_equal(self.0.expose(), other.0.expose())
    }
}

impl Eq for SecretString {}

redacted_debug! {
    SecretBytes => "SecretBytes",
    SecretString => "SecretString",
}

/// Thirty-two bytes in memory of their own, locked where the kernel allows it and overwritten when dropped: Core's
/// `secure_unique_ptr<KeyType>` (`core:src/key.h:57-63`), with its locked memory (best effort, `spec/06-security.md` §7).
pub(crate) struct SecretArray(LockedBytes);

impl SecretArray {
    /// Copies the bytes into a buffer of their own.
    pub(crate) fn copy_of(bytes: &[u8; 32]) -> Self {
        Self(LockedBytes::from_slice(bytes))
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        match self.0.expose().first_chunk::<32>() {
            Some(bytes) => bytes,
            None => panic!("a SecretArray holds 32 bytes"),
        }
    }
}

impl Clone for SecretArray {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl fmt::Debug for SecretArray {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_nothing() {
        let bytes = SecretBytes::new(vec![0xab; 32]);
        let text = SecretString::new(Zeroizing::new("abababab".to_owned()));
        assert_eq!(format!("{bytes:?}"), "SecretBytes(<redacted>)");
        assert_eq!(format!("{text:?}"), "SecretString(<redacted>)");
        assert_eq!(
            format!("{:#?}", SecretArray::copy_of(&[0xab; 32])),
            "<redacted>"
        );
    }

    #[test]
    fn equality_is_of_the_whole_content() {
        let a = SecretBytes::new(vec![1, 2, 3]);
        assert_eq!(a, a.clone());
        assert_ne!(a, SecretBytes::new(vec![1, 2, 4]));
        assert_ne!(a, SecretBytes::new(vec![9, 2, 3]));
        assert_ne!(a, SecretBytes::new(vec![1, 2]));
        assert_ne!(a, SecretBytes::new(Vec::new()));
    }
}
