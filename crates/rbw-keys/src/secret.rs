//! Buffers that hold a secret and wipe it.

use std::fmt;

use rbw_coreutil::timing_resistant_equal;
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

/// Bytes that are a private key or hold one. Overwritten when dropped, compared without regard to where they differ,
/// and never printed: [`SecretBytes::expose`] is the only way to them.
#[derive(Clone)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Wraps the bytes. The vector is wiped with the value; an earlier copy of it is not.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The bytes. Never pass them to a log line, an error text, argv or an environment variable.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        timing_resistant_equal(&self.0, &other.0)
    }
}

impl Eq for SecretBytes {}

/// Text that is a private key or is handled as one: a WIF key, an extended key, a descriptor. The rules of
/// [`SecretBytes`].
#[derive(Clone)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Wraps the text. It is wiped with the value; an earlier copy of it is not.
    pub fn new(text: Zeroizing<String>) -> Self {
        Self(text)
    }

    /// The text. Only an answer to the authenticated caller may hold it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        timing_resistant_equal(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for SecretString {}

redacted_debug! {
    SecretBytes => "SecretBytes",
    SecretString => "SecretString",
}

/// Thirty-two bytes on the heap that are overwritten when dropped: Core's `secure_unique_ptr<KeyType>`
/// (`core:src/key.h:57-63`), without its locked memory.
pub(crate) struct SecretArray(Box<[u8; 32]>);

impl SecretArray {
    /// Copies the bytes straight to the heap.
    pub(crate) fn copy_of(bytes: &[u8; 32]) -> Self {
        let mut own = Self(Box::new([0; 32]));
        own.0.copy_from_slice(bytes);
        own
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Clone for SecretArray {
    fn clone(&self) -> Self {
        Self::copy_of(&self.0)
    }
}

impl Drop for SecretArray {
    fn drop(&mut self) {
        self.0.zeroize();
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
