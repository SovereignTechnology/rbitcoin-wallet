//! Text that is put together from secrets.

use rbw_keys::SecretString;
use zeroize::Zeroizing;

/// A `String` that is wiped when dropped, and whose earlier buffers are wiped when it grows. `String` alone leaves a copy
/// of its content behind each time it has to move.
pub(crate) struct Text(Zeroizing<String>);

impl Text {
    pub(crate) fn new() -> Self {
        Self(Zeroizing::new(String::new()))
    }

    pub(crate) fn of(text: &str) -> Self {
        let mut own = Self::new();
        own.push(text);
        own
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn push(&mut self, text: &str) {
        let needed = self.0.len().saturating_add(text.len());
        if needed > self.0.capacity() {
            let mut moved = Zeroizing::new(String::with_capacity(
                needed.max(self.0.capacity().saturating_mul(2)),
            ));
            moved.push_str(&self.0);
            self.0 = moved;
        }
        self.0.push_str(text);
    }

    pub(crate) fn into_secret(self) -> SecretString {
        SecretString::new(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grows() {
        let mut text = Text::new();
        assert!(text.is_empty());
        let mut expected = String::new();
        for n in 0..200 {
            let piece = n.to_string();
            text.push(&piece);
            expected.push_str(&piece);
            assert_eq!(text.as_str(), expected);
        }
        assert_eq!(text.into_secret().expose(), expected);
    }
}
