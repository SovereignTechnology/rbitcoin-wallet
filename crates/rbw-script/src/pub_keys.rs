//! The two forms of a key that policy tells apart (`core:src/script/interpreter.cpp:74-106`). Only the first byte and the
//! size are looked at.

/// `IsCompressedOrUncompressedPubKey` (`core:src/script/interpreter.cpp:74-94`).
pub(crate) fn is_compressed_or_uncompressed(key: &[u8]) -> bool {
    is_compressed(key) || matches!(key, [4, rest @ ..] if rest.len() == 64)
}

/// `IsCompressedPubKey` (`core:src/script/interpreter.cpp:96-106`).
pub(crate) fn is_compressed(key: &[u8]) -> bool {
    matches!(key, [2 | 3, rest @ ..] if rest.len() == 32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms() {
        for size in 0..=70usize {
            for first in 0..=255u8 {
                let mut key = vec![9; size];
                if let Some(byte) = key.first_mut() {
                    *byte = first;
                }
                let compressed = size == 33 && (first == 2 || first == 3);
                let uncompressed = size == 65 && first == 4;
                assert_eq!(is_compressed(&key), compressed);
                assert_eq!(
                    is_compressed_or_uncompressed(&key),
                    compressed || uncompressed
                );
            }
        }
    }
}
