//! Core's `TimingResistantEqual`.

/// Compares two byte strings in time that depends on the length of `a` only, not on where they differ.
///
/// Port of `TimingResistantEqual` (`core:src/util/strencodings.h:203`), loop for loop: the lengths are folded
/// into the accumulator, every byte of `a` is compared with the byte of `b` at the same index modulo the
/// length of `b`, and an empty `b` returns at once, equal only to an empty `a`. The time therefore depends on
/// the length of `a` and on whether `b` is empty, as it does in Core, so the order of the arguments is part
/// of the behaviour. Core's two calls are `(configured user name, client's user name)` and
/// `(hash of the client's password, configured hash)` (`core:src/httprpc.cpp:65` and `:76`).
pub fn timing_resistant_equal(a: &[u8], b: &[u8]) -> bool {
    if b.is_empty() {
        return a.is_empty();
    }
    let mut accumulator: usize = a.len() ^ b.len();
    for (i, &byte) in a.iter().enumerate() {
        // `b` is not empty, so the index is in range.
        accumulator |= usize::from(byte ^ b[i % b.len()]);
    }
    accumulator == 0
}
