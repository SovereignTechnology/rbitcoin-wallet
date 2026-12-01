//! Numbers on the stack: the reading half of `CScriptNum`, with the limit a caller passes. The writing half is
//! [`rbw_keys::script::script_num_to_bytes`], and so is a reader with the limit of 4 bytes only.

use rbw_keys::script::ScriptNumError;

/// `CScriptNum::nDefaultMaxNumSize` (`core:src/script/script.h:244`).
pub(crate) const DEFAULT_MAX_SIZE: usize = 4;

/// The limit of `OP_CHECKLOCKTIMEVERIFY` and `OP_CHECKSEQUENCEVERIFY`, whose operands are 32 bits without a sign
/// (`core:src/script/interpreter.cpp:556`, `:584`).
pub(crate) const LOCK_TIME_MAX_SIZE: usize = 5;

/// `CScriptNum(vch, fRequireMinimal, nMaxNumSize)` (`core:src/script/script.h:246-271`, `set_vch` at `:376-391`). A limit
/// above 8 bytes is 8 here; Core has none.
pub(crate) fn read(
    bytes: &[u8],
    require_minimal: bool,
    max_size: usize,
) -> Result<i64, ScriptNumError> {
    if bytes.len() > max_size.min(8) {
        return Err(ScriptNumError::Overflow);
    }
    let Some((&last, rest)) = bytes.split_last() else {
        return Ok(0);
    };
    // The last byte must hold more than the sign, unless the byte before it has no room for the sign.
    if require_minimal && last & 0x7f == 0 && rest.last().is_none_or(|before| before & 0x80 == 0) {
        return Err(ScriptNumError::NonMinimal);
    }
    let magnitude = rest.iter().rev().fold(i64::from(last & 0x7f), |n, &byte| {
        (n << 8) | i64::from(byte)
    });
    Ok(if last & 0x80 == 0 {
        magnitude
    } else {
        -magnitude
    })
}

#[cfg(test)]
mod tests {
    use rbw_keys::script::{script_num_from_bytes, script_num_to_bytes};

    use super::*;

    #[test]
    fn agrees_with_the_reader_of_four_bytes() {
        let check = |bytes: &[u8]| {
            for minimal in [false, true] {
                assert_eq!(
                    read(bytes, minimal, DEFAULT_MAX_SIZE),
                    script_num_from_bytes(bytes, minimal),
                );
            }
        };
        check(&[]);
        for a in 0..=255 {
            check(&[a]);
            for b in 0..=255 {
                check(&[a, b]);
                check(&[1, a, b]);
                check(&[a, 2, 3, b]);
                check(&[0, 0, a, b]);
                check(&[0, 0, 0, a, b]);
            }
        }
    }

    #[test]
    fn limits() {
        for size in 0..12usize {
            for limit in 0..12usize {
                let mut bytes = vec![0xff; size];
                if let Some(last) = bytes.last_mut() {
                    *last = 0x7f;
                }
                let expected = size <= limit && size <= 8;
                assert_eq!(read(&bytes, true, limit).is_ok(), expected);
                assert!(expected || read(&bytes, true, limit) == Err(ScriptNumError::Overflow));
            }
        }
    }

    #[test]
    fn five_bytes() {
        for (value, bytes) in [
            (0x7f_ffff_ffff, [0xff, 0xff, 0xff, 0xff, 0x7f]),
            (-0x7f_ffff_ffff, [0xff, 0xff, 0xff, 0xff, 0xff]),
            (0x8000_0000, [0, 0, 0, 0x80, 0]),
            (-0x8000_0000, [0, 0, 0, 0x80, 0x80]),
            (0xffff_ffff, [0xff, 0xff, 0xff, 0xff, 0]),
            (0x1_0000_0000, [0, 0, 0, 0, 1]),
        ] {
            assert_eq!(read(&bytes, true, LOCK_TIME_MAX_SIZE), Ok(value));
            assert_eq!(script_num_to_bytes(value), bytes);
        }
        // Not minimal: the fifth byte is not needed.
        for last in [0, 0x80] {
            let bytes = [0xff, 0xff, 0xff, 0x7f, last];
            assert_eq!(
                read(&bytes, true, LOCK_TIME_MAX_SIZE),
                Err(ScriptNumError::NonMinimal)
            );
            assert!(read(&bytes, false, LOCK_TIME_MAX_SIZE).is_ok());
        }
    }

    #[test]
    fn eight_bytes() {
        assert_eq!(read(&[0xff; 8], true, 9), Ok(-i64::MAX));
        let mut largest = [0xff; 8];
        largest[7] = 0x7f;
        assert_eq!(read(&largest, true, 8), Ok(i64::MAX));
    }
}
