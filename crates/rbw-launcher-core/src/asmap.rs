//! Core's check of an asmap file (`spec/07-launcher.md` section 3.3, `-asmap`; `core:src/util/asmap.cpp:237-341`). Core
//! ends its start over a file that does not pass it; the node says so in its own log and goes on without a map
//! (`rbitcoin:crates/rbitcoin-node/src/run.rs:3666-3690`).
//!
//! Such a file is a program in bits, the lowest bit of each byte first, that finds the autonomous system of an IP
//! address by reading the address bit by bit. The check goes through the program once, along both ways of every jump,
//! for an address of 128 bits.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

/// The largest file that is read. Core has no limit; the map in Core's own source is a fortieth of this.
const MAX_LEN: u64 = 64 * 1024 * 1024;

/// The sizes of the classes of each number in the program ([`Bits::number`]; `core:src/util/asmap.cpp:131`, `:140`,
/// `:148`, `:156`).
const KIND: &[u8] = &[0, 0, 1];
const ASN: &[u8] = &[15, 16, 17, 18, 19, 20, 21, 22, 23, 24];
const PATTERN: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8];
const JUMP: &[u8] = &[
    5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
    30,
];

/// Whether the file at `path` holds a map that Core takes (`DecodeAsmap`, `core:src/util/asmap.cpp:320-341`). What is
/// no regular file, or larger than [`MAX_LEN`], is not read.
pub(crate) fn is_usable(path: &Path) -> bool {
    read(path).is_some_and(|content| is_sane(&content))
}

fn read(path: &Path) -> Option<Vec<u8>> {
    let about = fs::metadata(path).ok()?;
    if !about.is_file() || about.len() > MAX_LEN {
        return None;
    }
    let mut content = Vec::new();
    let file = File::open(path).ok()?;
    file.take(MAX_LEN).read_to_end(&mut content).ok()?;
    Some(content)
}

/// `CheckStandardAsmap` (`core:src/util/asmap.cpp:308-315`).
fn is_sane(content: &[u8]) -> bool {
    follow(content).is_some()
}

/// The bits of the program, and the place of the next one.
struct Bits<'a> {
    content: &'a [u8],
    next: usize,
}

impl Bits<'_> {
    fn end(&self) -> usize {
        self.content.len().saturating_mul(8)
    }

    /// `ConsumeBitLE`: the next bit, `None` at the end.
    fn bit(&mut self) -> Option<bool> {
        let byte = self.content.get(self.next / 8)?;
        let bit = (byte >> (self.next % 8)) & 1 == 1;
        self.next = self.next.checked_add(1)?;
        Some(bit)
    }

    /// `DecodeBits` (`core:src/util/asmap.cpp:85-112`): a number of at least `least`. Its class comes first, a one for
    /// each class before it and then a zero, which the last class has not; then its place in the class, in as many bits
    /// as `sizes` says for that class, the highest first.
    fn number(&mut self, least: u32, sizes: &[u8]) -> Option<u32> {
        let mut number = least;
        let last = sizes.len().checked_sub(1)?;
        for (class, size) in sizes.iter().enumerate() {
            if class != last && self.bit()? {
                number = number.checked_add(1u32.checked_shl(u32::from(*size))?)?;
                continue;
            }
            for place in (0..*size).rev() {
                if self.bit()? {
                    number = number.checked_add(1u32.checked_shl(u32::from(place))?)?;
                }
            }
            return Some(number);
        }
        None
    }
}

/// The instruction before the present one, as far as the check asks.
#[derive(PartialEq, Eq)]
enum Before {
    /// A jump, or the place where one goes to.
    Jump,
    Default,
    /// A match, and whether its pattern was shorter than a byte.
    Match {
        short: bool,
    },
}

/// `SanityCheckAsmap` (`core:src/util/asmap.cpp:237-302`) for an address of 128 bits: `Some` for a program that ends
/// whatever the address is, reads no more of it than there is, and has no part that is never reached.
fn follow(content: &[u8]) -> Option<()> {
    let mut program = Bits { content, next: 0 };
    let end = program.end();
    let mut left: u32 = 128;
    // Where the jumps so far go to, the nearest last, each with the bits of the address that are left there.
    let mut targets: Vec<(usize, u32)> = Vec::new();
    let mut before = Before::Jump;
    while program.next != end {
        // A jump into the middle of the instruction before this one.
        if targets
            .last()
            .is_some_and(|(target, _)| program.next >= *target)
        {
            return None;
        }
        match program.number(0, KIND)? {
            // RETURN. After a DEFAULT it could be one RETURN.
            0 => {
                if before == Before::Default {
                    return None;
                }
                program.number(1, ASN)?;
                let Some((target, there)) = targets.pop() else {
                    // The end: what fills the last byte is zero.
                    if end.checked_sub(program.next)? > 7 {
                        return None;
                    }
                    while let Some(bit) = program.bit() {
                        if bit {
                            return None;
                        }
                    }
                    return Some(());
                };
                // Nothing would get to the bits between here and there.
                if program.next != target {
                    return None;
                }
                left = there;
                before = Before::Jump;
            }
            // JUMP, for a one in the address.
            1 => {
                let distance = usize::try_from(program.number(17, JUMP)?).ok()?;
                let target = program.next.checked_add(distance)?;
                left = left.checked_sub(1)?;
                let crosses = targets.last().is_some_and(|(other, _)| target >= *other);
                if target > end || crosses {
                    return None;
                }
                targets.push((target, left));
                before = Before::Jump;
            }
            // MATCH: the pattern is what follows the highest bit. Two short ones in a row could be one.
            2 => {
                let len = program.number(2, PATTERN)?.checked_ilog2()?;
                let short = len < 8;
                if short && before == (Before::Match { short: true }) {
                    return None;
                }
                left = left.checked_sub(len)?;
                before = Before::Match { short };
            }
            // DEFAULT. Two in a row could be one.
            _ => {
                if before == Before::Default {
                    return None;
                }
                program.number(1, ASN)?;
                before = Before::Default;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// The instructions of the test programs, as the bits in their order.
    ///
    /// RETURN and the number 1: the kind, the class, and fifteen bits.
    const RETURN: &str = "0 0 000000000000000 ";
    /// DEFAULT and the number 1.
    const DEFAULT: &str = "111 0 000000000000000 ";
    /// JUMP by 17, the shortest: as long as a RETURN.
    const JUMP_17: &str = "10 0 00000 ";
    /// MATCH of the one bit 1, and of the eight bits 10000001.
    const MATCH_1: &str = "110 0 1 ";
    const MATCH_8: &str = "110 1111111 10000001 ";

    /// The bytes of a program: the lowest bit first, the last byte filled with zeros.
    fn program(parts: &[&str]) -> Vec<u8> {
        let bits: Vec<bool> = parts
            .concat()
            .chars()
            .filter(|c| *c != ' ')
            .map(|c| c == '1')
            .collect();
        let byte = |bits: &[bool]| {
            let value = |(place, bit): (usize, &bool)| u8::from(*bit) << place;
            bits.iter().enumerate().map(value).sum()
        };
        bits.chunks(8).map(byte).collect()
    }

    /// The map of Core's own tests (`core:src/test/data/asmap.raw`).
    const CORES: &str = "fb03ec0fb03fc0fe00fb03ec0fb03fc0fe00fb03ec0fb0fffffeffedb0ffd486e628290000400000400040990100800180040000050006001cf039";

    fn cores_map() -> Vec<u8> {
        let digit = |place: usize| u8::from_str_radix(&CORES[place..place + 2], 16).unwrap();
        (0..CORES.len()).step_by(2).map(digit).collect()
    }

    #[test]
    fn a_program_that_core_takes_is_sane() {
        assert!(is_sane(&cores_map()));
        assert_eq!(program(&[RETURN]), [0, 0, 0]);
        let sixteen = MATCH_8.repeat(16);
        for parts in [
            &[RETURN][..],
            &[JUMP_17, RETURN, RETURN],
            // The second half of a jump holds another one.
            &[JUMP_17, RETURN, JUMP_17, RETURN, RETURN],
            &[DEFAULT, MATCH_1, RETURN],
            // Every bit of the address is read.
            &[&sixteen, RETURN],
            // What counts is the match directly before.
            &[MATCH_1, MATCH_8, MATCH_1, RETURN],
        ] {
            assert!(is_sane(&program(parts)), "{parts:?}");
        }
    }

    #[test]
    fn what_core_rejects_is_not_sane() {
        let sixteen = MATCH_8.repeat(16);
        for (what, parts) in [
            ("nothing", &[][..]),
            ("no RETURN", &[MATCH_1]),
            ("a RETURN cut short", &["0 0 000000"]),
            ("a one in what fills the last byte", &[RETURN, "1"]),
            ("more than fills the last byte", &[RETURN, "00000000"]),
            ("a DEFAULT and a RETURN", &[DEFAULT, RETURN]),
            ("two DEFAULTs", &[DEFAULT, DEFAULT, MATCH_1, RETURN]),
            ("two short matches", &[MATCH_1, MATCH_1, RETURN]),
            // By 18: one bit after the first RETURN.
            ("bits nobody reaches", &["10 0 00001 ", RETURN, RETURN]),
            ("a jump into a RETURN", &[JUMP_17, MATCH_1, RETURN, RETURN]),
            (
                "a jump into a DEFAULT",
                &[JUMP_17, DEFAULT, MATCH_1, RETURN, RETURN],
            ),
            ("a jump past the end", &["10 0 11111 ", RETURN]),
            (
                "a jump that crosses another",
                &[JUMP_17, JUMP_17, RETURN, RETURN, RETURN],
            ),
            (
                "129 bits of an address, by a match",
                &[&sixteen, MATCH_1, RETURN],
            ),
            (
                "129 bits of an address, by a jump",
                &[&sixteen, JUMP_17, RETURN, RETURN],
            ),
        ] {
            assert!(!is_sane(&program(parts)), "{what}");
        }
        // Core's map without its last byte, and with one more.
        let mut map = cores_map();
        map.push(0);
        assert!(!is_sane(&map));
        map.truncate(58);
        assert!(!is_sane(&map));
    }

    #[test]
    fn only_a_regular_file_of_a_sensible_size_is_read() {
        let dir = std::env::temp_dir().join(format!("rbw-asmap-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("map");
        assert!(!is_usable(&file));
        assert!(!is_usable(&dir));
        assert!(!is_usable(Path::new("/dev/zero")));
        fs::write(&file, cores_map()).unwrap();
        assert!(is_usable(&file));
        fs::write(&file, b"not a map").unwrap();
        assert!(!is_usable(&file));
        File::create(&file).unwrap().set_len(MAX_LEN + 1).unwrap();
        assert_eq!(read(&file), None);
        fs::remove_dir_all(&dir).unwrap();
    }
}
