//! The opcodes of numbers against a second implementation, and `core:src/test/scriptnum_tests.cpp`.
//!
//! Core's tests compare `CScriptNum` with the implementation of Core 0.10 on OpenSSL's big numbers. Here the second
//! implementation is the naive one below, and the numbers are seen through the opcodes.

use std::cmp::Ordering;
use std::slice::from_ref;

use rbw_keys::Script;
use rbw_keys::opcode::*;
use rbw_script::{ScriptError, SigVersion, VerifyFlags};

use crate::opcodes::VERSIONS;
use crate::rng::Rng;
use crate::support::run;

/// The value of an element: its bytes as digits, the first bit of the last one as the sign.
fn read(bytes: &[u8]) -> i128 {
    let mut value = 0;
    for (i, byte) in bytes.iter().enumerate() {
        let mut digit = i128::from(*byte);
        if i + 1 == bytes.len() && digit >= 128 {
            digit -= 128;
        }
        value += digit * 256i128.pow(u32::try_from(i).unwrap());
    }
    if bytes.last().is_some_and(|last| *last >= 128) {
        value = -value;
    }
    value
}

/// The shortest element with a value, by trying lengths.
fn write(value: i128) -> Vec<u8> {
    if value == 0 {
        return Vec::new();
    }
    let len = (1..)
        .find(|len| value.abs() < 256i128.pow(*len) / 2)
        .unwrap();
    let mut bytes: Vec<u8> = (0..len)
        .map(|i| u8::try_from(value.abs() / 256i128.pow(i) % 256).unwrap())
        .collect();
    if value < 0 {
        *bytes.last_mut().unwrap() += 128;
    }
    bytes
}

fn from_bool(value: bool) -> i128 {
    if value { 1 } else { 0 }
}

/// The result of an opcode of its operands, the top of the stack last.
fn result_of(opcode: u8, operands: &[i128]) -> i128 {
    let zero = |n: usize| operands[n] == 0;
    let order = || operands[0].cmp(&operands[1]);
    match opcode {
        OP_1ADD => operands[0] + 1,
        OP_1SUB => operands[0] - 1,
        OP_NEGATE => 0 - operands[0],
        OP_ABS if operands[0] < 0 => 0 - operands[0],
        OP_ABS => operands[0],
        OP_NOT => from_bool(zero(0)),
        OP_0NOTEQUAL => from_bool(!zero(0)),
        OP_ADD => operands[0] + operands[1],
        OP_SUB => operands[0] - operands[1],
        OP_BOOLAND => from_bool(!(zero(0) || zero(1))),
        OP_BOOLOR => from_bool(!(zero(0) && zero(1))),
        OP_NUMEQUAL | OP_NUMEQUALVERIFY => from_bool(order() == Ordering::Equal),
        OP_NUMNOTEQUAL => from_bool(order() != Ordering::Equal),
        OP_LESSTHAN => from_bool(order() == Ordering::Less),
        OP_GREATERTHAN => from_bool(order() == Ordering::Greater),
        OP_LESSTHANOREQUAL => from_bool(order() != Ordering::Greater),
        OP_GREATERTHANOREQUAL => from_bool(order() != Ordering::Less),
        OP_MIN if order() == Ordering::Less => operands[0],
        OP_MIN => operands[1],
        OP_MAX if order() == Ordering::Less => operands[1],
        OP_MAX => operands[0],
        OP_WITHIN => from_bool((operands[1]..operands[2]).contains(&operands[0])),
        _ => panic!("{opcode} is not an opcode of numbers"),
    }
}

/// Every opcode of numbers, and how many it takes.
fn opcodes() -> Vec<(u8, usize)> {
    let unary = [OP_1ADD, OP_1SUB, OP_NEGATE, OP_ABS, OP_NOT, OP_0NOTEQUAL];
    let binary = [
        OP_ADD,
        OP_SUB,
        OP_BOOLAND,
        OP_BOOLOR,
        OP_NUMEQUAL,
        OP_NUMEQUALVERIFY,
        OP_NUMNOTEQUAL,
        OP_LESSTHAN,
        OP_GREATERTHAN,
        OP_LESSTHANOREQUAL,
        OP_GREATERTHANOREQUAL,
        OP_MIN,
        OP_MAX,
    ];
    let mut out = vec![(OP_WITHIN, 3)];
    out.extend(unary.map(|opcode| (opcode, 1)));
    out.extend(binary.map(|opcode| (opcode, 2)));
    out
}

/// Runs an opcode and compares with the second implementation.
fn check(opcode: u8, operands: &[Vec<u8>], flags: VerifyFlags, version: SigVersion) {
    let here = format!("{opcode} of {operands:?}");
    let mut stack: Vec<&[u8]> = vec![&[9]];
    stack.extend(operands.iter().map(Vec::as_slice));
    let (left, result) = run(&Script::new().op(opcode), &stack, flags, version);
    let readable = operands.iter().all(|operand| {
        operand.len() <= 4
            && (!flags.any(VerifyFlags::MINIMALDATA) || *operand == write(read(operand)))
    });
    if !readable {
        assert_eq!(result, Err(ScriptError::ScriptNum), "{here}");
        assert!(left == stack, "{here}");
        return;
    }
    let numbers: Vec<i128> = operands.iter().map(|operand| read(operand)).collect();
    let expected = result_of(opcode, &numbers);
    let mut after = vec![vec![9], write(expected)];
    if opcode == OP_NUMEQUALVERIFY && expected == 1 {
        after.pop();
        assert_eq!(result, Ok(()), "{here}");
    } else if opcode == OP_NUMEQUALVERIFY {
        assert_eq!(result, Err(ScriptError::NumEqualVerify), "{here}");
    } else {
        assert_eq!(result, Ok(()), "{here}");
    }
    assert!(left == after, "{here} left {left:?}");
}

/// The numbers around which something changes.
fn edges() -> Vec<i128> {
    let mut out = Vec::new();
    for around in [
        0,
        1 << 7,
        1 << 8,
        1 << 15,
        1 << 16,
        1 << 23,
        1 << 24,
        1 << 31,
        1 << 32,
    ] {
        for n in around - 2..=around + 2 {
            out.push(n);
            out.push(-n);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

#[test]
fn second_implementation() {
    // It agrees with Core's examples of the encoding.
    for (value, bytes) in [
        (0, &[][..]),
        (1, &[1]),
        (-1, &[0x81]),
        (127, &[0x7f]),
        (128, &[0x80, 0]),
        (-128, &[0x80, 0x80]),
        (255, &[0xff, 0]),
        (256, &[0, 1]),
        (-256, &[0, 0x81]),
        (0x7fff_ffff, &[0xff, 0xff, 0xff, 0x7f]),
        (-0x8000_0000, &[0, 0, 0, 0x80, 0x80]),
    ] {
        assert_eq!(write(value), bytes);
        assert_eq!(read(bytes), value);
    }
    for value in edges() {
        assert_eq!(read(&write(value)), value);
    }
}

/// Every pair of numbers around the edges.
#[test]
fn edges_of_every_opcode() {
    let edges: Vec<Vec<u8>> = edges().into_iter().map(write).collect();
    for (opcode, operands) in opcodes() {
        for a in &edges {
            if operands == 1 {
                check(opcode, from_ref(a), VerifyFlags::NONE, SigVersion::Base);
                continue;
            }
            for b in &edges {
                let mut on_stack = vec![a.clone(), b.clone()];
                if operands == 3 {
                    on_stack.push(write(read(b) + 1));
                }
                check(opcode, &on_stack, VerifyFlags::NONE, SigVersion::Base);
            }
        }
    }
}

/// Random elements: short and long, with and without a shorter form.
#[test]
fn random_numbers() {
    let mut rng = Rng::new(9);
    let edges = edges();
    let opcodes = opcodes();
    for _ in 0..40_000 {
        let (opcode, operands) = *rng.pick(&opcodes);
        let operands: Vec<Vec<u8>> = (0..operands)
            .map(|_| match rng.below(4) {
                0 => {
                    let len = rng.below(6);
                    rng.bytes(len)
                }
                1 => {
                    // With zeros, that are more than the shortest form has.
                    let len = rng.below(3);
                    let mut bytes = rng.bytes(len);
                    bytes.extend(vec![0; rng.below(3)]);
                    if rng.one_in(3) {
                        bytes.push(0x80);
                    }
                    bytes
                }
                2 => write(i128::try_from(rng.below(7)).unwrap() - 3),
                _ => write(*rng.pick(&edges)),
            })
            .collect();
        let flags = *rng.pick(&[VerifyFlags::NONE, VerifyFlags::MINIMALDATA]);
        check(opcode, &operands, flags, *rng.pick(&VERSIONS));
    }
}

/// `core:src/test/scriptnum_tests.cpp:17`.
const VALUES: [i64; 13] = [
    0,
    1,
    -2,
    127,
    128,
    -255,
    256,
    (1 << 15) - 1,
    -(1 << 16),
    (1 << 24) - 1,
    1 << 31,
    1 - (1 << 32),
    1 << 40,
];

/// `core:src/test/scriptnum_tests.cpp:19`.
const OFFSETS: [i64; 9] = [1, 0x79, 0x80, 0x81, 0xff, 0x7fff, 0x8000, 0xffff, 0x10000];

/// `creation` (`core:src/test/scriptnum_tests.cpp:165-176`): what a number is written as, and whether it can be read.
#[test]
fn creation() {
    for value in VALUES {
        for offset in OFFSETS {
            for number in [value, value + offset, value - offset] {
                let bytes = write(i128::from(number));
                // A script writes it as one push.
                let pushed = Script::new().int(number);
                let (stack, result) = run(&pushed, &[], VerifyFlags::MINIMALDATA, SigVersion::Base);
                assert!(result == Ok(()) && stack == [bytes.clone()], "{number}");
                // Adding zero reads it and writes it again.
                let (stack, result) = run(
                    &Script::new().int(0).op(OP_ADD),
                    &[&bytes],
                    VerifyFlags::MINIMALDATA,
                    SigVersion::Base,
                );
                if bytes.len() <= 4 {
                    assert!(result == Ok(()) && stack == [bytes], "{number}");
                } else {
                    assert_eq!(result, Err(ScriptError::ScriptNum), "{number}");
                }
            }
        }
    }
}

/// `operators` (`core:src/test/scriptnum_tests.cpp:178-198`), as far as the operands can be read. Core's loop takes nine of
/// the values where it says offsets; so does this one.
#[test]
fn operators() {
    let mut pairs = Vec::new();
    for a in VALUES {
        pairs.extend([(a, a), (a, -a)]);
        for b in VALUES.into_iter().take(OFFSETS.len()) {
            pairs.extend([(a, b), (a, -b)]);
            pairs.extend([(a + b, b), (a + b, -b), (a - b, b), (a - b, -b)]);
            pairs.extend([
                (a + b, a + b),
                (a + b, a - b),
                (a - b, a + b),
                (a - b, a - b),
            ]);
        }
    }
    for (a, b) in pairs {
        let [a, b] = [a, b].map(|number| write(i128::from(number)));
        for (opcode, operands) in opcodes() {
            match operands {
                1 => check(
                    opcode,
                    from_ref(&a),
                    VerifyFlags::MINIMALDATA,
                    SigVersion::Base,
                ),
                2 => {
                    for pair in [[a.clone(), b.clone()], [b.clone(), a.clone()]] {
                        check(opcode, &pair, VerifyFlags::MINIMALDATA, SigVersion::Base);
                    }
                }
                _ => {}
            }
        }
    }
}
