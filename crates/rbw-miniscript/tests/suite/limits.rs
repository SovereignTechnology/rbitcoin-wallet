//! The limits of the two kinds of scripts, one on either side of each.

use rbw_coreutil::hex_str;
use rbw_keys::Script;
use rbw_keys::opcode::{OP_0NOTEQUAL, OP_1};

use crate::support::{Converter, DATA, TAP, TestNode, WSH};

fn key(index: usize) -> String {
    hex_str(DATA.pub_keys[index].as_bytes())
}

/// `n:` around a `1`, of a size.
fn of_size(size: usize) -> (String, Script) {
    let text = format!("{}:1", "n".repeat(size - 1));
    let mut script = vec![OP_1];
    script.resize(size, OP_0NOTEQUAL);
    (text, Script::from(script))
}

/// The size of a script (`core:src/script/miniscript.h:283-296`).
#[test]
fn script_size() {
    for (converter, limit) in [(WSH, 3600), (TAP, 329_482)] {
        assert_eq!(converter.0.max_script_size(), limit);
        let (text, script) = of_size(limit);
        let node = converter.parse(&text).unwrap();
        assert!(node.is_valid() && node.script_size() == limit);
        assert!(converter.script(&node) == script);
        assert!(converter.decode(&script).is_some());
        let (text, script) = of_size(limit + 1);
        assert!(converter.parse(&text).is_none());
        assert!(converter.decode(&script).is_none());
    }
}

/// `and_b()` of a number of keys.
fn and_of_keys(converter: Converter, count: usize) -> TestNode {
    let mut text = String::new();
    for index in 1..count {
        text += &format!("and_b(pk({}),a:", key(index));
    }
    text += &format!("pk({}){}", key(0), ")".repeat(count - 1));
    converter.parse(&text).unwrap()
}

/// The 201 opcodes of P2WSH (`core:src/script/miniscript.h:1513-1517`).
#[test]
fn opcodes() {
    let node = and_of_keys(WSH, 51);
    assert_eq!(node.ops(), Some(201));
    assert!(node.check_ops_limit() && node.is_sane());
    let node = and_of_keys(WSH, 52);
    assert_eq!(node.ops(), Some(205));
    assert!(!node.check_ops_limit() && !node.valid_satisfactions() && !node.is_sane());
    let node = and_of_keys(TAP, 52);
    assert!(node.check_ops_limit() && node.is_sane());
}

/// The 100 elements of a P2WSH witness (`core:src/script/miniscript.h:1541-1549`), with `multi()`s of 20 of 20 keys.
#[test]
fn stack_of_p2wsh() {
    for (last, size, within) in [(15, 100, true), (16, 101, false)] {
        let mut text = String::new();
        let mut first = 0;
        for count in [20, 20, 20, 20, last] {
            let keys: Vec<String> = (first..first + count).map(key).collect();
            first += count;
            let multi = format!("multi({count},{})", keys.join(","));
            text += &if count == last {
                multi
            } else {
                format!("and_v(v:{multi},")
            };
        }
        text += "))))";
        let node = WSH.parse(&text).unwrap();
        assert_eq!(node.stack_size(), Some(size));
        assert!(node.check_ops_limit());
        assert_eq!(node.check_stack_size(), within);
        assert_eq!(node.is_sane(), within);
    }
}

/// The sizes of `thresh()` and the two kinds of multisig.
#[test]
fn thresholds() {
    let pks = |count: usize| {
        let mut text = format!("pk({})", key(0));
        for index in 1..count {
            text += &format!(",s:pk({})", key(index));
        }
        text
    };
    for (text, good) in [
        (format!("thresh(0,{})", pks(2)), false),
        (format!("thresh(1,{})", pks(2)), true),
        (format!("thresh(2,{})", pks(2)), true),
        (format!("thresh(3,{})", pks(2)), false),
        (format!("thresh(01,{})", pks(2)), true),
        ("thresh(1)".to_owned(), false),
        (format!("thresh(4294967297,{})", pks(2)), false),
    ] {
        assert_eq!(WSH.parse(&text).is_some(), good, "{text}");
    }
    let keys = |count: usize| (0..count).map(key).collect::<Vec<_>>().join(",");
    for (text, p2wsh, tapscript) in [
        (format!("multi(1,{})", keys(1)), true, false),
        (format!("multi(20,{})", keys(20)), true, false),
        (format!("multi(1,{})", keys(21)), false, false),
        (format!("multi(3,{})", keys(2)), false, false),
        (format!("multi(0,{})", keys(2)), false, false),
        ("multi(1)".to_owned(), false, false),
        (format!("multi_a(1,{})", keys(1)), false, true),
        (format!("multi_a(21,{})", keys(21)), false, true),
        (format!("multi_a(22,{})", keys(21)), false, false),
        (format!("multi_a(0,{})", keys(21)), false, false),
    ] {
        assert_eq!(WSH.parse(&text).is_some(), p2wsh, "{text}");
        assert_eq!(TAP.parse(&text).is_some(), tapscript, "{text}");
    }
}

/// `older()` and `after()` are from 1 to 2^31 - 1, and the hashes of the right length.
#[test]
fn arguments() {
    for name in ["older", "after"] {
        for (number, good) in [
            ("0", false),
            ("1", true),
            ("2147483647", true),
            ("2147483648", false),
            ("9223372036854775808", false),
            ("", false),
            (" 1", false),
            ("1 ", false),
            ("0x1", false),
            ("1,1", false),
        ] {
            let text = format!("{name}({number})");
            assert_eq!(WSH.parse(&text).is_some(), good, "{text}");
            assert_eq!(TAP.parse(&text).is_some(), good, "{text}");
        }
    }
    for (name, size) in [
        ("sha256", 32),
        ("hash256", 32),
        ("ripemd160", 20),
        ("hash160", 20),
    ] {
        for (digits, good) in [
            (2 * size, true),
            (2 * size - 2, false),
            (2 * size + 2, false),
            (2 * size - 1, false),
            (0, false),
        ] {
            let text = format!("{name}({})", "a".repeat(digits));
            assert_eq!(WSH.parse(&text).is_some(), good, "{text}");
        }
        assert!(
            WSH.parse(&format!("{name}({})", "g".repeat(2 * size)))
                .is_none()
        );
        assert!(
            WSH.parse(&format!("{name}({})", "A".repeat(2 * size)))
                .is_some()
        );
    }
}
