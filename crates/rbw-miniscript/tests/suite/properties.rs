//! Texts, miniscripts and scripts made from fixed seeds: what is read and written comes back, and satisfactions are valid.

use rbw_keys::Script;

use crate::generate::Generator;
use crate::rng::Rng;
use crate::satisfy::test_satisfy;
use crate::support::{Converter, TAP, TestNode, WSH};

/// Calls with each miniscript that can be read out of a number of generated ones, valid or not.
fn for_generated(converter: Converter, count: usize, mut f: impl FnMut(&str, &TestNode, &mut Rng)) {
    let mut rng = Rng::new(0x6d73_0001);
    for _ in 0..count {
        let depth = rng.below(6);
        let keys = *rng.pick(&[3, 255]);
        let mut generator = Generator {
            rng: &mut rng,
            kind: converter.0,
            keys,
        };
        let text = generator.base(depth);
        if let Some(node) = converter.parse(&text) {
            f(&text, &node, &mut rng);
        }
    }
}

/// Text, miniscript, script, miniscript, text.
#[test]
fn round_trips() {
    for converter in [WSH, TAP] {
        let (mut valid, mut sane) = (0, 0);
        for_generated(converter, 20_000, |text, node, _| {
            let written = converter.full_text(node);
            let again = converter.parse(&written).expect(&written);
            assert!(again == *node, "{text}");
            assert_eq!(converter.full_text(&again), written);
            assert!(node.clone() == *node);
            if !node.is_valid_top_level() {
                return;
            }
            valid += 1;
            sane += usize::from(node.is_sane());

            let script = converter.script(node);
            assert_eq!(script.len(), node.script_size(), "{text}");
            // It need not be the same miniscript, but it has the same type.
            let decoded = converter.decode(&script).expect(text);
            assert!(converter.script(&decoded) == script, "{text}");
            assert!(decoded.typ() == node.typ(), "{text}");
            let decoded_text = converter.full_text(&decoded);
            let reread = converter.parse(&decoded_text).expect(text);
            assert!(reread == decoded, "{text}");
            assert!(converter.script(&reread) == script, "{text}");
        });
        assert!(valid > 2000, "{valid} valid ones");
        assert!(sane > 200, "{sane} sane ones");
    }
}

#[test]
fn satisfactions_are_valid() {
    for converter in [WSH, TAP] {
        let mut tested = 0;
        for_generated(converter, 6000, |text, node, rng| {
            if node.is_valid_top_level() {
                tested += 1;
                test_satisfy(converter, node, rng, text);
            }
        });
        assert!(tested > 600, "{tested} tested");
    }
}

/// The sizes of a node against those of its parts.
#[test]
fn sizes_grow_with_the_tree() {
    for converter in [WSH, TAP] {
        for_generated(converter, 6000, |text, node, _| {
            if !node.is_valid() {
                return;
            }
            node.for_each(|part| {
                for sub in part.subs() {
                    assert!(part.static_ops() >= sub.static_ops(), "{text}");
                    assert!(part.script_size() >= sub.script_size(), "{text}");
                    if let (Some(all), Some(of_sub)) =
                        (part.exec_stack_size(), sub.exec_stack_size())
                        && part.subs().len() == 1
                    {
                        assert!(all >= of_sub, "{text}");
                    }
                }
            });
            assert_eq!(
                node.is_not_satisfiable(),
                node.stack_size().is_none(),
                "{text}"
            );
            // What has no satisfaction when everything can be met has none in the sizes. Not the other way round: the
            // sizes give a hash no dissatisfaction (core:src/script/miniscript.h:1087-1093), so a `thresh` that needs
            // one for its other branches has no size while it can be satisfied, in Core too.
            if node.is_valid_top_level() && !node.is_satisfiable(|_| true) {
                assert!(node.is_not_satisfiable(), "{text}");
            }
        });
    }
}

/// Texts with a few bytes changed.
#[test]
fn mutated_texts() {
    const BYTES: &[u8] = b"(),:0123456789abcdefhijklnpstuv_{}'/# ";
    for converter in [WSH, TAP] {
        let mut read = 0;
        for_generated(converter, 4000, |text, _, rng| {
            let mut bytes = text.as_bytes().to_vec();
            for _ in 0..1 + rng.below(2) {
                let at = rng.below(bytes.len());
                match rng.below(3) {
                    0 => bytes[at] = *rng.pick(BYTES),
                    1 => bytes.insert(at, *rng.pick(BYTES)),
                    _ if bytes.len() > 1 => drop(bytes.remove(at)),
                    _ => {}
                }
            }
            let text = String::from_utf8(bytes).unwrap();
            if let Some(node) = converter.parse(&text) {
                read += 1;
                if node.is_valid_top_level() {
                    assert_eq!(converter.script(&node).len(), node.script_size(), "{text}");
                }
            }
        });
        assert!(read > 50, "{read} read");
    }
}

/// Scripts with a few bytes changed. What is read from a script is that script.
#[test]
fn mutated_scripts() {
    for converter in [WSH, TAP] {
        let mut read = 0;
        for_generated(converter, 4000, |text, node, rng| {
            if !node.is_valid_top_level() {
                return;
            }
            let script = converter.script(node).into_bytes();
            for _ in 0..4 {
                let mut bytes = script.clone();
                let at = rng.below(bytes.len());
                match rng.below(4) {
                    0 => bytes[at] = rng.bytes(1)[0],
                    1 => bytes[at] = bytes[at].wrapping_add(1),
                    2 => bytes.insert(at, *rng.pick(&script)),
                    _ => drop(bytes.remove(at)),
                }
                let script = Script::from(bytes);
                if let Some(node) = converter.decode(&script) {
                    read += 1;
                    assert!(node.is_valid_top_level(), "{text}");
                    assert!(converter.script(&node) == script, "{text}");
                }
            }
        });
        assert!(read > 50, "{read} read");
    }
}

/// Bytes, and opcodes of the kind miniscript uses.
#[test]
fn random_scripts() {
    const OPCODES: &[u8] = &[
        0x00, 0x51, 0x52, 0x63, 0x64, 0x67, 0x68, 0x69, 0x6b, 0x6c, 0x73, 0x75, 0x76, 0x7c, 0x82,
        0x87, 0x88, 0x92, 0x93, 0x9a, 0x9b, 0x9c, 0xa6, 0xa8, 0xa9, 0xaa, 0xac, 0xad, 0xae, 0xb1,
        0xb2, 0xba,
    ];
    let mut rng = Rng::new(0x6d73_0002);
    let mut read = 0;
    for _ in 0..200_000 {
        let len = rng.below(12);
        let bytes = if rng.one_in(4) {
            rng.bytes(len)
        } else {
            (0..len).map(|_| *rng.pick(OPCODES)).collect()
        };
        let script = Script::from(bytes);
        for converter in [WSH, TAP] {
            if let Some(node) = converter.decode(&script) {
                read += 1;
                assert!(converter.script(&node) == script);
            }
        }
    }
    assert!(read > 50, "{read} read");
}
