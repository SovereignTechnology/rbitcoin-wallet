//! `core:src/test/miniscript_tests.cpp`: all of `fixed_tests` (`:501-742`) and `node_stress_stack` (`:745-777`).

use rbw_keys::Script;
use rbw_miniscript::Type;

use crate::rng::Rng;
use crate::satisfy::test_satisfy;
use crate::support::{Converter, DATA, TAP, WSH, hex};
use crate::vectors::{self, Case, Mode};

/// A type.
fn mst(letters: &str) -> Type {
    Type::from_letters(letters).unwrap()
}

/// `Test` in one context (`core:src/test/miniscript_tests.cpp:449-476`).
fn test_in(case: &Case, converter: Converter) {
    let what = format!("line {} in {:?}", case.line, converter.0);
    let tapscript = converter.0.is_tapscript();
    let mode = case.mode;
    let node = converter.parse(&case.text);
    let invalid = if tapscript {
        Mode::TAPSCRIPT_INVALID
    } else {
        Mode::P2WSH_INVALID
    };
    if mode == Mode::INVALID || mode.has(invalid) {
        assert!(node.is_none_or(|node| !node.is_valid()), "{what}");
        return;
    }
    let node = node.unwrap_or_else(|| panic!("{what}"));
    assert!(node.is_valid(), "{what}");
    assert!(node.is_valid_top_level(), "{what}");
    let script = converter.script(&node);
    assert_eq!(node.script_size(), script.len(), "{what}");
    let (expected, witness) = if tapscript {
        (&case.tapscript, case.tap_witness)
    } else {
        (&case.script, case.witness)
    };
    if let Some(expected) = expected {
        assert!(script.as_bytes() == hex(expected), "{what}");
    }
    assert_eq!(node.is_non_malleable(), mode.has(Mode::NONMAL), "{what}");
    assert_eq!(node.needs_signature(), mode.has(Mode::NEEDSIG), "{what}");
    assert_eq!(
        node.typ().has(mst("k")),
        !mode.has(Mode::TIMELOCKMIX),
        "{what}"
    );
    let inferred = converter
        .decode(&script)
        .unwrap_or_else(|| panic!("{what}"));
    assert!(converter.script(&inferred) == script, "{what}");
    for (expected, size) in [
        (case.ops, node.ops()),
        (case.stack, node.stack_size()),
        (witness, node.witness_size()),
        (case.exec_stack, node.exec_stack_size()),
    ] {
        if expected.is_some() {
            assert_eq!(expected, size, "{what}");
        }
    }
    let mut rng = Rng::new(u64::try_from(case.line).unwrap());
    test_satisfy(converter, &node, &mut rng, &what);
}

/// `Test` (`core:src/test/miniscript_tests.cpp:478-494`).
fn test(case: &Case) {
    test_in(case, WSH);
    test_in(case, TAP);
}

/// The calls of `Test` with their miniscript written out.
#[test]
fn fixed_tests() {
    let cases = vectors::load();
    assert_eq!(cases.len(), 97);
    cases.iter().for_each(test);
}

const VALID: Mode = Mode::VALID.or(Mode::NONMAL).or(Mode::NEEDSIG);

/// One of the calls whose miniscript is made by the test.
fn made(line: usize, text: &str) -> Case {
    Case {
        line,
        text: text.to_owned(),
        script: None,
        tapscript: None,
        mode: VALID.or(Mode::P2WSH_INVALID),
        ops: None,
        stack: None,
        witness: None,
        tap_witness: None,
        exec_stack: None,
    }
}

fn key(index: usize) -> String {
    rbw_coreutil::hex_str(DATA.pub_keys[index].as_bytes())
}

/// A `multi_a()` of more than 20 keys (`core:src/test/miniscript_tests.cpp:609-616`).
#[test]
fn many_keys_in_multi_a() {
    let keys: Vec<String> = (0..21).map(key).collect();
    let mut script = String::new();
    for (index, key) in keys.iter().enumerate() {
        script += &format!("20{}{}", &key[2..], if index == 0 { "ac" } else { "ba" });
    }
    test(&Case {
        tapscript: Some(script + "519c"),
        ops: Some(22),
        stack: Some(21),
        exec_stack: Some(22),
        ..made(616, &format!("multi_a(1,{})", keys.join(",")))
    });
}

/// More than 201 opcodes, a stack of more than 100, a script of more than 3600 bytes
/// (`core:src/test/miniscript_tests.cpp:619-629`).
#[test]
fn beyond_the_limits_of_p2wsh() {
    for count in [99, 110, 200] {
        let mut text = String::new();
        for index in 0..count - 1 {
            text += &format!("and_b(pk({}),a:", key(index));
        }
        text += &format!("pk({}){}", key(count - 1), ")".repeat(count - 1));
        let count = u32::try_from(count).unwrap();
        test(&Case {
            ops: Some(count + (count - 1) * 3),
            stack: Some(count),
            exec_stack: Some(count + 1),
            ..made(628, &text)
        });
    }
}

/// A stack of 1000 elements during the execution, and one more (`core:src/test/miniscript_tests.cpp:630-648`).
#[test]
fn stack_limit_during_execution() {
    let mut text = format!(
        "{}pk({}){}",
        "and_b(older(1),a:".repeat(998),
        key(0),
        ")".repeat(998)
    );
    for (count, within) in [(998, true), (999, false)] {
        let node = TAP.parse(&text).unwrap();
        assert_eq!(node.check_stack_size(), within);
        test(&Case {
            ops: Some(4 * count + 1),
            stack: Some(1),
            exec_stack: Some(1 + count + 1),
            ..made(if within { 641 } else { 648 }, &text)
        });
        text = format!("and_b(older(1),a:{text})");
    }
}

/// Scripts that are no miniscript (`core:src/test/miniscript_tests.cpp:594-606`, `:651-660`).
#[test]
fn scripts_that_are_not() {
    for script in [
        // A multi_a() without a key, without one before a CHECKSIGADD, and without one before the CHECKSIG.
        "ac519c",
        "ba20c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ba519c",
        "ac2079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac20c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ba519c",
    ] {
        assert!(TAP.decode(&Script::from(hex(script))).is_none());
    }
    for script in [
        // A push that is not minimal.
        "0000210232780000feff00ffffffffffff21ff005f00ae21ae00000000060602060406564c2102320000060900fe00005f00ae21ae00100000060606060606000000000000000000000000000000000000000000000000000000000000000000",
        // A VERIFY that is not minimal.
        "2103a0434d9e47f3c86235477c7b1ae6ae5d3442d49b1943c2b752a68e2a47e247c7ac6951",
    ] {
        assert!(WSH.decode(&Script::from(hex(script))).is_none());
        assert!(TAP.decode(&Script::from(hex(script))).is_none());
    }
}

const KEY_1: &str = "03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65";
const KEY_2: &str = "03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556";
const KEY_3: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const KEY_4: &str = "03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204";

/// The opcodes of a `multi()` are its keys, and its stack the signatures and one more
/// (`core:src/test/miniscript_tests.cpp:669-673`).
#[test]
fn sizes_of_multi() {
    let node = WSH
        .parse(&format!("multi(1,{KEY_1},{KEY_2},{KEY_3})"))
        .unwrap();
    assert_eq!(node.ops(), Some(4));
    assert_eq!(node.stack_size(), Some(2));
}

/// `d:` is not `u` in P2WSH, where `MINIMALIF` is policy only (`core:src/test/miniscript_tests.cpp:674-683`).
#[test]
fn minimal_if() {
    let text = format!("thresh(3,c:pk_k({KEY_1}),sc:pk_k({KEY_2}),sc:pk_k({KEY_3}),sdv:older(32))");
    assert!(!WSH.parse(&text).unwrap().is_valid());
    assert!(TAP.parse(&text).unwrap().is_valid());
}

/// Keys that are there twice (`core:src/test/miniscript_tests.cpp:684-708`).
#[test]
fn duplicate_keys() {
    for text in [
        format!("and_v(v:pk({KEY_1}),pk({KEY_1}))"),
        format!("or_b(c:pk_k({KEY_1}),ac:pk_h({KEY_1}))"),
        format!("or_i(and_b(pk({KEY_1}),s:pk({KEY_2})),and_b(older(1),s:pk({KEY_1})))"),
        format!("thresh(2,pkh({KEY_1}),s:pk({KEY_2}),a:and_b(dv:older(1),s:pk({KEY_1})))"),
    ] {
        let node = WSH.parse(&text).unwrap();
        assert!(!node.is_sane());
        assert!(!node.check_duplicate_key());
    }
    let node = WSH.parse(&format!("pk({KEY_1})")).unwrap();
    assert!(node.check_duplicate_key());
    assert!(node.is_sane());
}

/// The insane part that is closest to a leaf (`core:src/test/miniscript_tests.cpp:709-720`).
#[test]
fn find_insane_sub() {
    let node = WSH
        .parse(&format!(
            "or_i(and_b(after(1),a:after(1000000000)),pk({KEY_4}))"
        ))
        .unwrap();
    assert!(node.is_valid());
    assert!(!node.is_sane());
    let sub = node.find_insane_sub().unwrap();
    assert_eq!(WSH.text(sub), "and_b(after(1),a:after(1000000000))");
}

/// Numbers have no sign (`core:src/test/miniscript_tests.cpp:722-726`).
#[test]
fn signed_numbers() {
    for text in [
        "after(-1)".to_owned(),
        "after(+1)".to_owned(),
        format!("thresh(-1,pk({KEY_4}))"),
        format!("multi(+1,{KEY_4})"),
    ] {
        assert!(WSH.parse(&text).is_none());
    }
}

/// `node_stress_stack` (`core:src/test/miniscript_tests.cpp:745-777`), on a stack of 512 kB: dropping, cloning and replacing a
/// node of any depth.
#[test]
fn node_stress_stack() {
    const DEPTH: usize = 200_000;
    let depth = |node: &crate::support::TestNode| {
        let mut depth = 0;
        let mut node = node;
        while let Some(sub) = node.subs().first() {
            depth += 1;
            node = sub;
        }
        depth
    };
    let test = move || {
        // Core makes the nodes one around the other, which is not public here.
        let root = TAP.parse(&format!("{}:1", "n".repeat(DEPTH))).unwrap();
        assert!(root.is_valid());
        assert_eq!(depth(&root), DEPTH);
        let mut clone = root.clone();
        assert_eq!(depth(&clone), DEPTH);
        assert!(clone == root);
        clone = root;
        assert_eq!(depth(&clone), DEPTH);
    };
    std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(test)
        .unwrap()
        .join()
        .unwrap();
}
