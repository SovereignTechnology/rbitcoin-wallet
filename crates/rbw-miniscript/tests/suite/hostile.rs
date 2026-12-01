//! Deep trees and other input of the kind that overflows a stack or takes forever. The tests run with a stack of 512 kB.

use rbw_keys::Script;
use rbw_keys::opcode::{
    OP_0, OP_0NOTEQUAL, OP_1, OP_ADD, OP_BOOLAND, OP_CHECKSIG, OP_CHECKSIGADD, OP_CHECKSIGVERIFY,
    OP_ENDIF, OP_EQUAL, OP_FROMALTSTACK, OP_IF, OP_SWAP, OP_TOALTSTACK, OP_VERIFY,
};
use rbw_miniscript::Availability;

use crate::support::{Challenge, DATA, TAP, TestNode, TestSatisfier, WSH, find_conditions, of_key};

fn on_a_small_stack(test: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(test)
        .unwrap()
        .join()
        .unwrap();
}

fn key() -> String {
    rbw_coreutil::hex_str(DATA.pub_keys[0].as_bytes())
}

/// Everything that walks a tree.
fn walk(text: &str) -> TestNode {
    let node = TAP.parse(text).expect("a miniscript");
    assert!(node.is_valid_top_level());
    let script = TAP.script(&node);
    assert_eq!(script.len(), node.script_size());
    let decoded = TAP.decode(&script).expect("a miniscript");
    assert!(TAP.script(&decoded) == script);
    let written = TAP.full_text(&node);
    assert!(TAP.parse(&written).expect("a miniscript") == node);
    let clone = node.clone();
    assert!(clone == node);
    let _ = node.find_insane_sub();
    assert!(node.is_satisfiable(|_| true));
    let mut satisfier = TestSatisfier::new(TAP.0);
    satisfier.supported = find_conditions(&node);
    let satisfaction = node.satisfy(&mut satisfier, false).unwrap();
    assert_eq!(satisfaction.available, Availability::Yes);
    node
}

/// Trees that are deep in their last part, their first part, and in wrappers.
#[test]
fn deep_trees() {
    on_a_small_stack(|| {
        let nested = |open: &str, inner: &str, close: &str, count: usize| {
            format!("{}{inner}{}", open.repeat(count), close.repeat(count))
        };
        let key = key();
        let inner = format!("pk({key})");
        for text in [
            nested("or_i(0,", &inner, ")", 40_000),
            nested("or_i(", &inner, ",0)", 40_000),
            nested("and_v(v:1,", &inner, ")", 40_000),
            nested("andor(0,1,", &inner, ")", 40_000),
            nested("or_d(0,", &inner, ")", 40_000),
            nested("and_b(1,a:", &inner, ")", 40_000),
            nested("or_b(0,a:", &inner, ")", 40_000),
            nested("thresh(1,", &inner, ")", 40_000),
            nested("t:or_c(0,v", &format!(":{inner}"), ")", 40_000),
            format!("{}:{inner}", "n".repeat(200_000)),
            format!("{}:{inner}", "lu".repeat(30_000)),
        ] {
            walk(&text);
        }
    });
}

/// A wide `thresh()`, whose satisfaction takes quadratic time as Core's does, and the widest `multi_a()`.
#[test]
fn wide_trees() {
    on_a_small_stack(|| {
        let mut text = format!("thresh(1,pk({})", key());
        text += &",a:0".repeat(2000);
        walk(&(text + ")"));
        let keys = vec![key(); 999].join(",");
        walk(&format!("multi_a(2,{keys})"));
        // One more is refused.
        assert!(TAP.parse(&format!("multi_a(2,{keys},{})", key())).is_none());
    });
}

/// Texts that end too early, or never begin.
#[test]
fn broken_texts() {
    on_a_small_stack(|| {
        for text in [
            "(".repeat(300_000),
            ")".repeat(300_000),
            "or_i(".repeat(100_000),
            "thresh(1,".repeat(100_000),
            "andor(0,".repeat(100_000),
            "n".repeat(300_000),
            format!("{}:", "n".repeat(300_000)),
            format!("{}:0", "n".repeat(400_000)),
            "a:".repeat(100_000),
            format!("thresh(1,0{}", ",a:0".repeat(50_000)),
            format!("multi_a(1,{}", format!("{},", key()).repeat(3000)),
            format!("pk({})", "0".repeat(1_000_000)),
            format!("sha256({})", "0".repeat(1_000_000)),
            format!("older({})", "1".repeat(1_000_000)),
            format!("thresh({},0)", "1".repeat(1_000_000)),
            "or_i(0,1".repeat(30_000),
            "pk(".to_owned(),
            "pk_h()".to_owned(),
            ":".to_owned(),
            "a:".to_owned(),
            String::new(),
            "é(0)".to_owned(),
            "pk(é)".to_owned(),
            "sha256(éééé)".to_owned(),
        ] {
            assert!(TAP.parse(&text).is_none());
            assert!(WSH.parse(&text).is_none());
        }
    });
}

/// Scripts of one opcode many times, with something in front and behind.
#[test]
fn broken_scripts() {
    on_a_small_stack(|| {
        let opcodes = [
            OP_0,
            OP_1,
            OP_0NOTEQUAL,
            OP_ADD,
            OP_BOOLAND,
            OP_CHECKSIG,
            OP_CHECKSIGADD,
            OP_CHECKSIGVERIFY,
            OP_ENDIF,
            OP_EQUAL,
            OP_FROMALTSTACK,
            OP_IF,
            OP_SWAP,
            OP_TOALTSTACK,
            OP_VERIFY,
        ];
        for opcode in opcodes {
            for (front, back) in [
                (&[][..], &[][..]),
                (&[OP_1], &[]),
                (&[], &[OP_1]),
                (&[OP_0, OP_IF], &[OP_ENDIF]),
                (&[OP_1], &[OP_1, OP_EQUAL]),
            ] {
                let script = [front, &vec![opcode; 100_000], back].concat();
                for converter in [WSH, TAP] {
                    if let Some(node) = converter.decode(&Script::from(script.clone())) {
                        assert!(converter.script(&node).as_bytes() == script);
                    }
                }
            }
        }
    });
}

/// A key many times over many nodes: the search for one that is twice there is not quadratic.
#[test]
fn many_keys() {
    let pk = |index: usize| {
        format!(
            "pk({})",
            rbw_coreutil::hex_str(DATA.pub_keys[index % 255].as_bytes())
        )
    };
    let mut text = String::new();
    for index in 1..6000 {
        text += &format!("and_b({},a:", pk(index));
    }
    text += &pk(0);
    text += &")".repeat(5999);
    let node = TAP.parse(&text).unwrap();
    assert!(!node.check_duplicate_key());
    assert!(!node.is_sane());
    let mut satisfier = TestSatisfier::new(TAP.0);
    satisfier.supported = DATA.pub_keys.iter().map(of_key).collect();
    satisfier.supported.insert((Challenge::Older, 1));
    let satisfaction = node.satisfy(&mut satisfier, true).unwrap();
    assert_eq!(satisfaction.available, Availability::Yes);
    assert_eq!(satisfaction.stack.len(), 6000);
    assert_eq!(satisfier.asked.len(), 6000);
}
