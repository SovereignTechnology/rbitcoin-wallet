//! The script of each fragment, written out a second time from the table at <https://bitcoin.sipa.be/miniscript/>, and scripts
//! that differ from one in a way that has the same meaning.

use rbw_coreutil::hex_str;
use rbw_keys::Script;
use rbw_keys::hash::hash160;
use rbw_keys::opcode::*;

use crate::support::{Challenge, Converter, DATA, TAP, WSH, hex};

/// The key as it is in a script.
fn key(converter: Converter, index: usize) -> Vec<u8> {
    let key = DATA.pub_keys[index].as_bytes();
    if converter.0.is_tapscript() {
        key[1..].to_vec()
    } else {
        key.to_vec()
    }
}

/// `$n` is the key, `#n` its hash, `@n` the hash of that name; a number is pushed; the rest are opcodes.
fn script(converter: Converter, words: &str) -> Script {
    let mut script = Script::new();
    for word in words.split_whitespace() {
        script = if let Some(index) = word.strip_prefix('$') {
            script.data(&key(converter, index.parse().unwrap()))
        } else if let Some(index) = word.strip_prefix('#') {
            script.data(&hash160(&key(converter, index.parse().unwrap())))
        } else if let Some(name) = word.strip_prefix('@') {
            script.data(hash(name))
        } else if let Ok(number) = word.parse() {
            script.int(number)
        } else {
            script.op((0..=MAX_OPCODE)
                .find(|op| op_name(*op) == format!("OP_{word}"))
                .expect(word))
        };
    }
    script
}

fn hash(name: &str) -> &'static [u8] {
    let challenge = match name {
        "sha256" => Challenge::Sha256,
        "hash256" => Challenge::Hash256,
        "ripemd160" => Challenge::Ripemd160,
        _ => Challenge::Hash160,
    };
    &DATA.hashes[&challenge][6]
}

/// The same marks in a text, with the keys in full.
fn text(converter: Converter, text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find(['$', '@']) {
        let (before, from) = rest.split_at(at);
        out += before;
        let end = from[1..].find([',', ')']).unwrap() + 1;
        let name = &from[1..end];
        out += &if from.starts_with('$') {
            let key = key(converter, name.parse().unwrap());
            let prefix = if key.len() == 32 { "02" } else { "" };
            format!("{prefix}{}", hex_str(&key))
        } else {
            hex_str(hash(name))
        };
        rest = &from[end..];
    }
    out + rest
}

/// Text, script, and the context if there is only one.
const FRAGMENTS: &[(&str, &str, Option<Converter>)] = &[
    ("0", "0", None),
    ("1", "1", None),
    ("pk($0)", "$0 CHECKSIG", None),
    ("pkh($0)", "DUP HASH160 #0 EQUALVERIFY CHECKSIG", None),
    ("older(1)", "1 CHECKSEQUENCEVERIFY", None),
    ("older(144)", "144 CHECKSEQUENCEVERIFY", None),
    ("after(500000001)", "500000001 CHECKLOCKTIMEVERIFY", None),
    (
        "sha256(@sha256)",
        "SIZE 32 EQUALVERIFY SHA256 @sha256 EQUAL",
        None,
    ),
    (
        "hash256(@hash256)",
        "SIZE 32 EQUALVERIFY HASH256 @hash256 EQUAL",
        None,
    ),
    (
        "ripemd160(@ripemd160)",
        "SIZE 32 EQUALVERIFY RIPEMD160 @ripemd160 EQUAL",
        None,
    ),
    (
        "hash160(@hash160)",
        "SIZE 32 EQUALVERIFY HASH160 @hash160 EQUAL",
        None,
    ),
    (
        "andor(pk($0),pk($1),pk($2))",
        "$0 CHECKSIG NOTIF $2 CHECKSIG ELSE $1 CHECKSIG ENDIF",
        None,
    ),
    (
        "and_v(v:pk($0),pk($1))",
        "$0 CHECKSIGVERIFY $1 CHECKSIG",
        None,
    ),
    (
        "and_b(pk($0),s:pk($1))",
        "$0 CHECKSIG SWAP $1 CHECKSIG BOOLAND",
        None,
    ),
    (
        "and_b(pk($0),a:pk($1))",
        "$0 CHECKSIG TOALTSTACK $1 CHECKSIG FROMALTSTACK BOOLAND",
        None,
    ),
    (
        "and_n(pk($0),pk($1))",
        "$0 CHECKSIG NOTIF 0 ELSE $1 CHECKSIG ENDIF",
        None,
    ),
    (
        "or_b(pk($0),s:pk($1))",
        "$0 CHECKSIG SWAP $1 CHECKSIG BOOLOR",
        None,
    ),
    (
        "t:or_c(pk($0),v:pk($1))",
        "$0 CHECKSIG NOTIF $1 CHECKSIGVERIFY ENDIF 1",
        None,
    ),
    (
        "or_d(pk($0),pk($1))",
        "$0 CHECKSIG IFDUP NOTIF $1 CHECKSIG ENDIF",
        None,
    ),
    (
        "or_i(pk($0),pk($1))",
        "IF $0 CHECKSIG ELSE $1 CHECKSIG ENDIF",
        None,
    ),
    ("thresh(1,pk($0))", "$0 CHECKSIG 1 EQUAL", None),
    (
        "thresh(2,pk($0),s:pk($1),a:pkh($2))",
        "$0 CHECKSIG SWAP $1 CHECKSIG ADD TOALTSTACK DUP HASH160 #2 EQUALVERIFY CHECKSIG FROMALTSTACK ADD 2 EQUAL",
        None,
    ),
    ("multi(1,$0)", "1 $0 1 CHECKMULTISIG", Some(WSH)),
    ("multi(2,$0,$1,$2)", "2 $0 $1 $2 3 CHECKMULTISIG", Some(WSH)),
    ("multi_a(1,$0)", "$0 CHECKSIG 1 NUMEQUAL", Some(TAP)),
    (
        "multi_a(2,$0,$1,$2)",
        "$0 CHECKSIG $1 CHECKSIGADD $2 CHECKSIGADD 2 NUMEQUAL",
        Some(TAP),
    ),
    (
        "dv:older(1)",
        "DUP IF 1 CHECKSEQUENCEVERIFY VERIFY ENDIF",
        None,
    ),
    ("j:pk($0)", "SIZE 0NOTEQUAL IF $0 CHECKSIG ENDIF", None),
    ("n:pk($0)", "$0 CHECKSIG 0NOTEQUAL", None),
    ("l:pk($0)", "IF 0 ELSE $0 CHECKSIG ENDIF", None),
    ("u:pk($0)", "IF $0 CHECKSIG ELSE 0 ENDIF", None),
    ("tv:pk($0)", "$0 CHECKSIGVERIFY 1", None),
    (
        "c:or_i(pk_k($0),pk_h($1))",
        "IF $0 ELSE DUP HASH160 #1 EQUALVERIFY ENDIF CHECKSIG",
        None,
    ),
    (
        "c:and_v(v:older(9),pk_k($0))",
        "9 CHECKSEQUENCEVERIFY VERIFY $0 CHECKSIG",
        None,
    ),
    // The VERIFY form of the last opcode.
    (
        "and_v(v:sha256(@sha256),1)",
        "SIZE 32 EQUALVERIFY SHA256 @sha256 EQUALVERIFY 1",
        None,
    ),
    (
        "and_v(v:thresh(1,pk($0)),1)",
        "$0 CHECKSIG 1 EQUALVERIFY 1",
        None,
    ),
    (
        "and_v(v:multi(1,$0),1)",
        "1 $0 1 CHECKMULTISIGVERIFY 1",
        Some(WSH),
    ),
    (
        "and_v(v:multi_a(1,$0),1)",
        "$0 CHECKSIG 1 NUMEQUALVERIFY 1",
        Some(TAP),
    ),
    (
        "and_v(v:and_b(pk($0),s:pk($1)),1)",
        "$0 CHECKSIG SWAP $1 CHECKSIG BOOLAND VERIFY 1",
        None,
    ),
    (
        "and_v(v:or_i(pk($0),pk($1)),1)",
        "IF $0 CHECKSIG ELSE $1 CHECKSIG ENDIF VERIFY 1",
        None,
    ),
    (
        "and_v(v:and_v(v:pk($0),pk($1)),1)",
        "$0 CHECKSIGVERIFY $1 CHECKSIGVERIFY 1",
        None,
    ),
    (
        "and_v(v:pkh($0),1)",
        "DUP HASH160 #0 EQUALVERIFY CHECKSIGVERIFY 1",
        None,
    ),
    // `s:` and `c:` leave the last opcode the last one, and `n:` does not.
    ("and_v(vn:pk($0),1)", "$0 CHECKSIG 0NOTEQUAL VERIFY 1", None),
];

#[test]
fn fragments() {
    for (miniscript, words, only) in FRAGMENTS {
        for converter in [WSH, TAP] {
            let miniscript = text(converter, miniscript);
            if only.is_some_and(|only| only.0 != converter.0) {
                assert!(converter.parse(&miniscript).is_none(), "{words}");
                assert!(
                    converter.decode(&script(converter, words)).is_none(),
                    "{words}"
                );
                continue;
            }
            let expected = script(converter, words);
            let node = converter.parse(&miniscript).expect(words);
            assert!(node.is_valid(), "{words}");
            assert!(converter.script(&node) == expected, "{words}");
            assert_eq!(node.script_size(), expected.len(), "{words}");
            let decoded = converter.decode(&expected).expect(words);
            // The text has its sugar.
            let sugared = match miniscript.strip_prefix("and_v(") {
                // What ends with 1 is a `t:`.
                Some(inner) if inner.ends_with(",1)") => {
                    let inner = inner.strip_suffix(",1)").unwrap();
                    format!("t{inner}")
                }
                _ => miniscript.clone(),
            };
            assert_eq!(converter.full_text(&node), sugared, "{words}");
            assert!(converter.script(&decoded) == expected, "{words}");
            // These are of more than one miniscript; see `ambiguous`.
            if !words.ends_with("VERIFY 1") && !miniscript.starts_with("c:and_v") {
                assert_eq!(converter.full_text(&decoded), sugared, "{words}");
            }
        }
    }
}

/// What does the same but is written in another way is no miniscript.
#[test]
fn not_canonical() {
    let pk = |converter: Converter| hex_str(script(converter, "$0 CHECKSIG").as_bytes());
    for converter in [WSH, TAP] {
        assert!(
            converter
                .decode(&Script::from(hex(&pk(converter))))
                .is_some()
        );
        for script in [
            // VERIFY apart from its opcode.
            script(converter, "$0 CHECKSIG VERIFY 1"),
            script(
                converter,
                "SIZE 32 EQUALVERIFY SHA256 @sha256 EQUAL VERIFY 1",
            ),
            script(converter, "SIZE 32 EQUAL VERIFY SHA256 @sha256 EQUAL"),
            script(converter, "$0 CHECKSIG 1 NUMEQUAL VERIFY 1"),
            // A preimage of another size.
            script(converter, "SIZE 33 EQUALVERIFY SHA256 @sha256 EQUAL"),
            // A hash of the wrong one.
            script(converter, "SIZE 32 EQUALVERIFY SHA256 @hash160 EQUAL"),
            script(converter, "SIZE 32 EQUALVERIFY HASH160 @sha256 EQUAL"),
            // Times out of range.
            script(converter, "0 CHECKSEQUENCEVERIFY"),
            script(converter, "2147483648 CHECKSEQUENCEVERIFY"),
            script(converter, "-1 CHECKLOCKTIMEVERIFY"),
            // Branches that are the wrong way around or incomplete.
            script(converter, "NOTIF 1 ELSE 0 ENDIF"),
            script(converter, "IF 1 ENDIF"),
            script(converter, "IF 1 ELSE 0 ELSE 1 ENDIF"),
            script(converter, "IF 1 ELSE 0"),
            script(converter, "1 ELSE 0 ENDIF"),
            script(converter, "1 ENDIF"),
            // Types that do not fit.
            script(converter, "1 1"),
            script(converter, "0 VERIFY"),
            script(converter, "$0"),
            script(converter, "1 SWAP 1 CHECKSIG BOOLAND"),
            script(converter, "$0 CHECKSIG 1 ADD"),
            // Thresholds out of range.
            script(converter, "$0 CHECKSIG 0 EQUAL"),
            script(converter, "$0 CHECKSIG 2 EQUAL"),
            script(converter, "0 $0 1 CHECKMULTISIG"),
            script(converter, "2 $0 1 CHECKMULTISIG"),
            script(converter, "1 $0 2 CHECKMULTISIG"),
            script(converter, "$0 CHECKSIG 0 NUMEQUAL"),
            script(converter, "$0 CHECKSIG 2 NUMEQUAL"),
            // Opcodes that are not used, a number that is not minimal, and a push that has no end.
            script(converter, "1 NOP"),
            script(converter, "1 DROP 1"),
            Script::from(hex("0101b2")),
            Script::from(hex("020100b2")),
            Script::from(hex("05")),
            Script::from(hex("4c")),
            Script::new(),
        ] {
            assert!(
                converter.decode(&script).is_none(),
                "{}",
                hex_str(script.as_bytes())
            );
        }
    }
    // A key of the other kind of script, and bytes that are none.
    assert!(WSH.decode(&script(TAP, "$0 CHECKSIG")).is_none());
    assert!(TAP.decode(&script(WSH, "$0 CHECKSIG")).is_none());
    let mut wrong = script(WSH, "$0 CHECKSIG").into_bytes();
    wrong[1] = 5;
    assert!(WSH.decode(&Script::from(wrong)).is_none());
    // A key that nobody knows.
    assert!(
        WSH.decode(&script(WSH, "DUP HASH160 @hash160 EQUALVERIFY CHECKSIG"))
            .is_none()
    );
}

/// Where a miniscript can be read in two ways, the answer is Core's.
#[test]
fn ambiguous() {
    for (words, expected) in [
        // The last and_v() is the inner one.
        (
            "$0 CHECKSIGVERIFY $1 CHECKSIGVERIFY $2 CHECKSIG",
            "and_v(and_v(v:pk($0),v:pk($1)),pk($2))",
        ),
        (
            "$0 CHECKSIGVERIFY $1 CHECKSIGVERIFY 1",
            "t:and_v(v:pk($0),v:pk($1))",
        ),
        // `v:` is on the last one only.
        (
            "IF $0 CHECKSIGVERIFY ELSE $1 CHECKSIGVERIFY ENDIF 1",
            "t:or_i(v:pk($0),v:pk($1))",
        ),
        // An `and_v()` is never in a `c:`.
        (
            "9 CHECKSEQUENCEVERIFY VERIFY $0 CHECKSIG",
            "and_v(v:older(9),pk($0))",
        ),
        ("IF 0 ELSE 0 ENDIF", "l:0"),
        ("IF $0 ELSE $1 ENDIF CHECKSIG", "c:or_i(pk_k($0),pk_k($1))"),
        ("IF 0 ELSE 1 ENDIF", "l:1"),
    ] {
        for converter in [WSH, TAP] {
            let node = converter.decode(&script(converter, words)).expect(words);
            assert_eq!(
                converter.full_text(&node),
                text(converter, expected),
                "{words}"
            );
        }
    }
}
