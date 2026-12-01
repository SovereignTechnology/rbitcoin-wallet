//! Witnesses written out, and what is refused as malleable.

use rbw_keys::{PubKey, XOnlyPubKey};
use rbw_miniscript::{Availability, Context, MiniscriptContext, Satisfier};

use crate::support::{Converter, DATA, TAP, TestNode, WSH};

/// A satisfier that has what it is told, and signs with the number of the key.
struct Simple {
    kind: MiniscriptContext,
    signs: Vec<usize>,
    /// The keys that are said to sign later.
    may_sign: Vec<usize>,
    preimages: Availability,
    after: u32,
    older: u32,
    asked: Vec<usize>,
}

impl Simple {
    fn new(converter: Converter, signs: &[usize]) -> Self {
        Self {
            kind: converter.0,
            signs: signs.to_vec(),
            may_sign: Vec::new(),
            preimages: Availability::No,
            after: 0,
            older: 0,
            asked: Vec::new(),
        }
    }

    fn preimage(&self) -> (Availability, Vec<u8>) {
        (self.preimages, vec![0xee; 32])
    }
}

impl Context for Simple {
    type Key = PubKey;

    fn ms_context(&self) -> MiniscriptContext {
        self.kind
    }

    fn key_compare(&self, a: &PubKey, b: &PubKey) -> bool {
        a < b
    }
}

impl Satisfier for Simple {
    fn to_pk_bytes(&self, key: &PubKey) -> Vec<u8> {
        if self.kind.is_tapscript() {
            XOnlyPubKey::from_pub_key(key).unwrap().0.to_vec()
        } else {
            key.as_bytes().to_vec()
        }
    }

    fn sign(&mut self, key: &PubKey) -> (Availability, Vec<u8>) {
        let index = DATA
            .pub_keys
            .iter()
            .position(|known| known.as_bytes()[1..] == key.as_bytes()[1..])
            .unwrap();
        self.asked.push(index);
        let available = if self.signs.contains(&index) {
            Availability::Yes
        } else if self.may_sign.contains(&index) {
            Availability::Maybe
        } else {
            Availability::No
        };
        (available, vec![u8::try_from(index).unwrap(); 71])
    }

    fn check_after(&mut self, value: u32) -> bool {
        value <= self.after
    }

    fn check_older(&mut self, value: u32) -> bool {
        value <= self.older
    }

    fn sat_sha256(&mut self, _hash: &[u8]) -> (Availability, Vec<u8>) {
        self.preimage()
    }

    fn sat_ripemd160(&mut self, _hash: &[u8]) -> (Availability, Vec<u8>) {
        self.preimage()
    }

    fn sat_hash256(&mut self, _hash: &[u8]) -> (Availability, Vec<u8>) {
        self.preimage()
    }

    fn sat_hash160(&mut self, _hash: &[u8]) -> (Availability, Vec<u8>) {
        self.preimage()
    }
}

/// `$n` is a key.
fn parse(converter: Converter, text: &str) -> TestNode {
    let mut out = String::new();
    for (index, part) in text.split('$').enumerate() {
        if index == 0 {
            out += part;
            continue;
        }
        let end = part.find([',', ')']).unwrap();
        let key = &DATA.pub_keys[part[..end].parse::<usize>().unwrap()];
        out += &rbw_coreutil::hex_str(key.as_bytes());
        out += &part[end..];
    }
    converter.parse(&out).expect(text)
}

/// The witness in words: `sN` is a signature, `kN` a key, `p` a preimage.
fn words(stack: &[Vec<u8>]) -> String {
    let words: Vec<String> = stack
        .iter()
        .map(|element| match element.as_slice() {
            [] => "0".to_owned(),
            [1] => "1".to_owned(),
            [0xee, ..] if element.len() == 32 => "p".to_owned(),
            [0, rest @ ..] if rest.len() == 31 && rest.iter().all(|byte| *byte == 0) => {
                "z".to_owned()
            }
            [n, ..] if element.len() == 71 => format!("s{n}"),
            key => {
                let index = DATA
                    .pub_keys
                    .iter()
                    .position(|known| known.as_bytes().ends_with(key))
                    .unwrap();
                format!("k{index}")
            }
        })
        .collect();
    words.join(" ")
}

const H: &str = "6c60f404f8167a38fc70eaf8aa17ac351023bef86bcb9d1086a19afe95bd5333";

/// Each with the keys that sign, and the witness, or nothing.
#[test]
fn written_out() {
    for (text, signs, expected) in [
        ("pk($0)", &[0][..], Some("s0")),
        ("pk($0)", &[], None),
        ("pkh($0)", &[0], Some("s0 k0")),
        ("and_v(v:pk($0),pk($1))", &[0, 1], Some("s1 s0")),
        ("and_b(pk($0),s:pk($1))", &[0, 1], Some("s1 s0")),
        ("or_b(pk($0),s:pk($1))", &[0], Some("0 s0")),
        ("or_b(pk($0),s:pk($1))", &[1], Some("s1 0")),
        ("or_b(pk($0),s:pkh($1))", &[0], None),
        ("or_b(pk($0),a:pkh($1))", &[0], Some("0 k1 s0")),
        // Not with both, which somebody could make into one.
        ("or_b(pk($0),s:pk($1))", &[0, 1], Some("0 s0")),
        ("or_d(pk($0),pk($1))", &[0], Some("s0")),
        ("or_d(pk($0),pk($1))", &[1], Some("s1 0")),
        ("or_d(pk($0),pk($1))", &[0, 1], Some("s0")),
        ("t:or_c(pk($0),v:pk($1))", &[1], Some("s1 0")),
        ("or_i(pk($0),pk($1))", &[0], Some("s0 1")),
        ("or_i(pk($0),pk($1))", &[1], Some("s1 0")),
        // The smaller one.
        ("or_i(pkh($0),pk($1))", &[0, 1], Some("s1 0")),
        ("andor(pk($0),pk($1),pk($2))", &[0, 1], Some("s1 s0")),
        ("andor(pk($0),pk($1),pk($2))", &[2], Some("s2 0")),
        ("andor(pk($0),pk($1),pk($2))", &[0, 1, 2], Some("s2 0")),
        ("andor(pk($0),pk($1),pk($2))", &[1], None),
        (
            "thresh(2,pk($0),s:pk($1),s:pk($2))",
            &[0, 2],
            Some("s2 0 s0"),
        ),
        (
            "thresh(2,pk($0),s:pk($1),s:pk($2))",
            &[0, 1, 2],
            Some("s2 s1 0"),
        ),
        ("thresh(2,pk($0),s:pk($1),s:pk($2))", &[1], None),
        (
            "thresh(3,pk($0),s:pk($1),s:pk($2))",
            &[0, 1, 2],
            Some("s2 s1 s0"),
        ),
        ("multi(2,$0,$1,$2)", &[0, 2], Some("0 s0 s2")),
        ("multi(2,$0,$1,$2)", &[0, 1, 2], Some("0 s0 s1")),
        ("multi(2,$0,$1,$2)", &[1], None),
        ("or_d(multi(2,$0,$1,$2),pk($3))", &[3], Some("s3 0 0 0")),
        ("j:pk($0)", &[0], Some("s0")),
        // Somebody could give another element that is no signature.
        ("or_d(j:pk($0),pk($1))", &[1], None),
        ("u:pk($0)", &[0], Some("s0 1")),
        ("l:pk($0)", &[0], Some("s0 0")),
        // There are two ways not to satisfy the first, and neither has a signature.
        ("or_d(u:pk($0),pk($1))", &[1], None),
        ("or_d(l:pk($0),pk($1))", &[1], None),
    ] {
        // `pkh` is no `o`, so this one is only valid with `a:`.
        if text == "or_b(pk($0),s:pkh($1))" {
            assert!(!parse(WSH, text).is_valid());
            continue;
        }
        let node = parse(WSH, text);
        assert!(node.is_valid(), "{text}");
        let mut satisfier = Simple::new(WSH, signs);
        let satisfaction = node.satisfy(&mut satisfier, true).unwrap();
        let got = (satisfaction.available == Availability::Yes).then(|| words(&satisfaction.stack));
        assert_eq!(got.as_deref(), expected, "{text} {signs:?}");
        if expected.is_none() {
            assert!(satisfaction.stack.is_empty(), "{text}");
        }
    }
}

/// In a `multi_a()` there is an element for each key, the first at the top.
#[test]
fn multi_a() {
    for (signs, expected) in [
        (&[0, 2][..], Some("s2 0 s0")),
        (&[0, 1, 2], Some("s2 s1 0")),
        (&[1, 2], Some("s2 s1 0")),
        (&[2], None),
    ] {
        let node = parse(TAP, "multi_a(2,$0,$1,$2)");
        let mut satisfier = Simple::new(TAP, signs);
        let satisfaction = node.satisfy(&mut satisfier, true).unwrap();
        let got = (satisfaction.available == Availability::Yes).then(|| words(&satisfaction.stack));
        assert_eq!(got.as_deref(), expected, "{signs:?}");
    }
    let node = parse(TAP, "or_d(multi_a(2,$0,$1,$2),pk($3))");
    let satisfaction = node.satisfy(&mut Simple::new(TAP, &[3]), true).unwrap();
    assert_eq!(words(&satisfaction.stack), "s3 0 0 0");
    let node = parse(TAP, "pkh($4)");
    let satisfaction = node.satisfy(&mut Simple::new(TAP, &[4]), true).unwrap();
    assert_eq!(words(&satisfaction.stack), "s4 k4");
}

/// Keys are asked for once for each place, from the first to the last, in branches that are not taken too.
#[test]
fn order_of_questions() {
    let node = parse(WSH, "andor(pk($0),or_i(pk($1),pkh($2)),multi(1,$3,$4))");
    let mut satisfier = Simple::new(WSH, &[3]);
    node.satisfy(&mut satisfier, true).unwrap();
    assert_eq!(satisfier.asked, [0, 1, 2, 3, 4]);
}

/// Times and preimages, and the malleable ways to use them.
#[test]
fn times_and_preimages() {
    let hash = format!("sha256({H})");
    let with = |text: &str| parse(WSH, &text.replace("HASH", &hash));

    let node = with("and_v(v:pk($0),older(10))");
    let mut satisfier = Simple::new(WSH, &[0]);
    for (older, available) in [(9, Availability::No), (10, Availability::Yes)] {
        satisfier.older = older;
        assert_eq!(
            node.satisfy(&mut satisfier, true).unwrap().available,
            available
        );
    }
    let node = with("and_v(v:pk($0),after(500))");
    for (after, available) in [(499, Availability::No), (500, Availability::Yes)] {
        satisfier.after = after;
        assert_eq!(
            node.satisfy(&mut satisfier, true).unwrap().available,
            available
        );
    }

    let node = with("and_v(v:pk($0),HASH)");
    satisfier.preimages = Availability::Yes;
    let satisfaction = node.satisfy(&mut satisfier, true).unwrap();
    assert_eq!(words(&satisfaction.stack), "p s0");

    // A preimage alone is seen by everybody in the transaction, so it is no non-malleable witness.
    let node = with("or_d(pk($0),HASH)");
    let mut nobody = Simple::new(WSH, &[]);
    nobody.preimages = Availability::Yes;
    assert_eq!(
        node.satisfy(&mut nobody, true).unwrap().available,
        Availability::No
    );
    let satisfaction = node.satisfy(&mut nobody, false).unwrap();
    assert_eq!(satisfaction.available, Availability::Yes);
    assert_eq!(words(&satisfaction.stack), "p 0");

    // The dissatisfaction of a hash is any other 32 bytes.
    let node = with("or_b(HASH,s:pk($0))");
    let mut satisfier = Simple::new(WSH, &[0]);
    assert_eq!(
        node.satisfy(&mut satisfier, true).unwrap().available,
        Availability::No
    );
    let satisfaction = node.satisfy(&mut satisfier, false).unwrap();
    assert_eq!(words(&satisfaction.stack), "s0 z");
}

/// Signatures that may come later. The bytes that stand in for them are in the stack.
#[test]
fn maybe() {
    let node = parse(WSH, "thresh(2,pk($0),s:pk($1),s:pk($2))");
    let mut satisfier = Simple::new(WSH, &[1]);
    satisfier.may_sign = vec![0, 2];
    let satisfaction = node.satisfy(&mut satisfier, true).unwrap();
    assert_eq!(satisfaction.available, Availability::Maybe);
    assert_eq!(satisfaction.stack.len(), 3);
    // With what is there now one is preferred to another that is smaller.
    let node = parse(WSH, "or_i(pkh($0),pk($1))");
    let mut satisfier = Simple::new(WSH, &[0]);
    satisfier.may_sign = vec![1];
    let satisfaction = node.satisfy(&mut satisfier, true).unwrap();
    assert_eq!(satisfaction.available, Availability::Yes);
    assert_eq!(words(&satisfaction.stack), "s0 k0 1");
}
