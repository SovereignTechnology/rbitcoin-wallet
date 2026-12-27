#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Fuzz tests of the span scanner against the tree reader: Core's vectors, damaged copies of them, generated
//! documents and random bytes. The numbers come from a fixed seed, so a failure repeats.
//!
//! They hold `src/scan.rs` to what it promises: it accepts what `Value::read` accepts and fails at the same
//! offset, and every span is a document of its own that reads to the value the tree holds there.

use std::fs;
use std::path::PathBuf;

use rbw_json::{ReadError, Span, Top, Value, scan_members, scan_top};

/// xorshift64.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }

    fn bytes(&mut self, from: &[u8], max: usize) -> Vec<u8> {
        (0..self.below(max)).map(|_| self.pick(from)).collect()
    }
}

/// The scan of `json` finds what `tree`, read from the same bytes, holds; so do the scans of its children.
fn agree(json: &[u8], tree: &Value) {
    let children: Vec<Span> = match scan_top(json).unwrap() {
        Top::Object(members) => {
            assert!(tree.is_object());
            let whole = Span {
                start: 0,
                end: json.len(),
            };
            assert_eq!(scan_members(json, whole).unwrap(), members);
            let keys: Vec<_> = members.iter().map(|m| m.key.clone()).collect();
            assert_eq!(keys, tree.keys());
            for (i, member) in members.iter().enumerate() {
                assert_eq!(member.vtype, tree.at(i).vtype());
            }
            members.iter().map(|m| m.value).collect()
        }
        Top::Array(elements) => {
            assert!(tree.is_array());
            for (i, (_, vtype)) in elements.iter().enumerate() {
                assert_eq!(*vtype, tree.at(i).vtype());
            }
            elements.iter().map(|(span, _)| *span).collect()
        }
        Top::Scalar(vtype) => {
            assert!(!tree.is_object() && !tree.is_array());
            assert_eq!(vtype, tree.vtype());
            Vec::new()
        }
    };
    assert_eq!(children.len(), tree.len());
    for (i, span) in children.into_iter().enumerate() {
        let bytes = span.get(json).expect("a span inside the document");
        assert_eq!(bytes.trim_ascii(), bytes, "a span without spaces around it");
        assert_eq!(&Value::read(bytes).unwrap(), tree.at(i));
        agree(bytes, tree.at(i));
    }
}

/// How many documents were accepted, and how many of those had children.
#[derive(Default)]
struct Seen {
    accepted: usize,
    nested: usize,
}

impl Seen {
    fn check(&mut self, json: &[u8]) {
        let text = String::from_utf8_lossy(json);
        let tree = match (Value::read(json), scan_top(json)) {
            (Ok(tree), Ok(_)) => tree,
            (Err(read), Err(scan)) => return assert_eq!(read, scan, "{text:?}"),
            (read, scan) => panic!("{text:?}: read {read:?}, scan {scan:?}"),
        };
        agree(json, &tree);
        assert_eq!(Value::read(tree.write()).unwrap(), tree, "{text:?}");
        assert_eq!(Value::read(tree.write_pretty(2)).unwrap(), tree, "{text:?}");
        self.accepted += 1;
        self.nested += usize::from(!tree.is_empty());
    }
}

fn vectors() -> Vec<Vec<u8>> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/core-32.1/univalue");
    let mut out: Vec<Vec<u8>> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .map(|path| fs::read(path).unwrap())
        .collect();
    out.sort();
    out
}

const NAMES: &[&str] = &[
    r#""a""#,
    r#""b""#,
    r#""\u0061""#,
    r#""""#,
    r#""é""#,
    r#""\u0000""#,
];
const SCALARS: &[&str] = &[
    "null",
    "true",
    "false",
    "0",
    "-0",
    "-1",
    "0.0",
    "1e999",
    "123456789012345678901234567890",
    r#""""#,
    r#""a\n\"\\""#,
    r#""\ud840\udc00""#,
];
const BROKEN: &[&str] = &[
    "-",
    "00",
    "+1",
    ".1",
    "1.",
    "1e",
    "NaN",
    "nul",
    r#""\ud800""#,
    r#""\udc00x""#,
    r#""\x""#,
    "\"\n\"",
    "[1,]",
    "{\"a\"}",
    "",
];

/// A document that is valid unless one of its scalars is broken (one in 16).
fn document(rng: &mut Rng, depth: usize) -> String {
    if depth == 0 || rng.below(3) == 0 {
        let from = if rng.below(16) == 0 { BROKEN } else { SCALARS };
        return rng.pick(from).to_owned();
    }
    let space = rng.pick(&["", " ", "\n\t", "\r\n"]);
    let object = rng.below(2) == 0;
    let items: Vec<String> = (0..rng.below(4))
        .map(|_| {
            let value = document(rng, depth - 1);
            if object {
                format!("{space}{}{space}:{space}{value}", rng.pick(NAMES))
            } else {
                format!("{space}{value}{space}")
            }
        })
        .collect();
    let (open, close) = if object { ('{', '}') } else { ('[', ']') };
    format!("{open}{}{space}{close}", items.join(","))
}

const SOUP: &[u8] = b"{}[],:\"\\0123456789.eE+-tfnul \t\r\n\x00\x7f\x80\xff";

#[test]
fn the_scanner_agrees_with_the_tree() {
    let mut rng = Rng(0xc0ff_ee12_3456_789a);
    let vectors = vectors();
    assert!(vectors.len() >= 50, "Core's vectors are there");

    let mut damaged = Seen::default();
    for vector in &vectors {
        damaged.check(vector);
        damaged.check(&vector[..vector.len() / 2]);
        for _ in 0..80 {
            let mut bytes = vector.clone();
            for _ in 0..=rng.below(4) {
                let at = rng.below(bytes.len() + 1);
                match rng.below(3) {
                    0 if at < bytes.len() => bytes[at] = rng.pick(SOUP),
                    1 if at < bytes.len() => drop(bytes.remove(at)),
                    _ => bytes.insert(at, rng.pick(SOUP)),
                }
            }
            damaged.check(&bytes);
        }
    }
    assert!(damaged.accepted > 50, "{} accepted", damaged.accepted);

    let mut generated = Seen::default();
    for _ in 0..4_000 {
        let text = document(&mut rng, 4);
        generated.check(text.as_bytes());
        generated.check(format!(" {text}\n").as_bytes());
        generated.check(format!("{text}x").as_bytes());
    }
    assert!(generated.nested > 1_000, "{} nested", generated.nested);

    let mut soup = Seen::default();
    for _ in 0..3_000 {
        soup.check(&rng.bytes(SOUP, 120));
    }
}

/// `scan_members` takes any range: it answers as a scan of just those bytes would, with offsets into the whole.
#[test]
fn members_of_any_range() {
    fn check(json: &[u8], range: Span) {
        let base = range.start;
        let want = match range.get(json).map(scan_top) {
            Some(Ok(Top::Object(mut members))) => {
                for member in &mut members {
                    member.value.start += base;
                    member.value.end += base;
                }
                Ok(members)
            }
            Some(Err(error)) => Err(ReadError {
                offset: error.offset + base,
            }),
            _ => Err(ReadError { offset: base }),
        };
        assert_eq!(scan_members(json, range), want, "{range:?}");
    }

    let nested: &[u8] = br#" {"a":1,"b":[2,3],"c":{"d":null}} {} x"#;
    let mut objects = 0;
    for start in 0..nested.len() + 2 {
        for end in 0..nested.len() + 2 {
            let range = Span { start, end };
            check(nested, range);
            objects += usize::from(scan_members(nested, range).is_ok());
        }
    }
    assert!(
        objects >= 3,
        "the outer object, the inner one and the empty one"
    );
    check(
        nested,
        Span {
            start: 1,
            end: usize::MAX,
        },
    );
    check(
        nested,
        Span {
            start: usize::MAX,
            end: usize::MAX,
        },
    );

    let mut rng = Rng(0x5eed_5ca7);
    for _ in 0..5_000 {
        let json = rng.bytes(SOUP, 40);
        let start = rng.below(json.len() + 2);
        let end = start + rng.below(json.len() + 2);
        check(&json, Span { start, end });
    }
}
