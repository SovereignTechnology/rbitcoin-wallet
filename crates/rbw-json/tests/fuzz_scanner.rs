#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Fuzz target rbw_json_scanner (run/rbw-state/fuzz/PLAN.md §5): every byte the scanner accepts
//! the tree reader accepts, and every span re-reads to exactly the tree node it points at.
//! Deterministic corpus: vendored Core vectors + mutations + grammar-generated docs + free bytes.

use std::fs;
use std::path::PathBuf;

use rbw_json::{Span, Top, VType, Value, scan_members, scan_top};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
}

/// Recursively assert scanner/tree agreement for a document that both accepted.
fn agree(json: &[u8], tree: &Value) {
    let top = scan_top(json).expect("tree accepted implies scanner accepts");
    match top {
        Top::Object(members) => {
            assert!(tree.is_object());
            assert_eq!(members.len(), tree.len());
            assert_eq!(
                members.iter().map(|m| m.key.clone()).collect::<Vec<_>>(),
                tree.keys()
            );
            for (i, m) in members.iter().enumerate() {
                let child = tree.at(i);
                assert_eq!(m.vtype, child.vtype());
                let bytes = m.value.get(json).expect("member span in range");
                assert!(bytes.first().is_some_and(|b| !b.is_ascii_whitespace()));
                assert!(bytes.last().is_some_and(|b| !b.is_ascii_whitespace()));
                assert_eq!(&Value::read(bytes).unwrap(), child, "member span value");
                // scan_members agrees with scan_top on the object's own spans.
                if i == 0 {
                    let doc_span = Span {
                        start: 0,
                        end: json.len(),
                    };
                    let ms = scan_members(json, doc_span).unwrap();
                    assert_eq!(ms.len(), members.len());
                    for (a, b) in ms.iter().zip(&members) {
                        assert_eq!(a.key, b.key);
                        assert_eq!(a.value, b.value);
                        assert_eq!(a.vtype, b.vtype);
                    }
                }
                agree(bytes, child);
            }
        }
        Top::Array(elements) => {
            assert!(tree.is_array());
            assert_eq!(elements.len(), tree.len());
            for (i, (span, vtype)) in elements.iter().enumerate() {
                let child = tree.at(i);
                assert_eq!(*vtype, child.vtype());
                let bytes = span.get(json).expect("element span in range");
                assert_eq!(&Value::read(bytes).unwrap(), child, "element span value");
                agree(bytes, child);
            }
        }
        Top::Scalar(vtype) => {
            assert_eq!(vtype, tree.vtype());
            assert!(!tree.is_array() && !tree.is_object());
        }
    }
}

fn check_bytes(json: &[u8]) {
    let read = Value::read(json);
    let scan = scan_top(json);
    match (read, scan) {
        (Err(a), Err(b)) => assert_eq!(
            a,
            b,
            "error offsets/kind differ on {:?}",
            String::from_utf8_lossy(json)
        ),
        (Ok(tree), Ok(_)) => {
            agree(json, &tree);
            // write -> read round-trips the tree (numbers keep their text, strings re-escape).
            let compact = tree.write();
            assert_eq!(Value::read(&compact).unwrap(), tree, "write/read roundtrip");
            let pretty = tree.write_pretty(2);
            assert_eq!(
                Value::read(&pretty).unwrap(),
                tree,
                "pretty write/read roundtrip"
            );
            // Typed getters never panic on any accepted tree.
            let _ = tree.get_str();
            let _ = tree.get_int::<i64>();
            let _ = tree.get_int::<u64>();
            let _ = tree.get_real();
            let _ = tree.get_bool();
            let _ = tree.get_obj();
            let _ = tree.get_array();
        }
        (r, s) => panic!(
            "read/scan disagree on {:?}: read={:?} scan={:?}",
            String::from_utf8_lossy(json),
            r.is_ok(),
            s.is_ok()
        ),
    }
}

fn vectors() -> Vec<Vec<u8>> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/core-32.1/univalue");
    let mut out: Vec<Vec<u8>> = fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| {
            let p = e.ok()?.path();
            (p.extension().is_some_and(|x| x == "json")).then(|| fs::read(&p).unwrap())
        })
        .collect();
    out.sort();
    out
}

fn gen_string(rng: &mut Rng, depth: usize) -> String {
    let atoms = [
        "\"\"",
        "\"a\"",
        "\"\\u0000\"",
        "\"\\ud800\"",
        "\"\\uD840\\uDC00\"",
        "\"line\\nbreak\"",
        "\"quote\\\"slash\\\\\"",
        "\"\\uDC00x\"",
        "\"\\uD800\\uD800\"",
        "\"é\"",
        "\"\\u001f\"",
    ];
    if depth == 0 || rng.below(3) == 0 {
        return rng.pick(&atoms).to_string();
    }
    // Duplicate keys, extra whitespace, escapes in keys.
    let k1 = rng
        .pick(&["\"a\"", "\"b\"", "\"\\u0061\"", "\"\\ud800\"", "\"\""])
        .to_string();
    let k2 = rng
        .pick(&["\"a\"", "\"a\"", "\"__proto__\"", "\"\\u0000\""])
        .to_string();
    let v1 = gen_value(rng, depth - 1);
    let v2 = gen_value(rng, depth - 1);
    match rng.below(5) {
        0 => format!("{{ {k1}:{v1}, {k2}:{v2} }}"),
        1 => format!("[{}]", [v1, v2].join(",")),
        2 => format!("{{\n  {k1}: {v1}\n}}\n"),
        3 => format!("[ {v1} , {v1} ]"),
        _ => v1,
    }
}

fn gen_value(rng: &mut Rng, depth: usize) -> String {
    if depth == 0 || rng.below(3) == 0 {
        let atoms = [
            "null",
            "true",
            "false",
            "0",
            "-",
            "-0",
            "1",
            "-1",
            "1e999",
            "1e-999",
            "123456789012345678901234567890",
            "0.0",
            "1.7976931348623157e308",
            "00",
            "+1",
            ".1",
            "1.",
            "1e",
            "NaN",
            "Infinity",
        ];
        return rng.pick(&atoms).to_string();
    }
    match rng.below(4) {
        0 => gen_string(rng, depth - 1),
        1 => {
            let n = rng.below(4);
            let parts: Vec<_> = (0..n).map(|_| gen_value(rng, depth - 1)).collect();
            format!("[{}]", parts.join(","))
        }
        2 => {
            let n = rng.below(3);
            let parts: Vec<_> = (0..n)
                .map(|i| {
                    let k = match rng.below(4) {
                        0 => format!("\"k{i}\""),
                        1 => format!("\"\\u00{:02x}\"", rng.below(0x20)),
                        2 => format!("\"\\ud800\""),
                        _ => format!("\"é{i}\""),
                    };
                    format!("{}:{}", k, gen_value(rng, depth - 1))
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        _ => gen_string(rng, depth - 1),
    }
}

#[test]
fn fuzz_scan_members_hostile_spans() {
    let docs: Vec<&[u8]> = vec![
        b"{\"a\":1,\"b\":[2,3],\"c\":{\"d\":null}}",
        b"[]",
        b"{}",
        b"{\"a\":1} trailing",
        b"",
        b"   ",
    ];
    let mut rng = Rng(0x5EED_5CA7_u64);
    for doc in docs {
        for start in 0..=doc.len() + 2 {
            for end in start..=doc.len() + 2 {
                let _ = scan_members(doc, Span { start, end });
            }
        }
    }
    const SOUP2: &[u8] = b"{}[],:\"0123456789abc \n\r\t\\";
    for _ in 0..5000 {
        let len = rng.below(40);
        let bytes: Vec<u8> = (0..len).map(|_| SOUP2[rng.below(SOUP2.len())]).collect();
        let s = rng.below(bytes.len() + 3);
        let e = s + rng.below(bytes.len() + 3);
        let _ = scan_members(&bytes, Span { start: s, end: e });
        check_bytes(&bytes);
    }
}

#[test]
fn fuzz_vectors_mutated_and_generated_and_free_bytes() {
    let mut rng = Rng(0xC0FF_EE12_3456_789A_u64);
    let vecs = vectors();
    assert!(vecs.len() >= 40, "Core univalue vectors present");

    // Every vector, then truncations at structural bytes, then flips/inserts/deletes.
    for v in &vecs {
        check_bytes(v);
        for cut in [0, 1, v.len() / 2, v.len().saturating_sub(1)] {
            check_bytes(&v[..cut.min(v.len())]);
        }
        for _ in 0..80 {
            let mut m = v.clone();
            let edits = 1 + rng.below(4);
            for _ in 0..edits {
                if m.is_empty() || rng.below(4) == 0 {
                    let pos = rng.below(m.len() + 1);
                    let ch = *rng.pick(b"{}[],:\"\\0123456789.eE+- tfnul\r\n\x00\xff");
                    m.insert(pos, ch);
                } else {
                    let pos = rng.below(m.len());
                    match rng.below(3) {
                        0 => m[pos] ^= (1 + rng.below(0x7f)) as u8,
                        1 => {
                            m.remove(pos);
                        }
                        _ => m[pos] = *rng.pick(b"{}[],:\"\\0123456789.eE+- tfnul"),
                    }
                }
            }
            check_bytes(&m);
        }
    }

    // Grammar-generated valid/almost-valid docs.
    for _ in 0..4000 {
        let s = gen_value(&mut rng, 4);
        check_bytes(s.as_bytes());
        check_bytes(format!("  {s} \n").as_bytes());
        // Add a trailing byte that should make it invalid (or still valid for whitespace).
        check_bytes(format!("{s}x").as_bytes());
    }

    // Free bytes and JSON-ish octet soup.
    const SOUP: &[u8] = b"{}[],:\"\\0123456789.eE+-tfnul \t\r\n\x00\x7f\x80\xff";
    for _ in 0..3000 {
        let len = rng.below(120);
        let bytes: Vec<u8> = (0..len).map(|_| SOUP[rng.below(SOUP.len())]).collect();
        check_bytes(&bytes);
    }

    // num_str only checks the prefix; never panics and always returns Some for a numeric start.
    for s in ["", "-", "1", "1e", "1e999", "00", "-0x", "nan", " 1", "+1"] {
        let _ = Value::num_str(s);
        let _ = Value::str(s).get_str();
        let _ = Value::str(s).get_real();
    }

    // VType names cover everything a scanner can return.
    for t in [
        VType::Null,
        VType::Bool,
        VType::Num,
        VType::Str,
        VType::Arr,
        VType::Obj,
    ] {
        assert!(!t.name().is_empty());
    }
}
