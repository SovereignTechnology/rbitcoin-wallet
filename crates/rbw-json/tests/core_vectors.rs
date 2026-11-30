#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Core's UniValue vectors and test cases, and this crate's own.
//!
//! * `core_vector_files`, `unescape_unicode_test`, `no_nul_test`: `core:src/univalue/test/unitester.cpp`
//!   over the 55 files in `tests/data/core-32.1/univalue/`.
//! * `univalue_*`: every case of `core:src/univalue/test/object.cpp`, in its order.
//! * The rest pin what this port has to keep and Core's tests do not cover.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use rbw_json::{
    GetError, JsonInt, MAX_JSON_DEPTH, Member, ReadError, Span, Top, TypeError, VType, Value,
    scan_members, scan_top,
};

// ---------------------------------------------------------------------------------------------------
// helpers

/// Every vendored vector as (file name, bytes), sorted by name.
fn vectors() -> Vec<(String, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/core-32.1/univalue");
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "json") {
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            out.push((name, fs::read(&path).unwrap()));
        }
    }
    out.sort();
    out
}

/// `rtrim` of `core:src/univalue/test/unitester.cpp:70`.
fn rtrim(s: &[u8]) -> &[u8] {
    let end = s
        .iter()
        .rposition(|b| !b" \n\r\t".contains(b))
        .map_or(0, |i| i + 1);
    &s[..end]
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn read<T: AsRef<[u8]> + ?Sized>(json: &T) -> Value {
    let json = json.as_ref();
    Value::read(json).unwrap_or_else(|e| panic!("{e} in {:?}", lossy(json)))
}

fn accepts<T: AsRef<[u8]> + ?Sized>(json: &T) -> bool {
    Value::read(json.as_ref()).is_ok()
}

fn is_json_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// Checks that `scan_top` and `Value::read` agree on `json`: both refuse it at the same offset, or both
/// accept it and every span the scanner returns, at every depth, reads to the value the tree holds there.
/// Says whether `json` was accepted.
fn check_agreement(json: &[u8]) -> bool {
    let tree = match (Value::read(json), scan_top(json)) {
        (Err(read_error), Err(scan_error)) => {
            assert_eq!(read_error, scan_error, "{:?}", lossy(json));
            return false;
        }
        (Ok(tree), Ok(_)) => tree,
        (read_result, scan_result) => panic!(
            "read and scan_top disagree on {:?}: {read_result:?} / {scan_result:?}",
            lossy(json)
        ),
    };

    // (text of a value, the value): the document first, then every array and object inside it
    let mut work: Vec<(&[u8], &Value)> = vec![(json, &tree)];
    while let Some((text, value)) = work.pop() {
        let children: Vec<(Span, VType)> = match scan_top(text).unwrap() {
            Top::Object(members) => {
                assert!(value.is_object());
                let keys: Vec<&[u8]> = members.iter().map(|m| m.key.as_slice()).collect();
                assert_eq!(keys, value.keys());
                members.iter().map(|m| (m.value, m.vtype)).collect()
            }
            Top::Array(elements) => {
                assert!(value.is_array());
                elements
            }
            Top::Scalar(vtype) => {
                assert_eq!(vtype, value.vtype());
                assert!(!value.is_array() && !value.is_object());
                Vec::new()
            }
        };
        assert_eq!(children.len(), value.len(), "{:?}", lossy(text));

        for (i, (span, vtype)) in children.into_iter().enumerate() {
            let child = value.at(i);
            let bytes = span.get(text).unwrap();
            assert_eq!(vtype, child.vtype());
            assert_eq!(&Value::read(bytes).unwrap(), child, "{:?}", lossy(bytes));
            assert!(!is_json_space(bytes[0]) && !is_json_space(bytes[bytes.len() - 1]));

            match scan_members(text, span) {
                Ok(members) => {
                    // the same members as a scan of the object alone, with spans that index `text`
                    let Top::Object(local) = scan_top(bytes).unwrap() else {
                        panic!("scan_members took a non-object: {:?}", lossy(bytes));
                    };
                    assert_eq!(members.len(), local.len());
                    for (outer, inner) in members.iter().zip(&local) {
                        assert_eq!(outer.key, inner.key);
                        assert_eq!(outer.vtype, inner.vtype);
                        assert_eq!(outer.value.start, inner.value.start + span.start);
                        assert_eq!(outer.value.end, inner.value.end + span.start);
                    }
                }
                Err(e) => {
                    assert!(!child.is_object());
                    assert_eq!(e, ReadError { offset: span.start });
                }
            }
            if child.is_object() || child.is_array() {
                work.push((bytes, child));
            }
        }
    }
    true
}

// ---------------------------------------------------------------------------------------------------
// core:src/univalue/test/unitester.cpp

/// `runtest` over every file (`core:src/univalue/test/unitester.cpp:76`).
#[test]
fn core_vector_files() {
    let files = vectors();
    let count = |prefix: &str| files.iter().filter(|(n, _)| n.starts_with(prefix)).count();
    assert_eq!(
        (count("fail"), count("pass"), count("round"), files.len()),
        (44, 4, 7, 55)
    );

    for (filename, jdata) in &files {
        let prefix = &filename[..4];
        let want_pass = prefix == "pass" || prefix == "roun";
        let want_fail = prefix == "fail";
        let want_round_trip = prefix == "roun";
        assert!(want_pass || want_fail, "{filename}");

        let val = Value::read(jdata);
        assert_eq!(val.is_ok(), want_pass, "{filename}");

        if want_round_trip {
            let odata = val.unwrap().write();
            assert_eq!(odata, rtrim(jdata), "{filename}");
        }
    }
}

/// `unescape_unicode_test` (`core:src/univalue/test/unitester.cpp:160`).
#[test]
fn unescape_unicode_test() {
    // Escaped ASCII (quote)
    let val = read("[\"\\u0022\"]");
    assert_eq!(val.at(0).get_str().unwrap(), "\"");
    // Escaped Basic Plane character, two-byte UTF-8
    let val = read("[\"\\u0191\"]");
    assert_eq!(val.at(0).get_str_bytes().unwrap(), b"\xc6\x91");
    // Escaped Basic Plane character, three-byte UTF-8
    let val = read("[\"\\u2191\"]");
    assert_eq!(val.at(0).get_str_bytes().unwrap(), b"\xe2\x86\x91");
    // Escaped Supplementary Plane character U+1d161
    let val = read("[\"\\ud834\\udd61\"]");
    assert_eq!(val.at(0).get_str_bytes().unwrap(), b"\xf0\x9d\x85\xa1");
}

/// `no_nul_test` (`core:src/univalue/test/unitester.cpp:182`).
#[test]
fn no_nul_test() {
    let buf = b"___[1,2,3]___";
    assert!(Value::read(&buf[3..10]).is_ok());
}

// ---------------------------------------------------------------------------------------------------
// core:src/univalue/test/object.cpp
//
// Core's setters (`setStr`, `setInt`, ...) clear the value and fill it; here that is an assignment of a
// new value. Its implicit conversions (`push_back(1)`, `pushKV(key, "text")`) are written out.

/// `univalue_constructor` (`core:src/univalue/test/object.cpp:35`).
#[test]
fn univalue_constructor() {
    let v1 = Value::NULL;
    assert!(v1.is_null());

    let v2 = Value::str("");
    assert!(v2.is_str());

    let v3 = Value::str("foo");
    assert!(v3.is_str());
    assert_eq!(v3.val_bytes(), b"foo");

    let num_test = Value::num_str("82").unwrap();
    assert!(num_test.is_num());
    assert_eq!(num_test.val_bytes(), b"82");

    let vu64: u64 = 82;
    let v4 = Value::uint(vu64);
    assert!(v4.is_num());
    assert_eq!(v4.val_bytes(), b"82");

    let vi64: i64 = -82;
    let v5 = Value::int(vi64);
    assert!(v5.is_num());
    assert_eq!(v5.val_bytes(), b"-82");

    let vi: i32 = -688;
    let v6 = Value::int(i64::from(vi));
    assert!(v6.is_num());
    assert_eq!(v6.val_bytes(), b"-688");

    let vd: f64 = -7.21;
    let v7 = Value::float(vd).unwrap();
    assert!(v7.is_num());
    assert_eq!(v7.val_bytes(), b"-7.21");

    let vs = String::from("yawn");
    let v8 = Value::str(vs);
    assert!(v8.is_str());
    assert_eq!(v8.val_bytes(), b"yawn");

    let vcs: &str = "zappa";
    let v9 = Value::str(vcs);
    assert!(v9.is_str());
    assert_eq!(v9.val_bytes(), b"zappa");
}

/// `univalue_push_throw` (`core:src/univalue/test/object.cpp:83`).
#[test]
fn univalue_push_throw() {
    let mut j = Value::NULL;
    let not_array = TypeError {
        got: VType::Null,
        want: VType::Arr,
    };
    let not_object = TypeError {
        got: VType::Null,
        want: VType::Obj,
    };
    assert_eq!(j.push(Value::int(1)), Err(not_array));
    assert_eq!(j.push_all([Value::int(1)]), Err(not_array));
    assert_eq!(j.push_kv_end("k", Value::int(1)), Err(not_object));
    assert_eq!(j.push_kv("k", Value::int(1)), Err(not_object));
    assert_eq!(j.push_kvs(Value::NULL), Err(not_object));
    assert!(j.is_null());
}

/// `univalue_typecheck` (`core:src/univalue/test/object.cpp:93`).
#[test]
fn univalue_typecheck() {
    let v1 = Value::num_str("1").unwrap();
    assert!(v1.is_num());
    assert!(v1.get_bool().is_err());

    {
        let v_negative = Value::num_str("-1").unwrap();
        assert!(v_negative.get_int::<u8>().is_err());
        assert_eq!(v_negative.get_int::<i8>(), Ok(-1));
    }

    let v2 = Value::bool(true);
    assert_eq!(v2.get_bool(), Ok(true));
    assert!(v2.get_int::<i32>().is_err());

    let mut v3 = Value::num_str("32482348723847471234").unwrap();
    assert!(v3.get_int::<i64>().is_err());
    v3 = Value::num_str("1000").unwrap();
    assert_eq!(v3.get_int::<i64>(), Ok(1000));

    let mut v4 = Value::num_str("2147483648").unwrap();
    assert_eq!(v4.get_int::<i64>(), Ok(2147483648));
    assert!(v4.get_int::<i32>().is_err());
    v4 = Value::num_str("1000").unwrap();
    assert_eq!(v4.get_int::<i32>(), Ok(1000));
    assert!(v4.get_str().is_err());
    assert_eq!(v4.get_real(), Ok(1000.0));
    assert!(v4.get_array().is_err());
    assert!(v4.get_keys().is_err());
    assert!(v4.get_values().is_err());
    assert!(v4.get_obj().is_err());

    let v5 = read("[true, 10]");
    assert!(v5.get_array().is_ok());
    let vals: Vec<Value> = v5.get_values().unwrap().to_vec();
    assert!(vals[0].get_int::<i32>().is_err());
    assert_eq!(vals[0].get_bool(), Ok(true));

    assert_eq!(vals[1].get_int::<i32>(), Ok(10));
    assert!(vals[1].get_bool().is_err());
}

/// `univalue_set` (`core:src/univalue/test/object.cpp:142`).
#[test]
fn univalue_set() {
    let mut v = Value::str("foo");
    v.clear();
    assert!(v.is_null());
    assert_eq!(v.val_bytes(), b"");

    v = Value::object();
    assert!(v.is_object());
    assert_eq!(v.len(), 0);
    assert_eq!(v.vtype(), VType::Obj);
    assert!(v.is_empty());

    v = Value::array();
    assert!(v.is_array());
    assert_eq!(v.len(), 0);

    v = Value::str("zum");
    assert!(v.is_str());
    assert_eq!(v.val_bytes(), b"zum");

    {
        let sv = b"ab\0c";
        let j = Value::str(sv);
        assert!(j.is_str());
        assert_eq!(j.val_bytes(), sv);
        assert_eq!(j.write(), b"\"ab\\u0000c\"");
    }

    v = Value::float(-1.01).unwrap();
    assert!(v.is_num());
    assert_eq!(v.val_bytes(), b"-1.01");

    v = Value::int(i64::from(1023_i32));
    assert!(v.is_num());
    assert_eq!(v.val_bytes(), b"1023");

    v = Value::int(-1023_i64);
    assert!(v.is_num());
    assert_eq!(v.val_bytes(), b"-1023");

    v = Value::uint(1023_u64);
    assert!(v.is_num());
    assert_eq!(v.val_bytes(), b"1023");

    v = Value::num_str("-688").unwrap();
    assert!(v.is_num());
    assert_eq!(v.val_bytes(), b"-688");

    v = Value::bool(false);
    assert!(v.is_bool());
    assert!(!v.is_true());
    assert!(v.is_false());
    assert_eq!(v.get_bool(), Ok(false));

    v = Value::bool(true);
    assert!(v.is_bool());
    assert!(v.is_true());
    assert!(!v.is_false());
    assert_eq!(v.get_bool(), Ok(true));

    assert!(Value::num_str("zombocom").is_none());

    v.clear();
    assert!(v.is_null());
}

/// `univalue_array` (`core:src/univalue/test/object.cpp:209`).
#[test]
fn univalue_array() {
    let mut arr = Value::array();

    let mut v = Value::int(1023);
    arr.push(v.clone()).unwrap();

    let v_str = String::from("zippy");
    arr.push(Value::str(v_str)).unwrap();

    let s: &str = "pippy";
    arr.push(Value::str(s)).unwrap();

    let mut vec: Vec<Value> = Vec::new();
    v = Value::str("boing");
    vec.push(v.clone());

    v = Value::str("going");
    vec.push(v.clone());

    arr.push_all(vec).unwrap();

    arr.push(Value::uint(400)).unwrap();
    arr.push(Value::int(-400)).unwrap();
    arr.push(Value::int(i64::from(-401_i32))).unwrap();
    arr.push(Value::float(-40.1).unwrap()).unwrap();
    arr.push(Value::bool(true)).unwrap();

    assert!(!arr.is_empty());
    assert_eq!(arr.len(), 10);

    assert_eq!(arr.at(0).val_bytes(), b"1023");
    assert_eq!(arr.at(0).vtype(), VType::Num);
    assert_eq!(arr.at(1).val_bytes(), b"zippy");
    assert_eq!(arr.at(1).vtype(), VType::Str);
    assert_eq!(arr.at(2).val_bytes(), b"pippy");
    assert_eq!(arr.at(2).vtype(), VType::Str);
    assert_eq!(arr.at(3).val_bytes(), b"boing");
    assert_eq!(arr.at(3).vtype(), VType::Str);
    assert_eq!(arr.at(4).val_bytes(), b"going");
    assert_eq!(arr.at(4).vtype(), VType::Str);
    assert_eq!(arr.at(5).val_bytes(), b"400");
    assert_eq!(arr.at(5).vtype(), VType::Num);
    assert_eq!(arr.at(6).val_bytes(), b"-400");
    assert_eq!(arr.at(6).vtype(), VType::Num);
    assert_eq!(arr.at(7).val_bytes(), b"-401");
    assert_eq!(arr.at(7).vtype(), VType::Num);
    assert_eq!(arr.at(8).val_bytes(), b"-40.1");
    assert_eq!(arr.at(8).vtype(), VType::Num);
    assert_eq!(arr.at(9).val_bytes(), b"1");
    assert_eq!(arr.at(9).vtype(), VType::Bool);

    assert_eq!(arr.at(999).val_bytes(), b"");

    arr.clear();
    assert!(arr.is_empty());
    assert_eq!(arr.len(), 0);
}

/// `univalue_object` (`core:src/univalue/test/object.cpp:268`).
#[test]
fn univalue_object() {
    let mut obj = Value::object();

    let mut str_key = String::from("age");
    let v = Value::int(100);
    obj.push_kv(str_key, v).unwrap();

    str_key = String::from("first");
    let str_val = String::from("John");
    obj.push_kv(str_key, Value::str(str_val)).unwrap();

    str_key = String::from("last");
    let c_val: &str = "Smith";
    obj.push_kv(str_key, Value::str(c_val)).unwrap();

    str_key = String::from("distance");
    obj.push_kv(str_key, Value::int(25_i64)).unwrap();

    str_key = String::from("time");
    obj.push_kv(str_key, Value::uint(3600_u64)).unwrap();

    str_key = String::from("calories");
    obj.push_kv(str_key, Value::int(i64::from(12_i32))).unwrap();

    str_key = String::from("temperature");
    obj.push_kv(str_key, Value::float(90.012).unwrap()).unwrap();

    str_key = String::from("moon");
    obj.push_kv(str_key, Value::bool(true)).unwrap();

    str_key = String::from("spoon");
    obj.push_kv(str_key, Value::bool(false)).unwrap();

    let mut obj2 = Value::object();
    obj2.push_kv("cat1", Value::int(9000)).unwrap();
    obj2.push_kv("cat2", Value::int(12345)).unwrap();

    obj.push_kvs(obj2).unwrap();

    assert!(!obj.is_empty());
    assert_eq!(obj.len(), 11);

    assert_eq!(obj.find_value("age").val_bytes(), b"100");
    assert_eq!(obj.find_value("first").val_bytes(), b"John");
    assert_eq!(obj.find_value("last").val_bytes(), b"Smith");
    assert_eq!(obj.find_value("distance").val_bytes(), b"25");
    assert_eq!(obj.find_value("time").val_bytes(), b"3600");
    assert_eq!(obj.find_value("calories").val_bytes(), b"12");
    assert_eq!(obj.find_value("temperature").val_bytes(), b"90.012");
    assert_eq!(obj.find_value("moon").val_bytes(), b"1");
    assert_eq!(obj.find_value("spoon").val_bytes(), b"");
    assert_eq!(obj.find_value("cat1").val_bytes(), b"9000");
    assert_eq!(obj.find_value("cat2").val_bytes(), b"12345");

    assert_eq!(obj.find_value("nyuknyuknyuk").val_bytes(), b"");

    assert!(obj.exists("age"));
    assert!(obj.exists("first"));
    assert!(obj.exists("last"));
    assert!(obj.exists("distance"));
    assert!(obj.exists("time"));
    assert!(obj.exists("calories"));
    assert!(obj.exists("temperature"));
    assert!(obj.exists("moon"));
    assert!(obj.exists("spoon"));
    assert!(obj.exists("cat1"));
    assert!(obj.exists("cat2"));

    assert!(!obj.exists("nyuknyuknyuk"));

    let mut obj_types = [
        ("age", VType::Num),
        ("first", VType::Str),
        ("last", VType::Str),
        ("distance", VType::Num),
        ("time", VType::Num),
        ("calories", VType::Num),
        ("temperature", VType::Num),
        ("moon", VType::Bool),
        ("spoon", VType::Bool),
        ("cat1", VType::Num),
        ("cat2", VType::Num),
    ];
    assert!(obj.check_object(&obj_types));

    obj_types[10] = ("cat2", VType::Str);
    assert!(!obj.check_object(&obj_types));

    obj.clear();
    assert!(obj.is_empty());
    assert_eq!(obj.len(), 0);
    assert_eq!(obj.vtype(), VType::Null);

    obj = Value::object();
    let mut uv = Value::int(42);
    obj.push_kv_end("age", uv).unwrap();
    assert_eq!(obj.len(), 1);
    assert_eq!(obj.find_value("age").val_bytes(), b"42");

    uv = Value::int(43);
    obj.push_kv("age", uv).unwrap();
    assert_eq!(obj.len(), 1);
    assert_eq!(obj.find_value("age").val_bytes(), b"43");

    obj.push_kv("name", Value::str("foo bar")).unwrap();

    let mut kv: BTreeMap<Vec<u8>, Value> = BTreeMap::new();
    obj.get_obj_map(&mut kv);
    assert_eq!(kv[b"age".as_slice()].val_bytes(), b"43");
    assert_eq!(kv[b"name".as_slice()].val_bytes(), b"foo bar");
}

const JSON1: &str = "[1.10000000,{\"key1\":\"str\\u0000\",\"key2\":800,\"key3\":{\"name\":\"martian http://test.com\"}}]";

/// `univalue_readwrite` (`core:src/univalue/test/object.cpp:387`).
#[test]
fn univalue_readwrite() {
    assert!(Value::read(JSON1).is_ok());

    let str_json1 = String::from(JSON1);
    let v = read(&str_json1);

    assert!(v.is_array());
    assert_eq!(v.len(), 2);

    assert_eq!(v.at(0).val_bytes(), b"1.10000000");

    let obj = v.at(1).clone();
    assert!(obj.is_object());
    assert_eq!(obj.len(), 3);

    assert!(obj.find_value("key1").is_str());
    let mut correct_value = b"str".to_vec();
    correct_value.push(b'\0');
    assert_eq!(obj.find_value("key1").val_bytes(), correct_value);
    assert!(obj.find_value("key2").is_num());
    assert_eq!(obj.find_value("key2").val_bytes(), b"800");
    assert!(obj.find_value("key3").is_object());

    assert_eq!(str_json1.as_bytes(), v.write());

    // Valid
    assert_eq!(read("1.0").get_real(), Ok(1.0));
    assert_eq!(read("true").get_bool(), Ok(true));
    assert_eq!(read("[false]").at(0).get_bool(), Ok(false));
    assert_eq!(read("{\"a\": true}").find_value("a").get_bool(), Ok(true));
    assert_eq!(
        read("{\"1\": \"true\"}").find_value("1").get_str(),
        Ok("true")
    );
    // Valid, with leading or trailing whitespace
    assert_eq!(read(" 1.0").get_real(), Ok(1.0));
    assert_eq!(read("1.0 ").get_real(), Ok(1.0));
    assert!(accepts("0.00000000000000000000000000000000000001e+30 "));

    assert!(!accepts(".19e-6")); // should fail, missing leading 0, therefore invalid JSON
    // Invalid, initial garbage
    assert!(!accepts("[1.0"));
    assert!(!accepts("a1.0"));
    // Invalid, trailing garbage
    assert!(!accepts("1.0sds"));
    assert!(!accepts("1.0]"));
    // Invalid, keys have to be names
    assert!(!accepts("{1: \"true\"}"));
    assert!(!accepts("{true: 1}"));
    assert!(!accepts("{[1]: 1}"));
    assert!(!accepts("{{\"a\": \"a\"}: 1}"));
    // BTC addresses should fail parsing
    assert!(!accepts("175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"));
    assert!(!accepts("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNL"));

    /* Check for (correctly reporting) a parsing error if the initial
    JSON construct is followed by more stuff.  Note that whitespace
    is, of course, exempt.  */

    assert!(read("  {}\n  ").is_object());
    assert!(read("  []\n  ").is_array());

    assert!(!accepts("@{}"));
    assert!(!accepts("{} garbage"));
    assert!(!accepts("[]{}"));
    assert!(!accepts("{}[]"));
    assert!(!accepts("{} 42"));

    // Failed read clears value. Here a failed read yields no value at all; code that wants Core's
    // "null on failure" writes this:
    {
        let val = Value::read(r#"{"key":"#);
        assert!(val.is_err());
        assert!(val.unwrap_or_default().is_null());
    }
}

// ---------------------------------------------------------------------------------------------------
// this crate's own: the grammar

/// Documents and whether `UniValue::read` takes them, worked out from
/// `core:src/univalue/lib/univalue_read.cpp`.
const DOCUMENT_CASES: &[(&[u8], bool)] = &[
    // a bare value is a document
    (b"null", true),
    (b"true", true),
    (b"false", true),
    (b"0", true),
    (b"\"\"", true),
    (b"\"a\"", true),
    (b"[]", true),
    (b"{}", true),
    // whitespace is space, tab, LF and CR, and nothing else
    (b" \t\r\n null \t\r\n ", true),
    (b"\x0bnull", false),
    (b"\x0cnull", false),
    (b"null\x0b", false),
    (b"\xef\xbb\xbfnull", false),
    (b"\xc2\xa0null", false),
    (b"", false),
    (b" ", false),
    (b"\n", false),
    // nothing but whitespace after the value
    (b"null null", false),
    (b"1 2", false),
    (b"1,", false),
    (b"[] []", false),
    (b"[][]", false),
    (b"{}{}", false),
    (b"\"a\" \"b\"", false),
    (b"[1] x", false),
    (b"1\0", false),
    (b"[1]\0", false),
    (b"\0", false),
    (b"\0[1]", false),
    (b"// c\n1", false),
    (b"1 // c", false),
    (b"/* c */ 1", false),
    // keywords
    (b"nul", false),
    (b"nulll", false),
    (b"nullx", false),
    (b"nul\0l", false),
    (b"tru", false),
    (b"fals", false),
    (b"truefalse", false),
    (b"Null", false),
    (b"True", false),
    (b"FALSE", false),
    (b"[nulltrue]", false),
    (b"[null,true,false]", true),
    // numbers
    (b"-0", true),
    (b"-0.0", true),
    (b"1.0", true),
    (b"1e3", true),
    (b"1E3", true),
    (b"1E+2", true),
    (b"1e-2", true),
    (b"0e0", true),
    (b"0.5e+07", true),
    (b"123456789012345678901234567890", true),
    (b"1e999999", true),
    (b"01", false),
    (b"-01", false),
    (b"00", false),
    (b"-00", false),
    (b"0123", false),
    (b"1.", false),
    (b"1.e5", false),
    (b"1e", false),
    (b"1E+", false),
    (b"1e-", false),
    (b"1e+-5", false),
    (b"1e5.5", false),
    (b".5", false),
    (b"-.5", false),
    (b"+1", false),
    (b"+", false),
    (b"0x10", false),
    (b"1.2.3", false),
    (b"--1", false),
    (b"- 1", false),
    (b"-a", false),
    (b"1a", false),
    (b"1_000", false),
    (b"1,000", false),
    (b"Infinity", false),
    (b"-Infinity", false),
    (b"NaN", false),
    (b"[01]", false),
    (b"[1.]", false),
    (b"[1e]", false),
    (b"[.1]", false),
    (b"[1 .5]", false),
    (b"[-1,-0,1e1]", true),
    (b"[1-2]", false),
    (b"[12-3]", false),
    // a lone minus is a number when it ends the input (core:src/univalue/lib/univalue_read.cpp:141)
    (b"-", true),
    (b" \n-", true),
    (b"- ", false),
    (b"-\n", false),
    (b"--", false),
    (b"[-]", false),
    (b"[-", false),
    (b"[1,-", false),
    (b"{\"a\":-", false),
    // arrays
    (b"[[]]", true),
    (b"[1,2]", true),
    (b" [ 1 , 2 ] ", true),
    (b"[1,[2,[3,[]]],{}]", true),
    (b"[", false),
    (b"]", false),
    (b"[1", false),
    (b"[1,", false),
    (b"[1,]", false),
    (b"[,1]", false),
    (b"[,]", false),
    (b"[1,,2]", false),
    (b"[1 2]", false),
    (b"[\"a\" \"b\"]", false),
    (b"[1:2]", false),
    (b"[\"a\":1]", false),
    (b"[:]", false),
    (b"[}", false),
    (b"[1}", false),
    (b"[[]", false),
    (b"[]]", false),
    // objects
    (b"{\"a\":1}", true),
    (b" { \"a\" : 1 , \"b\" : [ ] } ", true),
    (b"{\"\":0}", true),
    (b"{\"a\":1,\"a\":2}", true),
    (b"{\"a\":{\"a\":{\"a\":{}}}}", true),
    (b"{", false),
    (b"}", false),
    (b"{\"a\"", false),
    (b"{\"a\":", false),
    (b"{\"a\":1", false),
    (b"{\"a\":1,", false),
    (b"{\"a\"}", false),
    (b"{\"a\":}", false),
    (b"{\"a\":1,}", false),
    (b"{,}", false),
    (b"{,\"a\":1}", false),
    (b"{\"a\" 1}", false),
    (b"{\"a\"::1}", false),
    (b"{\"a\":1:2}", false),
    (b"{\"a\":1 \"b\":2}", false),
    (b"{\"a\":1,,\"b\":2}", false),
    (b"{1:2}", false),
    (b"{null:1}", false),
    (b"{a:1}", false),
    (b"{'a':1}", false),
    (b"{\"a\":1]", false),
    (b"{]", false),
    (b"{{}}", false),
    (b"{[]}", false),
    (b"{\"a\":1}}", false),
    (b":", false),
    (b",", false),
    (b":1", false),
    (b"'a'", false),
];

#[test]
fn documents_accepted_and_refused() {
    for (json, want) in DOCUMENT_CASES {
        assert_eq!(accepts(json), *want, "{:?}", lossy(json));
        assert_eq!(check_agreement(json), *want, "{:?}", lossy(json));
    }
}

/// A lone `-` at the end of the input: Core's tokenizer returns it as a number
/// (`core:src/univalue/lib/univalue_read.cpp:141` asks `raw < end` before it looks for a digit).
#[test]
fn lone_minus_is_a_number_at_the_end_of_input() {
    let v = read("-");
    assert!(v.is_num());
    assert_eq!(v.val_bytes(), b"-");
    assert_eq!(v.write(), b"-");
    assert_eq!(v.get_int::<i64>(), Err(GetError::IntOutOfRange));
    assert_eq!(v.get_real(), Err(GetError::DoubleOutOfRange));
    assert_eq!(scan_top(b"-"), Ok(Top::Scalar(VType::Num)));
    assert_eq!(Value::num_str("-").unwrap().val_bytes(), b"-");
}

fn nested(open: &str, close: &str, depth: usize) -> String {
    open.repeat(depth) + &close.repeat(depth)
}

/// 512 arrays or objects open at once is the most that is read (`core:src/univalue/lib/univalue_read.cpp:351`).
#[test]
fn nesting_depth_limit() {
    let arrays_at_limit = nested("[", "]", MAX_JSON_DEPTH);
    let arrays_over_limit = nested("[", "]", MAX_JSON_DEPTH + 1);
    // 511 objects around an empty one, and 512 around an empty one
    let objects_at_limit = nested("{\"a\":", "}", MAX_JSON_DEPTH - 1).replace(":}", ":{}}");
    let objects_over_limit = nested("{\"a\":", "}", MAX_JSON_DEPTH).replace(":}", ":{}}");
    // alternating
    let mixed_at_limit = nested("[{\"a\":", "}]", MAX_JSON_DEPTH / 2 - 1).replace(":}", ":[{}]}");
    let mixed_over_limit = nested("[{\"a\":", "}]", MAX_JSON_DEPTH / 2).replace(":}", ":[]}");
    assert_eq!(objects_at_limit.matches('{').count(), MAX_JSON_DEPTH);
    assert_eq!(objects_over_limit.matches('{').count(), MAX_JSON_DEPTH + 1);
    assert_eq!(mixed_at_limit.matches(['{', '[']).count(), MAX_JSON_DEPTH);
    assert_eq!(
        mixed_over_limit.matches(['{', '[']).count(),
        MAX_JSON_DEPTH + 1
    );

    for json in [&arrays_at_limit, &objects_at_limit, &mixed_at_limit] {
        let v = read(json);
        assert_eq!(v.write(), json.as_bytes());
        assert!(check_agreement(json.as_bytes()));

        // derived Clone, PartialEq, Debug and Drop at the deepest value the reader gives
        let copy = v.clone();
        assert_eq!(copy, v);
        assert_eq!(format!("{copy:?}"), format!("Value({json})"));
        drop(copy);

        // pretty-printed, it reads back to the same value
        assert_eq!(read(&v.write_pretty(1)), v);
    }
    for json in [&arrays_over_limit, &objects_over_limit, &mixed_over_limit] {
        assert!(!accepts(json));
        assert!(!check_agreement(json.as_bytes()));
    }

    // the refused bracket is the 513th
    assert_eq!(
        Value::read(arrays_over_limit.as_bytes()),
        Err(ReadError {
            offset: MAX_JSON_DEPTH
        })
    );
    // depth counts what is open at once, not how many there are
    let wide = format!("[{}[]]", "[],".repeat(2000));
    assert_eq!(read(&wide).len(), 2001);
}

/// The derived `Clone`, `PartialEq` and `Drop` recurse once per level. The deepest value the reader gives
/// must fit a small stack with room to spare: 1 MiB here, half of what a Rust thread gets by default.
#[test]
fn deepest_value_fits_a_small_stack() {
    let documents = [
        nested("[", "]", MAX_JSON_DEPTH),
        nested("{\"a\":", "}", MAX_JSON_DEPTH - 1).replace(":}", ":{}}"),
        nested("[{\"a\":", "}]", MAX_JSON_DEPTH / 2 - 1).replace(":}", ":[{}]}"),
    ];
    let worker = std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(move || {
            for json in &documents {
                let v = Value::read(json).unwrap();
                let copy = v.clone();
                assert!(copy == v);
                assert_eq!(copy.write(), json.as_bytes());
                assert_eq!(format!("{copy:?}").len(), json.len() + "Value()".len());
                assert!(Value::read(copy.write_pretty(2)).unwrap() == v);
                assert!(scan_top(json.as_bytes()).is_ok());
                drop(copy);
                drop(v);
            }
        })
        .unwrap();
    worker.join().unwrap();
}

/// Members keep their order and their duplicates; lookups take the first.
#[test]
fn duplicate_keys_are_kept_in_order() {
    let json = r#"{"a":1,"b":2,"a":3,"":4,"a":5}"#;
    let mut v = read(json);
    assert_eq!(v.len(), 5);
    let keys: Vec<&[u8]> = v.keys().iter().map(Vec::as_slice).collect();
    let want: [&[u8]; 5] = [b"a", b"b", b"a", b"", b"a"];
    assert_eq!(keys, want);
    assert_eq!(v.find_value("a").val_bytes(), b"1");
    assert_eq!(v.find_value("").val_bytes(), b"4");
    assert!(v.find_value("c").is_null());
    assert!(v.exists("a") && v.exists("") && !v.exists("c"));
    assert_eq!(v.write(), json.as_bytes());

    // getObjMap: the last of the duplicates stays
    let mut kv = BTreeMap::new();
    v.get_obj_map(&mut kv);
    assert_eq!(kv.len(), 3);
    assert_eq!(kv[b"a".as_slice()].val_bytes(), b"5");

    // pushKV replaces the first, pushKVEnd appends
    v.push_kv("a", Value::int(9)).unwrap();
    assert_eq!(v.write(), br#"{"a":9,"b":2,"a":3,"":4,"a":5}"#);
    v.push_kv_end("b", Value::NULL).unwrap();
    v.push_kv("new", Value::bool(false)).unwrap();
    assert_eq!(
        v.write(),
        br#"{"a":9,"b":2,"a":3,"":4,"a":5,"b":null,"new":false}"#
    );
    assert_eq!(v.find_value("b").val_bytes(), b"2");

    // the scanner reports them all, in order
    let Top::Object(members) = scan_top(json.as_bytes()).unwrap() else {
        panic!("not an object");
    };
    let scanned: Vec<(&[u8], &[u8])> = members
        .iter()
        .map(|m| (m.key.as_slice(), m.value.get(json.as_bytes()).unwrap()))
        .collect();
    let want: [(&[u8], &[u8]); 5] = [
        (b"a", b"1"),
        (b"b", b"2"),
        (b"a", b"3"),
        (b"", b"4"),
        (b"a", b"5"),
    ];
    assert_eq!(scanned, want);
}

/// A number is its text: read and written back unchanged, alone and inside arrays and objects.
#[test]
fn number_text_survives() {
    let texts = [
        "1.0",
        "1e3",
        "-0",
        "1E+2",
        "0",
        "-0.0",
        "1.10000000",
        "0.00000001",
        "20999999.97690000",
        "1e-7",
        "1E-07",
        "0e0",
        "0E+0",
        "100000000000000000000",
        "123456789012345678901234567890.123456789012345678901234567890",
        "1e999",
        "-1E-999",
        "1.5e+10",
    ];
    for text in texts {
        let v = read(text);
        assert!(v.is_num());
        assert_eq!(v.val_str(), Some(text));
        assert_eq!(v.write(), text.as_bytes());
        assert_eq!(v.write_pretty(4), text.as_bytes());
        assert_eq!(Value::num_str(text).unwrap(), v);

        let in_array = format!("[{text},{text}]");
        assert_eq!(read(&in_array).write(), in_array.as_bytes());
        let in_object = format!("{{\"n\":{text}}}");
        assert_eq!(read(&in_object).write(), in_object.as_bytes());
        assert_eq!(read(&in_object).find_value("n").val_str(), Some(text));
    }
}

// ---------------------------------------------------------------------------------------------------
// this crate's own: strings

/// A string document and the bytes `UniValue::read` gives for it, or `None` where it refuses; worked out
/// from `core:src/univalue/lib/univalue_read.cpp:185` and `core:src/univalue/include/univalue_utffilter.h`.
const STRING_CASES: &[(&[u8], Option<&[u8]>)] = &[
    // plain and escaped
    (b"\"\"", Some(b"")),
    (b"\"abc\"", Some(b"abc")),
    (
        b"\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"",
        Some(b"\"\\/\x08\x0c\n\r\t"),
    ),
    (
        b"\"\\u0041\\u00e9\\u00E9\\u20ac\\u20AC\"",
        Some(b"A\xc3\xa9\xc3\xa9\xe2\x82\xac\xe2\x82\xac"),
    ),
    (b"\"\\u0000\"", Some(b"\x00")),
    (b"\"\\uffff\"", Some(b"\xef\xbf\xbf")),
    (b"\"\x7f\"", Some(b"\x7f")),
    (b"\"/\"", Some(b"/")),
    // well-formed UTF-8 passes through
    (
        b"\"\xc3\xa9\xe2\x82\xac\xf0\x9d\x84\x9e\"",
        Some(b"\xc3\xa9\xe2\x82\xac\xf0\x9d\x84\x9e"),
    ),
    // escapes Core does not know, and cut-off ones
    (b"\"\\a\"", None),
    (b"\"\\x41\"", None),
    (b"\"\\U0041\"", None),
    (b"\"\\'\"", None),
    (b"\"\\0\"", None),
    (b"\"\\u00g0\"", None),
    (b"\"\\u+041\"", None),
    (b"\"\\u 041\"", None),
    (b"\"\\u12\"", None),
    (b"\"\\u123\"", None),
    (b"\"\\u\"", None),
    (b"\"\\", None),
    (b"\"\\\"", None),
    (b"\"abc", None),
    (b"\"", None),
    (b"\"\\u1234", None),
    (b"\"\\u123", None),
    // raw control characters
    (b"\"\x00\"", None),
    (b"\"\x1f\"", None),
    (b"\"\t\"", None),
    (b"\"\n\"", None),
    (b"\"a\rb\"", None),
    // broken UTF-8
    (b"\"\x80\"", None),
    (b"\"\xbf\"", None),
    (b"\"\xc3\"", None),
    (b"\"\xc3(\"", None),
    (b"\"\xc3\xc3\xa9\"", None),
    (b"\"\xe2\x82\"", None),
    (b"\"\xe2\x82a\"", None),
    (b"\"\xf0\x9d\x84\"", None),
    (b"\"\xf8\x88\x80\x80\x80\"", None),
    (b"\"\xfc\x84\x80\x80\x80\x80\"", None),
    (b"\"\xfe\"", None),
    (b"\"\xff\"", None),
    (b"\"\xc3\\u00e9\"", None),
    (b"\"\xc3\\n\"", None),
    (b"\"\xc3\\\"\"", None),
    // overlong forms are accepted and come out in their shortest form
    (b"\"\xc0\x80\"", Some(b"\x00")),
    (b"\"\xc0\xa2\"", Some(b"\"")),
    (b"\"\xc0\xaf\"", Some(b"/")),
    (b"\"\xc1\xbf\"", Some(b"\x7f")),
    (b"\"\xe0\x80\xaf\"", Some(b"/")),
    (b"\"\xe0\x9f\xbf\"", Some(b"\xdf\xbf")),
    (b"\"\xf0\x80\x80\xaf\"", Some(b"/")),
    (b"\"\xf0\x8f\xbf\xbf\"", Some(b"\xef\xbf\xbf")),
    // code points above U+10FFFF are accepted and kept as they came
    (b"\"\xf4\x8f\xbf\xbf\"", Some(b"\xf4\x8f\xbf\xbf")),
    (b"\"\xf4\x90\x80\x80\"", Some(b"\xf4\x90\x80\x80")),
    (b"\"\xf5\x80\x80\x80\"", Some(b"\xf5\x80\x80\x80")),
    (b"\"\xf7\xbf\xbf\xbf\"", Some(b"\xf7\xbf\xbf\xbf")),
    // surrogate pairs
    (b"\"\\ud834\\udd1e\"", Some(b"\xf0\x9d\x84\x9e")),
    (b"\"\\uD834\\uDD1E\"", Some(b"\xf0\x9d\x84\x9e")),
    (b"\"x\\ud834\\udd1ey\"", Some(b"x\xf0\x9d\x84\x9ey")),
    (b"\"\\ud834\"", None),
    (b"\"\\udd1e\"", None),
    (b"\"\\udd1e\\ud834\"", None),
    (b"\"\\ud834\\ud834\\udd1e\"", None),
    (b"\"\\ud834\\u0041\"", None),
    (b"\"\\ud834\\udd1e\\udd1e\"", None),
    (b"\"\\ud834A\"", None),
    (b"\"\\ud834\xc3\xa9\"", None),
    (b"\"\\ud834\xc3\xa9\\udd1e\"", None),
    // a surrogate half written as three raw bytes counts as a half
    (b"\"\xed\xa0\xb4\xed\xb4\x9e\"", Some(b"\xf0\x9d\x84\x9e")),
    (b"\"\\ud834\xed\xb4\x9e\"", Some(b"\xf0\x9d\x84\x9e")),
    (b"\"\xed\xa0\xb4\\udd1e\"", Some(b"\xf0\x9d\x84\x9e")),
    (b"\"\xed\xa0\x80\"", None),
    (b"\"\xed\xb0\x80\"", None),
    (b"\"\xed\x9f\xbf\"", Some(b"\xed\x9f\xbf")),
    (b"\"\xee\x80\x80\"", Some(b"\xee\x80\x80")),
    // an ASCII byte between the halves is taken, and comes out ahead of the pair
    (b"\"\\ud834A\\udd1e\"", Some(b"A\xf0\x9d\x84\x9e")),
    (b"\"\\ud834\\n\\udd1e\"", Some(b"\n\xf0\x9d\x84\x9e")),
    (b"\"\\ud834ab\\\\\\udd1e\"", Some(b"ab\\\xf0\x9d\x84\x9e")),
    // the halves are combined with OR where UTF-16 adds: wrong whenever the high half has bit 6 set
    // (\ud840 to \ud87f, \ud8c0 to \ud8ff, ...), so U+20000 reads as U+10000 and U+10FFFF as U+FFFFF
    (b"\"\\ud800\\udc00\"", Some(b"\xf0\x90\x80\x80")),
    (b"\"\\ud83f\\udfff\"", Some(b"\xf0\x9f\xbf\xbf")),
    (b"\"\\ud840\\udc00\"", Some(b"\xf0\x90\x80\x80")),
    (b"\"\\ud87f\\udfff\"", Some(b"\xf0\x9f\xbf\xbf")),
    (b"\"\\ud880\\udc00\"", Some(b"\xf0\xb0\x80\x80")),
    (b"\"\\udbff\\udfff\"", Some(b"\xf3\xbf\xbf\xbf")),
];

/// `escapes` (`core:src/univalue/include/univalue_escapes.h:8`), copied literal for literal by a script;
/// the empty string stands for `nullptr`, a byte the writer copies.
#[rustfmt::skip]
const CORE_ESCAPES: [&str; 256] = [
    "\\u0000", "\\u0001", "\\u0002", "\\u0003", "\\u0004", "\\u0005", "\\u0006", "\\u0007",
    "\\b", "\\t", "\\n", "\\u000b", "\\f", "\\r", "\\u000e", "\\u000f",
    "\\u0010", "\\u0011", "\\u0012", "\\u0013", "\\u0014", "\\u0015", "\\u0016", "\\u0017",
    "\\u0018", "\\u0019", "\\u001a", "\\u001b", "\\u001c", "\\u001d", "\\u001e", "\\u001f",
    "", "", "\\\"", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "\\\\", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "\\u007f",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
];

/// What the writer makes of a string's bytes, by the table above.
fn core_escaped(s: &[u8]) -> Vec<u8> {
    let mut out = vec![b'"'];
    for &ch in s {
        let escape = CORE_ESCAPES[usize::from(ch)];
        if escape.is_empty() {
            out.push(ch);
        } else {
            out.extend_from_slice(escape.as_bytes());
        }
    }
    out.push(b'"');
    out
}

#[test]
fn strings_decoded_as_core_does() {
    for (json, want) in STRING_CASES {
        let got = Value::read(json).ok();
        assert_eq!(
            got.as_ref().map(Value::val_bytes),
            *want,
            "{:?}",
            lossy(json)
        );
        assert_eq!(check_agreement(json), want.is_some(), "{:?}", lossy(json));
        let Some(value) = got else {
            continue;
        };
        assert!(value.is_str());

        // written back with Core's escapes, and that text reads to the same string
        let written = value.write();
        assert_eq!(written, core_escaped(value.val_bytes()));
        assert_eq!(read(&written), value);

        // the same decoding for a member name
        let mut as_key = json.to_vec();
        as_key.extend_from_slice(b":0}");
        as_key.insert(0, b'{');
        let object = read(&as_key);
        assert_eq!(object.keys(), [value.val_bytes()]);
        let Top::Object(members) = scan_top(&as_key).unwrap() else {
            panic!("not an object");
        };
        assert_eq!(members[0].key, value.val_bytes());
    }
}

/// A string from `read` is UTF-8 unless the input had a code point above U+10FFFF.
#[test]
fn strings_are_bytes() {
    let json = b"[\"\xf4\x90\x80\x80\"]";
    let v = read(json);
    let s = v.at(0);
    assert_eq!(s.get_str_bytes(), Ok(b"\xf4\x90\x80\x80".as_slice()));
    assert_eq!(s.get_str(), Err(GetError::NotUtf8));
    assert_eq!(s.val_str(), None);
    assert_eq!(v.write(), json);

    let s = Value::str(vec![0xff, 0x00, b'"']);
    assert_eq!(s.write(), b"\"\xff\\u0000\\\"\"");
    assert_eq!(Value::str("caf\u{e9}").get_str(), Ok("caf\u{e9}"));
    assert_eq!(Value::str("caf\u{e9}").write(), "\"caf\u{e9}\"".as_bytes());
}

/// All 256 bytes against `escapes` (`core:src/univalue/include/univalue_escapes.h:8`), in a string
/// value and in a member name.
#[test]
fn writer_escapes_every_byte_as_core_does() {
    let escaped: Vec<usize> = (0..256).filter(|&i| !CORE_ESCAPES[i].is_empty()).collect();
    let mut want_escaped: Vec<usize> = (0..0x20).collect();
    want_escaped.extend([0x22, 0x5c, 0x7f]);
    assert_eq!(escaped, want_escaped);

    for ch in 0..=255_u8 {
        let escape = CORE_ESCAPES[usize::from(ch)];
        let body: Vec<u8> = if escape.is_empty() {
            vec![ch]
        } else {
            escape.as_bytes().to_vec()
        };

        let mut want = vec![b'"'];
        want.extend_from_slice(&body);
        want.push(b'"');
        assert_eq!(Value::str(vec![ch]).write(), want, "byte {ch:#04x}");

        let mut object = Value::object();
        object.push_kv(vec![ch], Value::NULL).unwrap();
        let mut want = b"{\"".to_vec();
        want.extend_from_slice(&body);
        want.extend_from_slice(b"\":null}");
        assert_eq!(object.write(), want, "byte {ch:#04x}");
    }

    let all: Vec<u8> = (0..=255).collect();
    assert_eq!(Value::str(all.clone()).write(), core_escaped(&all));
}

// ---------------------------------------------------------------------------------------------------
// this crate's own: the writer

#[test]
fn pretty_printer_layout() {
    let v = read(r#"{"a":[1,2,{"b":null,"c":[]}],"d":{},"e":"x"}"#);
    let pretty = "{\n  \"a\": [\n    1,\n    2,\n    {\n      \"b\": null,\n      \"c\": [\n      ]\n    }\n  ],\n  \"d\": {\n  },\n  \"e\": \"x\"\n}";
    assert_eq!(lossy(&v.write_pretty(2)), pretty);
    assert_eq!(read(pretty), v);

    // write(4, 1), as Core writes settings.json (core:src/common/settings.cpp:140), is write(4, 0)
    let mut level_one = Vec::new();
    v.write_pretty_into(4, 1, &mut level_one);
    assert_eq!(level_one, v.write_pretty(4));
    assert_eq!(v.write_pretty(4), pretty.replace("  ", "    ").as_bytes());

    // empty arrays and objects get a newline
    assert_eq!(read("[]").write_pretty(4), b"[\n]");
    assert_eq!(read("{}").write_pretty(4), b"{\n}");
    assert_eq!(read("[[]]").write_pretty(1), b"[\n [\n ]\n]");
    // anything else is its compact text
    for scalar in ["null", "true", "false", "1.50", "\"a\\n\""] {
        assert_eq!(read(scalar).write_pretty(2), scalar.as_bytes());
    }
    // no indent is the compact form
    assert_eq!(v.write_pretty(0), v.write());

    // write(1, 4), as core:src/univalue/test/test_json.cpp:25 calls it: the children sit at level 4 and
    // the closing bracket at level 3; the first line is not indented
    let mut out = b"> ".to_vec();
    read("[1,[2]]").write_pretty_into(1, 4, &mut out);
    assert_eq!(lossy(&out), "> [\n    1,\n    [\n     2\n    ]\n   ]");

    // write_into appends
    let mut out = b"id=".to_vec();
    v.at(0).write_into(&mut out);
    assert_eq!(out, br#"id=[1,2,{"b":null,"c":[]}]"#);
}

#[test]
fn debug_shows_the_json_text() {
    assert_eq!(
        format!("{:?}", read(" [1.0, \"a\", {\"k\": null}] ")),
        r#"Value([1.0,"a",{"k":null}])"#
    );
    assert_eq!(format!("{:?}", Value::default()), "Value(null)");
}

// ---------------------------------------------------------------------------------------------------
// this crate's own: building values and typed access

/// `Value::float` against C's `%.16g`: the bits of a double and the text Core gives it. The texts were
/// produced with Python 3 as `'%.16g' % struct.unpack('<d', struct.pack('<Q', bits))[0]`; Python's `%`
/// formatting rounds the exact binary value, ties to even, as glibc's `printf` does. The list has zeros,
/// subnormals, the largest and smallest doubles, both ends of the fixed-notation range (`1e-05`,
/// `1e+16`), values that need 16 and 17 digits, and ties at the 16th digit.
const FLOAT_VECTORS: [(u64, &str); 71] = [
    (0x0000000000000000, "0"),
    (0x8000000000000000, "-0"),
    (0x3fb999999999999a, "0.1"),
    (0x444b1ae4d6e2ef50, "1e+21"),
    (0x3e7ad7f29abcaf48, "1e-07"),
    (0x419d6f34547e6b75, "123456789.1234568"),
    (0x0000000000000001, "4.940656458412465e-324"),
    (0x0010000000000000, "2.225073858507201e-308"),
    (0x000fffffffffffff, "2.225073858507201e-308"),
    (0x7fefffffffffffff, "1.797693134862316e+308"),
    (0xffefffffffffffff, "-1.797693134862316e+308"),
    (0x3ff0000000000000, "1"),
    (0xbff0000000000000, "-1"),
    (0x3fe0000000000000, "0.5"),
    (0x3ff8000000000000, "1.5"),
    (0x4004000000000000, "2.5"),
    (0x4059000000000000, "100"),
    (0x430c6bf526340000, "1000000000000000"),
    (0x4341c37937e08000, "1e+16"),
    (0x4376345785d8a000, "1e+17"),
    (0x4480f0cf064dd592, "1e+22"),
    (0x44b52d02c7e14af6, "9.999999999999999e+22"),
    (0x42dc12218377de66, "123456789012345.6"),
    (0x43118b54f22aeb02, "1234567890123456"),
    (0x43118b54f22aeb06, "1234567890123458"),
    (0x4320000000000001, "2251799813685248"),
    (0x4330000000000002, "4503599627370498"),
    (0x4340000000000000, "9007199254740992"),
    (0x430c6bf52633ffff, "999999999999999.9"),
    (0x4341c37937e07fff, "9999999999999998"),
    (0x3f1a36e2eb1c432d, "0.0001"),
    (0x3ee4f8b588e368f1, "1e-05"),
    (0x3f202e85be180b74, "0.0001234567890123457"),
    (0x3f50624dd2f1a9fb, "0.0009999999999999998"),
    (0x3fd5555555555555, "0.3333333333333333"),
    (0x3fe5555555555555, "0.6666666666666666"),
    (0x400921fb54442d18, "3.141592653589793"),
    (0x4005bf0a8b145769, "2.718281828459045"),
    (0x3fd3333333333333, "0.3"),
    (0x3fd3333333333334, "0.3"),
    (0x3ff0000000000001, "1"),
    (0x3fefffffffffffff, "0.9999999999999999"),
    (0x4011666666666666, "4.35"),
    (0x3f0a36e2eb1c432d, "5e-05"),
    (0x40fe240b33333333, "123456.7"),
    (0xc01cd70a3d70a3d7, "-7.21"),
    (0xbff028f5c28f5c29, "-1.01"),
    (0xc0440ccccccccccd, "-40.1"),
    (0x405680c49ba5e354, "90.012"),
    (0x54b249ad2594c37d, "1e+100"),
    (0x2b2bff2ee48e0530, "1e-100"),
    (0x7e41eb2d66005835, "1.5e+300"),
    (0x81bac9a7b3b7302f, "-2.5e-300"),
    (0x3f201f31f46ed246, "0.000123"),
    (0x43e56a95319d63e1, "1.234567890123457e+19"),
    (0x43e0000000000000, "9.223372036854776e+18"),
    (0x43f0000000000000, "1.844674407370955e+19"),
    (0x0000000000000003, "1.48219693752374e-323"),
    (0x3f1a36e2eb1c432c, "9.999999999999999e-05"),
    (0x3fbf9add3746f65f, "0.1234567890123457"),
    (0x417406f400000000, "21000000"),
    (0x417406f3ffa161e5, "20999999.9769"),
    (0x3e45798ee2308c3a, "1e-08"),
    (0x4197d78400000000, "100000000"),
    (0x431dd7c167900240, "2099999997690000"),
    (0x3ee1a31599445f2b, "8.410000000000001e-06"),
    (0x3ddb7cdfd9d7bdbb, "1e-10"),
    (0x3ee9cb8320b15070, "1.23e-05"),
    (0x4370000000000000, "7.205759403792794e+16"),
    (0x4340000000000001, "9007199254740994"),
    (0x433fffffffffffff, "9007199254740991"),
];

const _: () = assert!(FLOAT_VECTORS.len() >= 40);
const _: () = assert!(MAX_JSON_DEPTH == 512);

#[test]
fn float_is_percent_16g() {
    for (bits, want) in FLOAT_VECTORS {
        let x = f64::from_bits(bits);
        let v = Value::float(x).unwrap_or_else(|| panic!("{x:e} ({bits:#018x})"));
        assert!(v.is_num());
        assert_eq!(v.val_str(), Some(want), "{x:e} ({bits:#018x})");
        // what was written is a JSON number
        assert_eq!(read(want), v);
    }
    // Core throws for these: "nan" and "inf" are not JSON numbers
    assert_eq!(Value::float(f64::NAN), None);
    assert_eq!(Value::float(-f64::NAN), None);
    assert_eq!(Value::float(f64::INFINITY), None);
    assert_eq!(Value::float(f64::NEG_INFINITY), None);
}

#[test]
fn int_and_uint_limits() {
    assert_eq!(Value::int(i64::MIN).val_bytes(), b"-9223372036854775808");
    assert_eq!(Value::int(i64::MAX).val_bytes(), b"9223372036854775807");
    assert_eq!(Value::int(0).val_bytes(), b"0");
    assert_eq!(Value::uint(u64::MAX).val_bytes(), b"18446744073709551615");
    assert_eq!(Value::uint(0).val_bytes(), b"0");
    assert_eq!(Value::int(i64::MIN).get_int::<i64>(), Ok(i64::MIN));
    assert_eq!(Value::uint(u64::MAX).get_int::<u64>(), Ok(u64::MAX));
}

/// `setNumStr` checks only that its argument starts with a number (`core:src/univalue/lib/univalue.cpp:38`).
#[test]
fn num_str_checks_the_first_token_only() {
    for ok in ["0", "-0", "1.5", "1e5", "-1E-5", "82", "-"] {
        assert_eq!(Value::num_str(ok).unwrap().val_str(), Some(ok));
    }
    for bad in [
        "", " ", "zombocom", "+1", ".5", "-.5", "01", "-01", "1.", "1e", "1e+", "- ", "-a", "nan",
        "inf", "-inf", "Infinity", "null", "true", "\"1\"", "[1]", "\x0b1",
    ] {
        assert_eq!(Value::num_str(bad), None, "{bad:?}");
    }
    // Core's check stops after the first token, and the whole argument becomes the text
    for odd in [
        " 1", "\t\r\n1", "1 ", "1 2", "1abc", "0x10", "1,2", "1]", "-0-", "1.5.5",
    ] {
        let v = Value::num_str(odd).unwrap();
        assert!(v.is_num());
        assert_eq!(v.val_str(), Some(odd));
        assert_eq!(v.write(), odd.as_bytes());
        // such a text is neither an integer nor a double
        assert_eq!(v.get_int::<i64>(), Err(GetError::IntOutOfRange), "{odd:?}");
        assert_eq!(v.get_real(), Err(GetError::DoubleOutOfRange), "{odd:?}");
    }
}

fn number(text: &str) -> Value {
    let v = read(text);
    assert!(v.is_num());
    v
}

macro_rules! check_int_limits {
    ($($int:ty),*) => {$(
        let min = i128::from(<$int>::MIN);
        let max = i128::from(<$int>::MAX);
        assert_eq!(number(&min.to_string()).get_int::<$int>(), Ok(<$int>::MIN));
        assert_eq!(number(&max.to_string()).get_int::<$int>(), Ok(<$int>::MAX));
        assert_eq!(number("0").get_int::<$int>(), Ok(0));
        assert_eq!(number("17").get_int::<$int>(), Ok(17));
        for out_of_range in [min - 1, max + 1, min * 1000 - 1, max * 1000] {
            assert_eq!(
                number(&out_of_range.to_string()).get_int::<$int>(),
                Err(GetError::IntOutOfRange),
                "{out_of_range} as {}",
                stringify!($int)
            );
        }
        // not integers to std::from_chars, whatever their value
        for text in ["1.0", "1e3", "1E0", "0.0", "-0.0", "-", "123456789012345678901234567890"] {
            assert_eq!(
                number(text).get_int::<$int>(),
                Err(GetError::IntOutOfRange),
                "{text} as {}",
                stringify!($int)
            );
        }
        for text in [" 1", "1 ", "\n1"] {
            assert_eq!(
                Value::num_str(text).unwrap().get_int::<$int>(),
                Err(GetError::IntOutOfRange)
            );
        }
        // texts no number value can hold, straight to the std::from_chars port
        for text in ["", "+1", " 1", "1 ", "1.0", "1e3", "0x1", "--1", "-", "+", "1_000", "١"] {
            assert_eq!(<$int as JsonInt>::from_chars(text.as_bytes()), None, "{text:?}");
        }
        assert_eq!(<$int as JsonInt>::from_chars(b"007"), Some(7));
        assert_eq!(<$int as JsonInt>::from_chars(b"00000000000000000000000000000000000000000012"), Some(12));
        // a wrong type is a type error, not a range error
        assert_eq!(
            Value::str("1").get_int::<$int>(),
            Err(GetError::Type(TypeError { got: VType::Str, want: VType::Num }))
        );
    )*};
}

#[test]
fn get_int_limits() {
    check_int_limits!(i8, i16, i32, i64, u8, u16, u32, u64);

    // the minus sign is for signed types only, even before a zero
    assert_eq!(number("-0").get_int::<i8>(), Ok(0));
    assert_eq!(number("-0").get_int::<i64>(), Ok(0));
    assert_eq!(number("-0").get_int::<u8>(), Err(GetError::IntOutOfRange));
    assert_eq!(number("-0").get_int::<u64>(), Err(GetError::IntOutOfRange));
    assert_eq!(number("-1").get_int::<u64>(), Err(GetError::IntOutOfRange));
    assert_eq!(<i16 as JsonInt>::from_chars(b"-0032768"), Some(i16::MIN));

    assert_eq!(number("-128").get_int::<i8>(), Ok(-128));
    assert_eq!(number("255").get_int::<u8>(), Ok(255));
    assert_eq!(number("256").get_int::<u8>(), Err(GetError::IntOutOfRange));
    assert_eq!(number("4294967295").get_int::<u32>(), Ok(u32::MAX));
    assert_eq!(
        number("18446744073709551615").get_int::<u64>(),
        Ok(u64::MAX)
    );
    assert_eq!(
        number("18446744073709551616").get_int::<u64>(),
        Err(GetError::IntOutOfRange)
    );
    assert_eq!(
        number("-9223372036854775808").get_int::<i64>(),
        Ok(i64::MIN)
    );
    assert_eq!(
        number("-9223372036854775809").get_int::<i64>(),
        Err(GetError::IntOutOfRange)
    );
}

/// `get_real` (`core:src/univalue/lib/univalue_get.cpp:71`): the nearest double, and an error when that
/// is infinite. Underflow is not an error (libstdc++).
#[test]
fn get_real_values() {
    let cases: [(&str, f64); 16] = [
        ("0", 0.0),
        ("1.0", 1.0),
        ("1e3", 1000.0),
        ("1E+2", 100.0),
        ("-1.5e-3", -0.0015),
        ("0.1", 0.1),
        ("20999999.97690000", 20999999.9769),
        ("0.00000000000000000000000000000000000001e+30", 1e-8),
        ("123456789012345678901234567890", 1.2345678901234568e29),
        ("9007199254740993", 9007199254740992.0),
        ("1.7976931348623157e308", f64::MAX),
        ("1.7976931348623158e308", f64::MAX),
        ("2.2250738585072014e-308", f64::MIN_POSITIVE),
        ("4.9e-324", 5e-324),
        ("1e-999", 0.0),
        (
            "0.000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
            0.0,
        ),
    ];
    for (text, want) in cases {
        let got = number(text).get_real().unwrap();
        assert_eq!(got.to_bits(), want.to_bits(), "{text}");
    }
    // minus zero keeps its sign
    assert_eq!(
        number("-0").get_real().unwrap().to_bits(),
        (-0.0_f64).to_bits()
    );
    assert_eq!(
        number("-0.0e5").get_real().unwrap().to_bits(),
        (-0.0_f64).to_bits()
    );
    assert_eq!(
        number("-1e-999").get_real().unwrap().to_bits(),
        (-0.0_f64).to_bits()
    );

    for text in ["1e999", "-1e999", "1.7976931348623159e308", "1e309", "-"] {
        assert_eq!(
            number(text).get_real(),
            Err(GetError::DoubleOutOfRange),
            "{text}"
        );
    }
    // every float this crate writes reads back to itself with one exception class: 16 digits are not
    // always enough to tell two doubles apart
    assert_eq!(Value::float(0.1).unwrap().get_real(), Ok(0.1));
    assert_eq!(Value::float(-7.21).unwrap().get_real(), Ok(-7.21));
    assert_eq!(
        Value::float(0.1 + 0.2).unwrap().get_real(),
        Ok(0.3),
        "0.30000000000000004 is written as 0.3"
    );

    assert_eq!(
        Value::bool(true).get_real(),
        Err(GetError::Type(TypeError {
            got: VType::Bool,
            want: VType::Num
        }))
    );
}

#[test]
fn error_texts_are_cores() {
    let names = [
        (VType::Null, "null"),
        (VType::Obj, "object"),
        (VType::Arr, "array"),
        (VType::Str, "string"),
        (VType::Num, "number"),
        (VType::Bool, "bool"),
    ];
    for (got, got_name) in names {
        assert_eq!(got.name(), got_name);
        for (want, want_name) in names {
            assert_eq!(
                TypeError { got, want }.to_string(),
                format!("JSON value of type {got_name} is not of expected type {want_name}")
            );
        }
    }

    let e = read("1").get_str().unwrap_err();
    assert_eq!(
        e.to_string(),
        "JSON value of type number is not of expected type string"
    );
    let e = read("\"1\"").get_int::<i32>().unwrap_err();
    assert_eq!(
        e.to_string(),
        "JSON value of type string is not of expected type number"
    );
    let e = read("[]").get_obj().unwrap_err();
    assert_eq!(
        e.to_string(),
        "JSON value of type array is not of expected type object"
    );
    let e = read("null").get_bool().unwrap_err();
    assert_eq!(
        e.to_string(),
        "JSON value of type null is not of expected type bool"
    );
    assert_eq!(
        GetError::IntOutOfRange.to_string(),
        "JSON integer out of range"
    );
    assert_eq!(
        GetError::DoubleOutOfRange.to_string(),
        "JSON double out of range"
    );
    assert_eq!(
        read("1").get_values().unwrap_err().to_string(),
        "JSON value is not an object or array as expected"
    );
    assert_eq!(
        read("1").get_keys().unwrap_err().to_string(),
        "JSON value of type number is not of expected type object"
    );
    // getKeys is for objects only; getValues takes arrays too
    assert!(read("[1]").get_keys().is_err());
    assert_eq!(read("[1]").get_values().unwrap().len(), 1);
    assert_eq!(read("{\"a\":1}").get_keys().unwrap().len(), 1);
}

/// What Core's lookups and pushes do on a value of the wrong kind.
#[test]
fn lookups_and_pushes_on_other_types() {
    for json in ["null", "true", "1", "\"a\"", "[\"a\"]"] {
        let v = read(json);
        assert!(v.find_value("a").is_null(), "{json}");
        assert!(!v.exists("a"), "{json}");
        assert!(v.keys().is_empty(), "{json}");
        assert!(!v.check_object(&[]), "{json}");
        let mut kv = BTreeMap::from([(b"kept".to_vec(), Value::NULL)]);
        v.get_obj_map(&mut kv);
        assert_eq!(kv.len(), 1, "{json}");
    }
    for json in ["null", "true", "1", "\"a\""] {
        let v = read(json);
        assert!(v.at(0).is_null());
        assert_eq!((v.len(), v.is_empty()), (0, true));
        assert!(v.values().is_empty());
    }
    // operator[](size_t) works on objects too
    let object = read(r#"{"a":1,"b":2}"#);
    assert_eq!(object.at(1).val_bytes(), b"2");
    assert!(object.at(2).is_null());
    assert!(object.check_object(&[]));
    assert!(object.check_object(&[("b", VType::Num)]));
    assert!(!object.check_object(&[("b", VType::Num), ("c", VType::Num)]));

    let mut array = Value::array();
    assert_eq!(
        array.push_kv("k", Value::NULL),
        Err(TypeError {
            got: VType::Arr,
            want: VType::Obj
        })
    );
    assert_eq!(
        array.push_kv_end("k", Value::NULL),
        Err(TypeError {
            got: VType::Arr,
            want: VType::Obj
        })
    );
    let mut object = Value::object();
    assert_eq!(
        object.push(Value::NULL),
        Err(TypeError {
            got: VType::Obj,
            want: VType::Arr
        })
    );
    assert_eq!(
        object.push_all([Value::NULL]),
        Err(TypeError {
            got: VType::Obj,
            want: VType::Arr
        })
    );
    assert_eq!(
        object.push_kvs(Value::array()),
        Err(TypeError {
            got: VType::Arr,
            want: VType::Obj
        })
    );
    let mut string = Value::str("s");
    assert_eq!(
        string.push(Value::NULL),
        Err(TypeError {
            got: VType::Str,
            want: VType::Arr
        })
    );
    assert!(array.is_empty() && object.is_empty());

    // pushKVs keeps duplicates
    let mut object = read(r#"{"a":1}"#);
    object.push_kvs(read(r#"{"a":2,"b":3}"#)).unwrap();
    assert_eq!(object.write(), br#"{"a":1,"a":2,"b":3}"#);
    // reserve is a hint: it changes nothing that can be seen, and an absurd one is not an error
    object.reserve(8);
    object.reserve(usize::MAX);
    assert_eq!(object.len(), 3);
}

// ---------------------------------------------------------------------------------------------------
// this crate's own: the scanner

fn member<'a>(members: &'a [Member], key: &str) -> &'a Member {
    members.iter().find(|m| m.key == key.as_bytes()).unwrap()
}

#[test]
fn scan_top_finds_the_members_of_a_request() {
    let json: &[u8] = br#"  {"jsonrpc":"2.0", "id" : 17 ,"method":"getblock","params":["00", 2.50, {"a":[1,2]}] ,"x":null,"ok":true,"id":"dup"}
"#;
    let Top::Object(members) = scan_top(json).unwrap() else {
        panic!("not an object");
    };
    let seen: Vec<(String, VType, String)> = members
        .iter()
        .map(|m| (lossy(&m.key), m.vtype, lossy(m.value.get(json).unwrap())))
        .collect();
    let want = [
        ("jsonrpc", VType::Str, "\"2.0\""),
        ("id", VType::Num, "17"),
        ("method", VType::Str, "\"getblock\""),
        ("params", VType::Arr, "[\"00\", 2.50, {\"a\":[1,2]}]"),
        ("x", VType::Null, "null"),
        ("ok", VType::Bool, "true"),
        ("id", VType::Str, "\"dup\""),
    ];
    assert_eq!(seen.len(), want.len());
    for ((key, vtype, text), (want_key, want_vtype, want_text)) in seen.iter().zip(want) {
        assert_eq!(
            (key.as_str(), *vtype, text.as_str()),
            (want_key, want_vtype, want_text)
        );
    }
    // the first of two members with one name, as find_value has it
    assert_eq!(
        member(&members, "id").value.get(json),
        Some(b"17".as_slice())
    );
    assert!(check_agreement(json));

    // names are decoded; names further down are not collected and not confused with these
    let json: &[u8] = br#"{"a\u0041\n":{"b":1,"c":{"d":2}},"e":[{"f":3}]}"#;
    let Top::Object(members) = scan_top(json).unwrap() else {
        panic!("not an object");
    };
    assert_eq!(members.len(), 2);
    assert_eq!(members[0].key, b"aA\n");
    assert_eq!(members[0].vtype, VType::Obj);
    assert_eq!(
        members[0].value.get(json),
        Some(br#"{"b":1,"c":{"d":2}}"#.as_slice())
    );
    assert_eq!(members[1].key, b"e");
    assert_eq!(members[1].value.get(json), Some(br#"[{"f":3}]"#.as_slice()));
}

#[test]
fn scan_top_arrays_and_scalars() {
    let json: &[u8] = b" [ {\"id\":1} , 2.0, \"s\" ,[ ], null,true ,false] ";
    let Top::Array(elements) = scan_top(json).unwrap() else {
        panic!("not an array");
    };
    let seen: Vec<(VType, &[u8])> = elements
        .iter()
        .map(|(span, vtype)| (*vtype, span.get(json).unwrap()))
        .collect();
    let want: [(VType, &[u8]); 7] = [
        (VType::Obj, b"{\"id\":1}"),
        (VType::Num, b"2.0"),
        (VType::Str, b"\"s\""),
        (VType::Arr, b"[ ]"),
        (VType::Null, b"null"),
        (VType::Bool, b"true"),
        (VType::Bool, b"false"),
    ];
    assert_eq!(seen, want);

    // the members of one element, with spans into the whole text
    let members = scan_members(json, elements[0].0).unwrap();
    assert_eq!(
        members,
        [Member {
            key: b"id".to_vec(),
            value: Span { start: 9, end: 10 },
            vtype: VType::Num
        }]
    );
    assert_eq!(members[0].value.get(json), Some(b"1".as_slice()));

    assert_eq!(scan_top(b"[]"), Ok(Top::Array(Vec::new())));
    assert_eq!(scan_top(b"{}"), Ok(Top::Object(Vec::new())));
    assert_eq!(scan_top(b"  12 "), Ok(Top::Scalar(VType::Num)));
    assert_eq!(scan_top(b"\"s\""), Ok(Top::Scalar(VType::Str)));
    assert_eq!(scan_top(b"null"), Ok(Top::Scalar(VType::Null)));
    assert_eq!(scan_top(b"true"), Ok(Top::Scalar(VType::Bool)));
    assert_eq!(scan_top(b"false"), Ok(Top::Scalar(VType::Bool)));
    assert_eq!(scan_top(b""), Err(ReadError { offset: 0 }));
}

#[test]
fn scan_members_checks_its_span() {
    let json: &[u8] = br#"{"result":{"a":1,"b":[true]},"error":null,"id":"x"}"#;
    let Top::Object(members) = scan_top(json).unwrap() else {
        panic!("not an object");
    };
    let result = member(&members, "result");
    let inner = scan_members(json, result.value).unwrap();
    assert_eq!(inner.len(), 2);
    assert_eq!(inner[0].value.get(json), Some(b"1".as_slice()));
    assert_eq!(inner[1].key, b"b");
    assert_eq!(inner[1].vtype, VType::Arr);
    assert_eq!(inner[1].value.get(json), Some(b"[true]".as_slice()));

    // the whole text is a span too
    let whole = Span {
        start: 0,
        end: json.len(),
    };
    assert_eq!(scan_members(json, whole).unwrap(), members);

    // not an object: the error points at the span
    let error = member(&members, "error").value;
    assert_eq!(
        scan_members(json, error),
        Err(ReadError {
            offset: error.start
        })
    );
    assert_eq!(
        scan_members(json, inner[1].value),
        Err(ReadError {
            offset: inner[1].value.start
        })
    );
    // not valid on its own: the offset still indexes the whole text
    assert_eq!(
        scan_members(json, Span { start: 10, end: 20 }),
        Err(ReadError { offset: 20 })
    );
    assert_eq!(
        scan_members(json, Span { start: 11, end: 28 }),
        Err(ReadError { offset: 14 })
    );
    // not inside the text, or backwards: an error and no panic
    for (start, end) in [
        (0, json.len() + 1),
        (json.len() + 1, json.len() + 2),
        (5, 4),
        (usize::MAX, usize::MAX),
        (usize::MAX, 0),
    ] {
        let span = Span { start, end };
        assert_eq!(span.get(json), None);
        assert_eq!(scan_members(json, span), Err(ReadError { offset: start }));
    }
    assert_eq!(
        scan_members(
            json,
            Span {
                start: json.len(),
                end: json.len()
            }
        ),
        Err(ReadError { offset: json.len() })
    );
}

/// Where a refused document is refused. For logs only, but the reader and the scanner must agree.
#[test]
fn read_error_offsets() {
    let cases: [(&[u8], usize); 14] = [
        (b"", 0),
        (b"   ", 3),
        (b"[1", 2),
        (b"[1,]", 3),
        (b"[1] x", 4),
        (b"nul", 0),
        (b"  @", 2),
        (b"[01]", 1),
        (b"[-x]", 2),
        (b"[1.x]", 3),
        (b"{\"a\" 1}", 5),
        (b"\"ab\x01\"", 3),
        (b"\"ab\\q\"", 4),
        (b"[\"\\u12G4\"]", 6),
    ];
    for (json, offset) in cases {
        assert_eq!(
            Value::read(json),
            Err(ReadError { offset }),
            "{:?}",
            lossy(json)
        );
        assert_eq!(
            scan_top(json),
            Err(ReadError { offset }),
            "{:?}",
            lossy(json)
        );
    }
    assert_eq!(
        ReadError { offset: 7 }.to_string(),
        "JSON parse error at byte 7"
    );
}

#[test]
fn scan_top_agrees_with_read_on_core_vectors() {
    let mut accepted = 0;
    for (filename, jdata) in vectors() {
        let want = !filename.starts_with("fail");
        assert_eq!(check_agreement(&jdata), want, "{filename}");
        accepted += usize::from(want);
    }
    assert_eq!(accepted, 11);
}

// ---------------------------------------------------------------------------------------------------
// this crate's own: random documents

/// xorshift64*: small, deterministic, and good enough to shuffle test documents.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// A number below `n` (`n` > 0).
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next_u64() >> 33).unwrap() % n
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

const NUMBERS: &[&str] = &[
    "0",
    "-0",
    "1",
    "-1",
    "17",
    "1.0",
    "1e3",
    "1E+2",
    "-0.0",
    "1.10000000",
    "0.00000001",
    "1e-7",
    "20999999.9769",
    "123456789012345678901234567890",
    "1e999",
    "-1E-999",
    "0e0",
    "2147483648",
    "-9223372036854775808",
    "18446744073709551615",
];

const STRING_PARTS: &[&[u8]] = &[
    b"a",
    b"method",
    b" ",
    b"0",
    b"/",
    b"\\n",
    b"\\\"",
    b"\\\\",
    b"\\/",
    b"\\t",
    b"\\u0000",
    b"\\u00e9",
    b"\\u20AC",
    b"\\ud834\\udd1e",
    b"\x7f",
    b"\xc3\xa9",
    b"\xe2\x82\xac",
    b"\xf0\x9d\x84\x9e",
    b"\xf4\x90\x80\x80",
    b"{",
    b"]",
    b",",
    b":",
];

const KEYS: &[&[u8]] = &[
    b"\"a\"",
    b"\"b\"",
    b"\"id\"",
    b"\"method\"",
    b"\"params\"",
    b"\"\"",
    b"\"a\"",
    b"\"\\u0061\"",
    b"\"k\xc3\xa9y\"",
];

fn gen_space(rng: &mut Rng, out: &mut Vec<u8>) {
    if rng.below(4) == 0 {
        for _ in 0..1 + rng.below(3) {
            out.push(*rng.pick(b" \t\n\r"));
        }
    }
}

fn gen_string(rng: &mut Rng, out: &mut Vec<u8>) {
    out.push(b'"');
    for _ in 0..rng.below(5) {
        out.extend_from_slice(rng.pick(STRING_PARTS));
    }
    out.push(b'"');
}

/// A document Core accepts. `depth` is how many arrays and objects are already open.
fn gen_value(rng: &mut Rng, depth: usize, out: &mut Vec<u8>) {
    let kinds = if depth >= 6 { 5 } else { 9 };
    match rng.below(kinds) {
        0 => out.extend_from_slice(b"null"),
        1 => out.extend_from_slice(b"true"),
        2 => out.extend_from_slice(b"false"),
        3 => out.extend_from_slice(rng.pick(NUMBERS).as_bytes()),
        4 => gen_string(rng, out),
        5 | 6 => {
            out.push(b'[');
            gen_space(rng, out);
            let count = rng.below(5);
            for i in 0..count {
                gen_value(rng, depth + 1, out);
                gen_space(rng, out);
                if i + 1 != count {
                    out.push(b',');
                    gen_space(rng, out);
                }
            }
            out.push(b']');
        }
        _ => {
            out.push(b'{');
            gen_space(rng, out);
            let count = rng.below(5);
            for i in 0..count {
                out.extend_from_slice(rng.pick(KEYS));
                gen_space(rng, out);
                out.push(b':');
                gen_space(rng, out);
                gen_value(rng, depth + 1, out);
                gen_space(rng, out);
                if i + 1 != count {
                    out.push(b',');
                    gen_space(rng, out);
                }
            }
            out.push(b'}');
        }
    }
}

fn gen_document(rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::new();
    gen_space(rng, &mut out);
    gen_value(rng, 0, &mut out);
    gen_space(rng, &mut out);
    out
}

/// Bytes that matter to the grammar, to the string filter, or to neither.
const ALPHABET: &[u8] =
    b"{}[]:,\"\"\\\\-+.eE0123456789 \t\n\rnulltruefalse/aAxX\x00\x1f\x7f\x80\xbf\xc0\xc3\xa9\xed\xa0\xb0\xf0\xf4\x90\xf8\xff";

/// One to three small edits of `doc`.
fn mutate(rng: &mut Rng, doc: &[u8]) -> Vec<u8> {
    let mut out = doc.to_vec();
    for _ in 0..1 + rng.below(3) {
        let at = rng.below(out.len() + 1);
        match rng.below(7) {
            0 if at < out.len() => {
                out.remove(at);
            }
            1 => out.insert(at, *rng.pick(ALPHABET)),
            2 if at < out.len() => out[at] = *rng.pick(ALPHABET),
            3 => out.truncate(at),
            4 if at < out.len() => {
                let byte = out[at];
                out.insert(at, byte);
            }
            5 if at + 1 < out.len() => out.swap(at, at + 1),
            6 if at < out.len() => {
                // copy a piece of the document to another place
                let len = 1 + rng.below((out.len() - at).min(6));
                let piece = out[at..at + len].to_vec();
                let tail = out.split_off(rng.below(out.len() + 1));
                out.extend_from_slice(&piece);
                out.extend_from_slice(&tail);
            }
            _ => {}
        }
    }
    out
}

/// The reader and the scanner on a few thousand documents: generated ones that Core accepts, edits of
/// those, and strings of bytes that mean something to a JSON reader.
#[test]
fn scan_top_agrees_with_read_on_random_documents() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let (mut documents, mut accepted) = (0, 0);

    for _ in 0..1500 {
        let doc = gen_document(&mut rng);
        assert!(check_agreement(&doc), "{:?}", lossy(&doc));
        documents += 1;
        accepted += 1;

        // what is written reads back to the same value, compact or pretty, and writing is stable
        let value = read(&doc);
        let compact = value.write();
        assert_eq!(read(&compact), value);
        assert_eq!(read(&compact).write(), compact);
        assert_eq!(read(&value.write_pretty(2)), value);
        assert!(check_agreement(&compact));

        for _ in 0..3 {
            let mutant = mutate(&mut rng, &doc);
            documents += 1;
            accepted += usize::from(check_agreement(&mutant));
        }
    }

    for _ in 0..2000 {
        let len = rng.below(12);
        let soup: Vec<u8> = (0..len).map(|_| *rng.pick(ALPHABET)).collect();
        documents += 1;
        accepted += usize::from(check_agreement(&soup));
    }

    // both answers must be well represented or the test shows little
    assert_eq!(documents, 8000);
    assert!(accepted > 1600, "{accepted} accepted");
    assert!(documents - accepted > 2000, "{accepted} accepted");
}
