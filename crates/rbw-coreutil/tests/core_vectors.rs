//! Bitcoin Core v32.1's own unit-test cases for the functions `rbw-coreutil` ports, then edge cases Core's
//! tests leave out.
//!
//! Part 1 holds one Rust test per Core test case, under Core's name in snake case, with Core's inputs and
//! expected values in Core's order. Where a Core assertion exercises something this crate does not have, a
//! comment at its place says what was left out and why. Part 2 is this crate's own.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fmt::Debug;

use rbw_coreutil::{
    CoreInt, HostPortParts, LineReader, LineTooLong, NotEnoughData, SafeChars, capitalize,
    decode_base64, encode_base64, format_iso8601_date_time, format_rfc1123_date_time, hex_str,
    is_hex, locale_independent_atoi, parse_fixed_point, replace_all, sanitize_bytes,
    sanitize_string, split, split_any, split_host_port, split_host_port_parts,
    timing_resistant_equal, to_integral, to_integral_hex, to_lower, to_upper, trim_bytes,
    trim_bytes_with, trim_string, trim_string_with, try_parse_hex, url_decode,
};

// ---------------------------------------------------------------------------------------------------------
// Part 1: Core's cases
// ---------------------------------------------------------------------------------------------------------

/// `core:src/test/util_tests.cpp:66`.
const STRING_WITH_EMBEDDED_NULL_CHAR: &str = concat!("1", "\0", "1");

/// `core:src/test/util_tests.cpp:147`.
const HEX_PARSE_INPUT: &str = "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f";

/// `core:src/test/util_tests.cpp:148`.
#[rustfmt::skip]
const HEX_PARSE_OUTPUT: [u8; 65] = [
    0x04, 0x67, 0x8a, 0xfd, 0xb0, 0xfe, 0x55, 0x48, 0x27, 0x19, 0x67, 0xf1, 0xa6, 0x71, 0x30, 0xb7,
    0x10, 0x5c, 0xd6, 0xa8, 0x28, 0xe0, 0x39, 0x09, 0xa6, 0x79, 0x62, 0xe0, 0xea, 0x1f, 0x61, 0xde,
    0xb6, 0x49, 0xf6, 0xbc, 0x3f, 0x4c, 0xef, 0x38, 0xc4, 0xf3, 0x55, 0x04, 0xe5, 0x1e, 0xc1, 0x12,
    0xde, 0x5c, 0x38, 0x4d, 0xf7, 0xba, 0x0b, 0x8d, 0x57, 0x8a, 0x4c, 0x70, 0x2b, 0x6b, 0xf1, 0x1d,
    0x5f,
];

const _: () = assert!(HEX_PARSE_INPUT.len() == 2 * HEX_PARSE_OUTPUT.len());

/// Core's `ParseHex` (`core:src/util/strencodings.h:69`): `TryParseHex`, with an empty vector for invalid
/// input.
fn core_parse_hex(hex_str: &str) -> Vec<u8> {
    try_parse_hex(hex_str).unwrap_or_default()
}

/// `core:src/test/util_tests.cpp:157`.
#[test]
fn parse_hex() {
    // Basic test vector
    let mut expected: Vec<u8> = HEX_PARSE_OUTPUT.to_vec();
    // Not ported: the four assertions on the `_hex`, `_hex_v`, `_hex_u8` and `_hex_v_u8` literals. They are
    // compile-time user-defined literals, which this crate does not have.
    assert_eq!(core_parse_hex(HEX_PARSE_INPUT), expected);
    assert_eq!(try_parse_hex(HEX_PARSE_INPUT).unwrap(), expected);

    // Spaces between bytes must be supported
    expected = vec![0x12, 0x34, 0x56, 0x78];
    assert_eq!(core_parse_hex("12 34 56 78"), expected);
    assert_eq!(try_parse_hex("12 34 56 78").unwrap(), expected);

    // Leading space must be supported
    expected = vec![0x89, 0x34, 0x56, 0x78];
    assert_eq!(core_parse_hex(" 89 34 56 78"), expected);
    assert_eq!(try_parse_hex(" 89 34 56 78").unwrap(), expected);

    // Mixed case and spaces are supported
    expected = vec![0xff, 0xaa];
    assert_eq!(core_parse_hex("     Ff        aA    "), expected);
    assert_eq!(try_parse_hex("     Ff        aA    ").unwrap(), expected);

    // Empty string is supported
    // Not ported: the four assertions that the `_hex` literals of "" are empty, as above.
    assert_eq!(core_parse_hex("").len(), 0);
    assert_eq!(try_parse_hex("").unwrap().len(), 0);

    // Spaces between nibbles is treated as invalid
    assert_eq!(core_parse_hex("AAF F").len(), 0);
    assert!(try_parse_hex("AAF F").is_none());

    // Embedded null is treated as invalid
    let with_embedded_null = concat!(" 11 ", " \0 ", " 22 ");
    assert_eq!(with_embedded_null.len(), 11);
    assert_eq!(core_parse_hex(with_embedded_null).len(), 0);
    assert!(try_parse_hex(with_embedded_null).is_none());

    // Non-hex is treated as invalid
    assert_eq!(core_parse_hex("1234 invalid 1234").len(), 0);
    assert!(try_parse_hex("1234 invalid 1234").is_none());

    // Truncated input is treated as invalid
    assert_eq!(core_parse_hex("12 3").len(), 0);
    assert!(try_parse_hex("12 3").is_none());
}

/// `core:src/test/util_tests.cpp:241`.
#[test]
fn util_hex_str() {
    assert_eq!(hex_str(&HEX_PARSE_OUTPUT), HEX_PARSE_INPUT);
    assert_eq!(hex_str(&HEX_PARSE_OUTPUT[HEX_PARSE_OUTPUT.len()..]), ""); // .last(0)
    assert_eq!(hex_str(&HEX_PARSE_OUTPUT[..0]), ""); // .first(0)

    {
        let out_exp = "04678afdb0";
        let in_s = &HEX_PARSE_OUTPUT[..out_exp.len() / 2];
        // Core checks this three times, for spans of uint8_t, char and std::byte. Rust has the one byte type.
        assert_eq!(hex_str(in_s), out_exp);
    }

    {
        let input: Vec<u8> = (0..=u8::MAX).collect();

        let hex = hex_str(&input);
        assert_eq!(hex.len(), 512);
        let hex = hex.as_bytes();
        let hexmap = "0123456789abcdef";
        for i in 0..256 {
            let upper = hexmap.bytes().position(|c| c == hex[i * 2]);
            let lower = hexmap.bytes().position(|c| c == hex[i * 2 + 1]);
            assert!(upper.is_some());
            assert!(lower.is_some());
            assert_eq!(i, upper.unwrap() * 16 + lower.unwrap());
        }
    }
}

/// `core:src/test/util_tests.cpp:300`.
#[test]
fn util_replace_all() {
    let original = "A test \"%s\" string '%s'.";
    let test_replaceall = |test: &str, search: &str, substitute: &str, expected: &str| {
        assert_eq!(replace_all(test, search, substitute), expected);
    };

    test_replaceall(original, "", "foo", original);
    test_replaceall(original, "missing", "foo", original);
    test_replaceall(original, original, "foo", "foo");
    test_replaceall(original, "%s", "foo", "A test \"foo\" string 'foo'.");
    test_replaceall(original, "\"", "foo", "A test foo%sfoo string '%s'.");
    test_replaceall(original, "'", "foo", "A test \"%s\" string foo%sfoo.");
    test_replaceall("a.b", ".", "x", "axb");
    test_replaceall("%w and %w", "%w", "$&$`$'$1$$", "$&$`$'$1$$ and $&$`$'$1$$");
    test_replaceall("x", "x", "xx", "xx");
}

/// `TrimString` and `TrimStringView` with the default pattern, on the `&str` and the byte function.
fn check_trim(input: &str, expected: &str) {
    assert_eq!(trim_string(input), expected);
    assert_eq!(trim_bytes(input.as_bytes()), expected.as_bytes());
}

/// `TrimString` and `TrimStringView` with a pattern, on the `&str` and the byte function.
fn check_trim_with(input: &str, pattern: &str, expected: &str) {
    assert_eq!(trim_string_with(input, pattern), expected);
    assert_eq!(
        trim_bytes_with(input.as_bytes(), pattern.as_bytes()),
        expected.as_bytes()
    );
}

/// `core:src/test/util_tests.cpp:319`. `\x0c` is C's `\f` and `\x0b` its `\v`. Core alternates between
/// `TrimString` (returns a copy) and `TrimStringView`; here both are `trim_string`.
#[test]
fn util_trim_string() {
    check_trim(" foo bar ", "foo bar");
    check_trim(
        "\t \n  \n \x0c\n\r\t\x0b\tfoo \n \x0c\n\r\t\x0b\tbar\t  \n \x0c\n\r\t\x0b\t\n ",
        "foo \n \x0c\n\r\t\x0b\tbar",
    );
    check_trim("\t \n foo \n\tbar\t \n ", "foo \n\tbar");
    check_trim_with(
        "\t \n foo \n\tbar\t \n ",
        "fobar",
        "\t \n foo \n\tbar\t \n ",
    );
    check_trim("foo bar", "foo bar");
    check_trim_with("foo bar", "fobar", " ");
    check_trim("\0 foo \0 ", "\0 foo \0");
    check_trim(" foo ", "foo");
    check_trim("\t\t\0\0\n\n", "\0\0");
    check_trim("\x05\x04\x03\x02\x01\x00", "\x05\x04\x03\x02\x01\x00");
    check_trim_with("\x05\x04\x03\x02\x01\x00", "\x05\x04\x03\x02\x01", "\0");
    check_trim_with("\x05\x04\x03\x02\x01\x00", "\x05\x04\x03\x02\x01\x00", "");
}

/// `core:src/test/util_tests.cpp:373`.
#[test]
fn util_format_iso8601_date_time() {
    assert_eq!(
        format_iso8601_date_time(971890963199),
        "32767-12-31T23:59:59Z"
    );
    assert_eq!(
        format_iso8601_date_time(971890876800),
        "32767-12-31T00:00:00Z"
    );

    assert_eq!(format_iso8601_date_time(-1), "1969-12-31T23:59:59Z");
    assert_eq!(format_iso8601_date_time(0), "1970-01-01T00:00:00Z");
    assert_eq!(format_iso8601_date_time(1), "1970-01-01T00:00:01Z");
    assert_eq!(format_iso8601_date_time(946684801), "2000-01-01T00:00:01Z");
    assert_eq!(format_iso8601_date_time(1317425777), "2011-09-30T23:36:17Z");
    assert_eq!(format_iso8601_date_time(4133980799), "2100-12-31T23:59:59Z");
    assert_eq!(
        format_iso8601_date_time(253402300799),
        "9999-12-31T23:59:59Z"
    );
}

/// `core:src/test/util_tests.cpp:397`.
#[test]
fn util_format_rfc1123_date_time() {
    assert_eq!(format_rfc1123_date_time(i64::MAX), "");
    assert_eq!(format_rfc1123_date_time(253402300800), "");
    assert_eq!(
        format_rfc1123_date_time(253402300799),
        "Fri, 31 Dec 9999 23:59:59 GMT"
    );
    assert_eq!(
        format_rfc1123_date_time(253402214400),
        "Fri, 31 Dec 9999 00:00:00 GMT"
    );
    assert_eq!(
        format_rfc1123_date_time(1717429609),
        "Mon, 03 Jun 2024 15:46:49 GMT"
    );
    assert_eq!(format_rfc1123_date_time(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(
        format_rfc1123_date_time(-1),
        "Wed, 31 Dec 1969 23:59:59 GMT"
    );
    assert_eq!(
        format_rfc1123_date_time(-1717429609),
        "Sat, 31 Jul 1915 08:13:11 GMT"
    );
    assert_eq!(
        format_rfc1123_date_time(-62167219200),
        "Sat, 01 Jan 0000 00:00:00 GMT"
    );
    assert_eq!(format_rfc1123_date_time(-62167219201), "");
}

/// `core:src/test/util_tests.cpp:515`.
#[test]
fn util_is_hex() {
    assert!(is_hex("00"));
    assert!(is_hex("00112233445566778899aabbccddeeffAABBCCDDEEFF"));
    assert!(is_hex("ff"));
    assert!(is_hex("FF"));

    assert!(!is_hex(""));
    assert!(!is_hex("0"));
    assert!(!is_hex("a"));
    assert!(!is_hex("eleven"));
    assert!(!is_hex("00xx00"));
    assert!(!is_hex("0x0000"));
}

/// `core:src/test/util_tests.cpp:555`.
#[test]
fn util_timing_resistant_equal() {
    assert!(timing_resistant_equal(b"", b""));
    assert!(!timing_resistant_equal(b"abc", b""));
    assert!(!timing_resistant_equal(b"", b"abc"));
    assert!(!timing_resistant_equal(b"a", b"aa"));
    assert!(!timing_resistant_equal(b"aa", b"a"));
    assert!(timing_resistant_equal(b"abc", b"abc"));
    assert!(!timing_resistant_equal(b"abc", b"aba"));
}

/// `RunToIntegralTests` (`core:src/test/util_tests.cpp:682`).
fn run_to_integral_tests<T: CoreInt + PartialEq + Debug>() {
    assert_eq!(to_integral::<T>(STRING_WITH_EMBEDDED_NULL_CHAR), None);
    assert_eq!(to_integral::<T>(" 1"), None);
    assert_eq!(to_integral::<T>("1 "), None);
    assert_eq!(to_integral::<T>("1a"), None);
    assert_eq!(to_integral::<T>("1.1"), None);
    assert_eq!(to_integral::<T>("1.9"), None);
    assert_eq!(to_integral::<T>("+01.9"), None);
    assert_eq!(to_integral::<T>("-"), None);
    assert_eq!(to_integral::<T>("+"), None);
    assert_eq!(to_integral::<T>(" -1"), None);
    assert_eq!(to_integral::<T>("-1 "), None);
    assert_eq!(to_integral::<T>(" -1 "), None);
    assert_eq!(to_integral::<T>("+1"), None);
    assert_eq!(to_integral::<T>(" +1"), None);
    assert_eq!(to_integral::<T>(" +1 "), None);
    assert_eq!(to_integral::<T>("+-1"), None);
    assert_eq!(to_integral::<T>("-+1"), None);
    assert_eq!(to_integral::<T>("++1"), None);
    assert_eq!(to_integral::<T>("--1"), None);
    assert_eq!(to_integral::<T>(""), None);
    assert_eq!(to_integral::<T>("aap"), None);
    assert_eq!(to_integral::<T>("0x1"), None);
    assert_eq!(to_integral::<T>("-32482348723847471234"), None);
    assert_eq!(to_integral::<T>("32482348723847471234"), None);
}

/// `core:src/test/util_tests.cpp:711`.
#[test]
fn test_to_integral() {
    assert_eq!(to_integral::<i32>("1234"), Some(1_234));
    assert_eq!(to_integral::<i32>("0"), Some(0));
    assert_eq!(to_integral::<i32>("01234"), Some(1_234));
    assert_eq!(to_integral::<i32>("00000000000000001234"), Some(1_234));
    assert_eq!(to_integral::<i32>("-00000000000000001234"), Some(-1_234));
    assert_eq!(to_integral::<i32>("00000000000000000000"), Some(0));
    assert_eq!(to_integral::<i32>("-00000000000000000000"), Some(0));
    assert_eq!(to_integral::<i32>("-1234"), Some(-1_234));
    assert_eq!(to_integral::<i32>("-1"), Some(-1));

    run_to_integral_tests::<u64>();
    run_to_integral_tests::<i64>();
    run_to_integral_tests::<u32>();
    run_to_integral_tests::<i32>();
    run_to_integral_tests::<u16>();
    run_to_integral_tests::<i16>();
    run_to_integral_tests::<u8>();
    run_to_integral_tests::<i8>();

    assert_eq!(to_integral::<i64>("-9223372036854775809"), None);
    assert_eq!(
        to_integral::<i64>("-9223372036854775808"),
        Some(-9_223_372_036_854_775_807 - 1)
    );
    assert_eq!(
        to_integral::<i64>("9223372036854775807"),
        Some(9_223_372_036_854_775_807)
    );
    assert_eq!(to_integral::<i64>("9223372036854775808"), None);

    assert_eq!(to_integral::<u64>("-1"), None);
    assert_eq!(to_integral::<u64>("0"), Some(0));
    assert_eq!(
        to_integral::<u64>("18446744073709551615"),
        Some(18_446_744_073_709_551_615)
    );
    assert_eq!(to_integral::<u64>("18446744073709551616"), None);

    assert_eq!(to_integral::<i32>("-2147483649"), None);
    assert_eq!(to_integral::<i32>("-2147483648"), Some(-2_147_483_648));
    assert_eq!(to_integral::<i32>("2147483647"), Some(2_147_483_647));
    assert_eq!(to_integral::<i32>("2147483648"), None);

    assert_eq!(to_integral::<u32>("-1"), None);
    assert_eq!(to_integral::<u32>("0"), Some(0));
    assert_eq!(to_integral::<u32>("4294967295"), Some(4_294_967_295));
    assert_eq!(to_integral::<u32>("4294967296"), None);

    assert_eq!(to_integral::<i16>("-32769"), None);
    assert_eq!(to_integral::<i16>("-32768"), Some(-32_768));
    assert_eq!(to_integral::<i16>("32767"), Some(32_767));
    assert_eq!(to_integral::<i16>("32768"), None);

    assert_eq!(to_integral::<u16>("-1"), None);
    assert_eq!(to_integral::<u16>("0"), Some(0));
    assert_eq!(to_integral::<u16>("65535"), Some(65_535));
    assert_eq!(to_integral::<u16>("65536"), None);

    assert_eq!(to_integral::<i8>("-129"), None);
    assert_eq!(to_integral::<i8>("-128"), Some(-128));
    assert_eq!(to_integral::<i8>("127"), Some(127));
    assert_eq!(to_integral::<i8>("128"), None);

    assert_eq!(to_integral::<u8>("-1"), None);
    assert_eq!(to_integral::<u8>("0"), Some(0));
    assert_eq!(to_integral::<u8>("255"), Some(255));
    assert_eq!(to_integral::<u8>("256"), None);
}

/// `core:src/test/util_tests.cpp:778`.
#[test]
fn test_locale_independent_atoi() {
    assert_eq!(locale_independent_atoi::<i32>("1234"), 1_234);
    assert_eq!(locale_independent_atoi::<i32>("0"), 0);
    assert_eq!(locale_independent_atoi::<i32>("01234"), 1_234);
    assert_eq!(locale_independent_atoi::<i32>("-1234"), -1_234);
    assert_eq!(locale_independent_atoi::<i32>(" 1"), 1);
    assert_eq!(locale_independent_atoi::<i32>("1 "), 1);
    assert_eq!(locale_independent_atoi::<i32>("1a"), 1);
    assert_eq!(locale_independent_atoi::<i32>("1.1"), 1);
    assert_eq!(locale_independent_atoi::<i32>("1.9"), 1);
    assert_eq!(locale_independent_atoi::<i32>("+01.9"), 1);
    assert_eq!(locale_independent_atoi::<i32>("-1"), -1);
    assert_eq!(locale_independent_atoi::<i32>(" -1"), -1);
    assert_eq!(locale_independent_atoi::<i32>("-1 "), -1);
    assert_eq!(locale_independent_atoi::<i32>(" -1 "), -1);
    assert_eq!(locale_independent_atoi::<i32>("+1"), 1);
    assert_eq!(locale_independent_atoi::<i32>(" +1"), 1);
    assert_eq!(locale_independent_atoi::<i32>(" +1 "), 1);

    assert_eq!(locale_independent_atoi::<i32>("+-1"), 0);
    assert_eq!(locale_independent_atoi::<i32>("-+1"), 0);
    assert_eq!(locale_independent_atoi::<i32>("++1"), 0);
    assert_eq!(locale_independent_atoi::<i32>("--1"), 0);
    assert_eq!(locale_independent_atoi::<i32>(""), 0);
    assert_eq!(locale_independent_atoi::<i32>("aap"), 0);
    assert_eq!(locale_independent_atoi::<i32>("0x1"), 0);
    assert_eq!(
        locale_independent_atoi::<i32>("-32482348723847471234"),
        -2_147_483_647 - 1
    );
    assert_eq!(
        locale_independent_atoi::<i32>("32482348723847471234"),
        2_147_483_647
    );

    assert_eq!(
        locale_independent_atoi::<i64>("-9223372036854775809"),
        -9_223_372_036_854_775_807 - 1
    );
    assert_eq!(
        locale_independent_atoi::<i64>("-9223372036854775808"),
        -9_223_372_036_854_775_807 - 1
    );
    assert_eq!(
        locale_independent_atoi::<i64>("9223372036854775807"),
        9_223_372_036_854_775_807
    );
    assert_eq!(
        locale_independent_atoi::<i64>("9223372036854775808"),
        9_223_372_036_854_775_807
    );

    let atoi64_test_pairs: [(&str, i64); 8] = [
        ("-9223372036854775809", i64::MIN),
        ("-9223372036854775808", -9_223_372_036_854_775_807 - 1),
        ("9223372036854775807", 9_223_372_036_854_775_807),
        ("9223372036854775808", i64::MAX),
        ("+-", 0),
        ("0x1", 0),
        ("ox1", 0),
        ("", 0),
    ];

    for (input, expected) in atoi64_test_pairs {
        assert_eq!(locale_independent_atoi::<i64>(input), expected);
    }

    // Not ported: the second loop over the same pairs, which compares LocaleIndependentAtoi<int64_t> with the
    // C library's strtoll ("legacy compatibility"). Calling strtoll takes FFI and this workspace forbids
    // unsafe code; the pairs above already hold what strtoll returns.

    assert_eq!(locale_independent_atoi::<u64>("-1"), 0);
    assert_eq!(locale_independent_atoi::<u64>("0"), 0);
    assert_eq!(
        locale_independent_atoi::<u64>("18446744073709551615"),
        18_446_744_073_709_551_615
    );
    assert_eq!(
        locale_independent_atoi::<u64>("18446744073709551616"),
        18_446_744_073_709_551_615
    );

    assert_eq!(
        locale_independent_atoi::<i32>("-2147483649"),
        -2_147_483_648
    );
    assert_eq!(
        locale_independent_atoi::<i32>("-2147483648"),
        -2_147_483_648
    );
    assert_eq!(locale_independent_atoi::<i32>("2147483647"), 2_147_483_647);
    assert_eq!(locale_independent_atoi::<i32>("2147483648"), 2_147_483_647);

    assert_eq!(locale_independent_atoi::<u32>("-1"), 0);
    assert_eq!(locale_independent_atoi::<u32>("0"), 0);
    assert_eq!(locale_independent_atoi::<u32>("4294967295"), 4_294_967_295);
    assert_eq!(locale_independent_atoi::<u32>("4294967296"), 4_294_967_295);

    assert_eq!(locale_independent_atoi::<i16>("-32769"), -32_768);
    assert_eq!(locale_independent_atoi::<i16>("-32768"), -32_768);
    assert_eq!(locale_independent_atoi::<i16>("32767"), 32_767);
    assert_eq!(locale_independent_atoi::<i16>("32768"), 32_767);

    assert_eq!(locale_independent_atoi::<u16>("-1"), 0);
    assert_eq!(locale_independent_atoi::<u16>("0"), 0);
    assert_eq!(locale_independent_atoi::<u16>("65535"), 65_535);
    assert_eq!(locale_independent_atoi::<u16>("65536"), 65_535);

    assert_eq!(locale_independent_atoi::<i8>("-129"), -128);
    assert_eq!(locale_independent_atoi::<i8>("-128"), -128);
    assert_eq!(locale_independent_atoi::<i8>("127"), 127);
    assert_eq!(locale_independent_atoi::<i8>("128"), 127);

    assert_eq!(locale_independent_atoi::<u8>("-1"), 0);
    assert_eq!(locale_independent_atoi::<u8>("0"), 0);
    assert_eq!(locale_independent_atoi::<u8>("255"), 255);
    assert_eq!(locale_independent_atoi::<u8>("256"), 255);
}

/// `core:src/test/util_tests.cpp:869`.
#[test]
fn test_to_integral_hex() {
    // Valid values
    assert_eq!(to_integral_hex::<u64>("1234"), Some(0x1234));
    assert_eq!(to_integral_hex::<u64>("a"), Some(0xa));
    assert_eq!(to_integral_hex::<u64>("0000000a"), Some(0xa));
    assert_eq!(to_integral_hex::<u64>("100"), Some(0x100));
    assert_eq!(to_integral_hex::<u64>("DEADbeef"), Some(0xdead_beef));
    assert_eq!(to_integral_hex::<u64>("FfFfFfFf"), Some(0xffff_ffff));
    assert_eq!(to_integral_hex::<u64>("123456789"), Some(0x1_2345_6789));
    assert_eq!(to_integral_hex::<u64>("0"), Some(0));
    assert_eq!(
        to_integral_hex::<u64>("FfFfFfFfFfFfFfFf"),
        Some(0xffff_ffff_ffff_ffff)
    );
    assert_eq!(to_integral_hex::<i64>("-1"), Some(-1));
    // Invalid values
    assert_eq!(to_integral_hex::<u64>(""), None);
    assert_eq!(to_integral_hex::<u64>("-1"), None);
    assert_eq!(to_integral_hex::<u64>("10 00"), None);
    assert_eq!(to_integral_hex::<u64>("1 "), None);
    assert_eq!(to_integral_hex::<u64>("0xAB"), None);
    assert_eq!(to_integral_hex::<u64>("FfFfFfFfFfFfFfFf0"), None);
}

/// `core:src/test/util_tests.cpp:940`.
#[test]
fn test_parse_fixed_point() {
    assert_eq!(parse_fixed_point("0", 8), Some(0));
    assert_eq!(parse_fixed_point("1", 8), Some(100000000));
    assert_eq!(parse_fixed_point("0.0", 8), Some(0));
    assert_eq!(parse_fixed_point("-0.1", 8), Some(-10000000));
    assert_eq!(parse_fixed_point("1.1", 8), Some(110000000));
    assert_eq!(parse_fixed_point("1.10000000000000000", 8), Some(110000000));
    assert_eq!(parse_fixed_point("1.1e1", 8), Some(1100000000));
    assert_eq!(parse_fixed_point("1.1e-1", 8), Some(11000000));
    assert_eq!(parse_fixed_point("1000", 8), Some(100000000000));
    assert_eq!(parse_fixed_point("-1000", 8), Some(-100000000000));
    assert_eq!(parse_fixed_point("0.00000001", 8), Some(1));
    assert_eq!(parse_fixed_point("0.0000000100000000", 8), Some(1));
    assert_eq!(parse_fixed_point("-0.00000001", 8), Some(-1));
    assert_eq!(
        parse_fixed_point("1000000000.00000001", 8),
        Some(100000000000000001)
    );
    assert_eq!(
        parse_fixed_point("9999999999.99999999", 8),
        Some(999999999999999999)
    );
    assert_eq!(
        parse_fixed_point("-9999999999.99999999", 8),
        Some(-999999999999999999)
    );

    assert_eq!(parse_fixed_point("", 8), None);
    assert_eq!(parse_fixed_point("-", 8), None);
    assert_eq!(parse_fixed_point("a-1000", 8), None);
    assert_eq!(parse_fixed_point("-a1000", 8), None);
    assert_eq!(parse_fixed_point("-1000a", 8), None);
    assert_eq!(parse_fixed_point("-01000", 8), None);
    assert_eq!(parse_fixed_point("00.1", 8), None);
    assert_eq!(parse_fixed_point(".1", 8), None);
    assert_eq!(parse_fixed_point("--0.1", 8), None);
    assert_eq!(parse_fixed_point("0.000000001", 8), None);
    assert_eq!(parse_fixed_point("-0.000000001", 8), None);
    assert_eq!(parse_fixed_point("0.00000001000000001", 8), None);
    assert_eq!(parse_fixed_point("-10000000000.00000000", 8), None);
    assert_eq!(parse_fixed_point("10000000000.00000000", 8), None);
    assert_eq!(parse_fixed_point("-10000000000.00000001", 8), None);
    assert_eq!(parse_fixed_point("10000000000.00000001", 8), None);
    assert_eq!(parse_fixed_point("-10000000000.00000009", 8), None);
    assert_eq!(parse_fixed_point("10000000000.00000009", 8), None);
    assert_eq!(parse_fixed_point("-99999999999.99999999", 8), None);
    assert_eq!(parse_fixed_point("99999909999.09999999", 8), None);
    assert_eq!(parse_fixed_point("92233720368.54775807", 8), None);
    assert_eq!(parse_fixed_point("92233720368.54775808", 8), None);
    assert_eq!(parse_fixed_point("-92233720368.54775808", 8), None);
    assert_eq!(parse_fixed_point("-92233720368.54775809", 8), None);
    assert_eq!(parse_fixed_point("1.1e", 8), None);
    assert_eq!(parse_fixed_point("1.1e-", 8), None);
    assert_eq!(parse_fixed_point("1.", 8), None);

    // Test with 3 decimal places for fee rates in sat/vB.
    assert_eq!(parse_fixed_point("0.001", 3), Some(1));
    assert_eq!(parse_fixed_point("0.0009", 3), None);
    assert_eq!(parse_fixed_point("31.00100001", 3), None);
    assert_eq!(parse_fixed_point("31.0011", 3), None);
    assert_eq!(parse_fixed_point("31.99999999", 3), None);
    assert_eq!(parse_fixed_point("31.999999999999999999999", 3), None);
}

/// `core:src/test/util_tests.cpp:1150`.
#[test]
fn test_to_lower() {
    // Core's first six assertions are on the per-character `ToLower(char)`, which this crate does not export.
    // They are ported as one-character strings.
    assert_eq!(to_lower("@"), "@");
    assert_eq!(to_lower("A"), "a");
    assert_eq!(to_lower("Z"), "z");
    assert_eq!(to_lower("["), "[");
    assert_eq!(to_lower("\0"), "\0");
    // ToLower('\xff'): a `&str` cannot hold the lone byte 0xff. U+00FF, the bytes c3 bf, stands in for it.
    assert_eq!(to_lower("\u{ff}"), "\u{ff}");

    assert_eq!(to_lower(""), "");
    assert_eq!(to_lower("#HODL"), "#hodl");
    // Core writes ToLower("\x00\xfe\xff"). That C string literal ends at its first byte, so Core in fact
    // compares two empty strings; the case above covers that. What the literal means to test is that NUL
    // and bytes above 0x7f pass through, with U+00FE and U+00FF for the bytes a `&str` cannot hold:
    assert_eq!(to_lower("\0\u{fe}\u{ff}"), "\0\u{fe}\u{ff}");
}

/// `core:src/test/util_tests.cpp:1164`.
#[test]
fn test_to_upper() {
    // Per-character assertions as one-character strings, as in test_to_lower.
    assert_eq!(to_upper("`"), "`");
    assert_eq!(to_upper("a"), "A");
    assert_eq!(to_upper("z"), "Z");
    assert_eq!(to_upper("{"), "{");
    assert_eq!(to_upper("\0"), "\0");
    assert_eq!(to_upper("\u{ff}"), "\u{ff}");

    assert_eq!(to_upper(""), "");
    assert_eq!(to_upper("#hodl"), "#HODL");
    // See test_to_lower for this literal.
    assert_eq!(to_upper("\0\u{fe}\u{ff}"), "\0\u{fe}\u{ff}");
}

/// `core:src/test/util_tests.cpp:1178`.
#[test]
fn test_capitalize() {
    assert_eq!(capitalize(""), "");
    assert_eq!(capitalize("bitcoin"), "Bitcoin");
    // See test_to_lower for this literal.
    assert_eq!(capitalize("\0\u{fe}\u{ff}"), "\0\u{fe}\u{ff}");
}

/// `core:src/test/util_tests.cpp:1335`.
#[test]
fn test_split_string() {
    // Empty string.
    {
        let result = split("", '-');
        assert_eq!(result.len(), 1);
        assert_eq!(result[0], "");
    }

    // Empty items.
    {
        let result = split("-", '-');
        assert_eq!(result.len(), 2);
        assert_eq!(result[0], "");
        assert_eq!(result[1], "");
    }

    // More empty items.
    {
        let result = split("--", '-');
        assert_eq!(result.len(), 3);
        assert_eq!(result[0], "");
        assert_eq!(result[1], "");
        assert_eq!(result[2], "");
    }

    // Separator is not present.
    {
        let result = split("abc", '-');
        assert_eq!(result.len(), 1);
        assert_eq!(result[0], "abc");
    }

    // Basic behavior.
    {
        let result = split("a-b", '-');
        assert_eq!(result.len(), 2);
        assert_eq!(result[0], "a");
        assert_eq!(result[1], "b");
    }

    // Case-sensitivity of the separator.
    {
        let result = split("AAA", 'a');
        assert_eq!(result.len(), 1);
        assert_eq!(result[0], "AAA");
    }

    // multiple split characters
    {
        assert_eq!(split_any("a,b.c:d;e", ",;"), ["a", "b.c:d", "e"]);
        assert_eq!(split_any("a,b.c:d;e", ",;:."), ["a", "b", "c", "d", "e"]);
        assert_eq!(split_any("a,b.c:d;e", ""), ["a,b.c:d;e"]);
        assert_eq!(split_any("aaa", "bcdefg"), ["aaa"]);
        assert_eq!(split_any("x\0a,b", "\0"), ["x", "a,b"]);
        assert_eq!(split("x\0a,b", '\0'), ["x", "a,b"]);
        assert_eq!(split_any("x\0a,b", "\0,"), ["x", "a", "b"]);
        assert_eq!(split_any("abcdefg", "bcd"), ["a", "", "", "efg"]);
    }
}

/// `core:src/test/base64_tests.cpp:16`.
#[test]
fn base64_testvectors() {
    let vstr_in = ["", "f", "fo", "foo", "foob", "fooba", "foobar"];
    let vstr_out = [
        "", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy",
    ];
    for (input, output) in vstr_in.into_iter().zip(vstr_out) {
        let str_enc = encode_base64(input.as_bytes());
        assert_eq!(str_enc, output);
        let dec = decode_base64(&str_enc);
        assert!(dec.is_some());
        assert_eq!(dec.unwrap(), input.as_bytes(), "{output}");
    }

    {
        // Core encodes this from a vector of uint8_t, a vector of std::byte and a std::string. Rust has the
        // one byte type.
        let in_u: [u8; 3] = [0xff, 0x01, 0xff];
        let out_exp = "/wH/";
        assert_eq!(encode_base64(&in_u), out_exp);
    }

    assert!(decode_base64("nQB/pZw=").is_some()); // valid

    // Decoding strings with embedded NUL characters should fail
    assert!(decode_base64("invalid\0").is_none()); // correct size, invalid due to \0
    assert!(decode_base64("nQB/pZw=\0invalid").is_none());
    assert!(decode_base64("nQB/pZw=invalid\0").is_none()); // invalid, padding only allowed at the end
}

/// `core:src/test/base64_tests.cpp:47`.
#[test]
fn base64_padding() {
    // Is valid without padding
    assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");

    // Valid size
    assert!(decode_base64("====").is_none());
    assert!(decode_base64("a===").is_none());
    assert!(decode_base64("YQ==").is_some());
    assert!(decode_base64("YWE=").is_some());
}

/// `UrlDecode(input) == expected`, both as bytes.
fn check_url_decode(input: &[u8], expected: &[u8]) {
    assert_eq!(url_decode(input), expected);
}

/// `core:src/test/common_url_tests.cpp:17`.
#[test]
fn encode_decode_test() {
    check_url_decode(b"Hello", b"Hello");
    check_url_decode(b"99", b"99");
    check_url_decode(b"", b"");
    check_url_decode(
        b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ123456789-.~_",
        b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ123456789-.~_",
    );
    check_url_decode(b"%20", b" ");
    check_url_decode(b"%FF%F0%E0", b"\xff\xf0\xe0");
    check_url_decode(b"%01%19", b"\x01\x19");
    check_url_decode(
        b"http%3A%2F%2Fwww.ietf.org%2Frfc%2Frfc3986.txt",
        b"http://www.ietf.org/rfc/rfc3986.txt",
    );
    check_url_decode(b"1%2B2%3D3", b"1+2=3");
}

/// `core:src/test/common_url_tests.cpp:31`.
#[test]
fn decode_malformed_test() {
    check_url_decode(b"%%xhello th+ere \xff", b"%%xhello th+ere \xff");

    check_url_decode(b"%", b"%");
    check_url_decode(b"%%", b"%%");
    check_url_decode(b"%%%", b"%%%");
    check_url_decode(b"%%%%", b"%%%%");

    check_url_decode(b"+", b"+");
    check_url_decode(b"++", b"++");

    check_url_decode(b"?", b"?");
    check_url_decode(b"??", b"??");

    check_url_decode(b"%G1", b"%G1");
    check_url_decode(b"%2", b"%2");
    check_url_decode(b"%ZX", b"%ZX");

    check_url_decode(b"valid%20string%G1", b"valid string%G1");
    check_url_decode(b"%20invalid%ZX", b" invalid%ZX");
    check_url_decode(b"%20%G1%ZX", b" %G1%ZX");

    check_url_decode(b"%1 ", b"%1 ");
    check_url_decode(b"% 9", b"% 9");
    check_url_decode(b" %Z ", b" %Z ");
    check_url_decode(b" % X", b" % X");

    check_url_decode(b"%%ffg", b"%\xffg");
    check_url_decode(b"%fg", b"%fg");

    check_url_decode(b"%-1", b"%-1");
    check_url_decode(b"%1-", b"%1-");
}

/// `core:src/test/common_url_tests.cpp:65`.
#[test]
fn decode_lowercase_hex_test() {
    check_url_decode(b"%f0%a0%b0", b"\xf0\xa0\xb0");
}

/// `core:src/test/common_url_tests.cpp:69`.
#[test]
fn decode_internal_nulls_test() {
    let result1 = b"\0\0x\0\0";
    check_url_decode(b"%00%00x%00%00", result1);
    let result2 = b"abc\0\0";
    check_url_decode(b"abc%00%00", result2);
}

/// `core:src/test/common_url_tests.cpp:76`.
#[test]
fn url_encode() {
    // Core's `to_encode`: the 256 byte values in order.
    let to_encode: Vec<u8> = (0..=u8::MAX).collect();
    let expected_encoded = concat!(
        "%00%01%02%03%04%05%06%07%08%09%0A%0B%0C%0D%0E%0F",
        "%10%11%12%13%14%15%16%17%18%19%1A%1B%1C%1D%1E%1F",
        "%20%21%22%23%24%25%26%27%28%29%2A%2B%2C-.%2F",
        "0123456789%3A%3B%3C%3D%3E%3F",
        "%40ABCDEFGHIJKLMNO",
        "PQRSTUVWXYZ%5B%5C%5D%5E_",
        "%60abcdefghijklmno",
        "pqrstuvwxyz%7B%7C%7D~%7F",
        "%80%81%82%83%84%85%86%87%88%89%8A%8B%8C%8D%8E%8F",
        "%90%91%92%93%94%95%96%97%98%99%9A%9B%9C%9D%9E%9F",
        "%A0%A1%A2%A3%A4%A5%A6%A7%A8%A9%AA%AB%AC%AD%AE%AF",
        "%B0%B1%B2%B3%B4%B5%B6%B7%B8%B9%BA%BB%BC%BD%BE%BF",
        "%C0%C1%C2%C3%C4%C5%C6%C7%C8%C9%CA%CB%CC%CD%CE%CF",
        "%D0%D1%D2%D3%D4%D5%D6%D7%D8%D9%DA%DB%DC%DD%DE%DF",
        "%E0%E1%E2%E3%E4%E5%E6%E7%E8%E9%EA%EB%EC%ED%EE%EF",
        "%F0%F1%F2%F3%F4%F5%F6%F7%F8%F9%FA%FB%FC%FD%FE%FF",
    );
    // Not ported: BOOST_CHECK_EQUAL(UrlEncode(to_encode), expected_encoded). This crate has no UrlEncode;
    // nothing in the wallet front encodes URLs.
    assert_eq!(url_decode(expected_encoded.as_bytes()), to_encode);
}

/// What `HasReason` checks on Core's exception: the message, here the error's `Display` text.
const LINE_TOO_LONG: &str = "max_line_length exceeded by LineReader";

/// `core:src/test/util_string_tests.cpp:174`.
#[test]
fn line_reader_test() {
    {
        // Check three lines terminated by \n and \r\n, preserving whitespace
        let input = b"once upon a time\n there was a dog \r\nwho liked food\n";
        let mut reader = LineReader::new(input, 128);
        assert_eq!(reader.consumed(), 0);
        assert_eq!(reader.remaining(), 51);
        let line1 = reader.read_line().unwrap();
        assert_eq!(reader.consumed(), 17);
        assert_eq!(reader.remaining(), 34);
        let line2 = reader.read_line().unwrap();
        assert_eq!(reader.consumed(), 36);
        assert_eq!(reader.remaining(), 15);
        let line3 = reader.read_line().unwrap();
        let line4 = reader.read_line().unwrap();
        assert!(line1.is_some());
        assert!(line2.is_some());
        assert!(line3.is_some());
        assert!(line4.is_none());
        assert_eq!(line1.unwrap(), b"once upon a time");
        assert_eq!(line2.unwrap(), b" there was a dog ");
        assert_eq!(line3.unwrap(), b"who liked food");
        assert_eq!(reader.consumed(), 51);
        assert_eq!(reader.remaining(), 0);
    }
    {
        // Do not exceed max_line_length + 1 while searching for \n
        // Test with 22-character line + \n + 23-character line + \n
        let input = b"once upon a time there\nwas a dog who liked tea\n";

        let mut reader1 = LineReader::new(input, 22);
        // First line is exactly the length of max_line_length
        assert_eq!(
            reader1.read_line(),
            Ok(Some(&b"once upon a time there"[..]))
        );
        // Second line is +1 character too long
        assert_eq!(reader1.read_line().unwrap_err().to_string(), LINE_TOO_LONG);

        // Increase max_line_length by 1
        let mut reader2 = LineReader::new(input, 23);
        // Both lines fit within limit
        assert_eq!(
            reader2.read_line(),
            Ok(Some(&b"once upon a time there"[..]))
        );
        assert_eq!(
            reader2.read_line(),
            Ok(Some(&b"was a dog who liked tea"[..]))
        );
        // End of buffer reached
        assert_eq!(reader2.read_line(), Ok(None));
    }
    {
        // Empty lines are empty
        let input = b"\n";
        let mut reader = LineReader::new(input, 1024);
        assert_eq!(reader.read_line(), Ok(Some(&b""[..])));
        assert_eq!(reader.read_line(), Ok(None));
    }
    {
        // Empty buffers are null
        let input = b"";
        let mut reader = LineReader::new(input, 1024);
        assert_eq!(reader.read_line(), Ok(None));
    }
    {
        // Don't trim any more than \r\n
        let input = b"\r\r\n";
        let mut reader = LineReader::new(input, 1024);
        assert_eq!(reader.read_line(), Ok(Some(&b"\r"[..])));
        assert_eq!(reader.read_line(), Ok(None));
    }
    {
        // Even one character is too long, if it's not \n
        let input = b"ab\n";
        let mut reader = LineReader::new(input, 1);
        // First line is +1 character too long
        assert_eq!(reader.read_line().unwrap_err().to_string(), LINE_TOO_LONG);
    }
    {
        let input = b"a\nb\n";
        let mut reader = LineReader::new(input, 1);
        assert_eq!(reader.read_line(), Ok(Some(&b"a"[..])));
        assert_eq!(reader.read_line(), Ok(Some(&b"b"[..])));
        assert_eq!(reader.read_line(), Ok(None));
    }
    {
        // If ReadLine fails, the iterator is reset and we can ReadLength instead
        let input = b"a\nbaboon\n";
        let mut reader = LineReader::new(input, 1);
        assert_eq!(reader.read_line(), Ok(Some(&b"a"[..])));
        // "baboon" is too long
        assert_eq!(reader.read_line().unwrap_err().to_string(), LINE_TOO_LONG);
        assert_eq!(reader.read_length(1), Ok(&b"b"[..]));
        assert_eq!(reader.read_length(1), Ok(&b"a"[..]));
        assert_eq!(reader.read_length(2), Ok(&b"bo"[..]));
        // "on" is too long
        assert_eq!(reader.read_line().unwrap_err().to_string(), LINE_TOO_LONG);
        assert_eq!(reader.read_length(1), Ok(&b"o"[..]));
        assert_eq!(reader.read_line(), Ok(Some(&b"n"[..]))); // now the remainder of the buffer fits in one line
        assert_eq!(reader.read_line(), Ok(None));
    }
    {
        // The end of the buffer (EOB) does not count as end of line \n
        let input = b"once upon a time there";

        let mut reader = LineReader::new(input, 22);
        // First line is exactly the length of max_line_length, but that doesn't matter because \n is missing
        assert_eq!(reader.read_line(), Ok(None));
        // Data can still be read using ReadLength
        assert_eq!(reader.read_length(22), Ok(&b"once upon a time there"[..]));
        // End of buffer reached
        assert_eq!(reader.remaining(), 0);
    }
    {
        // Read specific number of bytes regardless of max_line_length or \n unless buffer is too short
        let input = b"once upon a time\n there was a dog \r\nwho liked food";
        let mut reader = LineReader::new(input, 1);
        assert_eq!(reader.read_length(0), Ok(&b""[..]));
        assert_eq!(reader.read_length(3), Ok(&b"onc"[..]));
        assert_eq!(reader.read_length(8), Ok(&b"e upon a"[..]));
        assert_eq!(reader.read_length(8), Ok(&b" time\n t"[..]));
        assert_eq!(
            reader.read_length(128).unwrap_err().to_string(),
            "Not enough data in buffer"
        );
        // After the error the iterator is reset so we can try again
        assert_eq!(
            reader.read_length(31),
            Ok(&b"here was a dog \r\nwho liked food"[..])
        );
        // End of buffer reached
        assert_eq!(reader.remaining(), 0);
    }
}

/// `TestSplitHost` (`core:src/test/netbase_tests.cpp:85`), whose `validPort` defaults to `true`. Core
/// initialises `portOut` to 0 before the call, so an untouched port reads as 0.
///
/// Also checks that `split_host_port` is the documented view of the same result.
fn test_split_host(test: &str, host: &str, port: u16, valid_port: bool) -> bool {
    let HostPortParts {
        host: host_out,
        port: port_assigned,
        valid: valid_port_out,
    } = split_host_port_parts(test);
    let port_out = port_assigned.unwrap_or(0);

    let view = valid_port_out.then(|| (host_out.clone(), port_assigned));
    assert_eq!(split_host_port(test), view, "{test:?}");
    if valid_port_out {
        assert_ne!(port_assigned, Some(0), "{test:?}");
    }

    host_out == host && port_out == port && valid_port_out == valid_port
}

/// `core:src/test/netbase_tests.cpp:93`.
#[test]
fn netbase_splithost() {
    assert!(test_split_host(
        "www.bitcoincore.org",
        "www.bitcoincore.org",
        0,
        true
    ));
    assert!(test_split_host(
        "[www.bitcoincore.org]",
        "www.bitcoincore.org",
        0,
        true
    ));
    assert!(test_split_host(
        "www.bitcoincore.org:80",
        "www.bitcoincore.org",
        80,
        true
    ));
    assert!(test_split_host(
        "[www.bitcoincore.org]:80",
        "www.bitcoincore.org",
        80,
        true
    ));
    assert!(test_split_host("127.0.0.1", "127.0.0.1", 0, true));
    assert!(test_split_host("127.0.0.1:8333", "127.0.0.1", 8333, true));
    assert!(test_split_host("[127.0.0.1]", "127.0.0.1", 0, true));
    assert!(test_split_host("[127.0.0.1]:8333", "127.0.0.1", 8333, true));
    assert!(test_split_host(
        "::ffff:127.0.0.1",
        "::ffff:127.0.0.1",
        0,
        true
    ));
    assert!(test_split_host(
        "[::ffff:127.0.0.1]:8333",
        "::ffff:127.0.0.1",
        8333,
        true
    ));
    assert!(test_split_host("[::]:8333", "::", 8333, true));
    assert!(test_split_host("::8333", "::8333", 0, true));
    assert!(test_split_host(":8333", "", 8333, true));
    assert!(test_split_host("[]:8333", "", 8333, true));
    assert!(test_split_host("", "", 0, true));
    assert!(test_split_host(":65535", "", 65535, true));
    assert!(test_split_host(":65536", ":65536", 0, false));
    assert!(test_split_host(":-1", ":-1", 0, false));
    assert!(test_split_host("[]:70001", "[]:70001", 0, false));
    assert!(test_split_host("[]:-1", "[]:-1", 0, false));
    assert!(test_split_host("[]:-0", "[]:-0", 0, false));
    assert!(test_split_host("[]:0", "", 0, false));
    assert!(test_split_host("[]:1/2", "[]:1/2", 0, false));
    assert!(test_split_host("[]:1E2", "[]:1E2", 0, false));
    assert!(test_split_host(
        "127.0.0.1:65536",
        "127.0.0.1:65536",
        0,
        false
    ));
    assert!(test_split_host("127.0.0.1:0", "127.0.0.1", 0, false));
    assert!(test_split_host("127.0.0.1:", "127.0.0.1:", 0, false));
    assert!(test_split_host("127.0.0.1:1/2", "127.0.0.1:1/2", 0, false));
    assert!(test_split_host("127.0.0.1:1E2", "127.0.0.1:1E2", 0, false));
    assert!(test_split_host(
        "www.bitcoincore.org:65536",
        "www.bitcoincore.org:65536",
        0,
        false
    ));
    assert!(test_split_host(
        "www.bitcoincore.org:0",
        "www.bitcoincore.org",
        0,
        false
    ));
    assert!(test_split_host(
        "www.bitcoincore.org:",
        "www.bitcoincore.org:",
        0,
        false
    ));
}

// ---------------------------------------------------------------------------------------------------------
// Part 2: edge cases Core's tests leave out
// ---------------------------------------------------------------------------------------------------------

/// `CHARS_ALPHA_NUM` (`core:src/util/strencodings.cpp:19`).
const CHARS_ALPHA_NUM: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// The `SAFE_CHARS` table (`core:src/util/strencodings.cpp:21`), copied row by row: the rule, what Core
/// appends to `CHARS_ALPHA_NUM`, and the size of the set.
const SAFE_CHARS: [(SafeChars, &str, usize); 4] = [
    (SafeChars::Default, " .,;-_/:?@()", 74),
    (SafeChars::UaComment, " .,;-_?@", 70),
    (SafeChars::Filename, ".-_", 65),
    (SafeChars::Uri, "!*'();:@&=+$,/?#[]-_.~%", 85),
];

/// Every rule against every byte value, alone and all together.
#[test]
fn sanitize_string_every_byte_under_every_rule() {
    let all_bytes: Vec<u8> = (0..=u8::MAX).collect();
    for (rule, extra, size) in SAFE_CHARS {
        let safe = format!("{CHARS_ALPHA_NUM}{extra}");
        assert_eq!(safe.len(), size, "{rule:?}");

        let mut kept_in_order = String::new();
        for &byte in &all_bytes {
            let expected = if safe.as_bytes().contains(&byte) {
                char::from(byte).to_string()
            } else {
                String::new()
            };
            assert_eq!(
                sanitize_bytes(&[byte], rule),
                expected,
                "{rule:?} byte {byte:#04x}"
            );
            // As a character: an ASCII one is the same byte; U+0080 to U+00FF are two bytes above 0x7f each
            // and are dropped, like the lone byte.
            let one = char::from(byte).to_string();
            assert_eq!(
                sanitize_string(&one, rule),
                expected,
                "{rule:?} char U+{byte:04X}"
            );
            kept_in_order.push_str(&expected);
        }
        assert_eq!(kept_in_order.len(), size, "{rule:?}");

        // Order is kept and nothing is replaced: the safe bytes come out in input order.
        assert_eq!(sanitize_bytes(&all_bytes, rule), kept_in_order, "{rule:?}");
        // A set is a set: no character of `safe` is lost, whatever the order in Core's table.
        let mut sorted: Vec<u8> = safe.bytes().collect();
        sorted.sort_unstable();
        assert_eq!(kept_in_order.as_bytes(), sorted, "{rule:?}");
        // Sanitizing twice changes nothing more.
        assert_eq!(
            sanitize_string(&kept_in_order, rule),
            kept_in_order,
            "{rule:?}"
        );
    }
}

#[test]
fn sanitize_string_text() {
    // The one vector Core has, inside test_FormatSubVersion (`core:src/test/util_tests.cpp:934`).
    assert_eq!(
        sanitize_string(
            "Comment2; .,_?@-; !\"#$%&'()*+/<=>[]\\^`{|}~",
            SafeChars::UaComment
        ),
        "Comment2; .,_?@-; "
    );

    let text = "a b\tc\nd\0e<script>&\u{e9}\u{2713}\u{1f600}/x.y?z=1#f";
    assert_eq!(
        sanitize_string(text, SafeChars::Default),
        "a bcdescript/x.y?z1f"
    );
    assert_eq!(
        sanitize_string(text, SafeChars::UaComment),
        "a bcdescriptx.y?z1f"
    );
    assert_eq!(
        sanitize_string(text, SafeChars::Filename),
        "abcdescriptx.yz1f"
    );
    assert_eq!(
        sanitize_string(text, SafeChars::Uri),
        "abcdescript&/x.y?z=1#f"
    );
    assert_eq!(sanitize_string("", SafeChars::Default), "");

    // Bytes that are not UTF-8 are dropped like any other unsafe byte.
    assert_eq!(
        sanitize_bytes(b"/rest/\xff\xfe%20tx\xc3", SafeChars::Uri),
        "/rest/%20tx"
    );
    assert_eq!(
        sanitize_bytes(b"/rest/\xff\xfe%20tx\xc3", SafeChars::Default),
        "/rest/20tx"
    );
}

/// `split_host_port_parts` and `split_host_port` on one input.
fn check_host_port(input: &str, host: &str, port: Option<u16>, valid: bool) {
    let expected = HostPortParts {
        host: host.to_owned(),
        port,
        valid,
    };
    assert_eq!(split_host_port_parts(input), expected, "{input:?}");
    assert_eq!(
        split_host_port(input),
        valid.then(|| (host.to_owned(), port)),
        "{input:?}"
    );
}

#[test]
fn split_host_port_edges() {
    // IPv6 with and without brackets and port.
    check_host_port("::1", "::1", None, true);
    check_host_port("[::1]", "::1", None, true);
    check_host_port("[::1]:8332", "::1", Some(8332), true);
    check_host_port("[2001:db8::1]:1", "2001:db8::1", Some(1), true);
    check_host_port("2001:db8::1:8332", "2001:db8::1:8332", None, true);
    check_host_port("[::1]:", "[::1]:", None, false);
    check_host_port("[::1]:0", "::1", Some(0), false);
    check_host_port("[::1]:65535", "::1", Some(65535), true);
    check_host_port("[::1]:65536", "[::1]:65536", None, false);
    check_host_port(
        "[::1]:99999999999999999999",
        "[::1]:99999999999999999999",
        None,
        false,
    );
    // Only one pair of brackets comes off.
    check_host_port("[[::1]]:80", "[::1]", Some(80), true);
    check_host_port("[[::1]]", "[::1]", None, true);

    // Missing port, port 0, overflow.
    check_host_port("localhost", "localhost", None, true);
    check_host_port("localhost:", "localhost:", None, false);
    check_host_port("localhost:0", "localhost", Some(0), false);
    check_host_port("localhost:00000", "localhost", Some(0), false);
    check_host_port("localhost:1", "localhost", Some(1), true);
    check_host_port("localhost:65535", "localhost", Some(65535), true);
    check_host_port("localhost:65536", "localhost:65536", None, false);
    // ToIntegral<uint16_t> takes leading zeros and nothing else around the digits.
    check_host_port("localhost:08332", "localhost", Some(8332), true);
    check_host_port(
        "localhost:000000000000000000000000065535",
        "localhost",
        Some(65535),
        true,
    );
    check_host_port("localhost:+80", "localhost:+80", None, false);
    check_host_port("localhost:-80", "localhost:-80", None, false);
    check_host_port("localhost: 80", "localhost: 80", None, false);
    check_host_port("localhost:80 ", "localhost:80 ", None, false);
    check_host_port("localhost:80\0", "localhost:80\0", None, false);
    check_host_port("localhost:0x50", "localhost:0x50", None, false);
    check_host_port("localhost:http", "localhost:http", None, false);
    check_host_port(
        "localhost:\u{ff18}\u{ff10}",
        "localhost:\u{ff18}\u{ff10}",
        None,
        false,
    );

    // Which colon separates a port.
    check_host_port(":", ":", None, false);
    check_host_port(":0", "", Some(0), false);
    check_host_port(":1", "", Some(1), true);
    check_host_port("a:b:c", "a:b:c", None, true);
    check_host_port("a:b:80", "a:b:80", None, true);
    check_host_port("::", "::", None, true);
    check_host_port(":::", ":::", None, true);
    check_host_port(":80:80", ":80:80", None, true);
    // Two colons and no brackets around the first part: no port, and nothing validates what is there.
    check_host_port("a:b:99999", "a:b:99999", None, true);

    // Brackets that do not pair up.
    check_host_port("[", "[", None, true);
    check_host_port("]", "]", None, true);
    check_host_port("[]", "", None, true);
    check_host_port("][", "][", None, true);
    check_host_port("[a", "[a", None, true);
    check_host_port("a]", "a]", None, true);
    check_host_port("[a:80", "[a", Some(80), true);
    check_host_port("[:80", "[", Some(80), true);
    check_host_port("]:80", "]", Some(80), true);
    check_host_port("a]:80", "a]", Some(80), true);
    check_host_port("[a]:b:80", "[a]:b:80", None, true);
    check_host_port("[a]b:80", "[a]b", Some(80), true);
    // The port fails to parse, and then the outer brackets still come off what is left.
    check_host_port("[a]:80]", "a]:80", None, false);

    // Nothing but the colon and the brackets is looked at.
    check_host_port(
        "b\u{fc}cher.example:8332",
        "b\u{fc}cher.example",
        Some(8332),
        true,
    );
    check_host_port("[b\u{fc}cher.example]", "b\u{fc}cher.example", None, true);
    check_host_port(" localhost :8332", " localhost ", Some(8332), true);
    check_host_port(
        "unix:/run/bitcoind.sock",
        "unix:/run/bitcoind.sock",
        None,
        false,
    );
    check_host_port("http://localhost:8332", "http://localhost:8332", None, true);
}

/// The limits of one integer type through all three parsers.
fn check_integer_limits<T>(min: T, max: T)
where
    T: CoreInt + PartialEq + Debug,
    i128: From<T>,
{
    let (lo, hi) = (i128::from(min), i128::from(max));
    let signed = lo < 0;
    let zero = to_integral::<T>("0").unwrap();

    // ToIntegral, base 10.
    assert_eq!(to_integral::<T>(&lo.to_string()), Some(min));
    assert_eq!(to_integral::<T>(&hi.to_string()), Some(max));
    assert_eq!(to_integral::<T>(&(lo - 1).to_string()), None);
    assert_eq!(to_integral::<T>(&(hi + 1).to_string()), None);
    assert_eq!(
        to_integral::<T>(&(lo * 10).to_string()),
        if signed { None } else { Some(zero) }
    );
    assert_eq!(to_integral::<T>(&(hi * 10).to_string()), None);
    assert_eq!(to_integral::<T>(&format!("{hi:0>60}")), Some(max));
    assert_eq!(to_integral::<T>(&format!("{:0>60}", hi + 1)), None);
    assert_eq!(to_integral::<T>(&format!("{hi}0")), None);
    assert_eq!(to_integral::<T>(&"9".repeat(60)), None);
    assert_eq!(to_integral::<T>("-0"), signed.then_some(zero));
    assert_eq!(to_integral::<T>("-00"), signed.then_some(zero));
    if signed {
        assert_eq!(to_integral::<T>(&format!("-{:0>60}", -lo)), Some(min));
        assert_eq!(to_integral::<T>(&format!("-{:0>60}", -lo + 1)), None);
        assert_eq!(to_integral::<T>(&format!("-{}", "9".repeat(60))), None);
    } else {
        assert_eq!(to_integral::<T>("-1"), None);
    }

    // ToIntegral, base 16: sign and magnitude, either case, no prefix.
    assert_eq!(to_integral_hex::<T>(&format!("{hi:x}")), Some(max));
    assert_eq!(to_integral_hex::<T>(&format!("{hi:X}")), Some(max));
    assert_eq!(to_integral_hex::<T>(&format!("{hi:0>60x}")), Some(max));
    assert_eq!(to_integral_hex::<T>(&format!("{:x}", hi + 1)), None);
    assert_eq!(to_integral_hex::<T>(&format!("{hi:x}0")), None);
    assert_eq!(to_integral_hex::<T>(&format!("0x{hi:x}")), None);
    assert_eq!(to_integral_hex::<T>(&"f".repeat(60)), None);
    assert_eq!(to_integral_hex::<T>("-0"), signed.then_some(zero));
    if signed {
        assert_eq!(to_integral_hex::<T>(&format!("-{:x}", -lo)), Some(min));
        assert_eq!(to_integral_hex::<T>(&format!("-{:X}", -lo)), Some(min));
        assert_eq!(to_integral_hex::<T>(&format!("-{:x}", -lo + 1)), None);
        // The two's complement bit pattern of the minimum is one past the maximum, not the minimum.
        assert_eq!(to_integral_hex::<T>(&format!("{:x}", -lo)), None);
    } else {
        assert_eq!(to_integral_hex::<T>("-1"), None);
    }

    // LocaleIndependentAtoi saturates where ToIntegral fails.
    assert_eq!(locale_independent_atoi::<T>(&lo.to_string()), min);
    assert_eq!(locale_independent_atoi::<T>(&hi.to_string()), max);
    assert_eq!(locale_independent_atoi::<T>(&(hi + 1).to_string()), max);
    assert_eq!(locale_independent_atoi::<T>(&(hi * 10).to_string()), max);
    assert_eq!(locale_independent_atoi::<T>(&"9".repeat(60)), max);
    assert_eq!(locale_independent_atoi::<T>(&format!("+{}", hi + 1)), max);
    assert_eq!(
        locale_independent_atoi::<T>(&format!(" \t{hi:0>60}xyz")),
        max
    );
    // For an unsigned type a leading '-' is no number at all, which gives 0, its minimum.
    assert_eq!(locale_independent_atoi::<T>(&(lo - 1).to_string()), min);
    assert_eq!(
        locale_independent_atoi::<T>(&format!("-{}", "9".repeat(60))),
        min
    );
    assert_eq!(locale_independent_atoi::<T>("-0"), zero);
    assert_eq!(
        locale_independent_atoi::<T>("-1x"),
        if signed {
            to_integral::<T>("-1").unwrap()
        } else {
            zero
        }
    );
}

#[test]
fn integer_limits_of_every_core_int() {
    check_integer_limits(i8::MIN, i8::MAX);
    check_integer_limits(i16::MIN, i16::MAX);
    check_integer_limits(i32::MIN, i32::MAX);
    check_integer_limits(i64::MIN, i64::MAX);
    check_integer_limits(u8::MIN, u8::MAX);
    check_integer_limits(u16::MIN, u16::MAX);
    check_integer_limits(u32::MIN, u32::MAX);
    check_integer_limits(u64::MIN, u64::MAX);
}

#[test]
fn to_integral_grammar() {
    // Digits are ASCII digits only.
    assert_eq!(to_integral::<u32>("\u{663}"), None); // ARABIC-INDIC DIGIT THREE
    assert_eq!(to_integral::<u32>("\u{ff11}"), None); // FULLWIDTH DIGIT ONE
    assert_eq!(to_integral::<u32>("1_000"), None);
    assert_eq!(to_integral::<u32>("1,000"), None);
    assert_eq!(to_integral::<u32>("1e3"), None);
    assert_eq!(to_integral::<u32>("1\n"), None);
    assert_eq!(to_integral::<u32>("\n1"), None);
    assert_eq!(to_integral::<i32>("- 1"), None);
    assert_eq!(to_integral::<i32>("-\u{2212}1"), None);
    assert_eq!(to_integral::<i32>("\u{2212}1"), None); // MINUS SIGN is not '-'
    // Base 16 takes the six letters in either case and no other letter.
    assert_eq!(to_integral_hex::<u32>("aBcDeF"), Some(0x00ab_cdef));
    assert_eq!(to_integral_hex::<u32>("g"), None);
    assert_eq!(to_integral_hex::<u32>("G"), None);
    assert_eq!(to_integral_hex::<u32>("0X1"), None);
    assert_eq!(to_integral_hex::<u32>("1h"), None);
    assert_eq!(to_integral_hex::<u32>(" 1"), None);
    assert_eq!(to_integral_hex::<u32>("+1"), None);
    // Base 10 takes no letter.
    assert_eq!(to_integral::<u32>("a"), None);
    assert_eq!(to_integral::<u32>("1f"), None);
}

#[test]
fn locale_independent_atoi_grammar() {
    // All six of Core's whitespace characters are trimmed, on both sides.
    assert_eq!(
        locale_independent_atoi::<i32>(" \x0c\n\r\t\x0b42 \x0c\n\r\t\x0b"),
        42
    );
    // Other whitespace is not: U+00A0 and U+0085.
    assert_eq!(locale_independent_atoi::<i32>("\u{a0}42"), 0);
    assert_eq!(locale_independent_atoi::<i32>("\u{85}42"), 0);
    assert_eq!(locale_independent_atoi::<i32>("\x0042"), 0);
    // Exactly one '+' is dropped, and only at the very start of the trimmed text.
    assert_eq!(locale_independent_atoi::<i32>("+42"), 42);
    assert_eq!(locale_independent_atoi::<i32>("+"), 0);
    assert_eq!(locale_independent_atoi::<i32>("-"), 0);
    assert_eq!(locale_independent_atoi::<i32>("+ 42"), 0);
    assert_eq!(locale_independent_atoi::<i32>("+\t42"), 0);
    assert_eq!(locale_independent_atoi::<i32>("- 42"), 0);
    assert_eq!(locale_independent_atoi::<i32>("+-42"), 0);
    assert_eq!(locale_independent_atoi::<i32>("+ -42"), 0);
    assert_eq!(locale_independent_atoi::<i32>("-+42"), 0);
    assert_eq!(locale_independent_atoi::<i32>("+0"), 0);
    assert_eq!(locale_independent_atoi::<i32>("-0"), 0);
    // The number ends at the first character that is not a digit.
    assert_eq!(locale_independent_atoi::<i32>("  +123abc"), 123);
    assert_eq!(locale_independent_atoi::<i32>("12 34"), 12);
    assert_eq!(locale_independent_atoi::<i32>("12-34"), 12);
    assert_eq!(locale_independent_atoi::<i32>("12e3"), 12);
    assert_eq!(locale_independent_atoi::<i32>("-12.9"), -12);
    assert_eq!(
        locale_independent_atoi::<i32>("000000000000000000000000000001"),
        1
    );
    assert_eq!(
        locale_independent_atoi::<i32>("-000000000000000000000000000001"),
        -1
    );
    // Saturation goes by the first character that is left once the '+' is dropped.
    assert_eq!(locale_independent_atoi::<i8>("+128"), i8::MAX);
    assert_eq!(locale_independent_atoi::<i8>("-128junk"), i8::MIN);
    assert_eq!(locale_independent_atoi::<i8>("-129junk"), i8::MIN);
    assert_eq!(locale_independent_atoi::<u8>("+255"), u8::MAX);
    assert_eq!(locale_independent_atoi::<u8>("+256"), u8::MAX);
    assert_eq!(locale_independent_atoi::<u8>("-0"), 0);
    assert_eq!(locale_independent_atoi::<u8>("-255"), 0);
}

#[test]
fn parse_fixed_point_edges() {
    // Exponent forms.
    assert_eq!(parse_fixed_point("1e8", 8), Some(10_000_000_000_000_000));
    assert_eq!(parse_fixed_point("1E8", 8), Some(10_000_000_000_000_000));
    assert_eq!(parse_fixed_point("1e+2", 8), Some(10_000_000_000));
    assert_eq!(parse_fixed_point("1e-8", 8), Some(1));
    assert_eq!(parse_fixed_point("1e-9", 8), None);
    assert_eq!(parse_fixed_point("10e-9", 8), Some(1));
    assert_eq!(parse_fixed_point("1e9", 8), Some(100_000_000_000_000_000));
    assert_eq!(parse_fixed_point("1e10", 8), None);
    assert_eq!(
        parse_fixed_point("1e00000000000000000000002", 8),
        Some(10_000_000_000)
    ); // leading zeros
    assert_eq!(parse_fixed_point("1e-00000000000000000000008", 8), Some(1));
    assert_eq!(parse_fixed_point("1e999999999999999999", 8), None);
    assert_eq!(parse_fixed_point("1e-999999999999999999", 8), None);
    assert_eq!(parse_fixed_point("1e9999999999999999999", 8), None);
    assert_eq!(parse_fixed_point("1.5e1", 0), Some(15));
    assert_eq!(parse_fixed_point("1.5e0", 0), None);
    assert_eq!(parse_fixed_point("-1.5e1", 0), Some(-15));

    // Zero: the sign is accepted and lost; the exponent still has to land in 0..18.
    assert_eq!(parse_fixed_point("-0", 8), Some(0));
    assert_eq!(parse_fixed_point("-0.0", 8), Some(0));
    assert_eq!(parse_fixed_point("0e0", 8), Some(0));
    assert_eq!(parse_fixed_point("0e-8", 8), Some(0));
    assert_eq!(parse_fixed_point("0e-9", 8), None);
    assert_eq!(parse_fixed_point("0e9", 8), Some(0));
    assert_eq!(parse_fixed_point("0e10", 8), None);
    assert_eq!(parse_fixed_point("0.000000000", 8), Some(0)); // trailing zeros do not count as decimals
    assert_eq!(
        parse_fixed_point("0.0000000000000000000000000000000000000000", 8),
        Some(0)
    );

    // Trailing zeros of the integer part are an exponent, so the width of the result is what counts.
    assert_eq!(parse_fixed_point("100", 15), Some(100_000_000_000_000_000));
    assert_eq!(parse_fixed_point("1000", 15), None);
    assert_eq!(parse_fixed_point("1000", 14), Some(100_000_000_000_000_000));

    // decimals from 0 to past what a result can hold.
    assert_eq!(parse_fixed_point("1", 0), Some(1));
    assert_eq!(parse_fixed_point("1.0", 0), Some(1));
    assert_eq!(parse_fixed_point("1.5", 0), None);
    assert_eq!(
        parse_fixed_point("999999999999999999", 0),
        Some(999_999_999_999_999_999)
    );
    assert_eq!(
        parse_fixed_point("-999999999999999999", 0),
        Some(-999_999_999_999_999_999)
    );
    assert_eq!(parse_fixed_point("1000000000000000000", 0), None);
    assert_eq!(parse_fixed_point("9", 17), Some(900_000_000_000_000_000));
    // With 18 places only values below 1 fit: the smallest one parses, zero and one do not.
    assert_eq!(parse_fixed_point("0.000000000000000001", 18), Some(1));
    assert_eq!(
        parse_fixed_point("0.999999999999999999", 18),
        Some(999_999_999_999_999_999)
    );
    assert_eq!(parse_fixed_point("0.0000000000000000001", 19), Some(1));
    assert_eq!(parse_fixed_point("0.00000000000000001", 17), Some(1));
    assert_eq!(parse_fixed_point("10", 17), None);
    assert_eq!(parse_fixed_point("1", 18), None);
    assert_eq!(parse_fixed_point("0", 17), Some(0));
    assert_eq!(parse_fixed_point("0", 18), None);
    assert_eq!(parse_fixed_point("0", u32::MAX), None);
    assert_eq!(parse_fixed_point("1e-4294967295", u32::MAX), Some(1));
    assert_eq!(parse_fixed_point("1e-4294967290", u32::MAX), Some(100_000));

    // Syntax that JSON numbers do not have.
    for bad in [
        "+1",
        " 1",
        "1 ",
        "1\n",
        "\t1",
        "1e",
        "1e+",
        "1e-",
        "e5",
        "E5",
        "1.e5",
        ".5",
        "-.5",
        "1,5",
        "0x10",
        "1_000",
        "inf",
        "-inf",
        "nan",
        "NaN",
        "Infinity",
        "1e5.0",
        "1e+-5",
        "1ee5",
        "1..5",
        "1.5.5",
        "--1",
        "-+1",
        "01",
        "-01",
        "00",
        "0.",
        "\u{ff11}",
        "1\0",
        "\u{2212}1",
        "1f",
        "1d",
        "1L",
    ] {
        assert_eq!(parse_fixed_point(bad, 8), None, "{bad:?}");
    }

    // Long inputs neither overflow nor take long.
    let zeros = "0".repeat(100_000);
    assert_eq!(parse_fixed_point(&format!("0.{zeros}"), 8), Some(0));
    assert_eq!(parse_fixed_point(&format!("0.{zeros}1"), 8), None);
    assert_eq!(parse_fixed_point(&format!("1{zeros}"), 8), None);
    assert_eq!(
        parse_fixed_point(&format!("1.{zeros}"), 8),
        Some(100_000_000)
    );
    assert_eq!(
        parse_fixed_point(&format!("1{zeros}e-100000"), 8),
        Some(100_000_000)
    );
    assert_eq!(
        parse_fixed_point(&format!("0.{zeros}1e100001"), 8),
        Some(100_000_000)
    );
    assert_eq!(parse_fixed_point(&"9".repeat(100_000), 8), None);
}

#[test]
fn hex_edges() {
    // TryParseHex skips each of Core's six whitespace characters between bytes, and only those.
    assert_eq!(
        try_parse_hex("12 34\x0c56\n78\r9a\tbc\x0bde"),
        Some(vec![0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde])
    );
    assert_eq!(try_parse_hex(" \x0c\n\r\t\x0b"), Some(vec![]));
    assert_eq!(try_parse_hex("12\u{a0}34"), None);
    assert_eq!(try_parse_hex("12\u{85}34"), None);
    assert_eq!(try_parse_hex("12\x0034"), None);
    // Never inside a byte, whichever digit the whitespace displaces.
    for bad in [
        "1 2",
        "1\n2",
        "12 3 4",
        "1",
        "123",
        "12 3",
        " 1",
        "1 ",
        "0x12",
        "12h",
        "g0",
        "0g",
        "\u{ff11}\u{ff12}",
    ] {
        assert_eq!(try_parse_hex(bad), None, "{bad:?}");
        assert!(!is_hex(bad), "{bad:?}");
    }
    assert_eq!(
        try_parse_hex("ABCDEFabcdef0123456789"),
        Some(vec![
            0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89
        ])
    );

    // IsHex takes no whitespace at all, so it is the stricter of the two.
    assert!(is_hex("12ab"));
    for not_hex in [
        " 12ab",
        "12ab ",
        "12 ab",
        "12\nab",
        "12ab\n",
        "12a",
        "\u{e9}\u{e9}",
    ] {
        assert!(!is_hex(not_hex), "{not_hex:?}");
    }

    // HexStr and TryParseHex are inverses on every byte string.
    let all_bytes: Vec<u8> = (0..=u8::MAX).rev().collect();
    let hex = hex_str(&all_bytes);
    assert!(is_hex(&hex));
    assert_eq!(hex, hex.to_ascii_lowercase());
    assert_eq!(try_parse_hex(&hex), Some(all_bytes.clone()));
    assert_eq!(try_parse_hex(&hex.to_ascii_uppercase()), Some(all_bytes));
}

#[test]
fn base64_edges() {
    // Padding is required, and only at the end.
    for bad in [
        "Zg", "Zg=", "Zm8", "Z", "Zm9vY", "Zm9vYg", "Zm9vYg=", "=", "==", "===", "=Zg=", "Z=g=",
        "Zg==Zg==", "Zm9v====",
    ] {
        assert_eq!(decode_base64(bad), None, "{bad:?}");
    }
    // The left-over bits of the last character must be zero: only one spelling per byte string.
    assert_eq!(decode_base64("Zg=="), Some(b"f".to_vec()));
    assert_eq!(decode_base64("Zh=="), None);
    assert_eq!(decode_base64("Zm8="), Some(b"fo".to_vec()));
    assert_eq!(decode_base64("Zm9="), None);
    // No whitespace, no line breaks, no URL-safe alphabet.
    for bad in [
        "Zm9v\n",
        "Zm9v\r\n\r\n",
        " Zm9v",
        "Zm9v ",
        "Zm 9v",
        "Zm9v\nYmFy",
        "Zm9\tv===",
        "-_-_",
        "Zm9v\u{e9}=",
        "Zm9\u{e9}",
    ] {
        assert_eq!(decode_base64(bad), None, "{bad:?}");
    }
    assert_eq!(decode_base64("+/+/"), Some(vec![0xfb, 0xff, 0xbf]));
    assert_eq!(decode_base64(""), Some(vec![]));

    // Encode and decode are inverses for every length up to a few blocks and for every byte value.
    let bytes: Vec<u8> = (0..=u8::MAX).collect();
    for len in 0..=bytes.len() {
        let input = &bytes[..len];
        let encoded = encode_base64(input);
        assert_eq!(encoded.len(), len.div_ceil(3) * 4);
        assert_eq!(
            encoded.bytes().filter(|&c| c == b'=').count(),
            (3 - len % 3) % 3
        );
        assert_eq!(decode_base64(&encoded).as_deref(), Some(input));
    }
    for byte in 0..=u8::MAX {
        let encoded = encode_base64(&[byte, byte]);
        assert_eq!(decode_base64(&encoded), Some(vec![byte, byte]));
    }
}

#[test]
fn trim_edges() {
    // \v is trimmed, which `u8::is_ascii_whitespace` and `<[u8]>::trim_ascii` do not do.
    assert_eq!(trim_string("\x0bx\x0b"), "x");
    assert_eq!(trim_bytes(b"\x0bx\x0b"), b"x");
    // No other control character and no Unicode whitespace is trimmed, which `str::trim` does.
    for kept in [
        "\u{a0}x\u{a0}",
        "\u{85}x\u{85}",
        "\u{2003}x",
        "\u{feff}x",
        "\x1cx\x1f",
        "\x08x",
        "\x0ex",
        "\x7fx",
        "\0x\0",
    ] {
        assert_eq!(trim_string(kept), kept, "{kept:?}");
        assert_eq!(trim_bytes(kept.as_bytes()), kept.as_bytes(), "{kept:?}");
    }
    assert_eq!(trim_string(""), "");
    assert_eq!(trim_string(" \x0c\n\r\t\x0b"), "");
    assert_eq!(trim_string(" a b "), "a b");
    assert_eq!(trim_bytes(b""), b"");
    assert_eq!(trim_bytes(b" \x0c\n\r\t\x0b"), b"");
    assert_eq!(trim_bytes(b" \xff x \xff "), b"\xff x \xff");
    // Every byte value on its own: trimmed away exactly if it is one of the six.
    for byte in 0..=u8::MAX {
        let is_core_space = [b' ', 0x0c, b'\n', b'\r', b'\t', 0x0b].contains(&byte);
        assert_eq!(
            trim_bytes(&[byte]).is_empty(),
            is_core_space,
            "byte {byte:#04x}"
        );
        assert_eq!(
            trim_bytes(&[byte, b'x', byte]).len(),
            if is_core_space { 1 } else { 3 },
            "byte {byte:#04x}"
        );
    }

    // The pattern is a set of characters, not a prefix; an empty pattern trims nothing.
    assert_eq!(trim_string_with("xyxabcxyx", "yx"), "abc");
    assert_eq!(trim_string_with(" abc ", ""), " abc ");
    assert_eq!(trim_string_with("", "abc"), "");
    assert_eq!(trim_string_with("abc", "abc"), "");
    assert_eq!(trim_string_with("\"quoted\"", "\""), "quoted");
    assert_eq!(trim_bytes_with(b"xyxabcxyx", b"yx"), b"abc");
    assert_eq!(trim_bytes_with(b" abc ", b""), b" abc ");
    assert_eq!(trim_bytes_with(b"abc", b"abc"), b"");

    // A non-ASCII pattern. The byte function has Core's rule and cuts the two bytes of U+00E9 apart; the
    // `&str` function matches whole characters instead, because a `&str` cannot hold half of one.
    assert_eq!(
        trim_bytes_with("\u{e9}".as_bytes(), "\u{e8}".as_bytes()),
        b"\xa9"
    );
    assert_eq!(trim_string_with("\u{e9}", "\u{e8}"), "\u{e9}");
    assert_eq!(trim_string_with("\u{e9}a\u{e9}", "\u{e9}"), "a");
    assert_eq!(
        trim_bytes_with("\u{e9}a\u{e9}".as_bytes(), "\u{e9}".as_bytes()),
        b"a"
    );
}

#[test]
fn split_and_replace_edges() {
    assert_eq!(split(",a,,b,", ','), ["", "a", "", "b", ""]);
    assert_eq!(split("a b", ','), ["a b"]);
    assert_eq!(split("user:pa:ss", ':'), ["user", "pa", "ss"]);
    assert_eq!(split("\u{e9},\u{e9}", ','), ["\u{e9}", "\u{e9}"]);
    assert_eq!(split("a\u{e9}b", '\u{e9}'), ["a", "b"]);
    assert_eq!(split_any("", ""), [""]);
    assert_eq!(split_any("", ", "), [""]);
    assert_eq!(split_any("127.0.0.1, ::1", ", "), ["127.0.0.1", "", "::1"]);
    assert_eq!(split_any(", ", ", "), ["", "", ""]);
    assert_eq!(split_any("a\u{e9}b\u{e8}c", "\u{e9}"), ["a", "b\u{e8}c"]);
    // Core's doc comment (`core:src/util/string.h:110`): braces mean nothing to it.
    assert_eq!(split("foo(bar(1),2),3)", ','), ["foo(bar(1)", "2)", "3)"]);
    // The `Split` cases of Core's test_script_parsing that do not use include_sep
    // (`core:src/test/util_tests.cpp:1293`).
    assert_eq!(split("xxx", 'x'), ["", "", "", ""]);
    assert_eq!(split("one#two#three", '-'), ["one#two#three"]);
    assert_eq!(split("one#two#three", '#'), ["one", "two", "three"]);
    assert_eq!(split("*foo*bar*", '*'), ["", "foo", "bar", ""]);

    // ReplaceAll: non-overlapping, left to right, the replacement is not searched again.
    assert_eq!(replace_all("aaa", "aa", "b"), "ba");
    assert_eq!(replace_all("aaaa", "aa", "b"), "bb");
    assert_eq!(replace_all("abab", "ab", "abab"), "abababab");
    assert_eq!(replace_all("a.b.c", ".", ""), "abc");
    assert_eq!(replace_all("", "a", "b"), "");
    assert_eq!(replace_all("", "", "b"), "");
    assert_eq!(replace_all("abc", "", ""), "abc");
    assert_eq!(replace_all("abc", "abcd", "x"), "abc");
    assert_eq!(replace_all("%s %s", "%s", "%s%s"), "%s%s %s%s");
    assert_eq!(
        replace_all("na\u{ef}ve na\u{ef}ve", "\u{ef}", "i"),
        "naive naive"
    );
    assert_eq!(replace_all("a\0b", "\0", "\\0"), "a\\0b");
}

#[test]
fn case_edges() {
    // Only the 26 ASCII letters change, under every function.
    for byte in 0..=0x7f_u8 {
        let one = char::from(byte).to_string();
        let lower = if byte.is_ascii_uppercase() {
            char::from(byte + 32).to_string()
        } else {
            one.clone()
        };
        let upper = if byte.is_ascii_lowercase() {
            char::from(byte - 32).to_string()
        } else {
            one.clone()
        };
        assert_eq!(to_lower(&one), lower, "byte {byte:#04x}");
        assert_eq!(to_upper(&one), upper, "byte {byte:#04x}");
        assert_eq!(capitalize(&one), upper, "byte {byte:#04x}");
    }
    // Letters outside ASCII have case in Unicode and none here.
    assert_eq!(
        to_lower("\u{c0}\u{c9}\u{3a3}\u{130}"),
        "\u{c0}\u{c9}\u{3a3}\u{130}"
    );
    assert_eq!(
        to_upper("stra\u{df}e \u{e9}t\u{e9} \u{3c3}"),
        "STRA\u{df}E \u{e9}T\u{e9} \u{3c3}"
    );
    assert_eq!(to_lower("Content-LENGTH"), "content-length");
    assert_eq!(to_upper("Keep-Alive"), "KEEP-ALIVE");

    // Capitalize touches the first byte only.
    assert_eq!(capitalize("a"), "A");
    assert_eq!(capitalize("aB c"), "AB c");
    assert_eq!(capitalize("Bitcoin"), "Bitcoin");
    assert_eq!(capitalize("1abc"), "1abc");
    assert_eq!(capitalize(" abc"), " abc");
    assert_eq!(capitalize("\u{e9}lan"), "\u{e9}lan");
    assert_eq!(capitalize("\u{1f600}a"), "\u{1f600}a");
}

#[test]
fn timing_resistant_equal_edges() {
    // The index into `b` wraps around, so a repeat of `b` matches byte for byte; the lengths decide.
    assert!(!timing_resistant_equal(b"abab", b"ab"));
    assert!(!timing_resistant_equal(b"ab", b"abab"));
    assert!(!timing_resistant_equal(b"aaaa", b"a"));
    assert!(!timing_resistant_equal(b"\0", b""));
    assert!(!timing_resistant_equal(b"", b"\0"));
    assert!(timing_resistant_equal(b"\0", b"\0"));
    assert!(!timing_resistant_equal(b"\0", b"\0\0"));
    assert!(!timing_resistant_equal(b"\x80", b"\x00"));
    // A difference in any one position and any one bit is seen.
    let a: Vec<u8> = (0..=u8::MAX).collect();
    assert!(timing_resistant_equal(&a, &a));
    for i in 0..a.len() {
        for bit in 0..8 {
            let mut b = a.clone();
            b[i] ^= 1 << bit;
            assert!(!timing_resistant_equal(&a, &b), "byte {i} bit {bit}");
            assert!(!timing_resistant_equal(&b, &a), "byte {i} bit {bit}");
        }
    }
}

#[test]
fn url_decode_edges() {
    // An escape needs both of its digits inside the input.
    check_url_decode(b"abc%4", b"abc%4");
    check_url_decode(b"abc%41", b"abcA");
    check_url_decode(b"abc%41%", b"abcA%");
    check_url_decode(b"%41%4", b"A%4");
    check_url_decode(b"%4%41", b"%4A");
    check_url_decode(b"%%41", b"%A");
    check_url_decode(b"%%%41", b"%%A");
    // What std::from_chars does not take in base 16: a sign, a prefix, whitespace.
    check_url_decode(b"%+1", b"%+1");
    check_url_decode(b"%0x", b"%0x");
    check_url_decode(b"%0X41", b"%0X41");
    check_url_decode(b"%\t1", b"%\t1");
    check_url_decode(b"%\xc3\xa9", b"%\xc3\xa9");
    // The output of one escape is not decoded again, and '+' stays a plus.
    check_url_decode(b"%2541", b"%41");
    check_url_decode(b"%252B+%2B", b"%2B++");
    check_url_decode(b"a+b%20c", b"a+b c");
    // Every byte value, in both cases of its digits, and every byte passed through unescaped.
    for byte in 0..=u8::MAX {
        check_url_decode(format!("%{byte:02x}").as_bytes(), &[byte]);
        check_url_decode(format!("%{byte:02X}").as_bytes(), &[byte]);
        if byte != b'%' {
            check_url_decode(&[byte, byte, byte], &[byte, byte, byte]);
        }
    }
}

#[test]
fn line_reader_edges() {
    {
        // A limit of 0 lets only empty lines through.
        let mut reader = LineReader::new(b"\n\r\n", 0);
        assert_eq!(reader.read_line(), Ok(Some(&b""[..])));
        assert_eq!(reader.consumed(), 1);
        // The \r of \r\n counts towards the limit although it is not part of the line.
        assert_eq!(reader.read_line(), Err(LineTooLong));
        assert_eq!(reader.consumed(), 1);
        assert_eq!(reader.remaining(), 2);
    }
    {
        let mut reader = LineReader::new(b"ab\r\ncd\r\n", 2);
        assert_eq!(reader.read_line(), Err(LineTooLong));
        let mut reader = LineReader::new(b"ab\r\ncd\r\n", 3);
        assert_eq!(reader.read_line(), Ok(Some(&b"ab"[..])));
        assert_eq!(reader.read_line(), Ok(Some(&b"cd"[..])));
        assert_eq!(reader.read_line(), Ok(None));
        assert_eq!(reader.remaining(), 0);
    }
    {
        // Too long is too long even with the \n right behind the limit, and stays so on every retry.
        let mut reader = LineReader::new(b"abc\n", 2);
        assert_eq!(reader.read_line(), Err(LineTooLong));
        assert_eq!(reader.read_line(), Err(LineTooLong));
        assert_eq!(reader.consumed(), 0);
        // A buffer that ends exactly at the limit without a \n is not an error: more may come.
        let mut reader = LineReader::new(b"ab", 2);
        assert_eq!(reader.read_line(), Ok(None));
        assert_eq!(reader.consumed(), 0);
        let mut reader = LineReader::new(b"abc", 2);
        assert_eq!(reader.read_line(), Err(LineTooLong));
    }
    {
        // Only \n ends a line. A lone \r is data, and only one \r is taken off the end.
        let mut reader = LineReader::new(b"a\rb\n\rc\r\r\n\r", 1024);
        assert_eq!(reader.read_line(), Ok(Some(&b"a\rb"[..])));
        assert_eq!(reader.read_line(), Ok(Some(&b"\rc\r"[..])));
        assert_eq!(reader.read_line(), Ok(None));
        assert_eq!(reader.remaining(), 1);
        assert_eq!(reader.read_length(1), Ok(&b"\r"[..]));
        assert_eq!(reader.read_line(), Ok(None));
    }
    {
        // Lines are bytes: NUL and bytes above 0x7f pass through.
        let mut reader = LineReader::new(b"\0\xff\xfe\n", usize::MAX);
        assert_eq!(reader.read_line(), Ok(Some(&b"\0\xff\xfe"[..])));
        assert_eq!(reader.read_line(), Ok(None));
    }
    {
        // ReadLength: all or nothing, and no arithmetic overflow on absurd lengths.
        let mut reader = LineReader::new(b"abcdef", 0);
        assert_eq!(reader.read_length(7), Err(NotEnoughData));
        assert_eq!(reader.read_length(usize::MAX), Err(NotEnoughData));
        assert_eq!(reader.consumed(), 0);
        assert_eq!(reader.read_length(2), Ok(&b"ab"[..]));
        assert_eq!(reader.read_length(usize::MAX), Err(NotEnoughData));
        assert_eq!(reader.read_length(usize::MAX - 1), Err(NotEnoughData));
        assert_eq!(reader.read_length(5), Err(NotEnoughData));
        assert_eq!(reader.consumed(), 2);
        assert_eq!(reader.read_length(4), Ok(&b"cdef"[..]));
        assert_eq!(reader.remaining(), 0);
        assert_eq!(reader.consumed(), 6);
        // At the end, a length of 0 still succeeds and anything else fails.
        assert_eq!(reader.read_length(0), Ok(&b""[..]));
        assert_eq!(reader.read_length(1), Err(NotEnoughData));
        assert_eq!(reader.read_line(), Ok(None));
    }
    // The texts of Core's two exceptions.
    assert_eq!(
        LineTooLong.to_string(),
        "max_line_length exceeded by LineReader"
    );
    assert_eq!(NotEnoughData.to_string(), "Not enough data in buffer");
}

#[test]
fn date_edges() {
    // Leap days and the centuries that have none.
    assert_eq!(format_iso8601_date_time(68169600), "1972-02-29T00:00:00Z");
    assert_eq!(format_iso8601_date_time(951782400), "2000-02-29T00:00:00Z");
    assert_eq!(format_iso8601_date_time(1709164800), "2024-02-29T00:00:00Z");
    assert_eq!(format_iso8601_date_time(4107542400), "2100-03-01T00:00:00Z");
    assert_eq!(
        format_iso8601_date_time(-2203891200),
        "1900-03-01T00:00:00Z"
    );
    assert_eq!(
        format_iso8601_date_time(-11670955200),
        "1600-02-29T12:00:00Z"
    );
    assert_eq!(
        format_rfc1123_date_time(951782400),
        "Tue, 29 Feb 2000 00:00:00 GMT"
    );
    assert_eq!(
        format_rfc1123_date_time(-2203891200),
        "Thu, 01 Mar 1900 00:00:00 GMT"
    );
    assert_eq!(
        format_rfc1123_date_time(-11670955200),
        "Tue, 29 Feb 1600 12:00:00 GMT"
    );
    // The two examples in Core's source (`core:src/util/time.cpp:144`).
    assert_eq!(
        format_rfc1123_date_time(1248697733),
        "Mon, 27 Jul 2009 12:28:53 GMT"
    );
    assert_eq!(
        format_rfc1123_date_time(1717183084),
        "Fri, 31 May 2024 19:18:04 GMT"
    );
    // Day boundaries on both sides of the epoch.
    assert_eq!(format_iso8601_date_time(86399), "1970-01-01T23:59:59Z");
    assert_eq!(format_iso8601_date_time(86400), "1970-01-02T00:00:00Z");
    assert_eq!(format_iso8601_date_time(-86400), "1969-12-31T00:00:00Z");
    assert_eq!(format_iso8601_date_time(-86401), "1969-12-30T23:59:59Z");
    // Every weekday and every month name once: 1970-01-01 was a Thursday.
    let names = [
        "Thu, 01 Jan",
        "Fri, 02 Jan",
        "Sat, 03 Jan",
        "Sun, 04 Jan",
        "Mon, 05 Jan",
        "Tue, 06 Jan",
        "Wed, 07 Jan",
    ];
    for (day, name) in (0_i64..).zip(names) {
        assert_eq!(
            format_rfc1123_date_time(day * 86400),
            format!("{name} 1970 00:00:00 GMT")
        );
        // The same weekday 1000 weeks earlier, in 1950.
        assert_eq!(
            &format_rfc1123_date_time((day - 7000) * 86400)[..3],
            &name[..3]
        );
    }
    let firsts = [
        (0, "Thu, 01 Jan"),
        (31, "Sun, 01 Feb"),
        (59, "Sun, 01 Mar"),
        (90, "Wed, 01 Apr"),
        (120, "Fri, 01 May"),
        (151, "Mon, 01 Jun"),
        (181, "Wed, 01 Jul"),
        (212, "Sat, 01 Aug"),
        (243, "Tue, 01 Sep"),
        (273, "Thu, 01 Oct"),
        (304, "Sun, 01 Nov"),
        (334, "Tue, 01 Dec"),
    ];
    for (day, name) in firsts {
        assert_eq!(
            format_rfc1123_date_time(day * 86400 + 3661),
            format!("{name} 1970 01:01:01 GMT")
        );
    }

    // Years of fewer than four digits are zero padded in both formats.
    assert_eq!(
        format_iso8601_date_time(-62135596800),
        "0001-01-01T00:00:00Z"
    );
    assert_eq!(
        format_rfc1123_date_time(-62135596800),
        "Mon, 01 Jan 0001 00:00:00 GMT"
    );
    assert_eq!(
        format_iso8601_date_time(-30610224001),
        "0999-12-31T23:59:59Z"
    );
    assert_eq!(
        format_rfc1123_date_time(-30610224001),
        "Tue, 31 Dec 0999 23:59:59 GMT"
    );
    assert_eq!(
        format_iso8601_date_time(-62167219200),
        "0000-01-01T00:00:00Z"
    );

    // Where the HTTP date stops, the ISO date goes on: "%04i" is a minimum width that counts the sign.
    assert_eq!(format_rfc1123_date_time(i64::MIN), "");
    assert_eq!(
        format_iso8601_date_time(-62167219201),
        "-001-12-31T23:59:59Z"
    );
    assert_eq!(
        format_iso8601_date_time(-62198755200),
        "-001-01-01T00:00:00Z"
    );
    assert_eq!(
        format_iso8601_date_time(253402300800),
        "10000-01-01T00:00:00Z"
    );
    assert_eq!(
        format_iso8601_date_time(-1096193779200),
        "-32767-01-01T00:00:00Z"
    );
    assert_eq!(
        format_iso8601_date_time(-1096225401600),
        "-32768-01-01T00:00:00Z"
    );
}

/// What `FormatISO8601DateTime` prints outside the years a `std::chrono::year` can hold. The C++ standard
/// leaves these unspecified. The expected strings are what libstdc++'s arithmetic gives: they come from a
/// separate transliteration of the formulas in GCC's `<chrono>`, not from the Rust code, and Core's own
/// `FormatISO8601DateTime`, built with g++ 12.2, printed the same for each of them.
#[test]
fn iso8601_beyond_the_16_bit_year() {
    // The year is a 16-bit number and wraps around at both ends.
    assert_eq!(
        format_iso8601_date_time(971890963199),
        "32767-12-31T23:59:59Z"
    );
    assert_eq!(
        format_iso8601_date_time(971890963200),
        "-32768-01-01T00:00:00Z"
    );
    assert_eq!(
        format_iso8601_date_time(971922585600),
        "-32767-01-01T00:00:00Z"
    );
    assert_eq!(
        format_iso8601_date_time(-1096225401601),
        "32767-12-31T23:59:59Z"
    );
    // Year 33831 and year 65539: month and day are still right, the year is short by 65536.
    assert_eq!(
        format_iso8601_date_time(1005452697600),
        "-31705-07-13T00:00:00Z"
    );
    assert_eq!(
        format_iso8601_date_time(2006054640000),
        "0003-05-06T00:00:00Z"
    );
    // The last and first seconds for which month and day are right: 5 June 1471805 and 1 March -1468000.
    assert_eq!(
        format_iso8601_date_time(46383526022399),
        "30013-06-05T23:59:59Z"
    );
    assert_eq!(
        format_iso8601_date_time(-46387767571200),
        "-26208-03-01T00:00:00Z"
    );
    // One second further the 32-bit day arithmetic wraps: each end continues with the other end's date.
    assert_eq!(
        format_iso8601_date_time(46383526022400),
        "-26208-03-01T00:00:00Z"
    );
    assert_eq!(
        format_iso8601_date_time(-46387767571201),
        "30013-06-05T23:59:59Z"
    );
    // The ends of int64_t. The time of day is always right.
    assert_eq!(format_iso8601_date_time(i64::MAX), "23737-12-11T15:30:07Z");
    assert_eq!(format_iso8601_date_time(i64::MIN), "-19798-01-20T08:29:52Z");
    assert_eq!(
        format_iso8601_date_time(-9223372036854720001),
        "-19798-01-20T23:59:59Z"
    );
    assert_eq!(
        format_iso8601_date_time(-9223372036854720000),
        "-19798-01-21T00:00:00Z"
    );
}

// ---------------------------------------------------------------------------------------------------------
// Part 3: helpers added after the first port, Core's cases and then edge cases
// ---------------------------------------------------------------------------------------------------------

/// `core:src/test/util_tests.cpp:901`. Core's `width` defaults to 79 and its `indent` to 0
/// (`core:src/util/strencodings.h:147`).
#[test]
fn test_format_paragraph() {
    use rbw_coreutil::format_paragraph;

    assert_eq!(format_paragraph("", 79, 0), "");
    assert_eq!(format_paragraph("test", 79, 0), "test");
    assert_eq!(format_paragraph(" test", 79, 0), " test");
    assert_eq!(format_paragraph("test test", 79, 0), "test test");
    assert_eq!(format_paragraph("test test", 4, 0), "test\ntest");
    assert_eq!(format_paragraph("testerde test", 4, 0), "testerde\ntest");
    assert_eq!(format_paragraph("test test", 4, 4), "test\n    test");

    // Make sure we don't indent a fully-new line following a too-long line ending
    assert_eq!(
        format_paragraph("test test\nabc", 4, 4),
        "test\n    test\nabc"
    );

    assert_eq!(
        format_paragraph(
            "This_is_a_very_long_test_string_without_any_spaces_so_it_should_just_get_returned_as_is_despite_the_length until it gets here",
            79,
            0
        ),
        "This_is_a_very_long_test_string_without_any_spaces_so_it_should_just_get_returned_as_is_despite_the_length\nuntil it gets here"
    );

    // Test wrap length is exact
    assert_eq!(
        format_paragraph(
            "a b c d e f g h i j k l m n o p q r s t u v w x y z 1 2 3 4 5 6 7 8 9 a b c de f g h i j k l m n o p",
            79,
            0
        ),
        "a b c d e f g h i j k l m n o p q r s t u v w x y z 1 2 3 4 5 6 7 8 9 a b c de\nf g h i j k l m n o p"
    );
    assert_eq!(
        format_paragraph(
            "x\na b c d e f g h i j k l m n o p q r s t u v w x y z 1 2 3 4 5 6 7 8 9 a b c de f g h i j k l m n o p",
            79,
            0
        ),
        "x\na b c d e f g h i j k l m n o p q r s t u v w x y z 1 2 3 4 5 6 7 8 9 a b c de\nf g h i j k l m n o p"
    );
    // Indent should be included in length of lines
    assert_eq!(
        format_paragraph(
            "x\na b c d e f g h i j k l m n o p q r s t u v w x y z 1 2 3 4 5 6 7 8 9 a b c de f g h i j k l m n o p q r s t u v w x y z 0 1 2 3 4 5 6 7 8 9 a b c d e fg h i j k",
            79,
            4
        ),
        "x\na b c d e f g h i j k l m n o p q r s t u v w x y z 1 2 3 4 5 6 7 8 9 a b c de\n    f g h i j k l m n o p q r s t u v w x y z 0 1 2 3 4 5 6 7 8 9 a b c d e fg\n    h i j k"
    );

    assert_eq!(
        format_paragraph(
            "This is a very long test string. This is a second sentence in the very long test string.",
            79,
            0
        ),
        "This is a very long test string. This is a second sentence in the very long\ntest string."
    );
    assert_eq!(
        format_paragraph(
            "This is a very long test string.\nThis is a second sentence in the very long test string. This is a third sentence in the very long test string.",
            79,
            0
        ),
        "This is a very long test string.\nThis is a second sentence in the very long test string. This is a third\nsentence in the very long test string."
    );
    assert_eq!(
        format_paragraph(
            "This is a very long test string.\n\nThis is a second sentence in the very long test string. This is a third sentence in the very long test string.",
            79,
            0
        ),
        "This is a very long test string.\n\nThis is a second sentence in the very long test string. This is a third\nsentence in the very long test string."
    );
    assert_eq!(
        format_paragraph(
            "Testing that normal newlines do not get indented.\nLike here.",
            79,
            0
        ),
        "Testing that normal newlines do not get indented.\nLike here."
    );
}

/// What Core's cases leave out: trailing newlines and spaces, a width below the indent, and multi-byte text.
#[test]
fn format_paragraph_edges() {
    use rbw_coreutil::format_paragraph;

    // A trailing newline is kept; a lone newline too.
    assert_eq!(format_paragraph("a\n", 79, 0), "a\n");
    assert_eq!(format_paragraph("\n", 79, 0), "\n");
    assert_eq!(format_paragraph("\n\n", 0, 0), "\n\n");
    // The break consumes exactly one space; a second one starts the next line.
    assert_eq!(format_paragraph("ab  cd", 2, 0), "ab\n\ncd");
    assert_eq!(format_paragraph("ab cd ", 2, 0), "ab\ncd\n");
    // Width 0: every word on its own line, nothing lost.
    assert_eq!(format_paragraph("a b c", 0, 0), "a\nb\nc");
    // Core asserts `width >= indent`. Here the room is zero and each word still gets its line.
    assert_eq!(format_paragraph("aa bb cc", 1, 3), "aa\n   bb\n   cc");
    // Columns are bytes: "é" counts two, so "éé é" is seven wide.
    assert_eq!(format_paragraph("éé é", 7, 0), "éé é");
    assert_eq!(format_paragraph("éé é", 6, 0), "éé\né");
    // No input makes it panic, and no character is cut in half.
    for width in [0usize, 1, 2, 79, usize::MAX] {
        for indent in [0usize, 1, 7, 64] {
            for text in [
                "",
                " ",
                "\n",
                "a",
                "a b",
                " a  b \n c ",
                "ünïcödé text hére",
            ] {
                let wrapped = format_paragraph(text, width, indent);
                assert!(!wrapped.contains('\u{fffd}'), "{text:?} {width} {indent}");
            }
        }
    }
}
