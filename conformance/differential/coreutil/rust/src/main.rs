//! Differential driver, Rust side: runs every case of the corpus through rbw-coreutil and compares the result
//! with the line Bitcoin Core's own code printed for it (`driver.cpp`).
//!
//!     coreutil-differential <corpus> <core output>
//!
//! Prints a tally per operation and the first mismatches of each. Exit 0 only if every case agrees and the two
//! files have the same number of lines. A panic inside a ported function counts as a mismatch.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::ExitCode;
use std::str::from_utf8;

use rbw_coreutil::{
    CoreInt, LineReader, SafeChars, capitalize, decode_base64, encode_base64,
    format_iso8601_date_time, format_rfc1123_date_time, hex_str, is_hex, locale_independent_atoi,
    parse_fixed_point, replace_all, sanitize_bytes, sanitize_string, split, split_any,
    split_host_port, split_host_port_parts, timing_resistant_equal, to_integral, to_integral_hex,
    to_lower, to_upper, trim_bytes, trim_bytes_with, trim_string, trim_string_with, try_parse_hex,
    url_decode,
};

fn unhex(h: &str) -> Vec<u8> {
    h.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

fn text(h: &str) -> String {
    String::from_utf8(unhex(h)).unwrap()
}

fn opt_bytes(v: Option<Vec<u8>>) -> String {
    v.map_or_else(|| "N".to_owned(), |bytes| format!("S{}", hex(&bytes)))
}

fn list(v: &[&str]) -> String {
    let mut out = v.len().to_string();
    for s in v {
        out.push(',');
        out.push_str(&hex(s.as_bytes()));
    }
    out
}

fn to_int_as<T: CoreInt + ToString>(base: &str, s: &str) -> String {
    let v = if base == "16" {
        to_integral_hex::<T>(s)
    } else {
        to_integral::<T>(s)
    };
    v.map_or_else(|| "N".to_owned(), |v| v.to_string())
}

fn to_int(ty: &str, base: &str, s: &str) -> String {
    match ty {
        "i8" => to_int_as::<i8>(base, s),
        "i16" => to_int_as::<i16>(base, s),
        "i32" => to_int_as::<i32>(base, s),
        "i64" => to_int_as::<i64>(base, s),
        "u8" => to_int_as::<u8>(base, s),
        "u16" => to_int_as::<u16>(base, s),
        "u32" => to_int_as::<u32>(base, s),
        "u64" => to_int_as::<u64>(base, s),
        _ => "?type".to_owned(),
    }
}

fn atoi(ty: &str, s: &str) -> String {
    match ty {
        "i8" => locale_independent_atoi::<i8>(s).to_string(),
        "i16" => locale_independent_atoi::<i16>(s).to_string(),
        "i32" => locale_independent_atoi::<i32>(s).to_string(),
        "i64" => locale_independent_atoi::<i64>(s).to_string(),
        "u8" => locale_independent_atoi::<u8>(s).to_string(),
        "u16" => locale_independent_atoi::<u16>(s).to_string(),
        "u32" => locale_independent_atoi::<u32>(s).to_string(),
        "u64" => locale_independent_atoi::<u64>(s).to_string(),
        _ => "?type".to_owned(),
    }
}

fn lines(max: &str, buf: &[u8], script: &str) -> String {
    let mut reader = LineReader::new(buf, max.parse::<usize>().unwrap());
    let mut out = String::new();
    for op in script.split(',') {
        let tok = if op == "L" {
            match reader.read_line() {
                Ok(Some(line)) => format!("S{}", hex(line)),
                Ok(None) => "N".to_owned(),
                Err(e) => format!("E:{e}"),
            }
        } else {
            let len: usize = op[1..].parse().unwrap();
            match reader.read_length(len) {
                Ok(bytes) => format!("S{}", hex(bytes)),
                Err(e) => format!("E:{e}"),
            }
        };
        if !out.is_empty() {
            out.push(';');
        }
        write!(out, "{tok}/{}/{}", reader.consumed(), reader.remaining()).unwrap();
    }
    out
}

fn run(f: &[&str]) -> String {
    match f[0] {
        "is_hex" => u8::from(is_hex(&text(f[1]))).to_string(),
        "parse_hex" => opt_bytes(try_parse_hex(&text(f[1]))),
        "hex_str" => hex_str(&unhex(f[1])),
        "enc64" => encode_base64(&unhex(f[1])),
        "dec64" => opt_bytes(decode_base64(&text(f[1]))),
        "lower" => hex(to_lower(&text(f[1])).as_bytes()),
        "upper" => hex(to_upper(&text(f[1])).as_bytes()),
        "cap" => hex(capitalize(&text(f[1])).as_bytes()),
        "trim" => {
            let input = unhex(f[1]);
            let trimmed = trim_bytes(&input);
            if let Ok(s) = from_utf8(&input) {
                assert_eq!(
                    trim_string(s).as_bytes(),
                    trimmed,
                    "trim_string differs from trim_bytes"
                );
            }
            hex(trimmed)
        }
        "trimw" => {
            let (input, pattern) = (unhex(f[1]), unhex(f[2]));
            let trimmed = trim_bytes_with(&input, &pattern);
            if pattern.is_ascii()
                && let (Ok(s), Ok(p)) = (from_utf8(&input), from_utf8(&pattern))
            {
                assert_eq!(
                    trim_string_with(s, p).as_bytes(),
                    trimmed,
                    "trim_string_with differs"
                );
            }
            hex(trimmed)
        }
        "split" => list(&split(&text(f[1]), char::from(unhex(f[2])[0]))),
        "splitany" => list(&split_any(&text(f[1]), &text(f[2]))),
        "replace" => hex(replace_all(&text(f[1]), &text(f[2]), &text(f[3])).as_bytes()),
        "san" => {
            let input = unhex(f[1]);
            let rule = match f[2] {
                "0" => SafeChars::Default,
                "1" => SafeChars::UaComment,
                "2" => SafeChars::Filename,
                _ => SafeChars::Uri,
            };
            let sanitized = sanitize_bytes(&input, rule);
            if let Ok(s) = from_utf8(&input) {
                assert_eq!(
                    sanitize_string(s, rule),
                    sanitized,
                    "sanitize_string differs from sanitize_bytes"
                );
            }
            hex(sanitized.as_bytes())
        }
        "toint" => to_int(f[1], f[2], &text(f[3])),
        "atoi" => atoi(f[1], &text(f[2])),
        "fixed" => parse_fixed_point(&text(f[1]), f[2].parse().unwrap())
            .map_or_else(|| "N".to_owned(), |v| v.to_string()),
        "iso" | "iso_ub" => format_iso8601_date_time(f[1].parse().unwrap()),
        "rfc" => format_rfc1123_date_time(f[1].parse().unwrap()),
        "tre" => u8::from(timing_resistant_equal(&unhex(f[1]), &unhex(f[2]))).to_string(),
        "url" => hex(&url_decode(&unhex(f[1]))),
        "hostport" => {
            let input = text(f[1]);
            let parts = split_host_port_parts(&input);
            let view = parts.valid.then(|| (parts.host.clone(), parts.port));
            assert_eq!(
                split_host_port(&input),
                view,
                "split_host_port is not the view of the parts"
            );
            format!(
                "{},{},{}",
                u8::from(parts.valid),
                hex(parts.host.as_bytes()),
                parts
                    .port
                    .map_or_else(|| "-".to_owned(), |port| port.to_string())
            )
        }
        "lines" => lines(f[1], &unhex(f[2]), f[3]),
        _ => "?op".to_owned(),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let [_, corpus_path, core_path] = args.as_slice() else {
        eprintln!("usage: coreutil-differential <corpus> <core output>");
        return ExitCode::from(2);
    };
    let (Ok(corpus), Ok(core_out)) = (
        fs::read_to_string(corpus_path),
        fs::read_to_string(core_path),
    ) else {
        eprintln!("cannot read the corpus or the Core output");
        return ExitCode::from(2);
    };
    let cases: Vec<&str> = corpus.split('\n').collect();
    let expected: Vec<&str> = core_out.split('\n').collect();

    let mut report = String::new();
    let lengths_differ = cases.len() != expected.len();
    if lengths_differ {
        writeln!(
            report,
            "LENGTHS DIFFER: {} cases, {} lines from Core",
            cases.len(),
            expected.len()
        )
        .unwrap();
    }
    // The panic of a ported function is reported as the result "PANIC"; keep its backtrace off the terminal.
    std::panic::set_hook(Box::new(|_| {}));
    let mut tally: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut details = String::new();
    for (case, core) in cases.iter().zip(&expected) {
        if case.is_empty() {
            continue;
        }
        let fields: Vec<&str> = case.split('\t').collect();
        let rust =
            catch_unwind(AssertUnwindSafe(|| run(&fields))).unwrap_or_else(|_| "PANIC".to_owned());
        let entry = tally.entry(fields[0].to_owned()).or_default();
        entry.0 += 1;
        if rust != *core {
            entry.1 += 1;
            if entry.1 <= 12 {
                writeln!(
                    details,
                    "MISMATCH {case}\n    rust: {rust}\n    core: {core}"
                )
                .unwrap();
            }
        }
    }
    let (mut total, mut bad) = (0, 0);
    for (op, (n, mismatches)) in &tally {
        // An operation named `*_ub` holds inputs for which Core's own C++ has undefined behaviour (signed
        // overflow): what it prints depends on the compiler, so a difference there is shown, not counted.
        if op.ends_with("_ub") {
            writeln!(
                report,
                "{op}: {n} cases, {mismatches} mismatches (not counted)"
            )
            .unwrap();
            continue;
        }
        writeln!(report, "{op}: {n} cases, {mismatches} mismatches").unwrap();
        total += n;
        bad += mismatches;
    }
    report.push_str(&details);
    print!("{report}");
    if bad == 0 && !lengths_differ && total > 0 {
        println!("DIFFERENTIAL-AGREES: {total} cases identical");
        ExitCode::SUCCESS
    } else {
        println!("DIFFERENTIAL-DIFFERS: {bad} of {total} cases differ");
        ExitCode::FAILURE
    }
}
