//! Bitcoin Core v32.1's `argsman_tests.cpp`, one Rust test per Core test case under Core's name in snake
//! case, with Core's inputs and expected values in Core's order.
//!
//! `util_ArgsMerge` and `util_ChainMerge` are in `merge_oracles.rs`. Where a Core assertion has no
//! counterpart here, a comment at its place says why.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rbw_args::{ArgsManager, ChainType, OptionsCategory, SettingsFileError, SettingsValue};

/// A directory of this test's own under the target directory, removed when the test ends. It stands for
/// `m_path_root` of Core's `BasicTestingSetup`.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("rbw-args-core-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        // The canonical spelling, so that the path is the same before and after Core's normalization.
        TempDir(fs::canonicalize(&path).unwrap())
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `core:src/test/argsman_tests.cpp:27`. Paths are compared as their bytes, as `fs::path` compares them:
/// `a/` is not `a`.
#[test]
fn util_datadir() {
    let root = TempDir::new("util_datadir");
    // Use local args variable instead of m_args to avoid making assumptions about test setup
    let mut args = ArgsManager::new();
    args.force_set_arg("-datadir", root.path().as_os_str().as_bytes());

    let dd_norm = args.get_data_dir_base().unwrap();
    assert_eq!(dd_norm.as_os_str(), root.path().as_os_str());
    assert!(dd_norm.is_absolute());

    for suffix in ["/", "/.", "/./", "/.//"] {
        let mut datadir = dd_norm.as_os_str().as_bytes().to_vec();
        datadir.extend_from_slice(suffix.as_bytes());
        args.force_set_arg("-datadir", datadir);
        args.clear_path_cache();
        assert_eq!(
            dd_norm.as_os_str(),
            args.get_data_dir_base().unwrap().as_os_str(),
            "suffix {suffix}"
        );
    }
}

/// `TestArgsManager::SetupArgs` (`core:src/test/argsman_tests.cpp:58`).
fn setup_args(args: &mut ArgsManager, list: &[(&str, u32)]) {
    for (name, flags) in list {
        args.add_arg(name, "", *flags, OptionsCategory::Options)
            .unwrap();
    }
}

/// `TestArgsManager::ReadConfigString` (`core:src/test/argsman_tests.cpp:54`), which requires success.
fn read_config_string(args: &mut ArgsManager, config: &str) {
    args.read_config_string(config.as_bytes()).unwrap();
}

/// The string a getter returned, for comparing with Core's `std::string` expectations.
fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap()
}

/// `GetArg(arg, default)` as text.
fn get_arg(args: &ArgsManager, arg: &str, default: &str) -> String {
    text(args.get_arg_or(arg, default).unwrap())
}

/// `GetArgs(arg)` as text.
fn get_args(args: &ArgsManager, arg: &str) -> Vec<String> {
    args.get_args(arg).unwrap().into_iter().map(text).collect()
}

/// A key of the settings maps, which are keyed by bytes.
fn key(k: &str) -> &[u8] {
    k.as_bytes()
}

const ANY: u32 = ArgsManager::ALLOW_ANY;

/// `CheckValueTest::Expect` (`core:src/test/argsman_tests.cpp:73`).
struct Expect {
    setting: SettingsValue,
    default_string: bool,
    default_int: bool,
    default_bool: bool,
    string_value: Option<&'static str>,
    int_value: Option<i64>,
    bool_value: Option<bool>,
    list_value: Option<Vec<&'static str>>,
    error: Option<&'static str>,
}

impl Expect {
    fn new(setting: SettingsValue) -> Self {
        Expect {
            setting,
            default_string: false,
            default_int: false,
            default_bool: false,
            string_value: None,
            int_value: None,
            bool_value: None,
            list_value: None,
            error: None,
        }
    }
    fn default_string(mut self) -> Self {
        self.default_string = true;
        self
    }
    fn default_int(mut self) -> Self {
        self.default_int = true;
        self
    }
    fn default_bool(mut self) -> Self {
        self.default_bool = true;
        self
    }
    fn string(mut self, s: &'static str) -> Self {
        self.string_value = Some(s);
        self
    }
    fn int(mut self, i: i64) -> Self {
        self.int_value = Some(i);
        self
    }
    fn bool(mut self, b: bool) -> Self {
        self.bool_value = Some(b);
        self
    }
    fn list(mut self, m: &[&'static str]) -> Self {
        self.list_value = Some(m.to_vec());
        self
    }
}

/// `CheckValueTest::CheckValue` (`core:src/test/argsman_tests.cpp:95`).
fn check_value(flags: u32, arg: Option<&str>, expect: &Expect) {
    let mut test = ArgsManager::new();
    setup_args(&mut test, &[("-value", flags)]);
    let mut argv = vec!["ignored"];
    argv.extend(arg);
    let result = test.parse_parameters(&argv);
    let success = result.is_ok();

    assert_eq!(test.get_setting("-value").write(), expect.setting.write());
    let settings_list = test.get_settings_list("-value");
    if expect.setting.is_null() || expect.setting.is_false() {
        assert_eq!(settings_list.len(), 0);
    } else {
        assert_eq!(settings_list.len(), 1);
        assert_eq!(settings_list[0].write(), expect.setting.write());
    }

    if let Some(error) = expect.error {
        assert!(!success);
        assert!(result.unwrap_err().to_string().contains(error));
    } else {
        // Core also checks that `error` is still empty; a `Result` has no error when it is `Ok`.
        assert!(success);
    }

    if expect.default_string {
        assert_eq!(get_arg(&test, "-value", "zzzzz"), "zzzzz");
    } else if let Some(string_value) = expect.string_value {
        assert_eq!(get_arg(&test, "-value", "zzzzz"), string_value);
    } else {
        assert!(!success);
    }

    if expect.default_int {
        assert_eq!(test.get_int_arg_or("-value", 99999).unwrap(), 99999);
    } else if let Some(int_value) = expect.int_value {
        assert_eq!(test.get_int_arg_or("-value", 99999).unwrap(), int_value);
    } else {
        assert!(!success);
    }

    if expect.default_bool {
        assert!(!test.get_bool_arg_or("-value", false).unwrap());
        assert!(test.get_bool_arg_or("-value", true).unwrap());
    } else if let Some(bool_value) = expect.bool_value {
        assert_eq!(test.get_bool_arg_or("-value", false).unwrap(), bool_value);
        assert_eq!(test.get_bool_arg_or("-value", true).unwrap(), bool_value);
    } else {
        assert!(!success);
    }

    if let Some(list_value) = &expect.list_value {
        assert_eq!(&get_args(&test, "-value"), list_value);
    } else {
        assert!(!success);
    }
}

/// `core:src/test/argsman_tests.cpp:155`.
#[test]
fn util_check_value() {
    let null = SettingsValue::NULL;
    let f = || SettingsValue::bool(false);
    let t = || SettingsValue::bool(true);
    let s = |value: &str| SettingsValue::str(value);

    check_value(
        ANY,
        None,
        &Expect::new(null)
            .default_string()
            .default_int()
            .default_bool()
            .list(&[]),
    );
    check_value(
        ANY,
        Some("-novalue"),
        &Expect::new(f()).string("0").int(0).bool(false).list(&[]),
    );
    check_value(
        ANY,
        Some("-novalue="),
        &Expect::new(f()).string("0").int(0).bool(false).list(&[]),
    );
    check_value(
        ANY,
        Some("-novalue=0"),
        &Expect::new(t()).string("1").int(1).bool(true).list(&["1"]),
    );
    check_value(
        ANY,
        Some("-novalue=1"),
        &Expect::new(f()).string("0").int(0).bool(false).list(&[]),
    );
    check_value(
        ANY,
        Some("-novalue=2"),
        &Expect::new(f()).string("0").int(0).bool(false).list(&[]),
    );
    check_value(
        ANY,
        Some("-novalue=abc"),
        &Expect::new(t()).string("1").int(1).bool(true).list(&["1"]),
    );
    check_value(
        ANY,
        Some("-value"),
        &Expect::new(s("")).string("").int(0).bool(true).list(&[""]),
    );
    check_value(
        ANY,
        Some("-value="),
        &Expect::new(s("")).string("").int(0).bool(true).list(&[""]),
    );
    check_value(
        ANY,
        Some("-value=0"),
        &Expect::new(s("0"))
            .string("0")
            .int(0)
            .bool(false)
            .list(&["0"]),
    );
    check_value(
        ANY,
        Some("-value=1"),
        &Expect::new(s("1"))
            .string("1")
            .int(1)
            .bool(true)
            .list(&["1"]),
    );
    check_value(
        ANY,
        Some("-value=2"),
        &Expect::new(s("2"))
            .string("2")
            .int(2)
            .bool(true)
            .list(&["2"]),
    );
    check_value(
        ANY,
        Some("-value=abc"),
        &Expect::new(s("abc"))
            .string("abc")
            .int(0)
            .bool(false)
            .list(&["abc"]),
    );
}

/// `NoIncludeConfTest::Parse` (`core:src/test/argsman_tests.cpp:175`): the error text, empty on success.
fn no_include_conf_parse(arg: &str) -> String {
    let mut test = ArgsManager::new();
    setup_args(&mut test, &[("-includeconf", ANY)]);
    match test.parse_parameters(&["ignored", arg]) {
        Ok(()) => String::new(),
        Err(e) => e.to_string(),
    }
}

/// `core:src/test/argsman_tests.cpp:186`.
#[test]
fn util_no_include_conf() {
    assert_eq!(no_include_conf_parse("-noincludeconf"), "");
    assert_eq!(
        no_include_conf_parse("-includeconf"),
        "-includeconf cannot be used from commandline; -includeconf=\"\""
    );
    assert_eq!(
        no_include_conf_parse("-includeconf=file"),
        "-includeconf cannot be used from commandline; -includeconf=\"file\""
    );
}

/// `core:src/test/argsman_tests.cpp:193`.
#[test]
fn util_parse_parameters() {
    let mut test_args = ArgsManager::new();
    let argv_test = [
        "-ignored",
        "-a",
        "-b",
        "-ccc=argument",
        "-ccc=multiple",
        "f",
        "-d=e",
    ];

    setup_args(
        &mut test_args,
        &[("-a", ANY), ("-b", ANY), ("-ccc", ANY), ("-d", ANY)],
    );
    test_args.parse_parameters(&argv_test[..0]).unwrap();
    assert!(test_args.settings().command_line_options.is_empty());
    assert!(test_args.settings().ro_config.is_empty());

    test_args.parse_parameters(&argv_test[..1]).unwrap();
    assert!(test_args.settings().command_line_options.is_empty());
    assert!(test_args.settings().ro_config.is_empty());

    test_args.parse_parameters(&argv_test).unwrap();
    // expectation: -ignored is ignored (program name argument),
    // -a, -b and -ccc end up in map, -d ignored because it is after
    // a non-option argument (non-GNU option parsing)
    assert!(test_args.is_arg_set("-a"));
    assert!(test_args.is_arg_set("-b"));
    assert!(test_args.is_arg_set("-ccc"));
    assert!(!test_args.is_arg_set("f"));
    assert!(!test_args.is_arg_set("-d"));
    {
        let s = test_args.settings();
        assert!(s.command_line_options.len() == 3);
        assert!(s.ro_config.is_empty());
        assert!(s.command_line_options.contains_key(key("a")));
        assert!(s.command_line_options.contains_key(key("b")));
        assert!(s.command_line_options.contains_key(key("ccc")));
        assert!(!s.command_line_options.contains_key(key("f")));
        assert!(!s.command_line_options.contains_key(key("d")));

        let a = &s.command_line_options[key("a")];
        let ccc = &s.command_line_options[key("ccc")];
        assert!(a.len() == 1);
        assert!(a.first().unwrap().get_str().unwrap().is_empty());
        assert!(ccc.len() == 2);
        assert!(ccc.first().unwrap().get_str().unwrap() == "argument");
        assert!(ccc.last().unwrap().get_str().unwrap() == "multiple");
    }
    assert!(test_args.get_args("-ccc").unwrap().len() == 2);
}

/// `core:src/test/argsman_tests.cpp:244`.
#[test]
fn util_parse_invalid_parameters() {
    let mut test = ArgsManager::new();
    setup_args(&mut test, &[("-registered", ANY)]);

    test.parse_parameters(&["ignored", "-registered"]).unwrap();

    let error = test
        .parse_parameters(&["ignored", "-unregistered"])
        .unwrap_err();
    assert_eq!(error.to_string(), "Invalid parameter -unregistered");

    // Make sure registered parameters prefixed with a chain type trigger errors.
    // (Previously, they were accepted and ignored.)
    let error = test
        .parse_parameters(&["ignored", "-test.registered"])
        .unwrap_err();
    assert_eq!(error.to_string(), "Invalid parameter -test.registered");
}

/// `TestParse` (`core:src/test/argsman_tests.cpp:265`).
fn test_parse(str: &str, expected_bool: bool, expected_int: i64) {
    let mut test = ArgsManager::new();
    setup_args(&mut test, &[("-value", ANY)]);
    let arg = format!("-value={str}");
    test.parse_parameters(&["ignored", &arg]).unwrap();
    assert_eq!(
        test.get_bool_arg_or("-value", false).unwrap(),
        expected_bool
    );
    assert_eq!(test.get_bool_arg_or("-value", true).unwrap(), expected_bool);
    assert_eq!(test.get_int_arg_or("-value", 99998).unwrap(), expected_int);
    assert_eq!(test.get_int_arg_or("-value", 99999).unwrap(), expected_int);
}

/// Test bool and int parsing. `core:src/test/argsman_tests.cpp:280`.
#[test]
fn util_arg_parsing() {
    // Some of these cases could be ambiguous or surprising to users, and might
    // be worth triggering errors or warnings in the future. But for now basic
    // test coverage is useful to avoid breaking backwards compatibility
    // unintentionally.
    test_parse("", true, 0);
    test_parse(" ", false, 0);
    test_parse("0", false, 0);
    test_parse("0 ", false, 0);
    test_parse(" 0", false, 0);
    test_parse("+0", false, 0);
    test_parse("-0", false, 0);
    test_parse("5", true, 5);
    test_parse("5 ", true, 5);
    test_parse(" 5", true, 5);
    test_parse("+5", true, 5);
    test_parse("-5", true, -5);
    test_parse("0 5", false, 0);
    test_parse("5 0", true, 5);
    test_parse("050", true, 50);
    test_parse("0.", false, 0);
    test_parse("5.", true, 5);
    test_parse("0.0", false, 0);
    test_parse("0.5", false, 0);
    test_parse("5.0", true, 5);
    test_parse("5.5", true, 5);
    test_parse("x", false, 0);
    test_parse("x0", false, 0);
    test_parse("x5", false, 0);
    test_parse("0x", false, 0);
    test_parse("5x", true, 5);
    test_parse("0x5", false, 0);
    test_parse("false", false, 0);
    test_parse("true", false, 0);
    test_parse("yes", false, 0);
    test_parse("no", false, 0);
}

/// `core:src/test/argsman_tests.cpp:319`.
#[test]
fn util_get_bool_arg() {
    let mut test_args = ArgsManager::new();
    let argv_test = [
        "ignored", "-a", "-nob", "-c=0", "-d=1", "-e=false", "-f=true",
    ];
    setup_args(
        &mut test_args,
        &[
            ("-a", ANY),
            ("-b", ANY),
            ("-c", ANY),
            ("-d", ANY),
            ("-e", ANY),
            ("-f", ANY),
        ],
    );
    test_args.parse_parameters(&argv_test).unwrap();

    // Each letter should be set.
    for opt in "abcdef".chars() {
        assert!(test_args.is_arg_set(&format!("-{opt}")));
    }

    // Nothing else should be in the map
    assert!(test_args.settings().command_line_options.len() == 6);
    assert!(test_args.settings().ro_config.is_empty());

    // The -no prefix should get stripped on the way in.
    assert!(!test_args.is_arg_set("-nob"));

    // The -b option is flagged as negated, and nothing else is
    assert!(test_args.is_arg_negated("-b"));
    assert!(!test_args.is_arg_negated("-a"));

    // Check expected values.
    assert!(test_args.get_bool_arg_or("-a", false).unwrap());
    assert!(!test_args.get_bool_arg_or("-b", true).unwrap());
    assert!(!test_args.get_bool_arg_or("-c", true).unwrap());
    assert!(test_args.get_bool_arg_or("-d", false).unwrap());
    assert!(!test_args.get_bool_arg_or("-e", true).unwrap());
    assert!(!test_args.get_bool_arg_or("-f", true).unwrap());
}

/// `core:src/test/argsman_tests.cpp:361`.
#[test]
fn util_get_bool_arg_edge_cases() {
    // Test some awful edge cases that hopefully no user will ever exercise.
    let mut test_args = ArgsManager::new();

    // Params test
    let argv_test = ["ignored", "-nofoo", "-foo", "-nobar=0"];
    setup_args(&mut test_args, &[("-foo", ANY), ("-bar", ANY)]);
    test_args.parse_parameters(&argv_test).unwrap();

    // This was passed twice, second one overrides the negative setting.
    assert!(!test_args.is_arg_negated("-foo"));
    assert!(get_arg(&test_args, "-foo", "xxx").is_empty());

    // A double negative is a positive, and not marked as negated.
    assert!(!test_args.is_arg_negated("-bar"));
    assert!(get_arg(&test_args, "-bar", "xxx") == "1");

    // Config test
    let conf_test = "nofoo=1\nfoo=1\nnobar=0\n";
    test_args.parse_parameters(&argv_test[..1]).unwrap();
    read_config_string(&mut test_args, conf_test);

    // This was passed twice, second one overrides the negative setting,
    // and the value.
    assert!(!test_args.is_arg_negated("-foo"));
    assert!(get_arg(&test_args, "-foo", "xxx") == "1");

    // A double negative is a positive, and does not count as negated.
    assert!(!test_args.is_arg_negated("-bar"));
    assert!(get_arg(&test_args, "-bar", "xxx") == "1");

    // Combined test
    let combo_test_args = ["ignored", "-nofoo", "-bar"];
    let combo_test_conf = "foo=1\nnobar=1\n";
    test_args.parse_parameters(&combo_test_args).unwrap();
    read_config_string(&mut test_args, combo_test_conf);

    // Command line overrides, but doesn't erase old setting
    assert!(test_args.is_arg_negated("-foo"));
    assert!(get_arg(&test_args, "-foo", "xxx") == "0");
    assert!(get_args(&test_args, "-foo").is_empty());

    // Command line overrides, but doesn't erase old setting
    assert!(!test_args.is_arg_negated("-bar"));
    assert!(get_arg(&test_args, "-bar", "xxx").is_empty());
    assert!(get_args(&test_args, "-bar").len() == 1);
    assert!(get_args(&test_args, "-bar").first().unwrap().is_empty());
}

/// `core:src/test/argsman_tests.cpp:414`.
#[test]
fn util_read_config_stream() {
    let str_config = concat!(
        "a=\n",
        "b=1\n",
        "ccc=argument\n",
        "ccc=multiple\n",
        "d=e\n",
        "nofff=1\n",
        "noggg=0\n",
        "h=1\n",
        "noh=1\n",
        "noi=1\n",
        "i=1\n",
        "sec1.ccc=extend1\n",
        "\n",
        "[sec1]\n",
        "ccc=extend2\n",
        "d=eee\n",
        "h=1\n",
        "[sec2]\n",
        "ccc=extend3\n",
        "iii=2\n",
    );

    let mut test_args = ArgsManager::new();
    let a = ("-a", ANY);
    let b = ("-b", ANY);
    let ccc = ("-ccc", ANY);
    let d = ("-d", ANY);
    let e = ("-e", ANY);
    let fff = ("-fff", ANY);
    let ggg = ("-ggg", ANY);
    let h = ("-h", ANY);
    let i = ("-i", ANY);
    let iii = ("-iii", ANY);
    setup_args(&mut test_args, &[a, b, ccc, d, e, fff, ggg, h, i, iii]);

    read_config_string(&mut test_args, str_config);
    // expectation: a, b, ccc, d, fff, ggg, h, i end up in map
    // so do sec1.ccc, sec1.d, sec1.h, sec2.ccc, sec2.iii

    {
        let s = test_args.settings();
        assert!(s.command_line_options.is_empty());
        assert!(s.ro_config.len() == 3);
        assert!(s.ro_config[key("")].len() == 8);
        assert!(s.ro_config[key("sec1")].len() == 3);
        assert!(s.ro_config[key("sec2")].len() == 2);

        assert!(s.ro_config[key("")].contains_key(key("a")));
        assert!(s.ro_config[key("")].contains_key(key("b")));
        assert!(s.ro_config[key("")].contains_key(key("ccc")));
        assert!(s.ro_config[key("")].contains_key(key("d")));
        assert!(s.ro_config[key("")].contains_key(key("fff")));
        assert!(s.ro_config[key("")].contains_key(key("ggg")));
        assert!(s.ro_config[key("")].contains_key(key("h")));
        assert!(s.ro_config[key("")].contains_key(key("i")));
        assert!(s.ro_config[key("sec1")].contains_key(key("ccc")));
        assert!(s.ro_config[key("sec1")].contains_key(key("h")));
        assert!(s.ro_config[key("sec2")].contains_key(key("ccc")));
        assert!(s.ro_config[key("sec2")].contains_key(key("iii")));
    }

    assert!(test_args.is_arg_set("-a"));
    assert!(test_args.is_arg_set("-b"));
    assert!(test_args.is_arg_set("-ccc"));
    assert!(test_args.is_arg_set("-d"));
    assert!(test_args.is_arg_set("-fff"));
    assert!(test_args.is_arg_set("-ggg"));
    assert!(test_args.is_arg_set("-h"));
    assert!(test_args.is_arg_set("-i"));
    assert!(!test_args.is_arg_set("-zzz"));
    assert!(!test_args.is_arg_set("-iii"));

    assert_eq!(get_arg(&test_args, "-a", "xxx"), "");
    assert_eq!(get_arg(&test_args, "-b", "xxx"), "1");
    assert_eq!(get_arg(&test_args, "-ccc", "xxx"), "argument");
    assert_eq!(get_arg(&test_args, "-d", "xxx"), "e");
    assert_eq!(get_arg(&test_args, "-fff", "xxx"), "0");
    assert_eq!(get_arg(&test_args, "-ggg", "xxx"), "1");
    assert_eq!(get_arg(&test_args, "-h", "xxx"), "0");
    assert_eq!(get_arg(&test_args, "-i", "xxx"), "1");
    assert_eq!(get_arg(&test_args, "-zzz", "xxx"), "xxx");
    assert_eq!(get_arg(&test_args, "-iii", "xxx"), "xxx");

    for def in [false, true] {
        let get_bool = |arg: &str| test_args.get_bool_arg_or(arg, def).unwrap();
        assert!(get_bool("-a"));
        assert!(get_bool("-b"));
        assert!(!get_bool("-ccc"));
        assert!(!get_bool("-d"));
        assert!(!get_bool("-fff"));
        assert!(get_bool("-ggg"));
        assert!(!get_bool("-h"));
        assert!(get_bool("-i"));
        assert!(get_bool("-zzz") == def);
        assert!(get_bool("-iii") == def);
    }

    assert!(get_args(&test_args, "-a").len() == 1);
    assert!(get_args(&test_args, "-a").first().unwrap().is_empty());
    assert!(get_args(&test_args, "-b").len() == 1);
    assert!(get_args(&test_args, "-b").first().unwrap() == "1");
    assert!(get_args(&test_args, "-ccc").len() == 2);
    assert!(get_args(&test_args, "-ccc").first().unwrap() == "argument");
    assert!(get_args(&test_args, "-ccc").last().unwrap() == "multiple");
    assert!(get_args(&test_args, "-fff").is_empty());
    assert!(get_args(&test_args, "-nofff").is_empty());
    assert!(get_args(&test_args, "-ggg").len() == 1);
    assert!(get_args(&test_args, "-ggg").first().unwrap() == "1");
    assert!(get_args(&test_args, "-noggg").is_empty());
    assert!(get_args(&test_args, "-h").is_empty());
    assert!(get_args(&test_args, "-noh").is_empty());
    assert!(get_args(&test_args, "-i").len() == 1);
    assert!(get_args(&test_args, "-i").first().unwrap() == "1");
    assert!(get_args(&test_args, "-noi").is_empty());
    assert!(get_args(&test_args, "-zzz").is_empty());

    assert!(!test_args.is_arg_negated("-a"));
    assert!(!test_args.is_arg_negated("-b"));
    assert!(!test_args.is_arg_negated("-ccc"));
    assert!(!test_args.is_arg_negated("-d"));
    assert!(test_args.is_arg_negated("-fff"));
    assert!(!test_args.is_arg_negated("-ggg"));
    assert!(test_args.is_arg_negated("-h")); // last setting takes precedence
    assert!(!test_args.is_arg_negated("-i")); // last setting takes precedence
    assert!(!test_args.is_arg_negated("-zzz"));

    // Test sections work
    test_args.select_config_network("sec1");

    // same as original
    assert_eq!(get_arg(&test_args, "-a", "xxx"), "");
    assert_eq!(get_arg(&test_args, "-b", "xxx"), "1");
    assert_eq!(get_arg(&test_args, "-fff", "xxx"), "0");
    assert_eq!(get_arg(&test_args, "-ggg", "xxx"), "1");
    assert_eq!(get_arg(&test_args, "-zzz", "xxx"), "xxx");
    assert_eq!(get_arg(&test_args, "-iii", "xxx"), "xxx");
    // d is overridden
    assert!(get_arg(&test_args, "-d", "xxx") == "eee");
    // section-specific setting
    assert!(get_arg(&test_args, "-h", "xxx") == "1");
    // section takes priority for multiple values
    assert!(get_arg(&test_args, "-ccc", "xxx") == "extend1");
    // check multiple values works
    assert_eq!(
        get_args(&test_args, "-ccc"),
        ["extend1", "extend2", "argument", "multiple"]
    );

    test_args.select_config_network("sec2");

    // same as original
    assert!(get_arg(&test_args, "-a", "xxx").is_empty());
    assert!(get_arg(&test_args, "-b", "xxx") == "1");
    assert!(get_arg(&test_args, "-d", "xxx") == "e");
    assert!(get_arg(&test_args, "-fff", "xxx") == "0");
    assert!(get_arg(&test_args, "-ggg", "xxx") == "1");
    assert!(get_arg(&test_args, "-zzz", "xxx") == "xxx");
    assert!(get_arg(&test_args, "-h", "xxx") == "0");
    // section-specific setting
    assert!(get_arg(&test_args, "-iii", "xxx") == "2");
    // section takes priority for multiple values
    assert!(get_arg(&test_args, "-ccc", "xxx") == "extend3");
    // check multiple values works
    assert_eq!(
        get_args(&test_args, "-ccc"),
        ["extend3", "argument", "multiple"]
    );

    // Test section only options

    let ccc2 = ("-ccc", ANY | ArgsManager::NETWORK_ONLY);
    let d2 = ("-d", ANY | ArgsManager::NETWORK_ONLY);
    let h2 = ("-h", ANY | ArgsManager::NETWORK_ONLY);
    test_args.clear_args();
    setup_args(&mut test_args, &[a, b, ccc2, d2, e, fff, ggg, h2, i, iii]);
    read_config_string(&mut test_args, str_config);

    // ChainTypeToString(ChainType::MAIN)
    test_args.select_config_network("main");
    assert!(get_arg(&test_args, "-d", "xxx") == "e");
    assert!(get_args(&test_args, "-ccc").len() == 2);
    assert!(get_arg(&test_args, "-h", "xxx") == "0");

    test_args.select_config_network("sec1");
    assert!(get_arg(&test_args, "-d", "xxx") == "eee");
    assert!(get_args(&test_args, "-d").len() == 1);
    assert!(get_args(&test_args, "-ccc").len() == 2);
    assert!(get_arg(&test_args, "-h", "xxx") == "1");

    test_args.select_config_network("sec2");
    assert!(get_arg(&test_args, "-d", "xxx") == "xxx");
    assert!(get_args(&test_args, "-d").is_empty());
    assert!(get_args(&test_args, "-ccc").len() == 1);
    assert!(get_arg(&test_args, "-h", "xxx") == "0");
}

/// `core:src/test/argsman_tests.cpp:607`.
#[test]
fn util_get_arg() {
    let mut test_args = ArgsManager::new();
    {
        let strs = |values: &[&str]| -> Vec<SettingsValue> {
            values.iter().map(|v| SettingsValue::str(*v)).collect()
        };
        let s = test_args.settings_mut();
        s.command_line_options.clear();
        s.command_line_options
            .insert("strtest1".into(), strs(&["string..."]));
        // strtest2 undefined on purpose
        s.command_line_options
            .insert("inttest1".into(), strs(&["12345"]));
        s.command_line_options
            .insert("inttest2".into(), strs(&["81985529216486895"]));
        // inttest3 undefined on purpose
        s.command_line_options
            .insert("booltest1".into(), strs(&[""]));
        // booltest2 undefined on purpose
        s.command_line_options
            .insert("booltest3".into(), strs(&["0"]));
        s.command_line_options
            .insert("booltest4".into(), strs(&["1"]));

        // priorities
        s.command_line_options
            .insert("pritest1".into(), strs(&["a", "b"]));
        let default_section = s.ro_config.entry("".into()).or_default();
        default_section.insert("pritest2".into(), strs(&["a", "b"]));
        s.command_line_options
            .insert("pritest3".into(), strs(&["a"]));
        default_section.insert("pritest3".into(), strs(&["b"]));
        s.command_line_options
            .insert("pritest4".into(), strs(&["a", "b"]));
        default_section.insert("pritest4".into(), strs(&["c", "d"]));
    }

    assert_eq!(get_arg(&test_args, "strtest1", "default"), "string...");
    assert_eq!(get_arg(&test_args, "strtest2", "default"), "default");
    assert_eq!(test_args.get_int_arg_or("inttest1", -1).unwrap(), 12345);
    assert_eq!(
        test_args.get_int_arg_or("inttest2", -1).unwrap(),
        81985529216486895
    );
    assert_eq!(test_args.get_int_arg_or("inttest3", -1).unwrap(), -1);
    assert!(test_args.get_bool_arg_or("booltest1", false).unwrap());
    assert!(!test_args.get_bool_arg_or("booltest2", false).unwrap());
    assert!(!test_args.get_bool_arg_or("booltest3", false).unwrap());
    assert!(test_args.get_bool_arg_or("booltest4", false).unwrap());

    assert_eq!(get_arg(&test_args, "pritest1", "default"), "b");
    assert_eq!(get_arg(&test_args, "pritest2", "default"), "a");
    assert_eq!(get_arg(&test_args, "pritest3", "default"), "a");
    assert_eq!(get_arg(&test_args, "pritest4", "default"), "b");
}

/// The outcomes `util_AddCommand` tells apart (`core:src/test/argsman_tests.cpp:649`). Core has two more:
/// `PARSE_ERROR`, a successful parse that left an error text, and `COMMAND_OPTS_BAD_DETAILS`, a verdict
/// that disagrees with its list of details. Neither can be written with a `Result` and a list.
#[derive(Debug, PartialEq, Eq)]
enum TestFail {
    Success,
    ParseFail,
    NoCommand,
    CommandOpts,
}

/// The `testfn` lambda of `util_AddCommand` (`core:src/test/argsman_tests.cpp:656`).
fn add_command_testfn(argv: &[&str]) -> TestFail {
    let mut test_args = ArgsManager::new();
    let no_negation = ANY | ArgsManager::DISALLOW_NEGATION;
    test_args
        .add_arg(
            "-opt1=<file name>",
            "Opt 1",
            no_negation,
            OptionsCategory::CommandOptions,
        )
        .unwrap();
    test_args
        .add_arg(
            "-opt2=<file name>",
            "Opt 2",
            no_negation,
            OptionsCategory::CommandOptions,
        )
        .unwrap();
    test_args
        .add_arg(
            "-opt3=<file name>",
            "Opt 3",
            no_negation,
            OptionsCategory::Options,
        )
        .unwrap();

    test_args
        .add_command("cmd1", "No specific options", &[])
        .unwrap();
    test_args.add_command("cmd2", "Opt 1", &["-opt1"]).unwrap();
    test_args
        .add_command("cmd3", "Opt 1 or 2", &["-opt1", "-opt2"])
        .unwrap();

    if test_args.parse_parameters(argv).is_err() {
        return TestFail::ParseFail;
    }
    let Some(command) = test_args.get_command() else {
        return TestFail::NoCommand;
    };
    if !test_args.check_command_options(&command.command).is_empty() {
        return TestFail::CommandOpts;
    }
    TestFail::Success
}

/// `core:src/test/argsman_tests.cpp:647`.
#[test]
fn util_add_command() {
    use TestFail::{CommandOpts, NoCommand, ParseFail, Success};
    let testfn = add_command_testfn;

    assert_eq!(CommandOpts, testfn(&["x", "-opt1=foo", "cmd1"]));
    // things after the command are "args" and left unparsed, not options
    assert_eq!(Success, testfn(&["x", "cmd1", "-opt1=foo"]));

    assert_eq!(Success, testfn(&["x", "-opt1=foo", "cmd2"]));
    assert_eq!(Success, testfn(&["x", "-opt1=foo", "cmd3"]));
    assert_eq!(CommandOpts, testfn(&["x", "-opt2=foo", "cmd1"]));
    assert_eq!(CommandOpts, testfn(&["x", "-opt2=foo", "cmd2"]));
    assert_eq!(Success, testfn(&["x", "-opt2=foo", "cmd3"]));
    assert_eq!(Success, testfn(&["x", "-opt3=foo", "cmd1"]));
    assert_eq!(Success, testfn(&["x", "-opt3=foo", "cmd2"]));
    assert_eq!(Success, testfn(&["x", "-opt3=foo", "cmd3"]));

    assert_eq!(
        CommandOpts,
        testfn(&["x", "-opt1=foo", "-opt3=bar", "-opt2=baz", "cmd1"])
    );
    assert_eq!(
        CommandOpts,
        testfn(&["x", "-opt1=foo", "-opt3=bar", "-opt2=baz", "cmd2"])
    );
    assert_eq!(
        Success,
        testfn(&["x", "-opt1=foo", "-opt3=bar", "-opt2=baz", "cmd3"])
    );

    assert_eq!(ParseFail, testfn(&["x", "cmd4"]));
    assert_eq!(NoCommand, testfn(&["x", "-opt3=foo"]));
    assert_eq!(ParseFail, testfn(&["x", "-opt4=foo"]));
}

/// `core:src/test/argsman_tests.cpp:702`.
#[test]
fn util_add_command_clearargs_replaces_command_options() {
    let add_command = |test_args: &mut ArgsManager, option: &str| {
        test_args
            .add_arg(option, "option", ANY, OptionsCategory::CommandOptions)
            .unwrap();
        test_args.add_command("cmd", "cmd", &[option]).unwrap();
    };

    let mut test_args = ArgsManager::new();
    add_command(&mut test_args, "-opt1");
    test_args.clear_args();
    add_command(&mut test_args, "-opt2");

    let help = test_args.get_help_message().unwrap();
    assert!(help.contains("-opt2"));

    test_args.force_set_arg("-opt2", "1");
    let details = test_args.check_command_options(b"cmd");
    assert!(details.is_empty());
}

/// `core:src/test/argsman_tests.cpp:723`.
#[test]
fn util_get_chain_type_string() {
    let mut test_args = ArgsManager::new();
    setup_args(
        &mut test_args,
        &[("-testnet", ANY), ("-testnet4", ANY), ("-regtest", ANY)],
    );

    let argv_testnet4 = ["cmd", "-testnet4"];
    let argv_regtest = ["cmd", "-regtest"];
    let argv_test_no_reg = ["cmd", "-testnet4", "-noregtest"];
    let argv_both = ["cmd", "-testnet4", "-regtest"];

    // regtest in test network section is ignored
    let testnetconf = "testnet4=1\nregtest=0\n[testnet4]\nregtest=1";

    let chain = |args: &ArgsManager| text(args.get_chain_type_string().unwrap());

    test_args.parse_parameters(&argv_testnet4[..0]).unwrap();
    assert_eq!(chain(&test_args), "main");

    test_args.parse_parameters(&argv_testnet4[..0]).unwrap();
    assert_eq!(chain(&test_args), "main");

    test_args.parse_parameters(&argv_testnet4).unwrap();
    assert_eq!(chain(&test_args), "testnet4");

    test_args.parse_parameters(&argv_regtest).unwrap();
    assert_eq!(chain(&test_args), "regtest");

    test_args.parse_parameters(&argv_test_no_reg).unwrap();
    assert_eq!(chain(&test_args), "testnet4");

    test_args.parse_parameters(&argv_both).unwrap();
    assert!(test_args.get_chain_type_string().is_err());

    test_args.parse_parameters(&argv_testnet4[..0]).unwrap();
    read_config_string(&mut test_args, testnetconf);
    assert_eq!(chain(&test_args), "testnet4");

    test_args.parse_parameters(&argv_testnet4).unwrap();
    read_config_string(&mut test_args, testnetconf);
    assert_eq!(chain(&test_args), "testnet4");

    test_args.parse_parameters(&argv_regtest).unwrap();
    read_config_string(&mut test_args, testnetconf);
    assert!(test_args.get_chain_type_string().is_err());

    test_args.parse_parameters(&argv_test_no_reg).unwrap();
    read_config_string(&mut test_args, testnetconf);
    assert_eq!(chain(&test_args), "testnet4");

    test_args.parse_parameters(&argv_both).unwrap();
    read_config_string(&mut test_args, testnetconf);
    assert!(test_args.get_chain_type_string().is_err());

    // check setting the network to testnet4 (and thus making
    // [testnet4] regtest=1 potentially relevant) doesn't break things
    test_args.select_config_network("testnet4");

    test_args.parse_parameters(&argv_testnet4[..0]).unwrap();
    read_config_string(&mut test_args, testnetconf);
    assert_eq!(chain(&test_args), "testnet4");

    test_args.parse_parameters(&argv_testnet4).unwrap();
    read_config_string(&mut test_args, testnetconf);
    assert_eq!(chain(&test_args), "testnet4");

    test_args.parse_parameters(&argv_regtest).unwrap();
    read_config_string(&mut test_args, testnetconf);
    assert!(test_args.get_chain_type_string().is_err());

    // Core parses two of the three arguments here: `ParseParameters(2, argv_test_no_reg, error)`.
    test_args.parse_parameters(&argv_test_no_reg[..2]).unwrap();
    read_config_string(&mut test_args, testnetconf);
    assert_eq!(chain(&test_args), "testnet4");

    test_args.parse_parameters(&argv_both).unwrap();
    read_config_string(&mut test_args, testnetconf);
    assert!(test_args.get_chain_type_string().is_err());
}

/// `core:src/test/argsman_tests.cpp:1104`. Core's fixture has selected the main chain globally; here each
/// manager selects it. Where Core asserts that the debug log holds `Failed renaming settings file`, the
/// error comes back as a value.
#[test]
fn util_read_write_settings() {
    let root = TempDir::new("util_read_write_settings");
    let datadir = root.path().as_os_str().as_bytes();

    // Test writing setting.
    let mut args1 = ArgsManager::new();
    args1.select_base_params(ChainType::Main);
    args1.force_set_arg("-datadir", datadir);
    args1
        .settings_mut()
        .rw_settings
        .insert("name".into(), SettingsValue::str("value"));
    args1.write_settings_file("Test Client", false).unwrap();

    // Test reading setting.
    let mut args2 = ArgsManager::new();
    args2.select_base_params(ChainType::Main);
    args2.force_set_arg("-datadir", datadir);
    args2.read_settings_file().unwrap();
    assert_eq!(
        args2.settings().rw_settings[key("name")].get_str().unwrap(),
        "value"
    );

    // Test error logging, and remove previously written setting.
    {
        let settings = args1.get_data_dir_base().unwrap().join("settings.json");
        fs::remove_file(&settings).unwrap();
        fs::create_dir(&settings).unwrap();
        let error = args2.write_settings_file("Test Client", false).unwrap_err();
        let errors = match error {
            SettingsFileError::Failed(errors) => errors,
            other @ SettingsFileError::Exception(_) => panic!("{other:?}"),
        };
        assert_eq!(errors.len(), 1);
        assert_eq!(
            errors[0].to_string(),
            format!(
                "Failed renaming settings file {0}.tmp to {0}\n",
                settings.display()
            )
        );
        fs::remove_dir(&settings).unwrap();
    }
}
