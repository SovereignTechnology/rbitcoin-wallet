//! Bitcoin Core v32.1's `getarg_tests.cpp`, one Rust test per Core test case under Core's name in snake
//! case, with Core's inputs and expected values in Core's order.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use rbw_args::{ArgsManager, OptionsCategory, SettingsValue};

const ANY: u32 = ArgsManager::ALLOW_ANY;

/// `ResetArgs` (`core:src/test/getarg_tests.cpp:24`): parses `str_arg` split at spaces as a command line.
fn reset_args(local_args: &mut ArgsManager, str_arg: &str) {
    let mut vec_arg: Vec<&str> = Vec::new();
    if !str_arg.is_empty() {
        vec_arg = rbw_coreutil::split(str_arg, ' ');
    }

    // Insert dummy executable name:
    vec_arg.insert(0, "testbitcoin");

    local_args.parse_parameters(&vec_arg).unwrap();
}

/// `SetupArgs` (`core:src/test/getarg_tests.cpp:44`).
fn setup_args(local_args: &mut ArgsManager, args: &[(&str, u32)]) {
    for (name, flags) in args {
        local_args
            .add_arg(name, "", *flags, OptionsCategory::Options)
            .unwrap();
    }
}

/// `GetArg(arg, default)` as text.
fn get_arg(args: &ArgsManager, arg: &str, default: &str) -> String {
    String::from_utf8(args.get_arg_or(arg, default).unwrap()).unwrap()
}

/// `GetSetting(arg).write()` as text.
fn setting_json(args: &ArgsManager, arg: &str) -> String {
    String::from_utf8(args.get_setting(arg).write()).unwrap()
}

/// Test behavior of GetArg functions when string, integer, and boolean types are specified in the
/// settings.json file. GetArg functions are convenience functions. The GetSetting method can always be used
/// instead of GetArg methods to retrieve original values, and there's not always an objective answer to
/// what GetArg behavior is best in every case. This test makes sure there's test coverage for whatever the
/// current behavior is, so it's not broken or changed unintentionally. `core:src/test/getarg_tests.cpp:58`.
///
/// Where Core checks that a getter throws `std::runtime_error`, this checks for an error and its text.
#[test]
fn setting_args() {
    let mut args = ArgsManager::new();
    setup_args(&mut args, &[("-foo", ANY)]);

    let set_foo = |args: &mut ArgsManager, value: SettingsValue| {
        args.settings_mut().rw_settings.insert("foo".into(), value);
    };
    let int_arg = |args: &ArgsManager| args.get_int_arg_or("foo", 100);
    let bool_arg = |args: &ArgsManager, default: bool| args.get_bool_arg_or("foo", default);

    set_foo(&mut args, SettingsValue::str("str"));
    assert_eq!(setting_json(&args, "foo"), "\"str\"");
    assert_eq!(get_arg(&args, "foo", "default"), "str");
    assert_eq!(int_arg(&args).unwrap(), 0);
    assert!(!bool_arg(&args, true).unwrap());
    assert!(!bool_arg(&args, false).unwrap());

    set_foo(&mut args, SettingsValue::str("99"));
    assert_eq!(setting_json(&args, "foo"), "\"99\"");
    assert_eq!(get_arg(&args, "foo", "default"), "99");
    assert_eq!(int_arg(&args).unwrap(), 99);
    assert!(bool_arg(&args, true).unwrap());
    assert!(bool_arg(&args, false).unwrap());

    set_foo(&mut args, SettingsValue::str("3.25"));
    assert_eq!(setting_json(&args, "foo"), "\"3.25\"");
    assert_eq!(get_arg(&args, "foo", "default"), "3.25");
    assert_eq!(int_arg(&args).unwrap(), 3);
    assert!(bool_arg(&args, true).unwrap());
    assert!(bool_arg(&args, false).unwrap());

    set_foo(&mut args, SettingsValue::str("0"));
    assert_eq!(setting_json(&args, "foo"), "\"0\"");
    assert_eq!(get_arg(&args, "foo", "default"), "0");
    assert_eq!(int_arg(&args).unwrap(), 0);
    assert!(!bool_arg(&args, true).unwrap());
    assert!(!bool_arg(&args, false).unwrap());

    set_foo(&mut args, SettingsValue::str(""));
    assert_eq!(setting_json(&args, "foo"), "\"\"");
    assert_eq!(get_arg(&args, "foo", "default"), "");
    assert_eq!(int_arg(&args).unwrap(), 0);
    assert!(bool_arg(&args, true).unwrap());
    assert!(bool_arg(&args, false).unwrap());

    let bool_of_number = "JSON value of type number is not of expected type string";
    set_foo(&mut args, SettingsValue::int(99));
    assert_eq!(setting_json(&args, "foo"), "99");
    assert_eq!(get_arg(&args, "foo", "default"), "99");
    assert_eq!(int_arg(&args).unwrap(), 99);
    assert_eq!(
        bool_arg(&args, true).unwrap_err().to_string(),
        bool_of_number
    );
    assert_eq!(
        bool_arg(&args, false).unwrap_err().to_string(),
        bool_of_number
    );

    set_foo(&mut args, SettingsValue::float(3.25).unwrap());
    assert_eq!(setting_json(&args, "foo"), "3.25");
    assert_eq!(get_arg(&args, "foo", "default"), "3.25");
    assert_eq!(
        int_arg(&args).unwrap_err().to_string(),
        "JSON integer out of range"
    );
    assert_eq!(
        bool_arg(&args, true).unwrap_err().to_string(),
        bool_of_number
    );
    assert_eq!(
        bool_arg(&args, false).unwrap_err().to_string(),
        bool_of_number
    );

    set_foo(&mut args, SettingsValue::int(0));
    assert_eq!(setting_json(&args, "foo"), "0");
    assert_eq!(get_arg(&args, "foo", "default"), "0");
    assert_eq!(int_arg(&args).unwrap(), 0);
    assert_eq!(
        bool_arg(&args, true).unwrap_err().to_string(),
        bool_of_number
    );
    assert_eq!(
        bool_arg(&args, false).unwrap_err().to_string(),
        bool_of_number
    );

    set_foo(&mut args, SettingsValue::bool(true));
    assert_eq!(setting_json(&args, "foo"), "true");
    assert_eq!(get_arg(&args, "foo", "default"), "1");
    assert_eq!(int_arg(&args).unwrap(), 1);
    assert!(bool_arg(&args, true).unwrap());
    assert!(bool_arg(&args, false).unwrap());

    set_foo(&mut args, SettingsValue::bool(false));
    assert_eq!(setting_json(&args, "foo"), "false");
    assert_eq!(get_arg(&args, "foo", "default"), "0");
    assert_eq!(int_arg(&args).unwrap(), 0);
    assert!(!bool_arg(&args, true).unwrap());
    assert!(!bool_arg(&args, false).unwrap());

    let string_of_object = "JSON value of type object is not of expected type string";
    set_foo(&mut args, SettingsValue::object());
    assert_eq!(setting_json(&args, "foo"), "{}");
    assert_eq!(
        args.get_arg_or("foo", "default").unwrap_err().to_string(),
        string_of_object
    );
    assert_eq!(int_arg(&args).unwrap_err().to_string(), string_of_object);
    assert_eq!(
        bool_arg(&args, true).unwrap_err().to_string(),
        string_of_object
    );
    assert_eq!(
        bool_arg(&args, false).unwrap_err().to_string(),
        string_of_object
    );

    let string_of_array = "JSON value of type array is not of expected type string";
    set_foo(&mut args, SettingsValue::array());
    assert_eq!(setting_json(&args, "foo"), "[]");
    assert_eq!(
        args.get_arg_or("foo", "default").unwrap_err().to_string(),
        string_of_array
    );
    assert_eq!(int_arg(&args).unwrap_err().to_string(), string_of_array);
    assert_eq!(
        bool_arg(&args, true).unwrap_err().to_string(),
        string_of_array
    );
    assert_eq!(
        bool_arg(&args, false).unwrap_err().to_string(),
        string_of_array
    );

    set_foo(&mut args, SettingsValue::NULL);
    assert_eq!(setting_json(&args, "foo"), "null");
    assert_eq!(get_arg(&args, "foo", "default"), "default");
    assert_eq!(int_arg(&args).unwrap(), 100);
    assert!(bool_arg(&args, true).unwrap());
    assert!(!bool_arg(&args, false).unwrap());
}

/// `core:src/test/getarg_tests.cpp:161`.
#[test]
fn boolarg() {
    let mut local_args = ArgsManager::new();
    let get_bool =
        |args: &ArgsManager, arg: &str, default: bool| args.get_bool_arg_or(arg, default).unwrap();

    setup_args(&mut local_args, &[("-foo", ANY)]);
    reset_args(&mut local_args, "-foo");
    assert!(get_bool(&local_args, "-foo", false));
    assert!(get_bool(&local_args, "-foo", true));

    assert!(!get_bool(&local_args, "-fo", false));
    assert!(get_bool(&local_args, "-fo", true));

    assert!(!get_bool(&local_args, "-fooo", false));
    assert!(get_bool(&local_args, "-fooo", true));

    reset_args(&mut local_args, "-foo=0");
    assert!(!get_bool(&local_args, "-foo", false));
    assert!(!get_bool(&local_args, "-foo", true));

    reset_args(&mut local_args, "-foo=1");
    assert!(get_bool(&local_args, "-foo", false));
    assert!(get_bool(&local_args, "-foo", true));

    // New 0.6 feature: auto-map -nosomething to !-something:
    reset_args(&mut local_args, "-nofoo");
    assert!(!get_bool(&local_args, "-foo", false));
    assert!(!get_bool(&local_args, "-foo", true));

    reset_args(&mut local_args, "-nofoo=1");
    assert!(!get_bool(&local_args, "-foo", false));
    assert!(!get_bool(&local_args, "-foo", true));

    reset_args(&mut local_args, "-foo -nofoo"); // -nofoo should win
    assert!(!get_bool(&local_args, "-foo", false));
    assert!(!get_bool(&local_args, "-foo", true));

    reset_args(&mut local_args, "-foo=1 -nofoo=1"); // -nofoo should win
    assert!(!get_bool(&local_args, "-foo", false));
    assert!(!get_bool(&local_args, "-foo", true));

    reset_args(&mut local_args, "-foo=0 -nofoo=0"); // -nofoo=0 should win
    assert!(get_bool(&local_args, "-foo", false));
    assert!(get_bool(&local_args, "-foo", true));

    // New 0.6 feature: treat -- same as -:
    reset_args(&mut local_args, "--foo=1");
    assert!(get_bool(&local_args, "-foo", false));
    assert!(get_bool(&local_args, "-foo", true));

    reset_args(&mut local_args, "--nofoo=1");
    assert!(!get_bool(&local_args, "-foo", false));
    assert!(!get_bool(&local_args, "-foo", true));
}

/// `core:src/test/getarg_tests.cpp:216`.
#[test]
fn stringarg() {
    let mut local_args = ArgsManager::new();

    setup_args(&mut local_args, &[("-foo", ANY), ("-bar", ANY)]);
    reset_args(&mut local_args, "");
    assert_eq!(get_arg(&local_args, "-foo", ""), "");
    assert_eq!(get_arg(&local_args, "-foo", "eleven"), "eleven");

    reset_args(&mut local_args, "-foo -bar");
    assert_eq!(get_arg(&local_args, "-foo", ""), "");
    assert_eq!(get_arg(&local_args, "-foo", "eleven"), "");

    reset_args(&mut local_args, "-foo=");
    assert_eq!(get_arg(&local_args, "-foo", ""), "");
    assert_eq!(get_arg(&local_args, "-foo", "eleven"), "");

    reset_args(&mut local_args, "-foo=11");
    assert_eq!(get_arg(&local_args, "-foo", ""), "11");
    assert_eq!(get_arg(&local_args, "-foo", "eleven"), "11");

    reset_args(&mut local_args, "-foo=eleven");
    assert_eq!(get_arg(&local_args, "-foo", ""), "eleven");
    assert_eq!(get_arg(&local_args, "-foo", "eleven"), "eleven");
}

/// `core:src/test/getarg_tests.cpp:244`.
#[test]
fn intarg() {
    let mut local_args = ArgsManager::new();
    let foo_i64 = |args: &ArgsManager| args.get_arg_as::<i64>("-foo").unwrap();
    let bar_u8 = |args: &ArgsManager| args.get_arg_as::<u8>("-bar").unwrap();
    let int =
        |args: &ArgsManager, arg: &str, default: i64| args.get_int_arg_or(arg, default).unwrap();
    let bar_u8_or =
        |args: &ArgsManager, default: u8| args.get_arg_as_or::<u8>("-bar", default).unwrap();

    setup_args(&mut local_args, &[("-foo", ANY), ("-bar", ANY)]);

    reset_args(&mut local_args, "");
    assert!(foo_i64(&local_args).is_none());
    assert!(bar_u8(&local_args).is_none());
    assert_eq!(int(&local_args, "-foo", 11), 11);
    assert_eq!(int(&local_args, "-foo", 0), 0);
    assert_eq!(bar_u8_or(&local_args, 222), 222);
    assert_eq!(bar_u8_or(&local_args, 0), 0);

    reset_args(&mut local_args, "-foo -bar");
    assert_eq!(foo_i64(&local_args), Some(0));
    assert_eq!(bar_u8(&local_args), Some(0));
    assert_eq!(int(&local_args, "-foo", 11), 0);
    assert_eq!(bar_u8_or(&local_args, 222), 0);

    // Check under-/overflow behavior.
    reset_args(
        &mut local_args,
        "-foo=-9223372036854775809 -bar=9223372036854775808",
    );
    assert_eq!(foo_i64(&local_args), Some(i64::MIN));
    assert_eq!(bar_u8(&local_args), Some(u8::MAX));
    assert_eq!(int(&local_args, "-foo", 0), i64::MIN);
    assert_eq!(int(&local_args, "-bar", 0), i64::MAX);
    assert_eq!(local_args.get_arg_as_or::<u8>("-foo", 0).unwrap(), u8::MIN);
    assert_eq!(bar_u8_or(&local_args, 0), u8::MAX);

    reset_args(&mut local_args, "-foo=11 -bar=12");
    assert_eq!(foo_i64(&local_args), Some(11));
    assert_eq!(bar_u8(&local_args), Some(12));
    assert_eq!(int(&local_args, "-foo", 0), 11);
    assert_eq!(bar_u8_or(&local_args, 11), 12);

    reset_args(&mut local_args, "-foo=NaN -bar=NotANumber");
    assert_eq!(foo_i64(&local_args), Some(0));
    assert_eq!(bar_u8(&local_args), Some(0));
    assert_eq!(int(&local_args, "-foo", 1), 0);
    assert_eq!(bar_u8_or(&local_args, 11), 0);
}

/// `core:src/test/getarg_tests.cpp:288`. Paths are compared as their bytes: `Path`'s own equality would
/// call `a/` and `a` the same. Core's `WIN32` block (drive letters and backslashes) is not ported.
#[test]
fn patharg() {
    let mut local_args = ArgsManager::new();
    let path = |args: &ArgsManager, default: &str| {
        args.get_path_arg("-dir", Path::new(default))
            .unwrap()
            .into_os_string()
            .into_string()
            .unwrap()
    };

    setup_args(&mut local_args, &[("-dir", ANY)]);
    reset_args(&mut local_args, "");
    assert_eq!(path(&local_args, ""), "");

    let root_path = "/";
    reset_args(&mut local_args, "-dir=/");
    assert_eq!(path(&local_args, ""), root_path);

    reset_args(&mut local_args, "-dir=/.");
    assert_eq!(path(&local_args, ""), root_path);

    reset_args(&mut local_args, "-dir=/./");
    assert_eq!(path(&local_args, ""), root_path);

    reset_args(&mut local_args, "-dir=/.//");
    assert_eq!(path(&local_args, ""), root_path);

    let absolute_path = "/home/user/.bitcoin";
    reset_args(&mut local_args, "-dir=/home/user/.bitcoin");
    assert_eq!(path(&local_args, ""), absolute_path);

    reset_args(&mut local_args, "-dir=/root/../home/user/.bitcoin");
    assert_eq!(path(&local_args, ""), absolute_path);

    reset_args(&mut local_args, "-dir=/home/./user/.bitcoin");
    assert_eq!(path(&local_args, ""), absolute_path);

    reset_args(&mut local_args, "-dir=/home/user/.bitcoin/");
    assert_eq!(path(&local_args, ""), absolute_path);

    reset_args(&mut local_args, "-dir=/home/user/.bitcoin//");
    assert_eq!(path(&local_args, ""), absolute_path);

    reset_args(&mut local_args, "-dir=/home/user/.bitcoin/.");
    assert_eq!(path(&local_args, ""), absolute_path);

    reset_args(&mut local_args, "-dir=/home/user/.bitcoin/./");
    assert_eq!(path(&local_args, ""), absolute_path);

    reset_args(&mut local_args, "-dir=/home/user/.bitcoin/.//");
    assert_eq!(path(&local_args, ""), absolute_path);

    let relative_path = "user/.bitcoin";
    reset_args(&mut local_args, "-dir=user/.bitcoin");
    assert_eq!(path(&local_args, ""), relative_path);

    reset_args(&mut local_args, "-dir=somewhere/../user/.bitcoin");
    assert_eq!(path(&local_args, ""), relative_path);

    reset_args(&mut local_args, "-dir=user/./.bitcoin");
    assert_eq!(path(&local_args, ""), relative_path);

    reset_args(&mut local_args, "-dir=user/.bitcoin/");
    assert_eq!(path(&local_args, ""), relative_path);

    reset_args(&mut local_args, "-dir=user/.bitcoin//");
    assert_eq!(path(&local_args, ""), relative_path);

    reset_args(&mut local_args, "-dir=user/.bitcoin/.");
    assert_eq!(path(&local_args, ""), relative_path);

    reset_args(&mut local_args, "-dir=user/.bitcoin/./");
    assert_eq!(path(&local_args, ""), relative_path);

    reset_args(&mut local_args, "-dir=user/.bitcoin/.//");
    assert_eq!(path(&local_args, ""), relative_path);

    // Check negated and default argument handling. Specifying an empty argument
    // is the same as not specifying the argument. This is convenient for
    // scripting so later command line arguments can override earlier command
    // line arguments or bitcoin.conf values. Currently the -dir= case cannot be
    // distinguished from -dir case with no assignment, but #16545 would add the
    // ability to distinguish these in the future (and treat the no-assign case
    // like an imperative command or an error).
    reset_args(&mut local_args, "");
    assert_eq!(path(&local_args, "default"), "default");
    reset_args(&mut local_args, "-dir=override");
    assert_eq!(path(&local_args, "default"), "override");
    reset_args(&mut local_args, "-dir=");
    assert_eq!(path(&local_args, "default"), "default");
    reset_args(&mut local_args, "-dir");
    assert_eq!(path(&local_args, "default"), "default");
    reset_args(&mut local_args, "-nodir");
    assert_eq!(path(&local_args, "default"), "");
}

/// `core:src/test/getarg_tests.cpp:400`.
#[test]
fn doubledash() {
    let mut local_args = ArgsManager::new();

    setup_args(&mut local_args, &[("-foo", ANY), ("-bar", ANY)]);
    reset_args(&mut local_args, "--foo");
    assert!(local_args.get_bool_arg_or("-foo", false).unwrap());

    reset_args(&mut local_args, "--foo=verbose --bar=1");
    assert_eq!(get_arg(&local_args, "-foo", ""), "verbose");
    assert_eq!(local_args.get_int_arg_or("-bar", 0).unwrap(), 1);
}

/// `core:src/test/getarg_tests.cpp:415`.
#[test]
fn boolargno() {
    let mut local_args = ArgsManager::new();
    let get_bool =
        |args: &ArgsManager, default: bool| args.get_bool_arg_or("-foo", default).unwrap();

    setup_args(&mut local_args, &[("-foo", ANY), ("-bar", ANY)]);
    reset_args(&mut local_args, "-nofoo");
    assert!(!get_bool(&local_args, true));
    assert!(!get_bool(&local_args, false));

    reset_args(&mut local_args, "-nofoo=1");
    assert!(!get_bool(&local_args, true));
    assert!(!get_bool(&local_args, false));

    reset_args(&mut local_args, "-nofoo=0");
    assert!(get_bool(&local_args, true));
    assert!(get_bool(&local_args, false));

    reset_args(&mut local_args, "-foo --nofoo"); // --nofoo should win
    assert!(!get_bool(&local_args, true));
    assert!(!get_bool(&local_args, false));

    reset_args(&mut local_args, "-nofoo -foo"); // foo always wins:
    assert!(get_bool(&local_args, true));
    assert!(get_bool(&local_args, false));
}

/// `core:src/test/getarg_tests.cpp:443`. Core hooks a callback into its logger and calls `LogArgs`; here
/// `log_args` returns the lines.
#[test]
fn logargs() {
    let mut local_args = ArgsManager::new();

    setup_args(
        &mut local_args,
        &[
            ("-okaylog-bool", ANY),
            ("-okaylog-negbool", ANY),
            ("-okaylog", ANY),
            ("-dontlog", ANY | ArgsManager::SENSITIVE),
        ],
    );
    reset_args(
        &mut local_args,
        "-okaylog-bool -nookaylog-negbool -okaylog=public -dontlog=private42",
    );

    // Everything logged to debug.log will also append to str
    let mut str = String::new();
    // Log the arguments
    for line in local_args.log_args() {
        str += &String::from_utf8(line.text).unwrap();
        str += "\n";
    }

    // Check that what should appear does, and what shouldn't doesn't.
    assert!(str.contains("Command-line arg: okaylog-bool=\"\""));
    assert!(str.contains("Command-line arg: okaylog-negbool=false"));
    assert!(str.contains("Command-line arg: okaylog=\"public\""));
    assert!(str.contains("dontlog=****"));
    assert!(!str.contains("private42"));
}
