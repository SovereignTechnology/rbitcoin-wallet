//! Edge cases Core's own tests leave out: every error text, every log line, where parsing stops, how
//! sections and negations interact, `includeconf` and its loops, and input that is not text.
//!
//! Each expected value was worked out from Core v32.1's source, cited at the test.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use rbw_args::{
    ArgsError, ArgsManager, ChainType, Command, ConfigFileError, IncludeError, KeyInfo, LogKind,
    OptionsCategory, RegisterError, SectionInfo, SettingsValue, has_test_option,
    help_message_group, help_message_opt, help_requested, interpret_bool, interpret_key,
    setting_to_int, setup_help_options,
};

const ANY: u32 = ArgsManager::ALLOW_ANY;
const NET: u32 = ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY;

/// An `ArgsManager` with the given options registered under `OPTIONS`.
fn manager(options: &[(&str, u32)]) -> ArgsManager {
    let mut args = ArgsManager::new();
    for (name, flags) in options {
        args.add_arg(name, "", *flags, OptionsCategory::Options)
            .unwrap();
    }
    args
}

/// Bytes as text, for readable assertions.
fn s(bytes: impl AsRef<[u8]>) -> String {
    String::from_utf8_lossy(bytes.as_ref()).into_owned()
}

/// The error text of a failed call.
fn err(result: Result<(), ArgsError>) -> String {
    result.unwrap_err().to_string()
}

/// `GetArg(arg)` as text.
fn arg(args: &ArgsManager, name: &str) -> Option<String> {
    args.get_arg(name).unwrap().map(s)
}

/// `GetArgs(arg)` as text.
fn list(args: &ArgsManager, name: &str) -> Vec<String> {
    args.get_args(name).unwrap().into_iter().map(s).collect()
}

/// The collected log as `(kind, text)`.
fn log(args: &mut ArgsManager) -> Vec<(LogKind, String)> {
    args.take_log()
        .into_iter()
        .map(|line| (line.kind, s(line.text)))
        .collect()
}

/// Reads `config` as a configuration file named `conf.txt`, unknown keys being errors.
fn read(args: &mut ArgsManager, config: impl AsRef<[u8]>) -> Result<(), ArgsError> {
    args.read_config_stream(config.as_ref(), b"conf.txt", false)
}

// ---------------------------------------------------------------------------------------------------------
// The command line
// ---------------------------------------------------------------------------------------------------------

/// `core:src/common/args.h:113`.
#[test]
fn flag_values_are_cores() {
    assert_eq!(ArgsManager::ALLOW_ANY, 0x01);
    assert_eq!(ArgsManager::DISALLOW_NEGATION, 0x20);
    assert_eq!(ArgsManager::DISALLOW_ELISION, 0x40);
    assert_eq!(ArgsManager::DEBUG_ONLY, 0x100);
    assert_eq!(ArgsManager::NETWORK_ONLY, 0x200);
    assert_eq!(ArgsManager::SENSITIVE, 0x400);
    assert_eq!(ArgsManager::COMMAND, 0x800);
}

/// The error texts of `ParseParameters` and `InterpretValue` (`core:src/common/args.cpp:109`, `:120`,
/// `:234`). The message quotes the argument as given, value and all.
#[test]
fn parse_parameters_error_texts() {
    let mut args = manager(&[
        ("-foo", ANY),
        ("-strict", ANY | ArgsManager::DISALLOW_NEGATION),
        ("-needs", ANY | ArgsManager::DISALLOW_ELISION),
    ]);
    let mut parse = |argv: &[&str]| args.parse_parameters(argv).map_err(|e| e.to_string());

    assert_eq!(parse(&["x", "-bar"]), Err("Invalid parameter -bar".into()));
    assert_eq!(
        parse(&["x", "-bar=1"]),
        Err("Invalid parameter -bar=1".into())
    );
    assert_eq!(parse(&["x", "--"]), Err("Invalid parameter --".into()));
    assert_eq!(parse(&["x", "-=v"]), Err("Invalid parameter -=v".into()));
    assert_eq!(
        parse(&["x", "---foo"]),
        Err("Invalid parameter ---foo".into())
    );
    // A section prefix is a configuration file form only.
    assert_eq!(
        parse(&["x", "-main.foo=1"]),
        Err("Invalid parameter -main.foo=1".into())
    );
    assert_eq!(
        parse(&["x", "-nostrict"]),
        Err("Negating of -strict is meaningless and therefore forbidden".into())
    );
    // The negation is refused before the double negative is looked at.
    assert_eq!(
        parse(&["x", "-nostrict=0"]),
        Err("Negating of -strict is meaningless and therefore forbidden".into())
    );
    assert_eq!(
        parse(&["x", "-needs"]),
        Err("Can not set -needs with no value. Please specify value with -needs=value.".into())
    );
    // An empty value is a value, and a negation is not an elision.
    assert_eq!(parse(&["x", "-needs="]), Ok(()));
    assert_eq!(parse(&["x", "-noneeds"]), Ok(()));
    assert_eq!(parse(&["x", "-strict"]), Ok(()));

    // What was read before the error stays stored (Core returns false from the middle of its loop).
    assert_eq!(
        parse(&["x", "-foo=1", "-bar", "-foo=2"]),
        Err("Invalid parameter -bar".into())
    );
    assert_eq!(arg(&args, "-foo").as_deref(), Some("1"));
}

/// Where option parsing stops (`core:src/common/args.cpp:191`, `:204`), and what a value may hold.
#[test]
fn parse_parameters_where_parsing_stops() {
    let mut args = manager(&[("-foo", ANY)]);

    // A lone dash ends parsing; it and what follows are dropped, not kept as a command.
    args.parse_parameters(&["x", "-foo=1", "-", "-foo=2", "word"])
        .unwrap();
    assert_eq!(list(&args, "-foo"), ["1"]);
    assert_eq!(args.get_command(), None);

    // The value starts after the first `=` and may hold more of them, and dashes.
    args.parse_parameters(&["x", "-foo=a=b", "--foo=--x", "-foo= "])
        .unwrap();
    assert_eq!(list(&args, "-foo"), ["a=b", "--x", " "]);

    // The first argument without a dash is the command; everything after it belongs to it.
    args.parse_parameters(&["x", "word", "-foo=1", "-"])
        .unwrap();
    assert!(!args.is_arg_set("-foo"));
    assert_eq!(
        args.get_command(),
        Some(Command {
            command: Vec::new(),
            args: vec![b"word".to_vec(), b"-foo=1".to_vec(), b"-".to_vec()],
        })
    );
}

/// Oddities of the command branch (`core:src/common/args.cpp:204` to `:219`): the command loses what
/// follows its `=`, an empty argument is a command, and `ParseParameters` never clears `m_command`.
#[test]
fn command_oddities() {
    let mut args = manager(&[("-foo", ANY)]);
    args.parse_parameters(&["x", "cmd=val", "y=z"]).unwrap();
    assert_eq!(
        args.get_command().unwrap().args,
        [b"cmd".to_vec(), b"y=z".to_vec()]
    );

    let mut args = manager(&[("-foo", ANY)]);
    args.parse_parameters(&["x", "", "-foo=1"]).unwrap();
    assert_eq!(
        args.get_command().unwrap().args,
        [b"".to_vec(), b"-foo=1".to_vec()]
    );
    assert!(!args.is_arg_set("-foo"));

    let mut args = manager(&[("-foo", ANY)]);
    args.parse_parameters(&["x", "=v"]).unwrap();
    assert_eq!(args.get_command().unwrap().args, [b"".to_vec()]);

    // A second parse forgets the options of the first but adds to its command.
    let mut args = manager(&[("-foo", ANY)]);
    args.parse_parameters(&["x", "-foo=1", "a"]).unwrap();
    args.parse_parameters(&["x", "b"]).unwrap();
    assert!(!args.is_arg_set("-foo"));
    assert_eq!(
        args.get_command().unwrap().args,
        [b"a".to_vec(), b"b".to_vec()]
    );
}

/// Registered commands (`core:src/common/args.cpp:205` to `:212`, `:368`).
#[test]
fn registered_commands() {
    let mut args = manager(&[("-foo", ANY)]);
    args.add_command("send", "Send it", &[]).unwrap();

    assert_eq!(
        err(args.parse_parameters(&["x", "bogus"])),
        "Invalid command 'bogus'"
    );
    assert_eq!(
        err(args.parse_parameters(&["x", "bogus=1"])),
        "Invalid command 'bogus=1'"
    );
    // An option's name without its dash is not a command.
    assert_eq!(
        err(args.parse_parameters(&["x", "foo"])),
        "Invalid command 'foo'"
    );
    assert_eq!(args.get_command(), None);

    args.parse_parameters(&["x", "-foo", "send", "-foo", "more"])
        .unwrap();
    assert_eq!(
        args.get_command(),
        Some(Command {
            command: b"send".to_vec(),
            args: vec![b"-foo".to_vec(), b"more".to_vec()],
        })
    );
    assert_eq!(list(&args, "-foo"), [""]);

    // With a command already stored, the next parse does not check its first word.
    args.parse_parameters(&["x", "anything"]).unwrap();
    assert_eq!(
        args.get_command(),
        Some(Command {
            command: b"send".to_vec(),
            args: vec![b"-foo".to_vec(), b"more".to_vec(), b"anything".to_vec()],
        })
    );
}

/// `CheckCommandOptions` and `CheckMultipleCLIArgs` (`core:src/common/args.cpp:415`, `:715`).
#[test]
fn command_option_error_texts() {
    let mut args = ArgsManager::new();
    args.add_arg("-opt1", "", ANY, OptionsCategory::CommandOptions)
        .unwrap();
    args.add_arg("-opt2", "", ANY, OptionsCategory::CommandOptions)
        .unwrap();
    args.add_command("cmd1", "", &[]).unwrap();
    args.add_command("cmd2", "", &["-opt2"]).unwrap();
    args.parse_parameters(&["x", "-opt1=a", "-opt2=b", "cmd1"])
        .unwrap();
    let errors: Vec<String> = args
        .check_command_options(b"cmd1")
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        errors,
        [
            "The -opt1 option cannot be used with the 'cmd1' command.",
            "The -opt2 option cannot be used with the 'cmd1' command.",
        ]
    );
    let errors = args.check_command_options(b"cmd2");
    assert_eq!(errors.len(), 1);
    assert_eq!(
        errors[0].to_string(),
        "The -opt1 option cannot be used with the 'cmd2' command."
    );
    // A command nobody registered has no valid options.
    assert_eq!(args.check_command_options(b"nope").len(), 2);

    let mut cli = ArgsManager::new();
    for name in ["-getinfo", "-netinfo", "-generate"] {
        cli.add_arg(name, "", ANY, OptionsCategory::CliCommands)
            .unwrap();
    }
    cli.parse_parameters(&["x", "-netinfo"]).unwrap();
    assert_eq!(cli.check_multiple_cli_args(), Ok(()));
    cli.parse_parameters(&["x", "-netinfo", "-getinfo"])
        .unwrap();
    assert_eq!(
        err(cli.check_multiple_cli_args()),
        "Only one of -getinfo, -netinfo may be specified."
    );
}

/// The double negative warning (`core:src/common/args.cpp:114`), from both sources, and `take_log`.
#[test]
fn double_negative_is_logged() {
    let mut args = manager(&[("-foo", ANY)]);
    args.parse_parameters(&["x", "-nofoo=0"]).unwrap();
    assert_eq!(args.get_setting("-foo"), SettingsValue::bool(true));
    read(&mut args, "nofoo=false\nnofoo=1\nnofoo=\n").unwrap();
    assert_eq!(
        log(&mut args),
        [
            (
                LogKind::Warning,
                "Parsed potentially confusing double-negative -foo=0".to_owned()
            ),
            (
                LogKind::Warning,
                "Parsed potentially confusing double-negative -foo=false".to_owned()
            ),
        ]
    );
    assert!(log(&mut args).is_empty());
}

// ---------------------------------------------------------------------------------------------------------
// The configuration file
// ---------------------------------------------------------------------------------------------------------

/// Every error of `GetConfigOptions`, `IsConfSupported` and `ReadConfigStream`
/// (`core:src/common/config.cpp:51`, `:57`, `:65`, `:67`, `:79`, `:112`; `core:src/common/args.cpp:109`).
#[test]
fn config_error_texts() {
    let options = [
        ("-foo", ANY),
        ("-listen", ANY),
        ("-rpcpassword", ANY | ArgsManager::SENSITIVE),
        ("-strict", ANY | ArgsManager::DISALLOW_NEGATION),
    ];
    let check = |config: &str, want: &str| {
        let mut args = manager(&options);
        assert_eq!(err(read(&mut args, config)), want, "config {config:?}");
    };

    check(
        "foo=1\n-foo=2\n",
        "parse error on line 2: -foo=2, options in configuration file must be specified without leading -",
    );
    check(
        "rpcpassword=abc#def\n",
        "parse error on line 1, using # in rpcpassword can be ambiguous and should be avoided",
    );
    // Blank and comment lines count.
    check(
        "# comment\n\nrpcpassword=x # y",
        "parse error on line 3, using # in rpcpassword can be ambiguous and should be avoided",
    );
    // The check is on the whole key, so a section of that name trips it too.
    check(
        "[rpcpassword]\nfoo=1#x\n",
        "parse error on line 2, using # in rpcpassword can be ambiguous and should be avoided",
    );
    check(
        "nolisten\n",
        "parse error on line 1: nolisten, if you intended to specify a negated option, use nolisten=1 instead",
    );
    check(
        "no\n",
        "parse error on line 1: no, if you intended to specify a negated option, use no=1 instead",
    );
    check("n\n", "parse error on line 1: n");
    check("foo\n", "parse error on line 1: foo");
    check("foo=1\r\nfoo  \r\n", "parse error on line 2: foo");
    check("[\n", "parse error on line 1: [");
    check("]\n", "parse error on line 1: ]");
    let conf_error = "conf cannot be set in the configuration file; use includeconf= if you want to include additional config files";
    check("conf=x\n", conf_error);
    check("noconf=1\n", conf_error);
    check("foo=1\nmain.conf=x\n", conf_error);
    check("[regtest]\nconf=\n", conf_error);
    // The unknown key is quoted as written, section and `no` included.
    check("bogus=1\n", "Invalid configuration value bogus");
    check("nobogus=1\n", "Invalid configuration value nobogus");
    check(
        "[regtest]\nbogus=1\n",
        "Invalid configuration value regtest.bogus",
    );
    check("=5\n", "Invalid configuration value ");
    check(
        "[regtest]\nmain.foo=1\n",
        "Invalid configuration value regtest.main.foo",
    );
    check(
        "nostrict=1\n",
        "Negating of -strict is meaningless and therefore forbidden",
    );
    check(
        "[main]\nnostrict=0\n",
        "Negating of -strict is meaningless and therefore forbidden",
    );
}

/// What does not trip the `rpcpassword` check, and that a secret is not what the error quotes.
#[test]
fn rpcpassword_hash_check_is_on_the_key() {
    let mut args = manager(&[("-foo", ANY), ("-rpcpassword", ANY)]);
    read(&mut args, "foo=1 # rpcpassword\nrpcpassword=pw\n").unwrap();
    assert_eq!(arg(&args, "-foo").as_deref(), Some("1"));
    assert_eq!(arg(&args, "-rpcpassword").as_deref(), Some("pw"));

    let mut args = manager(&[("-rpcpassword", ANY)]);
    let error = err(read(&mut args, "rpcpassword=hunter2#x\n"));
    assert!(!error.contains("hunter2"));
}

/// A parse error stores nothing; an error at a key leaves the keys before it stored
/// (`core:src/common/config.cpp:95`, `:98`).
#[test]
fn config_error_leaves_what_core_leaves() {
    let mut args = manager(&[("-foo", ANY)]);
    assert!(read(&mut args, "foo=1\njunk\n").is_err());
    assert!(!args.is_arg_set("-foo"));

    let mut args = manager(&[("-foo", ANY)]);
    assert!(read(&mut args, "foo=1\nbogus=2\nfoo=3\n").is_err());
    assert_eq!(list(&args, "-foo"), ["1"]);
}

/// `ignore_invalid_keys`, which is how `bitcoind` reads (`core:src/common/config.cpp:110`), and the
/// `reindex` warning, which goes by the name alone (`core:src/common/config.cpp:82`).
#[test]
fn config_log_lines() {
    let reindex = "reindex=1 is set in the configuration file, which will significantly slow down startup. Consider removing or commenting out this option for better performance, unless there is currently a condition which makes rebuilding the indexes necessary";
    let mut args = manager(&[("-foo", ANY), ("-reindex", ANY)]);
    args.read_config_stream(
        b"reindex=0\nbogus=1\n[regtest]\nnoreindex=1\nnobogus=1\nfoo=2\n",
        b"conf.txt",
        true,
    )
    .unwrap();
    assert_eq!(
        log(&mut args),
        [
            (LogKind::Warning, reindex.to_owned()),
            (
                LogKind::Warning,
                "Ignoring unknown configuration value bogus".to_owned()
            ),
            (LogKind::Warning, reindex.to_owned()),
            (
                LogKind::Warning,
                "Ignoring unknown configuration value regtest.nobogus".to_owned()
            ),
        ]
    );
    args.select_config_network("regtest");
    assert_eq!(arg(&args, "-foo").as_deref(), Some("2"));
    assert!(args.is_arg_negated("-reindex"));

    // The warning comes before the key is looked up, so an unregistered `reindex` gets both lines.
    let mut args = manager(&[]);
    args.read_config_stream(b"reindex=1\n", b"conf.txt", true)
        .unwrap();
    assert_eq!(
        log(&mut args),
        [
            (LogKind::Warning, reindex.to_owned()),
            (
                LogKind::Warning,
                "Ignoring unknown configuration value reindex".to_owned()
            ),
        ]
    );
}

/// Values: where they start and end, what `#` and `=` do, and that they are bytes
/// (`core:src/common/config.cpp:39` to `:55`).
#[test]
fn config_values() {
    let value = |config: &[u8]| {
        let mut args = manager(&[("-foo", ANY), ("-bar", ANY)]);
        read(&mut args, config).unwrap();
        args.get_arg("-foo").unwrap()
    };
    let text = |config: &str| value(config.as_bytes()).map(s);

    assert_eq!(text("foo = a = b \n").as_deref(), Some("a = b"));
    assert_eq!(text("foo==\n").as_deref(), Some("="));
    assert_eq!(text("foo=a#b\n").as_deref(), Some("a"));
    assert_eq!(text("foo=a #b\n").as_deref(), Some("a"));
    assert_eq!(text("foo=#\n").as_deref(), Some(""));
    assert_eq!(text("foo=\n").as_deref(), Some(""));
    assert_eq!(text("  foo\t=\tv  \r\n").as_deref(), Some("v"));
    assert_eq!(text("foo=a b\tc\n").as_deref(), Some("a b\tc"));
    // Quotes are not syntax.
    assert_eq!(text("foo=\"a b\"\n").as_deref(), Some("\"a b\""));
    // Only space, tab, CR and LF are trimmed: a form feed stays.
    assert_eq!(text("foo=\x0cv\x0c\n").as_deref(), Some("\x0cv\x0c"));
    // The last line needs no newline; a file without `foo` leaves it unset.
    assert_eq!(text("bar=1\nfoo=2").as_deref(), Some("2"));
    assert_eq!(text("bar=1\n").as_deref(), None);
    assert_eq!(text("").as_deref(), None);
    assert_eq!(text("\n\n# only comments\n   \n").as_deref(), None);
    // A CR in the middle of a line is not a line end.
    assert_eq!(text("foo=a\rbar=b\n").as_deref(), Some("a\rbar=b"));

    // Bytes that are not UTF-8, and a NUL, pass through untouched.
    assert_eq!(value(b"foo=\xff\xfe\n"), Some(b"\xff\xfe".to_vec()));
    assert_eq!(value(b"foo=a\0b\n"), Some(b"a\0b".to_vec()));
    assert_eq!(
        value(b"foo=caf\xc3\xa9\n"),
        Some("café".as_bytes().to_vec())
    );

    // A byte order mark is part of the first key, as it is for Core.
    let mut args = manager(&[("-foo", ANY)]);
    let error = read(&mut args, b"\xef\xbb\xbffoo=1\n").unwrap_err();
    assert_eq!(
        error.as_bytes(),
        b"Invalid configuration value \xef\xbb\xbffoo"
    );
}

/// Sections, the `section.key` form, the default section and `NETWORK_ONLY`
/// (`core:src/common/config.cpp:46` to `:63`, `core:src/common/args.cpp:132`, `:152`, `:956`).
#[test]
fn sections() {
    let config = concat!(
        "foo=d\n",
        "net=d\n",
        "regtest.foo=x\n",
        "[main]\n",
        "foo=m\n",
        "[regtest]\n",
        "foo=r\n",
        "net=r\n",
        "[bogus]\n",
        "foo=b\n",
    );
    let mut args = manager(&[("-foo", ANY), ("-net", NET)]);
    read(&mut args, config).unwrap();

    // No network selected: no section applies, and a NETWORK_ONLY option does not see the default section.
    assert_eq!(arg(&args, "-foo").as_deref(), Some("d"));
    assert_eq!(list(&args, "-foo"), ["d"]);
    assert_eq!(arg(&args, "-net"), None);
    assert!(args.get_unsuitable_section_only_args().is_empty());

    args.select_config_network("main");
    assert_eq!(arg(&args, "-foo").as_deref(), Some("m"));
    assert_eq!(list(&args, "-foo"), ["m", "d"]);
    assert_eq!(arg(&args, "-net").as_deref(), Some("d"));
    assert!(args.get_unsuitable_section_only_args().is_empty());

    // `regtest.foo` before any section header and `foo` under `[regtest]` are one list, in file order.
    args.select_config_network("regtest");
    assert_eq!(arg(&args, "-foo").as_deref(), Some("x"));
    assert_eq!(list(&args, "-foo"), ["x", "r", "d"]);
    assert_eq!(arg(&args, "-net").as_deref(), Some("r"));
    assert_eq!(list(&args, "-net"), ["r"]);
    assert!(args.get_unsuitable_section_only_args().is_empty());

    args.select_config_network("signet");
    assert_eq!(arg(&args, "-foo").as_deref(), Some("d"));
    assert_eq!(arg(&args, "-net"), None);
    assert!(list(&args, "-net").is_empty());
    assert_eq!(
        args.get_unsuitable_section_only_args(),
        BTreeSet::from(["-net".to_owned()])
    );
    // Asked for without its dash the option is not recognized as NETWORK_ONLY. Core has that too.
    assert_eq!(arg(&args, "net").as_deref(), Some("d"));

    assert_eq!(
        args.get_unrecognized_sections(),
        [SectionInfo {
            name: b"bogus".to_vec(),
            file: b"conf.txt".to_vec(),
            line: 9,
        }]
    );
}

/// `[]` is a section whose name is empty: its keys land in the default section, and it is reported as
/// unrecognized (`core:src/common/config.cpp:47`).
#[test]
fn empty_section_name() {
    let mut args = manager(&[("-foo", ANY)]);
    read(&mut args, "[regtest]\nfoo=r\n[]\nfoo=d\n").unwrap();
    args.select_config_network("regtest");
    assert_eq!(list(&args, "-foo"), ["r", "d"]);
    assert_eq!(
        args.get_unrecognized_sections(),
        [SectionInfo {
            name: Vec::new(),
            file: b"conf.txt".to_vec(),
            line: 3,
        }]
    );
}

/// How far a negation reaches (`core:src/common/settings.cpp:163` to `:205`, `:219` to `:250`).
#[test]
fn negation_reach() {
    // In the default section, off main, a NETWORK_ONLY value is ignored but its negation is applied.
    let net = |config: &str| {
        let mut args = manager(&[("-net", NET)]);
        read(&mut args, config).unwrap();
        args.select_config_network("regtest");
        args
    };
    assert!(!net("net=1\n").is_arg_set("-net"));
    assert!(net("nonet=1\n").is_arg_negated("-net"));
    assert!(net("net=1\nnonet=1\n").is_arg_negated("-net"));
    assert!(!net("nonet=1\nnet=2\n").is_arg_set("-net"));
    assert!(list(&net("nonet=1\n"), "-net").is_empty());

    // On the command line a negation hides the file; a value after it brings the file's values back.
    let both = |argv: &[&str], config: &str| {
        let mut args = manager(&[("-foo", ANY)]);
        args.parse_parameters(argv).unwrap();
        read(&mut args, config).unwrap();
        args
    };
    let args = both(&["x", "-foo=a", "-nofoo"], "foo=c\n");
    assert!(args.is_arg_negated("-foo"));
    assert!(list(&args, "-foo").is_empty());
    let args = both(&["x", "-foo=z", "-nofoo", "-foo=a"], "foo=c\n");
    assert_eq!(arg(&args, "-foo").as_deref(), Some("a"));
    assert_eq!(list(&args, "-foo"), ["a", "c"]);
    // In the file the first value after the last negation counts.
    let args = both(&["x"], "foo=1\nnofoo=1\nfoo=2\nfoo=3\n");
    assert_eq!(arg(&args, "-foo").as_deref(), Some("2"));
    assert_eq!(list(&args, "-foo"), ["2", "3"]);
}

/// `settings.json` values sit between the command line and the file, may be any JSON type, and an array
/// is a list (`core:src/common/settings.cpp:51`, `:237`; `core:src/common/args.cpp:426`).
#[test]
fn rw_settings_in_the_merge() {
    let with = |argv: &[&str], value: SettingsValue| {
        let mut args = manager(&[("-foo", ANY)]);
        args.parse_parameters(argv).unwrap();
        read(&mut args, "foo=c\n").unwrap();
        args.settings_mut().rw_settings.insert("foo".into(), value);
        args
    };

    let args = with(&["x"], SettingsValue::str("s"));
    assert_eq!(arg(&args, "-foo").as_deref(), Some("s"));
    assert_eq!(list(&args, "-foo"), ["s", "c"]);

    let args = with(&["x", "-foo=a"], SettingsValue::str("s"));
    assert_eq!(arg(&args, "-foo").as_deref(), Some("a"));
    assert_eq!(list(&args, "-foo"), ["a", "s", "c"]);

    let args = with(&["x"], SettingsValue::bool(false));
    assert!(args.is_arg_negated("-foo"));
    assert!(list(&args, "-foo").is_empty());

    let mut array = SettingsValue::array();
    array.push(SettingsValue::str("x")).unwrap();
    array.push(SettingsValue::bool(true)).unwrap();
    let args = with(&["x"], array);
    assert_eq!(list(&args, "-foo"), ["x", "1", "c"]);
    assert_eq!(
        args.get_arg("-foo").unwrap_err().to_string(),
        "JSON value of type array is not of expected type string"
    );

    let mut array = SettingsValue::array();
    array.push(SettingsValue::int(1)).unwrap();
    let args = with(&["x"], array);
    assert_eq!(
        args.get_args("-foo").unwrap_err().to_string(),
        "JSON value of type number is not of expected type string"
    );
    assert_eq!(
        args.get_path_arg("-foo", std::path::Path::new("d"))
            .unwrap_err()
            .to_string(),
        "JSON value of type array is not of expected type string"
    );
}

/// Forced values and soft-sets (`core:src/common/args.cpp:611` to `:631`,
/// `core:src/common/settings.cpp:247`).
#[test]
fn forced_and_soft_set() {
    let mut args = manager(&[("-foo", ANY), ("-net", NET), ("-b", ANY)]);
    args.parse_parameters(&["x", "-foo=a"]).unwrap();
    read(&mut args, "foo=c\nnet=1\nnob=1\n").unwrap();
    args.select_config_network("regtest");

    // A soft-set does nothing to an option that is set, a negation included.
    assert!(!args.soft_set_arg("-foo", "soft"));
    assert!(!args.soft_set_bool_arg("-b", true));
    assert!(args.is_arg_negated("-b"));
    // An ignored default-section value does not count as set.
    assert!(args.soft_set_arg("-net", "soft"));
    assert_eq!(arg(&args, "-net").as_deref(), Some("soft"));
    assert!(!args.soft_set_arg("-net", "again"));
    assert!(args.soft_set_bool_arg("-other", true));
    assert_eq!(arg(&args, "-other").as_deref(), Some("1"));
    assert!(args.soft_set_bool_arg("-third", false));
    assert_eq!(arg(&args, "-third").as_deref(), Some("0"));
    assert!(!args.is_arg_negated("-third"));

    // A forced value wins and hides the command line from the list, yet the file's values follow it.
    args.force_set_arg("-foo", "forced");
    assert_eq!(arg(&args, "-foo").as_deref(), Some("forced"));
    assert_eq!(list(&args, "-foo"), ["forced", "c"]);
    // The name works with or without its dash.
    args.force_set_arg("foo", "again");
    assert_eq!(arg(&args, "-foo").as_deref(), Some("again"));
}

// ---------------------------------------------------------------------------------------------------------
// includeconf
// ---------------------------------------------------------------------------------------------------------

/// Reads `main` and its includes from `files`. A name that is not there is unreadable, and `dir` is a
/// directory. Returns the result and the names fetched, in order.
fn read_with_includes(
    args: &mut ArgsManager,
    main: &str,
    files: &[(&str, &str)],
) -> (Result<(), ConfigFileError>, Vec<String>) {
    let mut fetched = Vec::new();
    let result = args.read_config_with_includes(
        main.as_bytes(),
        b"main.conf",
        false,
        &mut |_: &ArgsManager, name: &[u8]| {
            fetched.push(s(name));
            if name == b"dir" {
                return Err(IncludeError::IsDirectory(b"/abs/dir".to_vec()));
            }
            files
                .iter()
                .find(|(file, _)| file.as_bytes() == name)
                .map(|(_, content)| content.as_bytes().to_vec())
                .ok_or(IncludeError::NotReadable)
        },
    );
    (result, fetched)
}

/// How a configuration file failure reads: whether Core reports it (`bitcoind` then prints it after
/// `Error reading configuration file: `) or throws it, and its text.
fn failure(result: Result<(), ConfigFileError>) -> (&'static str, String) {
    match result.unwrap_err() {
        ConfigFileError::Failed(error) => ("reported", error.to_string()),
        ConfigFileError::Exception(error) => ("thrown", error.to_string()),
    }
}

fn include_manager() -> ArgsManager {
    manager(&[
        ("-foo", ANY),
        ("-includeconf", ANY),
        ("-regtest", ANY),
        ("-testnet4", ANY),
    ])
}

/// The chain's section first, then the default section; other sections never
/// (`core:src/common/config.cpp:192`).
#[test]
fn includeconf_order() {
    let mut args = include_manager();
    args.parse_parameters(&["x", "-regtest"]).unwrap();
    let main = "includeconf=d1\n[regtest]\nincludeconf=r1\n[main]\nincludeconf=m1\n";
    let files = [
        ("d1", "foo=fromd1\n"),
        ("r1", "foo=fromr1\n"),
        ("m1", "foo=fromm1\n"),
    ];
    let (result, fetched) = read_with_includes(&mut args, main, &files);
    result.unwrap();
    assert_eq!(fetched, ["r1", "d1"]);
    // An included file starts in the default section, whichever section named it.
    assert_eq!(list(&args, "-foo"), ["fromr1", "fromd1"]);
    assert_eq!(
        log(&mut args),
        [
            (LogKind::Info, "Included configuration file r1".to_owned()),
            (LogKind::Info, "Included configuration file d1".to_owned()),
        ]
    );
}

/// One level only, so a loop ends by itself (`core:src/common/config.cpp:213` to `:224`).
#[test]
fn includeconf_is_one_level_deep() {
    let warning = |name: &str| {
        (
            LogKind::Stderr,
            format!(
                "warning: -includeconf cannot be used from included files; ignoring -includeconf={name}"
            ),
        )
    };
    let included = |name: &str| (LogKind::Info, format!("Included configuration file {name}"));

    let mut args = include_manager();
    let files = [("d1", "includeconf=d2\nfoo=1\n"), ("d2", "foo=2\n")];
    let (result, fetched) = read_with_includes(&mut args, "includeconf=d1\n", &files);
    result.unwrap();
    assert_eq!(fetched, ["d1"]);
    assert_eq!(list(&args, "-foo"), ["1"]);
    assert_eq!(log(&mut args), [included("d1"), warning("d2")]);

    // A file that includes itself, and two that include each other.
    let mut args = include_manager();
    let files = [("self", "includeconf=self\nfoo=1\n")];
    let (result, fetched) = read_with_includes(&mut args, "includeconf=self\n", &files);
    result.unwrap();
    assert_eq!(fetched, ["self"]);
    assert_eq!(log(&mut args), [included("self"), warning("self")]);

    let mut args = include_manager();
    let files = [("a", "includeconf=b\n"), ("b", "includeconf=a\n")];
    let (result, fetched) = read_with_includes(&mut args, "includeconf=a\nincludeconf=b\n", &files);
    result.unwrap();
    assert_eq!(fetched, ["a", "b"]);
    assert_eq!(
        log(&mut args),
        [included("a"), included("b"), warning("b"), warning("a")]
    );
}

/// `-noincludeconf` on the command line, and `noincludeconf` in the file
/// (`core:src/common/config.cpp:166`, `:181`).
#[test]
fn includeconf_negated() {
    let files = [("a", "foo=a\n"), ("b", "foo=b\n"), ("c", "foo=c\n")];

    let mut args = include_manager();
    args.parse_parameters(&["x", "-noincludeconf"]).unwrap();
    let (result, fetched) = read_with_includes(&mut args, "includeconf=a\nfoo=main\n", &files);
    result.unwrap();
    assert!(fetched.is_empty());
    assert_eq!(list(&args, "-foo"), ["main"]);
    assert!(log(&mut args).is_empty());

    // In the file a negation drops the includes before it.
    let mut args = include_manager();
    let main = "includeconf=a\nnoincludeconf=1\nincludeconf=b\n";
    let (result, fetched) = read_with_includes(&mut args, main, &files);
    result.unwrap();
    assert_eq!(fetched, ["b"]);

    let mut args = include_manager();
    let (result, fetched) =
        read_with_includes(&mut args, "includeconf=a\nnoincludeconf=1\n", &files);
    result.unwrap();
    assert!(fetched.is_empty());

    // An included file's negation reaches back over the main file's includes, which were read already,
    // and its own includes after the negation are refused with the warning.
    let mut args = include_manager();
    let files = [("a", "noincludeconf=1\nincludeconf=c\n"), ("c", "foo=c\n")];
    let (result, fetched) = read_with_includes(&mut args, "includeconf=a\n", &files);
    result.unwrap();
    assert_eq!(fetched, ["a"]);
    assert_eq!(
        log(&mut args).last().unwrap().1,
        "warning: -includeconf cannot be used from included files; ignoring -includeconf=c"
    );
}

/// The errors of the include loop (`core:src/common/config.cpp:198`, `:208`), and the one Core throws for
/// `noincludeconf=0`, whose value is `true` and has no string (`core:src/common/config.cpp:182`).
#[test]
fn includeconf_error_texts() {
    let mut args = include_manager();
    let (result, _) = read_with_includes(&mut args, "includeconf=dir\n", &[]);
    assert_eq!(
        failure(result),
        (
            "reported",
            "Included config file \"/abs/dir\" is a directory.".to_owned()
        )
    );

    let mut args = include_manager();
    let (result, _) = read_with_includes(&mut args, "includeconf=nope\n", &[]);
    assert_eq!(
        failure(result),
        (
            "reported",
            "Failed to include configuration file nope".to_owned()
        )
    );

    let mut args = include_manager();
    let (result, fetched) = read_with_includes(&mut args, "includeconf=\n", &[]);
    assert_eq!(
        failure(result),
        (
            "reported",
            "Failed to include configuration file ".to_owned()
        )
    );
    assert_eq!(fetched, [""]);

    let mut args = include_manager();
    let (result, fetched) = read_with_includes(&mut args, "noincludeconf=0\n", &[]);
    assert_eq!(
        failure(result),
        (
            "thrown",
            "JSON value of type bool is not of expected type string".to_owned()
        )
    );
    assert!(fetched.is_empty());

    // A parse error in the main file is reported, not thrown.
    let mut args = include_manager();
    let (result, _) = read_with_includes(&mut args, "junk\n", &[]);
    assert_eq!(
        failure(result),
        ("reported", "parse error on line 1: junk".to_owned())
    );

    // An error inside an included file is that file's error, and the first file was read.
    let mut args = include_manager();
    let files = [("ok", "foo=1\n"), ("bad", "foo=2\njunk\n")];
    let (result, fetched) =
        read_with_includes(&mut args, "includeconf=ok\nincludeconf=bad\n", &files);
    assert_eq!(
        failure(result),
        ("reported", "parse error on line 2: junk".to_owned())
    );
    assert_eq!(fetched, ["ok", "bad"]);
    assert_eq!(list(&args, "-foo"), ["1"]);

    // A reader's own error passes through as thrown, and the reader sees the manager with the main file
    // read.
    let mut args = include_manager();
    let result = args.read_config_with_includes(
        b"foo=seen\nincludeconf=x\n",
        b"main.conf",
        false,
        &mut |args: &ArgsManager, name: &[u8]| {
            let foo = args.get_arg_or("-foo", "unset").unwrap_or_default();
            Err(IncludeError::Other(ArgsError::new(
                [b"reader failed for ", name, b" with foo=", foo.as_slice()].concat(),
            )))
        },
    );
    assert_eq!(
        failure(result),
        ("thrown", "reader failed for x with foo=seen".to_owned())
    );
}

/// An included file that selects another chain: that chain's `includeconf` lines in the main file are
/// neither followed nor silently dropped (`core:src/common/config.cpp:217`). And a chain conflict made by
/// the main file is the error Core throws from `GetChainTypeString` (`core:src/common/config.cpp:173`).
#[test]
fn includeconf_and_the_chain() {
    let mut args = include_manager();
    let main = "includeconf=sw\n[regtest]\nincludeconf=late\n";
    let files = [("sw", "regtest=1\n"), ("late", "foo=late\n")];
    let (result, fetched) = read_with_includes(&mut args, main, &files);
    result.unwrap();
    assert_eq!(fetched, ["sw"]);
    assert_eq!(s(args.get_chain_type_string().unwrap()), "regtest");
    assert_eq!(
        log(&mut args),
        [
            (
                LogKind::Info,
                "Included configuration file sw".to_owned()
            ),
            (
                LogKind::Stderr,
                "warning: -includeconf cannot be used from included files; ignoring -includeconf=late"
                    .to_owned()
            ),
        ]
    );

    let mut args = include_manager();
    args.parse_parameters(&["x", "-regtest"]).unwrap();
    let (result, fetched) = read_with_includes(&mut args, "testnet4=1\nincludeconf=a\n", &[]);
    assert_eq!(
        failure(result),
        (
            "thrown",
            "Invalid combination of -regtest, -signet, -testnet, -testnet4 and -chain. Can use at most one."
                .to_owned()
        )
    );
    assert!(fetched.is_empty());
}

/// A section an included file opens is recorded under the include's name as written
/// (`core:src/common/config.cpp:203`).
#[test]
fn included_file_sections_carry_its_name() {
    let mut args = include_manager();
    let files = [("sub/inc.conf", "\n[weird]\nfoo=1\n")];
    let (result, _) = read_with_includes(&mut args, "includeconf=sub/inc.conf\n", &files);
    result.unwrap();
    assert_eq!(
        args.get_unrecognized_sections(),
        [SectionInfo {
            name: b"weird".to_vec(),
            file: b"sub/inc.conf".to_vec(),
            line: 2,
        }]
    );
}

// ---------------------------------------------------------------------------------------------------------
// Chain selection
// ---------------------------------------------------------------------------------------------------------

/// `GetChainType` and `GetChainTypeString` beyond Core's cases (`core:src/common/args.cpp:910` to `:954`).
#[test]
fn chain_selection() {
    let options = [
        ("-chain", ANY),
        ("-regtest", ANY),
        ("-signet", ANY),
        ("-testnet", ANY),
        ("-testnet4", ANY),
    ];
    let chain = |argv: &[&str]| {
        let mut args = manager(&options);
        args.parse_parameters(argv).unwrap();
        (
            args.get_chain_type().map_err(|e| e.to_string()),
            args.get_chain_type_string()
                .map(s)
                .map_err(|e| e.to_string()),
        )
    };
    let combination = "Invalid combination of -regtest, -signet, -testnet, -testnet4 and -chain. Can use at most one.";

    assert_eq!(chain(&["x"]), (Ok(ChainType::Main), Ok("main".into())));
    assert_eq!(
        chain(&["x", "-chain=regtest"]),
        (Ok(ChainType::Regtest), Ok("regtest".into()))
    );
    assert_eq!(
        chain(&["x", "-chain=test"]),
        (Ok(ChainType::Testnet), Ok("test".into()))
    );
    assert_eq!(
        chain(&["x", "-testnet"]),
        (Ok(ChainType::Testnet), Ok("test".into()))
    );
    assert_eq!(
        chain(&["x", "-signet"]),
        (Ok(ChainType::Signet), Ok("signet".into()))
    );
    assert_eq!(
        chain(&["x", "-testnet4=1"]),
        (Ok(ChainType::Testnet4), Ok("testnet4".into()))
    );
    // A switch that is off, or negated, selects nothing.
    assert_eq!(
        chain(&["x", "-regtest=0", "-nosignet"]),
        (Ok(ChainType::Main), Ok("main".into()))
    );
    assert_eq!(
        chain(&["x", "-regtest=0", "-signet"]),
        (Ok(ChainType::Signet), Ok("signet".into()))
    );
    // Names are exact.
    assert_eq!(
        chain(&["x", "-chain=Regtest"]),
        (Err("Unknown chain Regtest.".into()), Ok("Regtest".into()))
    );
    assert_eq!(
        chain(&["x", "-chain=testnet3"]),
        (Err("Unknown chain testnet3.".into()), Ok("testnet3".into()))
    );
    assert_eq!(
        chain(&["x", "-chain="]),
        (Err("Unknown chain .".into()), Ok("".into()))
    );
    // `-nochain` reads as the string "0".
    assert_eq!(
        chain(&["x", "-nochain"]),
        (Err("Unknown chain 0.".into()), Ok("0".into()))
    );
    assert_eq!(
        chain(&["x", "-chain=main", "-regtest"]),
        (Err(combination.into()), Err(combination.into()))
    );
    assert_eq!(
        chain(&["x", "-signet", "-testnet"]),
        (Err(combination.into()), Err(combination.into()))
    );
    // Even an unknown chain name counts towards the combination.
    assert_eq!(
        chain(&["x", "-chain=foo", "-testnet4"]),
        (Err(combination.into()), Err(combination.into()))
    );

    for known in [
        ChainType::Main,
        ChainType::Testnet,
        ChainType::Testnet4,
        ChainType::Signet,
        ChainType::Regtest,
    ] {
        assert_eq!(ChainType::from_name(known.as_str().as_bytes()), Some(known));
    }
    assert_eq!(ChainType::Testnet.as_str(), "test");
    assert_eq!(ChainType::from_name(b"testnet"), None);
    assert_eq!(ChainType::from_name(b""), None);
}

/// The chain switches ignore sections, take the file's LAST value, and read `settings.json` values of any
/// type (`core:src/common/args.cpp:926` to `:933`, `core:src/common/settings.cpp:174`).
#[test]
fn chain_switches_in_files() {
    let mut args = manager(&[("-regtest", ANY), ("-signet", ANY)]);
    read(&mut args, "[regtest]\nregtest=1\n[main]\nsignet=1\n").unwrap();
    args.select_config_network("regtest");
    assert_eq!(args.get_chain_type(), Ok(ChainType::Main));

    let mut args = manager(&[("-regtest", ANY)]);
    read(&mut args, "regtest=1\nregtest=0\n").unwrap();
    assert_eq!(args.get_chain_type(), Ok(ChainType::Main));
    // Any other option would give the first value.
    assert_eq!(arg(&args, "-regtest").as_deref(), Some("1"));

    let mut args = manager(&[("-regtest", ANY)]);
    args.settings_mut()
        .rw_settings
        .insert("regtest".into(), SettingsValue::bool(true));
    assert_eq!(args.get_chain_type(), Ok(ChainType::Regtest));
    args.settings_mut()
        .rw_settings
        .insert("regtest".into(), SettingsValue::int(1));
    assert_eq!(
        args.get_chain_type().unwrap_err().to_string(),
        "JSON value of type number is not of expected type string"
    );
}

// ---------------------------------------------------------------------------------------------------------
// Keys, conversions, registration, help
// ---------------------------------------------------------------------------------------------------------

/// `InterpretKey` (`core:src/common/args.cpp:75`).
#[test]
fn interpret_key_cases() {
    let key = |name: &str, section: &str, negated: bool| KeyInfo {
        name: name.into(),
        section: section.into(),
        negated,
    };
    assert_eq!(interpret_key(b"foo"), key("foo", "", false));
    assert_eq!(interpret_key(b"nofoo"), key("foo", "", true));
    assert_eq!(interpret_key(b"main.foo"), key("foo", "main", false));
    assert_eq!(interpret_key(b"main.nofoo"), key("foo", "main", true));
    // The section ends at the first dot.
    assert_eq!(interpret_key(b"a.b.c"), key("b.c", "a", false));
    assert_eq!(interpret_key(b".foo"), key("foo", "", false));
    assert_eq!(interpret_key(b"foo."), key("", "foo", false));
    // `no` is taken off once, from any name.
    assert_eq!(interpret_key(b"no"), key("", "", true));
    assert_eq!(interpret_key(b"node"), key("de", "", true));
    assert_eq!(interpret_key(b"nonofoo"), key("nofoo", "", true));
    assert_eq!(interpret_key(b"NOfoo"), key("NOfoo", "", false));
    assert_eq!(interpret_key(b"no.foo"), key("foo", "no", false));
    assert_eq!(interpret_key(b""), key("", "", false));
}

/// `InterpretBool` (`core:src/common/args.cpp:55`) and the integer conversion on bytes that are not text.
#[test]
fn interpret_bool_cases() {
    for (value, want) in [
        (&b""[..], true),
        (b"0", false),
        (b"1", true),
        (b" 1 ", true),
        (b"-1", true),
        (b"+1", true),
        (b"+-1", false),
        (b"00", false),
        (b"true", false),
        (b"1x", true),
        (b"x1", false),
        (b"1\xff", true),
        (b"\xff1", false),
        (b"\t\n 7", true),
        // Saturates to INT_MAX, which is not zero.
        (b"4294967296", true),
        (b"-99999999999999999999", true),
    ] {
        assert_eq!(interpret_bool(value), want, "value {value:?}");
    }

    let int = |bytes: &[u8]| setting_to_int::<i64>(&SettingsValue::str(bytes)).unwrap();
    assert_eq!(int(b"12\xff"), Some(12));
    assert_eq!(int(b"\xff12"), Some(0));
    assert_eq!(int(b" -7\xc3\xa9"), Some(-7));
    assert_eq!(
        setting_to_int::<u16>(&SettingsValue::str("70000")).unwrap(),
        Some(u16::MAX)
    );
    assert_eq!(
        setting_to_int::<u16>(&SettingsValue::int(70000))
            .unwrap_err()
            .to_string(),
        "JSON integer out of range"
    );
    assert_eq!(
        setting_to_int::<i8>(&SettingsValue::int(-128)).unwrap(),
        Some(i8::MIN)
    );
}

/// What Core refuses with an `Assert` (`core:src/common/args.cpp:635` to `:679`).
#[test]
fn registration_errors() {
    let mut args = ArgsManager::new();
    assert_eq!(
        args.add_arg("-a", "", ArgsManager::COMMAND, OptionsCategory::Options),
        Err(RegisterError::CommandFlag("-a".into()))
    );
    let sensitive = ANY | ArgsManager::SENSITIVE;
    args.add_arg("-a=<x>", "help", sensitive, OptionsCategory::Options)
        .unwrap();
    let duplicate = Err(RegisterError::Duplicate("-a".into()));
    assert_eq!(
        args.add_arg("-a", "", ANY, OptionsCategory::Options),
        duplicate
    );
    assert_eq!(
        args.add_arg("-a=<y>", "", ANY, OptionsCategory::Connection),
        duplicate
    );
    // One hidden registration may shadow it; a second may not.
    args.add_hidden_args(&["-a"]).unwrap();
    assert_eq!(args.add_hidden_args(&["-a"]), duplicate);
    // The visible registration is the one found.
    assert_eq!(args.get_arg_flags("-a"), Some(sensitive));
    assert_eq!(args.get_arg_flags("-a=<x>"), None);
    assert_eq!(args.get_arg_flags("a"), None);
    // Hidden first, visible second, is fine too.
    args.add_hidden_args(&["-b"]).unwrap();
    args.add_arg("-b", "", ANY, OptionsCategory::Rpc).unwrap();

    for bad in ["", "-cmd", "a=b"] {
        assert_eq!(
            args.add_command(bad, "", &[]),
            Err(RegisterError::BadCommandName(bad.into()))
        );
    }
    // A refused registration leaves "any command" accepted.
    args.parse_parameters(&["x", "free"]).unwrap();
    assert_eq!(
        args.add_command("cmd", "", &["-zz"]),
        Err(RegisterError::UnknownCommandOption("-zz".into()))
    );
    // `-a` is an option, not a command option.
    assert_eq!(
        args.add_command("cmd", "", &["-a"]),
        Err(RegisterError::UnknownCommandOption("-a".into()))
    );
    args.add_command("cmd", "", &[]).unwrap();
    assert_eq!(
        args.add_command("cmd", "", &[]),
        Err(RegisterError::Duplicate("cmd".into()))
    );
    assert_eq!(args.get_arg_flags("cmd"), Some(ArgsManager::COMMAND));
}

/// `SetDefaultFlags` (`core:src/common/args.cpp:274`): with default flags an unknown option is accepted
/// from both sources.
#[test]
fn default_flags_accept_unknown_options() {
    let mut args = ArgsManager::new();
    assert_eq!(args.get_arg_flags("-whatever"), None);
    args.set_default_flags(Some(ANY));
    assert_eq!(args.get_arg_flags("-whatever"), Some(ANY));
    args.parse_parameters(&[&b"x"[..], b"-whatever=1", b"-\xff=2"])
        .unwrap();
    read(&mut args, "other=3\n[s]\nnoother=1\n").unwrap();
    assert_eq!(arg(&args, "-whatever").as_deref(), Some("1"));
    assert_eq!(arg(&args, "-other").as_deref(), Some("3"));
    assert_eq!(
        args.settings().command_line_options[&b"\xff"[..]],
        [SettingsValue::str("2")]
    );
    // Still not valid: a dotted name on the command line.
    assert_eq!(
        err(args.parse_parameters(&["x", "-a.b"])),
        "Invalid parameter -a.b"
    );
    args.set_default_flags(None);
    assert_eq!(
        err(args.parse_parameters(&["x", "-whatever=1"])),
        "Invalid parameter -whatever=1"
    );
}

/// `ClearArgs` (`core:src/common/args.cpp:693`) forgets options and settings, not the network.
#[test]
fn clear_args_keeps_the_network() {
    let mut args = manager(&[("-foo", ANY), ("-net", NET)]);
    args.select_config_network("regtest");
    args.parse_parameters(&["x", "-foo=1"]).unwrap();
    read(&mut args, "[weird]\nfoo=2\n").unwrap();
    args.clear_args();
    assert_eq!(args.get_arg_flags("-foo"), None);
    assert!(!args.is_arg_set("-foo"));
    assert!(args.get_unrecognized_sections().is_empty());
    assert!(args.settings().command_line_options.is_empty());
    // `-net` is no longer NETWORK_ONLY, and the network is still regtest.
    args.add_arg("-net", "", ANY, OptionsCategory::Options)
        .unwrap();
    read(&mut args, "net=d\n[regtest]\nnet=r\n").unwrap();
    assert_eq!(list(&args, "-net"), ["r", "d"]);
}

/// A path from bytes that are not UTF-8 (`core:src/common/args.cpp:280`).
#[test]
fn path_arg_is_bytes() {
    use std::os::unix::ffi::OsStrExt;

    let mut args = manager(&[("-dir", ANY)]);
    read(&mut args, b"dir=/tmp/\xff/./x//\n").unwrap();
    let path = args.get_path_arg("-dir", std::path::Path::new("")).unwrap();
    assert_eq!(path.as_os_str().as_bytes(), b"/tmp/\xff/x");
}

/// A help entry built by hand: the option at column 2, its text at column 7, an empty line.
fn entry(option: &str, text: &str) -> String {
    format!("{}{option}\n{}{text}\n\n", " ".repeat(2), " ".repeat(7))
}

/// A command option's help entry: the option at column 7, its text at column 12.
fn sub_entry(option: &str, text: &str) -> String {
    format!("{}{option}\n{}{text}\n\n", " ".repeat(7), " ".repeat(12))
}

/// `HelpMessageGroup` and `HelpMessageOpt` (`core:src/common/args.cpp:823`, `:827`).
#[test]
fn help_lines() {
    assert_eq!(help_message_group("Options:"), "Options:\n\n");
    assert_eq!(
        help_message_opt("-foo", "=<n>", "Set foo", false),
        entry("-foo=<n>", "Set foo")
    );
    assert_eq!(
        help_message_opt("-foo", "=<n>", "Set foo", true),
        sub_entry("-foo=<n>", "Set foo")
    );
    assert_eq!(help_message_opt("-x", "", "", false), entry("-x", ""));
    assert_eq!(entry("-x", "y"), "  -x\n       y\n\n");

    // Twenty words of four letters: 99 columns. With the 7 column indent 72 are left, which holds 14 words
    // (69 columns) on the first line; the rest follows, indented.
    let words = |n: usize| vec!["aaaa"; n].join(" ");
    let indent = |n: usize| " ".repeat(n);
    assert_eq!(
        help_message_opt("-w", "", &words(20), false),
        entry("-w", &format!("{}\n{}{}", words(14), indent(7), words(6)))
    );
    // A sub-option has 67 columns: 13 words (64 columns) fit.
    assert_eq!(
        help_message_opt("-w", "", &words(20), true),
        sub_entry("-w", &format!("{}\n{}{}", words(13), indent(12), words(7)))
    );
}

/// `GetHelpMessage`, `SetupHelpOptions` and `HelpRequested` (`core:src/common/args.cpp:720` to `:821`).
#[test]
fn help_message() {
    let mut args = ArgsManager::new();
    setup_help_options(&mut args).unwrap();
    let debug = ANY | ArgsManager::DEBUG_ONLY;
    let help_debug_text = "Print help message with debugging options and exit";
    for (name, help, flags, cat) in [
        (
            "-conf=<file>",
            "Specify configuration file",
            ANY,
            OptionsCategory::Options,
        ),
        (
            "-listen",
            "Accept connections",
            ANY,
            OptionsCategory::Connection,
        ),
        ("-dbg=<n>", "Debug it", debug, OptionsCategory::DebugTest),
        (
            "-wdbg",
            "Wallet debug",
            debug,
            OptionsCategory::WalletDebugTest,
        ),
        (
            "-help-debug",
            help_debug_text,
            ANY,
            OptionsCategory::DebugTest,
        ),
    ] {
        args.add_arg(name, help, flags, cat).unwrap();
    }
    args.add_hidden_args(&["-secret"]).unwrap();

    let options = [
        "Options:\n\n".to_owned(),
        entry("-conf=<file>", "Specify configuration file"),
        entry("-help", "Print this help message and exit (also -h or -?)"),
        "Connection options:\n\n".to_owned(),
        entry("-listen", "Accept connections"),
    ]
    .concat();
    let help_debug = entry("-help-debug", help_debug_text);
    // Categories come in Core's enum order, which puts the wallet's before "Debugging/Testing". Without
    // -help-debug a debug-only option is left out; the wallet debug group loses its heading too.
    assert!(!help_requested(&args));
    assert_eq!(
        args.get_help_message().unwrap(),
        [
            options.as_str(),
            "Debugging/Testing options:\n\n",
            &help_debug
        ]
        .concat()
    );

    args.parse_parameters(&["x", "-help-debug"]).unwrap();
    assert!(help_requested(&args));
    assert_eq!(
        args.get_help_message().unwrap(),
        [
            options.as_str(),
            "Wallet debugging/testing options:\n\n",
            &entry("-wdbg", "Wallet debug"),
            "Debugging/Testing options:\n\n",
            &entry("-dbg=<n>", "Debug it"),
            &help_debug,
        ]
        .concat()
    );

    // -help-debug=0 is a request for help, but not for the debug options.
    args.parse_parameters(&["x", "-help-debug=0"]).unwrap();
    assert!(help_requested(&args));
    assert!(!args.get_help_message().unwrap().contains("-dbg"));

    for flag in ["-?", "-h", "-help", "-nohelp"] {
        args.parse_parameters(&["x", flag]).unwrap();
        assert!(help_requested(&args), "{flag}");
    }
    args.parse_parameters(&["x", "-listen"]).unwrap();
    assert!(!help_requested(&args));
}

/// Commands in the help: each followed by its own command options, indented further
/// (`core:src/common/args.cpp:799`).
#[test]
fn help_message_with_commands() {
    let mut args = ArgsManager::new();
    args.add_arg("-opt1=<f>", "First", ANY, OptionsCategory::CommandOptions)
        .unwrap();
    args.add_arg("-opt2", "Second", ANY, OptionsCategory::CommandOptions)
        .unwrap();
    args.add_command("grind", "Grind it", &["-opt2"]).unwrap();
    args.add_command("create", "Create it", &["-opt1", "-opt2"])
        .unwrap();
    args.add_command("plain", "No options", &[]).unwrap();
    assert_eq!(
        args.get_help_message().unwrap(),
        [
            "Commands:\n\n".to_owned(),
            entry("create", "Create it"),
            sub_entry("-opt1=<f>", "First"),
            sub_entry("-opt2", "Second"),
            entry("grind", "Grind it"),
            sub_entry("-opt2", "Second"),
            entry("plain", "No options"),
        ]
        .concat()
    );
}

/// `HasTestOption` (`core:src/common/args.cpp:851`).
#[test]
fn test_options() {
    let mut args = manager(&[("-test", ANY)]);
    args.parse_parameters(&["x", "-test=addrman", "-test=bip94"])
        .unwrap();
    assert_eq!(has_test_option(&args, "addrman"), Ok(true));
    assert_eq!(has_test_option(&args, "bip94"), Ok(true));
    assert_eq!(has_test_option(&args, "bip"), Ok(false));
}

// ---------------------------------------------------------------------------------------------------------
// Arbitrary bytes
// ---------------------------------------------------------------------------------------------------------

/// A small deterministic generator (xorshift64*), so that a failure can be reproduced.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// Bytes drawn mostly from the characters the parsers give meaning to.
    fn bytes(&mut self, max_len: u64) -> Vec<u8> {
        const ALPHABET: &[u8] = b"[]=#.-no \t\r\n\n\n\0\xff\xc3\xa9abfo01+";
        let len = self.next() % (max_len + 1);
        (0..len)
            .map(|_| {
                let r = self.next();
                if r.is_multiple_of(8) {
                    (r >> 8) as u8
                } else {
                    ALPHABET[(r >> 8) as usize % ALPHABET.len()]
                }
            })
            .collect()
    }
}

/// Asks everything of a manager; nothing may panic.
fn exercise(args: &ArgsManager) {
    for name in ["-foo", "-net", "foo", "-", "", "-includeconf", "-chain"] {
        let _ = args.get_setting(name);
        let _ = args.get_settings_list(name);
        let _ = args.get_arg(name);
        let _ = args.get_args(name);
        let _ = args.get_int_arg(name);
        let _ = args.get_arg_as::<u8>(name);
        let _ = args.get_bool_arg(name);
        let _ = args.get_path_arg(name, std::path::Path::new("default"));
        let _ = args.is_arg_set(name);
        let _ = args.is_arg_negated(name);
    }
    let _ = args.get_chain_type();
    let _ = args.get_chain_type_string();
    let _ = args.get_unsuitable_section_only_args();
    let _ = args.get_unrecognized_sections();
    let _ = args.get_command();
    let _ = args.get_help_message();
    let _ = help_requested(args);
}

/// No configuration file, command line or include makes anything panic, whatever its bytes.
#[test]
fn arbitrary_bytes_do_not_panic() {
    let options = [
        ("-foo", ANY),
        ("-net", NET),
        ("-includeconf", ANY),
        ("-chain", ANY),
        ("-regtest", ANY),
        ("-strict", ANY | ArgsManager::DISALLOW_NEGATION),
        ("-needs", ANY | ArgsManager::DISALLOW_ELISION),
    ];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for round in 0..3000u32 {
        let mut args = manager(&options);
        if round.is_multiple_of(3) {
            args.set_default_flags(Some(ANY));
        }
        if round.is_multiple_of(4) {
            args.select_config_network(["main", "regtest", "signet", ""][(round / 4) as usize % 4]);
        }
        let argv: Vec<Vec<u8>> = (0..rng.next() % 5).map(|_| rng.bytes(12)).collect();
        let _ = args.parse_parameters(&argv);
        let main = rng.bytes(80);
        let included = rng.bytes(40);
        let _ = args.read_config_with_includes(
            &main,
            b"main.conf",
            round.is_multiple_of(2),
            &mut |_: &ArgsManager, name: &[u8]| match name.len() % 3 {
                0 => Ok(included.clone()),
                1 => Err(IncludeError::NotReadable),
                _ => Err(IncludeError::IsDirectory(name.to_vec())),
            },
        );
        let _ = args.read_config_stream(&rng.bytes(60), b"second", true);
        exercise(&args);
        let _ = args.soft_set_arg("-foo", rng.bytes(4));
        args.force_set_arg("-net", rng.bytes(4));
        exercise(&args);
        let _ = args.take_log();
    }

    // Every single byte and every pair with a newline, as a file and as an argument.
    for byte in 0..=u8::MAX {
        for text in [
            vec![byte],
            vec![byte, b'\n', byte],
            vec![b'f', byte, b'=', byte],
        ] {
            let mut args = manager(&options);
            let _ = args.read_config_stream(&text, b"f", false);
            let _ = args.parse_parameters(&[b"x".to_vec(), text.clone()]);
            exercise(&args);
        }
    }
}
