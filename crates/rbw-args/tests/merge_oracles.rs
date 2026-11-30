//! Bitcoin Core v32.1's three settings-merge oracles.
//!
//! Each of these Core tests enumerates every short sequence of "set", "negate" and their section variants on
//! the command line and in the configuration file, writes one description line per combination with what the
//! merge then returns, and compares the double SHA-256 of all lines with a constant. The generators below
//! are ports of Core's, statement by statement, and the constants are Core's own:
//!
//! * `util_ArgsMerge` (`core:src/test/argsman_tests.cpp:886`): 47,488 combinations through `ArgsManager`;
//! * `util_ChainMerge` (`core:src/test/argsman_tests.cpp:1021`): chain selection;
//! * `Merge` (`core:src/test/settings_tests.cpp:188`): the bare merge functions.
//!
//! A mismatch cannot be told from the hash alone, so a failing test writes its lines to a file under the
//! target directory and prints a sample of them.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use bitcoin_hashes::sha256d;
use rbw_args::{
    ArgsManager, OptionsCategory, Settings, SettingsValue, get_setting, get_settings_list,
    only_has_default_section_setting,
};
use rbw_coreutil::hex_str;

/// `CHash256` over `data`, as `HexStr` prints it (`core:src/test/argsman_tests.cpp:986`): double SHA-256,
/// bytes in order.
fn hash256_hex(data: &[u8]) -> String {
    hex_str(&sha256d::Hash::hash(data).to_byte_array())
}

/// Compares the hash of the description lines with Core's constant. On a mismatch the lines go to a file
/// and a sample of them into the failure message.
fn check_oracle(name: &str, out: &[u8], expected: &str) {
    let got = hash256_hex(out);
    if got == expected {
        return;
    }
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}.txt"));
    let written = std::fs::write(&path, out).is_ok();
    let text = String::from_utf8_lossy(out);
    let lines: Vec<&str> = text.lines().collect();
    let step = (lines.len() / 40).max(1);
    let mut sample = String::new();
    for (i, line) in lines.iter().enumerate() {
        if i < 30 || i + 5 >= lines.len() || i % step == 0 {
            sample.push_str(&format!("{i:6}: {line}\n"));
        }
    }
    panic!(
        "{name}: hash {got}, Core's is {expected}; {} lines, {} bytes; lines {} {}\n{sample}",
        lines.len(),
        out.len(),
        if written {
            "written to"
        } else {
            "NOT written to"
        },
        path.display(),
    );
}

/// The hash function itself, on the Bitcoin wiki's example, so that a wrong oracle is not blamed on it.
#[test]
fn hash256_of_hello() {
    assert_eq!(
        hash256_hex(b"hello"),
        "9595c9df90075148eb06860365df33584b75bff782a510c6cd4883a419833d50"
    );
}

/// `NextString` (`core:src/test/util/str.h:15`): increments a string, to enumerate all fixed length strings
/// with characters in `[min_char, max_char]`.
fn next_string<const N: usize>(string: &mut [u8; N], min_char: u8, max_char: u8) -> bool {
    for elem in string.iter_mut() {
        let has_next = *elem != max_char;
        *elem = if *elem < min_char || *elem >= max_char {
            min_char
        } else {
            *elem + 1
        };
        if has_next {
            return true;
        }
    }
    false
}

/// `ForEachNoDup` (`core:src/test/util/str.h:30`): calls `f` for each string without successive duplicate
/// characters, starting from the all-zero string as Core's callers do.
fn for_each_no_dup<const N: usize, F: FnMut(&[u8; N])>(min_char: u8, max_char: u8, mut f: F) {
    let mut string = [0u8; N];
    let mut has_next = true;
    while has_next {
        let mut prev: i32 = -1;
        let mut skip_string = false;
        for &c in &string {
            if i32::from(c) == prev {
                skip_string = true;
            }
            if skip_string || c < min_char || c > max_char {
                break;
            }
            prev = i32::from(c);
        }
        if !skip_string {
            f(&string);
        }
        has_next = next_string(&mut string, min_char, max_char);
    }
}

/// The enumeration itself, checked against a count worked out by hand: with characters 1 and 2 and length 3
/// there are the empty string, 2 of length one, 2 of length two and 2 of length three.
#[test]
fn for_each_no_dup_enumerates_as_cores() {
    let mut seen: Vec<[u8; 3]> = Vec::new();
    for_each_no_dup::<3, _>(1, 2, |s| seen.push(*s));
    assert_eq!(
        seen,
        [
            [0, 0, 0],
            [1, 0, 0],
            [2, 0, 0],
            [2, 1, 0],
            [1, 2, 0],
            [1, 2, 1],
            [2, 1, 2],
        ]
    );
    let mut count = 0;
    for_each_no_dup::<3, _>(1, 4, |_| count += 1);
    assert_eq!(count, 1 + 4 + 12 + 36);
    count = 0;
    for_each_no_dup::<2, _>(1, 6, |_| count += 1);
    assert_eq!(count, 1 + 6 + 30);
}

// `enum Action` of both merge tests (`core:src/test/argsman_tests.cpp:830`,
// `core:src/test/settings_tests.cpp:162`).
const NONE: u8 = 0;
const SET: u8 = 1;
const NEGATE: u8 = 2;
const SECTION_SET: u8 = 3;
const SECTION_NEGATE: u8 = 4;

/// `ArgsMergeTestingSetup::GetValues` (`core:src/test/argsman_tests.cpp:858`): translates actions into a
/// list of `<key>=<value>` setting strings.
fn get_values(actions: &[u8; 3], section: &str, name: &str, value_prefix: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut suffix = 0;
    for &action in actions {
        if action == NONE {
            break;
        }
        let mut prefix = String::new();
        if action == SECTION_SET || action == SECTION_NEGATE {
            prefix = format!("{section}.");
        }
        if action == SET || action == SECTION_SET {
            for _ in 0..2 {
                suffix += 1;
                values.push(format!("{prefix}{name}={value_prefix}{suffix}"));
            }
        }
        if action == NEGATE || action == SECTION_NEGATE {
            values.push(format!("{prefix}no{name}=1"));
        }
    }
    values
}

/// `core:src/test/argsman_tests.cpp:886`.
#[test]
fn util_args_merge() {
    // ChainTypeToString of MAIN, TESTNET, TESTNET4 and SIGNET (`core:src/test/argsman_tests.cpp:844`).
    const CHAINS: [&str; 4] = ["main", "test", "testnet4", "signet"];
    let mut out: Vec<u8> = Vec::new();
    let mut lines = 0usize;

    // command_line_options do not have sections. Only iterate over SET and NEGATE
    for_each_no_dup::<3, _>(SET, NEGATE, |arg_actions| {
        for_each_no_dup::<3, _>(SET, SECTION_NEGATE, |conf_actions| {
            for soft_set in [false, true] {
                for force_set in [false, true] {
                    for section in CHAINS {
                        for network in CHAINS {
                            for net_specific in [false, true] {
                                let mut parser = ArgsManager::new();

                                let mut desc: Vec<u8> = b"net=".to_vec();
                                desc.extend_from_slice(network.as_bytes());
                                parser.select_config_network(network);

                                let name = if net_specific { "wallet" } else { "server" };
                                let key = format!("-{name}");
                                let mut flags = ArgsManager::ALLOW_ANY;
                                if net_specific {
                                    flags |= ArgsManager::NETWORK_ONLY;
                                }
                                parser
                                    .add_arg(&key, name, flags, OptionsCategory::Options)
                                    .unwrap();

                                let mut argv = vec!["ignored".to_owned()];
                                for arg in get_values(arg_actions, section, name, "a") {
                                    let arg = format!("-{arg}");
                                    desc.push(b' ');
                                    desc.extend_from_slice(arg.as_bytes());
                                    argv.push(arg);
                                }
                                parser.parse_parameters(&argv).unwrap();

                                let mut conf = String::new();
                                for conf_val in get_values(conf_actions, section, name, "c") {
                                    desc.push(b' ');
                                    desc.extend_from_slice(conf_val.as_bytes());
                                    conf += &conf_val;
                                    conf += "\n";
                                }
                                parser
                                    .read_config_stream(conf.as_bytes(), b"filepath", false)
                                    .unwrap();

                                if soft_set {
                                    desc.extend_from_slice(b" soft");
                                    parser.soft_set_arg(&key, "soft1");
                                    parser.soft_set_arg(&key, "soft2");
                                }

                                if force_set {
                                    desc.extend_from_slice(b" force");
                                    parser.force_set_arg(&key, "force1");
                                    parser.force_set_arg(&key, "force2");
                                }

                                desc.extend_from_slice(b" || ");

                                if !parser.is_arg_set(&key) {
                                    desc.extend_from_slice(b"unset");
                                    assert!(!parser.is_arg_negated(&key));
                                    assert_eq!(
                                        parser.get_arg_or(&key, "default").unwrap(),
                                        b"default"
                                    );
                                    assert!(parser.get_args(&key).unwrap().is_empty());
                                } else if parser.is_arg_negated(&key) {
                                    desc.extend_from_slice(b"negated");
                                    assert_eq!(parser.get_arg_or(&key, "default").unwrap(), b"0");
                                    assert!(parser.get_args(&key).unwrap().is_empty());
                                } else {
                                    desc.extend_from_slice(
                                        &parser.get_arg_or(&key, "default").unwrap(),
                                    );
                                    desc.extend_from_slice(b" |");
                                    for arg in parser.get_args(&key).unwrap() {
                                        desc.push(b' ');
                                        desc.extend_from_slice(&arg);
                                    }
                                }

                                let ignored = parser.get_unsuitable_section_only_args();
                                if !ignored.is_empty() {
                                    desc.extend_from_slice(b" | ignored");
                                    for arg in &ignored {
                                        desc.push(b' ');
                                        desc.extend_from_slice(arg.as_bytes());
                                    }
                                }

                                desc.push(b'\n');

                                out.extend_from_slice(&desc);
                                lines += 1;
                            }
                        }
                    }
                }
            }
        });
    });

    assert_eq!(lines, 7 * 53 * 2 * 2 * 4 * 4 * 2);
    // Results file is formatted like:
    //
    //   <input> || <IsArgSet/IsArgNegated/GetArg output> | <GetArgs output> | <GetUnsuitable output>
    check_oracle(
        "util_args_merge",
        &out,
        "f1ee5ab094cc43d16a6086fa7f2c10389e0f99902616b31bbf29189972ad1473",
    );
}

// `enum Action` of `ChainMergeTestingSetup` (`core:src/test/argsman_tests.cpp:1006`); 0 is `NONE`.
const ENABLE_TEST: u8 = 1;
const DISABLE_TEST: u8 = 2;
const NEGATE_TEST: u8 = 3;
const ENABLE_REG: u8 = 4;
const DISABLE_REG: u8 = 5;
const NEGATE_REG: u8 = 6;

/// The `arg` lambda of `util_ChainMerge` (`core:src/test/argsman_tests.cpp:1035`).
fn chain_arg(action: u8) -> Option<&'static str> {
    match action {
        ENABLE_TEST => Some("-testnet4=1"),
        DISABLE_TEST => Some("-testnet4=0"),
        NEGATE_TEST => Some("-notestnet4=1"),
        ENABLE_REG => Some("-regtest=1"),
        DISABLE_REG => Some("-regtest=0"),
        NEGATE_REG => Some("-noregtest=1"),
        _ => None,
    }
}

/// `core:src/test/argsman_tests.cpp:1021`.
#[test]
fn util_chain_merge() {
    let mut out: Vec<u8> = Vec::new();
    let mut lines = 0usize;

    for_each_no_dup::<2, _>(ENABLE_TEST, NEGATE_REG, |arg_actions| {
        for_each_no_dup::<2, _>(ENABLE_TEST, NEGATE_REG, |conf_actions| {
            let mut parser = ArgsManager::new();
            parser
                .add_arg(
                    "-regtest",
                    "regtest",
                    ArgsManager::ALLOW_ANY,
                    OptionsCategory::Options,
                )
                .unwrap();
            parser
                .add_arg(
                    "-testnet4",
                    "testnet4",
                    ArgsManager::ALLOW_ANY,
                    OptionsCategory::Options,
                )
                .unwrap();

            let mut desc: Vec<u8> = Vec::new();
            let mut argv = vec!["ignored"];
            for &action in arg_actions {
                let Some(argstr) = chain_arg(action) else {
                    break;
                };
                argv.push(argstr);
                desc.push(b' ');
                desc.extend_from_slice(argstr.as_bytes());
            }
            parser.parse_parameters(&argv).unwrap();

            let mut conf = String::new();
            for &action in conf_actions {
                let Some(argstr) = chain_arg(action) else {
                    break;
                };
                // `argstr + 1`: the argument without its dash.
                let confstr = &argstr[1..];
                desc.push(b' ');
                desc.extend_from_slice(confstr.as_bytes());
                conf += confstr;
                conf += "\n";
            }
            parser
                .read_config_stream(conf.as_bytes(), b"filepath", false)
                .unwrap();

            desc.extend_from_slice(b" || ");
            match parser.get_chain_type_string() {
                Ok(chain) => desc.extend_from_slice(&chain),
                Err(e) => {
                    desc.extend_from_slice(b"error: ");
                    desc.extend_from_slice(e.as_bytes());
                }
            }
            desc.push(b'\n');

            out.extend_from_slice(&desc);
            lines += 1;
        });
    });

    assert_eq!(lines, 37 * 37);
    // Results file is formatted like:
    //
    //   <input> || <output>
    check_oracle(
        "util_chain_merge",
        &out,
        "c0e33aab0c74e040ddcee9edad59e8148d8e1cacb3cccd9ea1a1f485cb6bad21",
    );
}

/// The `push_values` lambda of `Merge` (`core:src/test/settings_tests.cpp:205`).
fn push_values(
    desc: &mut Vec<u8>,
    value_suffix: &mut u32,
    name: &str,
    action: u8,
    value_prefix: &str,
    name_prefix: &str,
    dest: &mut Vec<SettingsValue>,
) {
    if action == SET || action == SECTION_SET {
        for _ in 0..2 {
            *value_suffix += 1;
            let value = format!("{value_prefix}{value_suffix}");
            desc.extend_from_slice(format!(" {name_prefix}{name}={value}").as_bytes());
            dest.push(SettingsValue::str(value));
        }
    } else if action == NEGATE || action == SECTION_NEGATE {
        dest.push(SettingsValue::bool(false));
        desc.extend_from_slice(format!(" {name_prefix}no{name}").as_bytes());
    }
}

/// `core:src/test/settings_tests.cpp:188`.
#[test]
fn merge() {
    let mut out: Vec<u8> = Vec::new();
    let mut lines = 0usize;

    // ChainTypeToString(ChainType::MAIN)
    let network = "main";
    // command_line_options do not have sections. Only iterate over SET and NEGATE
    for_each_no_dup::<3, _>(SET, NEGATE, |arg_actions| {
        for_each_no_dup::<3, _>(SET, SECTION_NEGATE, |conf_actions| {
            for force_set in [false, true] {
                for ignore_default_section_config in [false, true] {
                    let mut desc: Vec<u8> = Vec::new();
                    let mut value_suffix = 0u32;
                    let mut settings = Settings::default();

                    let name = if ignore_default_section_config {
                        "wallet"
                    } else {
                        "server"
                    };

                    if force_set {
                        settings
                            .forced_settings
                            .insert(name.into(), SettingsValue::str("forced"));
                        desc.extend_from_slice(format!(" {name}=forced").as_bytes());
                    }
                    // Core indexes the maps for every action, END included, so the keys exist even when
                    // they get no value.
                    for &arg_action in arg_actions {
                        push_values(
                            &mut desc,
                            &mut value_suffix,
                            name,
                            arg_action,
                            "a",
                            "-",
                            settings
                                .command_line_options
                                .entry(name.into())
                                .or_default(),
                        );
                    }
                    for &conf_action in conf_actions {
                        let use_section =
                            conf_action == SECTION_SET || conf_action == SECTION_NEGATE;
                        let (name_prefix, section) = if use_section {
                            (format!("{network}."), network)
                        } else {
                            (String::new(), "")
                        };
                        push_values(
                            &mut desc,
                            &mut value_suffix,
                            name,
                            conf_action,
                            "c",
                            &name_prefix,
                            settings
                                .ro_config
                                .entry(section.into())
                                .or_default()
                                .entry(name.into())
                                .or_default(),
                        );
                    }

                    desc.extend_from_slice(b" || ");
                    desc.extend_from_slice(
                        &get_setting(
                            &settings,
                            network.as_bytes(),
                            name.as_bytes(),
                            ignore_default_section_config,
                            false,
                            false,
                        )
                        .write(),
                    );
                    desc.extend_from_slice(b" |");
                    for s in get_settings_list(
                        &settings,
                        network.as_bytes(),
                        name.as_bytes(),
                        ignore_default_section_config,
                    ) {
                        desc.push(b' ');
                        desc.extend_from_slice(&s.write());
                    }
                    desc.extend_from_slice(b" |");
                    if only_has_default_section_setting(
                        &settings,
                        network.as_bytes(),
                        name.as_bytes(),
                    ) {
                        desc.extend_from_slice(b" ignored");
                    }
                    desc.push(b'\n');

                    out.extend_from_slice(&desc);
                    lines += 1;
                }
            }
        });
    });

    assert_eq!(lines, 7 * 53 * 2 * 2);
    // Results file is formatted like:
    //
    //   <input> || GetSetting() | GetSettingsList() | OnlyHasDefaultSectionSetting()
    check_oracle(
        "settings_merge",
        &out,
        "79db02d74e3e193196541b67c068b40ebd0c124a24b3ecbe9cbf7e85b1c4ba7a",
    );
}
