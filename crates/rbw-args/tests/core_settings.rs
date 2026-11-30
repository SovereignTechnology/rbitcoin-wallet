//! Bitcoin Core v32.1's `settings_tests.cpp`, one Rust test per Core test case under Core's name in snake
//! case. `Merge`, the hash oracle, is in `merge_oracles.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rbw_args::{Settings, SettingsValue, get_setting, get_settings_list};

/// The JSON text of a value, for comparing with Core's expected strings.
fn written(value: &SettingsValue) -> String {
    String::from_utf8(value.write()).unwrap()
}

/// `CheckValues` (`core:src/test/settings_tests.cpp:111`): check settings struct contents against expected
/// json strings.
fn check_values(settings: &Settings, single_val: &str, list_val: &str) {
    let single_value = get_setting(settings, b"section", b"name", false, false, false);
    let mut list_value = SettingsValue::array();
    for item in get_settings_list(settings, b"section", b"name", false) {
        list_value.push(item).unwrap();
    }
    assert_eq!(written(&single_value), single_val);
    assert_eq!(written(&list_value), list_val);
}

/// Simple settings merge test case. `core:src/test/settings_tests.cpp:123`.
#[test]
fn simple() {
    let mut settings = Settings::default();
    let name = settings
        .command_line_options
        .entry("name".into())
        .or_default();
    name.push(SettingsValue::str("val1"));
    name.push(SettingsValue::str("val2"));
    settings
        .ro_config
        .entry("section".into())
        .or_default()
        .entry("name".into())
        .or_default()
        .push(SettingsValue::int(2));

    // The last given arg takes precedence when specified via commandline.
    check_values(&settings, r#""val2""#, r#"["val1","val2",2]"#);

    let mut settings2 = Settings::default();
    let name = settings2
        .ro_config
        .entry("section".into())
        .or_default()
        .entry("name".into())
        .or_default();
    name.push(SettingsValue::str("val2"));
    name.push(SettingsValue::str("val3"));

    // The first given arg takes precedence when specified via config file.
    check_values(&settings2, r#""val2""#, r#"["val2","val3"]"#);
}

/// Confirm that a high priority setting overrides a lower priority setting even if the high priority
/// setting is null. This behavior is useful for a high priority setting source to be able to effectively
/// reset any setting back to its default value. `core:src/test/settings_tests.cpp:145`.
#[test]
fn null_override() {
    let mut settings = Settings::default();
    settings
        .command_line_options
        .entry("name".into())
        .or_default()
        .push(SettingsValue::str("value"));
    assert_eq!(
        r#""value""#,
        written(&get_setting(
            &settings, b"section", b"name", false, false, false
        ))
    );
    settings
        .forced_settings
        .insert("name".into(), SettingsValue::NULL);
    assert_eq!(
        "null",
        written(&get_setting(
            &settings, b"section", b"name", false, false, false
        ))
    );
}
