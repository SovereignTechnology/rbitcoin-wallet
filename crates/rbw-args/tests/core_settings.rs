//! Bitcoin Core v32.1's `settings_tests.cpp`, one Rust test per Core test case under Core's name in snake
//! case. `Merge`, the hash oracle, is in `merge_oracles.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use rbw_args::{
    Settings, SettingsFileError, SettingsValue, get_setting, get_settings_list, read_settings,
};

/// The messages of a failed read, which Core hands back in `errors`.
fn read_errors(path: &std::path::Path) -> Vec<String> {
    match read_settings(path).unwrap_err() {
        SettingsFileError::Failed(errors) => errors.iter().map(ToString::to_string).collect(),
        SettingsFileError::Exception(error) => panic!("{error:?}"),
    }
}

/// `core:src/test/settings_tests.cpp:54`. The file is in a directory of this test's own under the target
/// directory, where Core uses its fixture's data directory. Core also checks that `values` comes back
/// empty from a failed read; here a failed read returns no values at all.
#[test]
fn read_write() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "rbw-args-settings-read_write-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("settings.json");
    let shown = path.display();

    fs::write(
        &path,
        r#"{
        "string": "string",
        "num": 5,
        "bool": true,
        "null": null
    }"#,
    )
    .unwrap();

    let expected: BTreeMap<Vec<u8>, SettingsValue> = BTreeMap::from([
        ("string".into(), SettingsValue::str("string")),
        ("num".into(), SettingsValue::int(5)),
        ("bool".into(), SettingsValue::bool(true)),
        ("null".into(), SettingsValue::NULL),
    ]);

    // Check file read.
    let values = read_settings(&path).unwrap();
    // Core compares the values by their JSON text.
    let texts = |map: &BTreeMap<Vec<u8>, SettingsValue>| -> Vec<(Vec<u8>, Vec<u8>)> {
        map.iter().map(|(k, v)| (k.clone(), v.write())).collect()
    };
    assert_eq!(texts(&values), texts(&expected));

    // Check no errors if file doesn't exist.
    fs::remove_file(&path).unwrap();
    assert!(read_settings(&path).unwrap().is_empty());

    // Check duplicate keys not allowed and that values returns empty if a duplicate is found.
    fs::write(
        &path,
        r#"{
        "dupe": "string",
        "dupe": "dupe"
    }"#,
    )
    .unwrap();
    assert_eq!(
        read_errors(&path),
        [format!("Found duplicate key dupe in settings file {shown}")]
    );

    // Check non-kv json files not allowed
    fs::write(&path, r#""non-kv""#).unwrap();
    assert_eq!(
        read_errors(&path),
        [format!(
            "Found non-object value \"non-kv\" in settings file {shown}"
        )]
    );

    // Check invalid json not allowed
    fs::write(&path, "invalid json").unwrap();
    assert_eq!(
        read_errors(&path),
        [format!(
            "Settings file {shown} does not contain valid JSON. This may be caused by a crash, power loss, full disk, or storage error, and can be fixed by removing the file, which will reset settings to default values."
        )]
    );

    fs::remove_dir_all(&dir).unwrap();
}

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
