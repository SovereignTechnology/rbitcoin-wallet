//! The settings model and the merge: a port of `core:src/common/settings.h` and the merge half of
//! `core:src/common/settings.cpp`.

use std::collections::BTreeMap;

use rbw_json::Value;

/// `common::SettingsValue` (`core:src/common/settings.h:30`): a UniValue. A setting is null when unset, a
/// string when given as `-name=value`, `false` when negated (`-noname`), `true` after a double negative,
/// and whatever JSON type `settings.json` holds when it comes from there.
pub type SettingsValue = Value;

/// `common::Settings` (`core:src/common/settings.h:34`): every source of settings, unmerged.
///
/// Keys are bytes, as Core's `std::string` keys are, and the maps order them as `std::map` does.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// Map of setting name to forced setting value.
    pub forced_settings: BTreeMap<Vec<u8>, SettingsValue>,
    /// Map of setting name to list of command line values.
    pub command_line_options: BTreeMap<Vec<u8>, Vec<SettingsValue>>,
    /// Map of setting name to read-write file setting value (`settings.json`).
    pub rw_settings: BTreeMap<Vec<u8>, SettingsValue>,
    /// Map of config section name and setting name to list of config file values. The default section,
    /// the part of the file before any `[section]` line, has the empty name.
    pub ro_config: BTreeMap<Vec<u8>, BTreeMap<Vec<u8>, Vec<SettingsValue>>>,
}

/// `enum class Source` (`core:src/common/settings.cpp:23`), in precedence order.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Forced,
    CommandLine,
    RwSettings,
    ConfigFileNetworkSection,
    ConfigFileDefaultSection,
}

impl Source {
    fn is_config_file(self) -> bool {
        matches!(
            self,
            Source::ConfigFileNetworkSection | Source::ConfigFileDefaultSection
        )
    }
}

/// `common::SettingsSpan` (`core:src/common/settings.h:92`): a list of values of one setting from one
/// source, which skips negated values when iterated over. The last boolean `false` in the list and every
/// value before it count as negated.
#[derive(Clone, Copy)]
pub(crate) struct SettingsSpan<'a>(pub(crate) &'a [SettingsValue]);

impl<'a> SettingsSpan<'a> {
    /// `SettingsSpan::negated` (`core:src/common/settings.cpp:275`): the number of negated values, which is
    /// the position after the last `false`.
    pub(crate) fn negated(self) -> usize {
        self.0
            .iter()
            .rposition(SettingsValue::is_false)
            .map_or(0, |last| last.saturating_add(1))
    }

    /// `SettingsSpan::last_negated` (`core:src/common/settings.cpp:274`).
    pub(crate) fn last_negated(self) -> bool {
        self.0.last().is_some_and(SettingsValue::is_false)
    }

    /// `SettingsSpan::empty` (`core:src/common/settings.cpp:273`): true if there is no value that is not
    /// negated.
    pub(crate) fn is_empty(self) -> bool {
        self.0.is_empty() || self.last_negated()
    }

    /// `begin()` to `end()` (`core:src/common/settings.cpp:271`): the values after the last negation.
    pub(crate) fn values(self) -> &'a [SettingsValue] {
        self.0.get(self.negated()..).unwrap_or_default()
    }
}

/// `MergeSettings` (`core:src/common/settings.cpp:40`): calls `f` once per source that has the setting, in
/// precedence order: forced, command line, read-write settings file, the config file's network section,
/// the config file's default section.
fn merge_settings<'a>(
    settings: &'a Settings,
    section: &[u8],
    name: &[u8],
    mut f: impl FnMut(SettingsSpan<'a>, Source),
) {
    // Merge in the forced settings
    if let Some(value) = settings.forced_settings.get(name) {
        f(SettingsSpan(std::slice::from_ref(value)), Source::Forced);
    }
    // Merge in the command-line options
    if let Some(values) = settings.command_line_options.get(name) {
        f(SettingsSpan(values), Source::CommandLine);
    }
    // Merge in the read-write settings
    if let Some(value) = settings.rw_settings.get(name) {
        f(
            SettingsSpan(std::slice::from_ref(value)),
            Source::RwSettings,
        );
    }
    // Merge in the network-specific section of the config file
    if !section.is_empty()
        && let Some(values) = settings.ro_config.get(section).and_then(|m| m.get(name))
    {
        f(SettingsSpan(values), Source::ConfigFileNetworkSection);
    }
    // Merge in the default section of the config file
    if let Some(values) = settings
        .ro_config
        .get(b"".as_slice())
        .and_then(|m| m.get(name))
    {
        f(SettingsSpan(values), Source::ConfigFileDefaultSection);
    }
}

/// The value of one setting from the combined sources.
///
/// Port of `common::GetSetting` (`core:src/common/settings.cpp:153`). The first source that has a value
/// decides, with Core's three inherited oddities:
///
/// * the config file yields its FIRST value where the command line yields its last, except for the chain
///   options (`get_chain_type`), where the file's last value counts too;
/// * with `ignore_default_section_config` the default section is skipped, unless its last value is a
///   negation: that is applied even so;
/// * with `get_chain_type` a source whose last value is a negation is skipped altogether, on the command
///   line as in the file, so `-noregtest` does not override `regtest=1`.
///
/// `ignore_nonpersistent` leaves out forced and command line values, which is what a caller wants that is
/// about to write `settings.json`.
pub fn get_setting(
    settings: &Settings,
    section: &[u8],
    name: &[u8],
    ignore_default_section_config: bool,
    ignore_nonpersistent: bool,
    get_chain_type: bool,
) -> SettingsValue {
    let mut result = SettingsValue::NULL;
    let mut done = false; // Done merging any more settings sources.
    merge_settings(settings, section, name, |span, source| {
        // Weird behavior preserved for backwards compatibility: Apply negated setting even if non-negated
        // setting would be ignored. A negated value in the default section is applied to network specific
        // options, even though normal non-negated values there would be ignored.
        let never_ignore_negated_setting = span.last_negated();

        // Weird behavior preserved for backwards compatibility: Take first assigned value instead of last.
        // In general, later settings take precedence over early settings, but for backwards compatibility
        // in the config file the precedence is reversed for all settings except chain type settings.
        let reverse_precedence = source.is_config_file() && !get_chain_type;

        // Weird behavior preserved for backwards compatibility: Negated -regtest and -testnet arguments
        // which you would expect to override values set in the configuration file are currently accepted
        // but silently ignored.
        let skip_negated_command_line = get_chain_type;

        if done {
            return;
        }

        // Ignore settings in default config section if requested.
        if ignore_default_section_config
            && source == Source::ConfigFileDefaultSection
            && !never_ignore_negated_setting
        {
            return;
        }

        // Ignore nonpersistent settings if requested.
        if ignore_nonpersistent && matches!(source, Source::CommandLine | Source::Forced) {
            return;
        }

        // Skip negated command line settings.
        if skip_negated_command_line && span.last_negated() {
            return;
        }

        if !span.is_empty() {
            let values = span.values();
            let picked = if reverse_precedence {
                values.first()
            } else {
                values.last()
            };
            if let Some(value) = picked {
                result = value.clone();
                done = true;
            }
        } else if span.last_negated() {
            result = SettingsValue::bool(false);
            done = true;
        }
    });
    result
}

/// Every value of one setting from the combined sources, for options that may be given more than once.
///
/// Port of `common::GetSettingsList` (`core:src/common/settings.cpp:210`). Values come in source order,
/// forced first. A negation hides what precedes it in its own source and every lower source, with one
/// inherited oddity: config file values come back ("zombies") when the command line negates and then sets
/// the option again. An array value, which only `settings.json` can hold, is flattened one level.
pub fn get_settings_list(
    settings: &Settings,
    section: &[u8],
    name: &[u8],
    ignore_default_section_config: bool,
) -> Vec<SettingsValue> {
    let mut result: Vec<SettingsValue> = Vec::new();
    let mut done = false; // Done merging any more settings sources.
    let mut prev_negated_empty = false;
    merge_settings(settings, section, name, |span, source| {
        // Weird behavior preserved for backwards compatibility: Apply config file settings even if negated
        // on command line. Negating a setting on command line will ignore earlier settings on the command
        // line and ignore settings in the config file, unless the negated command line value is followed
        // by non-negated value, in which case config file settings will be brought back from the dead (but
        // earlier command line settings will still be ignored).
        let add_zombie_config_values = source.is_config_file() && !prev_negated_empty;

        // Ignore settings in default config section if requested.
        if ignore_default_section_config && source == Source::ConfigFileDefaultSection {
            return;
        }

        // Add new settings to the result if isn't already complete, or if the values are zombies.
        if !done || add_zombie_config_values {
            for value in span.values() {
                if value.is_array() {
                    result.extend(value.values().iter().cloned());
                } else {
                    result.push(value.clone());
                }
            }
        }

        // If a setting was negated, or if a setting was forced, set done to true to ignore any later lower
        // priority settings.
        done |= span.negated() > 0 || source == Source::Forced;

        // Update the negated and empty state used for the zombie values check.
        prev_negated_empty |= span.last_negated() && result.is_empty();
    });
    result
}

/// Whether a setting is set in the default config file section and nowhere else: not forced, not on the
/// command line, not in `settings.json`, not in the network's section.
///
/// Port of `common::OnlyHasDefaultSectionSetting` (`core:src/common/settings.cpp:255`). Core uses it to
/// tell the user that such a value is being ignored (`GetUnsuitableSectionOnlyArgs`).
pub fn only_has_default_section_setting(settings: &Settings, section: &[u8], name: &[u8]) -> bool {
    let mut has_default_section_setting = false;
    let mut has_other_setting = false;
    merge_settings(settings, section, name, |span, source| {
        if span.is_empty() {
            return;
        }
        if source == Source::ConfigFileDefaultSection {
            has_default_section_setting = true;
        } else {
            has_other_setting = true;
        }
    });
    // If a value is set in the default section and not explicitly overwritten by the user on the command
    // line or in a different section, then we want to enable warnings about the value being ignored.
    has_default_section_setting && !has_other_setting
}
