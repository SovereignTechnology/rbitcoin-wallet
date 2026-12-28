//! The options `-rbwnode-<key>`: the settings that the node has and Bitcoin Core does not (`spec/07-launcher.md`
//! LA-061, LA-184), from the table that the graphical interface has too (`rbw_node_keys`).
//!
//! They follow Core's precedence like any other option. The interface keeps them in `settings.json` as Bitcoin-Qt
//! keeps its own, so a value can be there that the next start cannot use because of another one, or because of what is
//! at a path by then. A window that cannot be opened any more is no place to put that right. So where the node would
//! refuse a setting for the sake of another, the launcher leaves it out of this run and warns ([`settle`]). Where the
//! value itself does not fit, whoever wrote it did not use the interface, which refuses that: it is an init error.

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileTypeExt;
use std::path::Path;

use rbw_args::{ArgsManager, OptionsCategory, RegisterError};
use rbw_node_keys::{KEYS, Kind, NodeKey, find, is_forwarded_to, looks_like_a_key};

use crate::block_files;
use crate::files::sys_error_string;
use crate::node_conf::{ConfLine, socket_path_fits};

/// Registers them, hidden as the launcher's other ones are. An address to listen on counts for the main chain alone
/// where a configuration file has it outside the section of a chain, as Core has it for `-bind` and `-port`
/// (`core:src/init.cpp:560`, `:582`): the nodes of two chains cannot have the same one.
pub(crate) fn register(args: &mut ArgsManager) -> Result<(), RegisterError> {
    for one in KEYS {
        let mut flags = ArgsManager::ALLOW_ANY;
        if matches!(one.kind, Kind::Listener { .. }) {
            flags |= ArgsManager::NETWORK_ONLY;
        }
        if one.is_private() {
            flags |= ArgsManager::SENSITIVE;
        }
        args.add_arg(one.option, "", flags, OptionsCategory::Hidden)?;
    }
    Ok(())
}

/// Whether one that is on or off is on.
pub(crate) fn is_on(args: &ArgsManager, key: &str) -> Result<bool, rbw_args::ArgsError> {
    find(key).map_or(Ok(false), |one| args.get_bool_arg_or(one.option, false))
}

/// The value the options give `one`, as the node's configuration has it: `None` where the node goes by its own default,
/// which is also what `-norbwnode-<key>` asks for. A path that is not absolute is one in `base`, the data directory of
/// the chain, as it is for `-debuglogfile`.
fn value_of(args: &ArgsManager, one: &NodeKey, base: &Path) -> Result<Option<Vec<u8>>, Vec<u8>> {
    let failed = |error: rbw_args::ArgsError| error.as_bytes().to_vec();
    if let Kind::Switch(_) = one.kind {
        let on = args.get_bool_arg(one.option).map_err(failed)?;
        return Ok(on.map(|on| if on { b"1" } else { b"0" }.to_vec()));
    }
    if args.is_arg_negated(one.option) {
        return Ok(None);
    }
    let Some(given) = args.get_arg(one.option).map_err(failed)? else {
        return Ok(None);
    };
    let bad = |shown: &str, problem: &str| {
        let shown = match shown {
            _ if one.is_private() => String::new(),
            shown => format!("={shown}"),
        };
        format!("Invalid value for {}{shown}: it {problem}", one.option).into_bytes()
    };
    let Ok(text) = String::from_utf8(given) else {
        return Err(bad("", "is not valid UTF-8"));
    };
    let text = match one.kind {
        Kind::Listener {
            usual: Some(usual), ..
        } if text.is_empty() => usual.to_owned(),
        _ => text,
    };
    if let Err(problem) = one.check(&text) {
        return Err(bad(&text, &problem.to_string()));
    }
    if one.is_path(&text) {
        return Ok(Some(base.join(&text).as_os_str().as_bytes().to_vec()));
    }
    Ok(Some(text.into_bytes()))
}

/// The lines of the node's configuration for the options that are set, in the table's order. The error is the text of
/// the init error for the first value that does not fit.
pub(crate) fn lines(args: &ArgsManager, base: &Path) -> Result<Vec<ConfLine>, Vec<u8>> {
    let mut lines = Vec::new();
    for one in KEYS {
        if let Some(value) = value_of(args, one, base)? {
            lines.push(ConfLine {
                key: one.key,
                value,
                source: one.option,
            });
        }
    }
    Ok(lines)
}

/// The key of `-prune`.
const PRUNE: &str = "prune_seqsigwit";

/// The keys whose value comes from `settings.json`, which is to say from a window: no start is to fail for one of them.
/// `-prune` is among them, for what it means to the node's own `sp_tweaks`.
pub(crate) fn from_the_window(args: &ArgsManager) -> Vec<&'static str> {
    let settings = args.settings();
    let is_there = |name: &str| {
        let name = name.as_bytes();
        let given = settings.command_line_options.get(name);
        given.is_none_or(Vec::is_empty) && settings.rw_settings.contains_key(name)
    };
    let own = KEYS.iter().filter(|one| is_there(one.setting()));
    let prune = is_there("prune").then_some(PRUNE);
    own.map(|one| one.key).chain(prune).collect()
}

/// Whether the conf file that an earlier start wrote has both `sp_tweaks` and `prune_seqsigwit` on.
fn had_pruned_index(conf: &Path) -> bool {
    let content = fs::read(conf).unwrap_or_default();
    let has = |wanted: &[u8]| {
        content
            .split(|byte| *byte == b'\n')
            .any(|line| line == wanted)
    };
    has(b"sp_tweaks=1") && has(b"prune_seqsigwit=1")
}

/// The node's mark that it was stopped while it wrote its index of addresses, and the one that it is to make that index
/// anew anyhow (`rbitcoin:crates/rbitcoin-store/src/scripthash.rs:127-141`,
/// `rbitcoin:crates/rbitcoin-query/src/sh_degraded.rs:144`).
const TORN: &str = "scripthash.dirty";
const DEGRADED: &str = "scripthash.degraded";

/// Whether the index of addresses that `lines` ask for may be wrong, because the node was stopped while it wrote it.
/// The node does not start with it until it is told in its environment to make it anew
/// (`rbitcoin:crates/rbitcoin-query/src/sh_degraded.rs:541-562`), and nobody but the launcher decides about that
/// environment (LA-062).
pub(crate) fn is_index_torn(lines: &[ConfLine], node: &Path) -> bool {
    let store = node.join("store");
    is_line(lines, "sh_index") && store.join(TORN).is_file() && !store.join(DEGRADED).is_file()
}

fn text_of<'a>(lines: &'a [ConfLine], key: &str) -> Option<&'a str> {
    let line = lines.iter().find(|line| line.key == key)?;
    std::str::from_utf8(&line.value).ok()
}

fn is_line(lines: &[ConfLine], key: &str) -> bool {
    text_of(lines, key) == Some("1")
}

/// The most that is read of a file with a key: more than a key with white space around it.
const KEY_FILE_MAX: u64 = 1024;

/// What keeps the file at `path` from being one with a key for the node: a text that follows "the file". What the file
/// holds is in no text.
fn no_key(path: &Path) -> Option<String> {
    match fs::metadata(path) {
        Ok(meta) if !meta.is_file() => return Some("is no regular file".to_owned()),
        Ok(_) => {}
        Err(error) => return Some(format!("cannot be read: {}", sys_error_string(&error))),
    }
    let mut content = Vec::new();
    let read = File::open(path).and_then(|file| file.take(KEY_FILE_MAX).read_to_end(&mut content));
    match read {
        Err(error) => Some(format!("cannot be read: {}", sys_error_string(&error))),
        Ok(_) if looks_like_a_key(&content) => None,
        Ok(_) => Some("holds no key (64 hex digits, or base58 with a checksum)".to_owned()),
    }
}

/// Whether the node can put its socket at `path`: it removes whatever is there first
/// (`rbitcoin:crates/rbitcoin-esplora/src/server.rs:2193-2201`), so only a socket may be.
fn no_place_for_a_socket(path: &Path) -> Option<&'static str> {
    if !socket_path_fits(path) {
        return Some("is too long for the path of a unix socket");
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_socket() => {
            Some("is there already and is no socket, and the node would delete it")
        }
        _ => None,
    }
}

/// Whether the node can go on with its call log at `path`: a file that is there is one of these logs, whose lines are
/// JSON objects (`rbitcoin:crates/rbitcoin-log/src/api_log.rs:20-44`). It would add its lines to any other as well.
fn no_place_for_a_log(path: &Path) -> Option<&'static str> {
    let Ok(meta) = fs::metadata(path) else {
        return None;
    };
    if !meta.is_file() {
        return Some("is there already and is no regular file");
    }
    let mut first = [0; 1];
    let read = File::open(path).and_then(|mut file| file.read(&mut first));
    let is_one = read.is_ok_and(|read| read == 0 || first == *b"{");
    (!is_one).then_some("is there already and is no log of the node's calls")
}

/// What is wrong with a path among the values, by what is there now.
fn path_problem(one: &NodeKey, path: &Path) -> Option<&'static str> {
    match one.key {
        "esplora_listen" => no_place_for_a_socket(path),
        "api_log" => no_place_for_a_log(path),
        _ => None,
    }
}

/// Whether the interface may give `one` this value: it fits, and what is at the path it names, if it does, is no
/// hindrance (LA-183).
pub(crate) fn check_setting(one: &NodeKey, value: &str, base: &Path) -> Result<(), Vec<u8>> {
    let refused = |why: &str| format!("The value of {} {why}", one.setting()).into_bytes();
    one.check(value)
        .map_err(|problem| refused(&problem.to_string()))?;
    if one.is_path(value)
        && let Some(why) = path_problem(one, &base.join(value))
    {
        return Err(refused(why));
    }
    Ok(())
}

/// Looks at what the node would refuse of these settings because of another one or of what is on the disk (the node's
/// checks: `rbitcoin:crates/rbitcoin-node/src/config.rs:949-1022`, `:1209-1290`). Such a setting is taken out of
/// `lines`, and the text of a warning says so. A path that a file is in the way of is an error unless the window has
/// given it (`window`). `node` is the node's data directory, and `last` the conf file that an earlier start wrote.
pub(crate) fn settle(
    lines: &mut Vec<ConfLine>,
    window: &[&'static str],
    node: &Path,
    last: &Path,
) -> Result<Vec<String>, Vec<u8>> {
    let mut left_out: Vec<(&'static str, String)> = Vec::new();
    for line in lines.iter() {
        let Some(one) = find(line.key) else { continue };
        let Some(value) = std::str::from_utf8(&line.value).ok() else {
            continue;
        };
        if one.is_path(value)
            && let Some(why) = path_problem(one, Path::new(value))
        {
            if !window.contains(&one.key) {
                return Err(format!("Cannot use {}: {value} {why}", one.option).into_bytes());
            }
            left_out.push((one.key, format!("{value} {why}")));
        }
    }

    // Two of the node's listeners at one port, one of which takes the unencrypted protocol.
    let plain: Vec<u16> = lines
        .iter()
        .filter(|line| line.key == "net_permission_bind" && line.value.starts_with(b"v1,"))
        .filter_map(|line| {
            let (_, address) = std::str::from_utf8(&line.value).ok()?.rsplit_once('@')?;
            Some(address.parse::<std::net::SocketAddr>().ok()?.port())
        })
        .collect();
    for server in ["electrum_listen", "esplora_listen"] {
        let address = text_of(lines, server).and_then(|value| value.parse().ok());
        let port = address.map(|address: std::net::SocketAddr| address.port());
        if port.is_some_and(|port| plain.contains(&port)) {
            left_out.push((server, "its port is that of a -whitebind".to_owned()));
        }
    }
    drop_all(lines, &left_out);

    let router = text_of(lines, "i2p_sam").map(str::to_owned);
    for (key, listen, tor) in [
        ("electrum_onion", "electrum_listen", true),
        ("electrum_i2p", "electrum_listen", false),
        ("esplora_onion", "esplora_listen", true),
        ("esplora_i2p", "esplora_listen", false),
    ] {
        if !is_line(lines, key) {
            continue;
        }
        let who = if tor { "Tor" } else { "the I2P router" };
        let why = match text_of(lines, listen) {
            None => format!("there is no -rbwnode-{listen} in this run"),
            Some(value) if !is_forwarded_to(value) => format!(
                "{who} brings connections to 127.0.0.1 and a port, which -rbwnode-{listen}={value} is not"
            ),
            Some(_) if tor => continue,
            Some(_) => match router.as_deref().map(str::parse::<std::net::SocketAddr>) {
                None => "it needs the I2P router, which -i2psam names".to_owned(),
                Some(Ok(router)) if crate::mappings::is_this_machine(router.ip()) => continue,
                Some(_) => "the I2P router brings connections to 127.0.0.1, and the one that -i2psam names is on another machine".to_owned(),
            },
        };
        left_out.push((key, why));
    }

    let (server, secret) = ("sv2_tp_listen", "sv2_tp_authority_sec_file");
    let file = text_of(lines, secret).map(Path::new);
    if text_of(lines, server).is_some() {
        let why = match file {
            None => Some(format!("it needs -rbwnode-{secret}")),
            Some(path) => no_key(path).map(|why| format!("the file of -rbwnode-{secret} {why}")),
        };
        left_out.extend(why.map(|why| (server, why)));
    }

    left_out.extend(settle_pruning(lines, window, node, last));
    drop_all(lines, &left_out);
    if text_of(lines, server).is_none() {
        // The node would read the file for nothing, and end if it could not.
        lines.retain(|line| line.key != secret);
    }

    // The control port of Tor is there for the services alone.
    let services = ["listen_onion", "electrum_onion", "esplora_onion"];
    if !services.iter().any(|key| is_line(lines, key)) {
        lines.retain(|line| line.key != "tor_control");
    }
    let warning = |(key, why): (&'static str, String)| {
        let option = find(key).map_or("-prune", |one| one.option);
        format!("{option} is left out of this run: {why}.")
    };
    Ok(left_out.into_iter().map(warning).collect())
}

/// `sp_tweaks` beside `-prune`. The node makes that index of what it prunes, and starts with both only if the index
/// reaches as far as is pruned (`rbitcoin:crates/rbitcoin-node/src/run.rs:2601-2645`), which cannot be seen from here
/// unless the last start had both. Pruning cannot be undone and an index can be made again, so of two that a window has
/// set the one that waits is `-prune`. What nobody set in a window is the node's to judge: its words are passed on.
fn settle_pruning(
    lines: &[ConfLine],
    window: &[&'static str],
    node: &Path,
    last: &Path,
) -> Option<(&'static str, String)> {
    let both = is_line(lines, "sp_tweaks") && is_line(lines, PRUNE);
    if !both || !block_files::has_chain(node) || had_pruned_index(last) {
        return None;
    }
    if !block_files::has_pruned(node) && window.contains(&PRUNE) {
        let why = "it would delete what the index of silent payments (-rbwnode-sp_tweaks) is made of. Turn that index off to prune";
        return Some((PRUNE, why.to_owned()));
    }
    let why = "with -prune this index has to be on from the first start, because it is made of what is pruned";
    let is_free = window.contains(&"sp_tweaks");
    is_free.then(|| ("sp_tweaks", why.to_owned()))
}

fn drop_all(lines: &mut Vec<ConfLine>, left_out: &[(&'static str, String)]) {
    lines.retain(|line| !left_out.iter().any(|(key, _)| *key == line.key));
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;

    use rbw_args::SettingsValue;

    use super::*;
    use crate::options::{register_launcher_options, register_options};

    /// The arguments with this command line and these settings.
    fn args(line: &[&str], settings: &[(&str, SettingsValue)]) -> ArgsManager {
        let mut args = ArgsManager::new();
        register_options(&mut args).unwrap();
        register_launcher_options(&mut args).unwrap();
        let line: Vec<&str> = [&["l"], line].concat();
        args.parse_parameters(&line).unwrap();
        for (name, value) in settings {
            args.settings_mut()
                .rw_settings
                .insert(name.as_bytes().to_vec(), value.clone());
        }
        args
    }

    fn shown(lines: &[ConfLine]) -> Vec<String> {
        let one = |line: &ConfLine| {
            assert_eq!(line.source, format!("-rbwnode-{}", line.key));
            format!("{}={}", line.key, String::from_utf8_lossy(&line.value))
        };
        lines.iter().map(one).collect()
    }

    fn written(line: &[&str], settings: &[(&str, SettingsValue)]) -> Result<Vec<String>, String> {
        lines(&args(line, settings), Path::new("/net"))
            .map(|lines| shown(&lines))
            .map_err(|text| String::from_utf8(text).unwrap())
    }

    #[test]
    fn each_option_that_is_set_is_a_line() {
        assert_eq!(written(&[], &[]), Ok(Vec::new()));
        assert_eq!(
            written(
                &[
                    "-rbwnode-sh_index",
                    "-norbwnode-prefill_compact",
                    "-rbwnode-electrum_listen",
                    "-rbwnode-esplora_listen=esplora/socket",
                    "-rbwnode-electrum_max_subs=5",
                    "-rbwnode-api_log=/var/log/calls",
                    "-rbwnode-log_level=debug",
                ],
                &[]
            ),
            Ok(vec![
                "sh_index=1".to_owned(),
                "electrum_listen=127.0.0.1:50001".to_owned(),
                "esplora_listen=/net/esplora/socket".to_owned(),
                "electrum_max_subs=5".to_owned(),
                "prefill_compact=0".to_owned(),
                "log_level=debug".to_owned(),
                "api_log=/var/log/calls".to_owned(),
            ])
        );
        // The command line goes before the settings, and a negated option leaves the node to its default.
        let stored = [
            (
                "rbwnode-esplora_listen",
                SettingsValue::str("127.0.0.1:3001"),
            ),
            ("rbwnode-sh_index", SettingsValue::bool(false)),
            ("rbwnode-store_read_budget", SettingsValue::str("4")),
        ];
        assert_eq!(
            written(
                &["-norbwnode-esplora_listen", "-rbwnode-store_read_budget=2"],
                &stored
            ),
            Ok(vec![
                "sh_index=0".to_owned(),
                "store_read_budget=2".to_owned()
            ])
        );
        assert_eq!(
            from_the_window(&args(&["-norbwnode-esplora_listen"], &stored)),
            ["sh_index", "store_read_budget"]
        );
        let prune = [("prune", SettingsValue::str("550"))];
        assert_eq!(from_the_window(&args(&[], &prune)), [PRUNE]);
        assert_eq!(from_the_window(&args(&["-prune=0"], &prune)), [""; 0]);
    }

    /// What a window turns off is off, also where `bitcoin.conf` turns it on.
    #[test]
    fn false_in_the_settings_is_the_nodes_default() {
        let name = "rbwnode-electrum_listen";
        let mut args = args(&[], &[]);
        args.select_base_params(rbw_args::ChainType::Main);
        let configured = args.settings_mut().ro_config.entry(Vec::new()).or_default();
        let address = SettingsValue::str("127.0.0.1:50001");
        configured.insert(name.as_bytes().to_vec(), vec![address]);
        let count = |args: &ArgsManager| lines(args, Path::new("/net")).map(|lines| lines.len());
        assert_eq!(count(&args), Ok(1));
        let off = SettingsValue::bool(false);
        let stored = &mut args.settings_mut().rw_settings;
        stored.insert(name.as_bytes().to_vec(), off);
        assert_eq!(count(&args), Ok(0));
    }

    #[test]
    fn a_value_that_does_not_fit_is_named_but_not_a_secret() {
        for (given, text) in [
            (
                "-rbwnode-electrum_listen=localhost:50001",
                "Invalid value for -rbwnode-electrum_listen=localhost:50001: it is not an IP address with a port",
            ),
            (
                "-rbwnode-sv2_tp_listen=",
                "Invalid value for -rbwnode-sv2_tp_listen=: it is empty",
            ),
            (
                "-rbwnode-electrum_idle_timeout=0",
                "Invalid value for -rbwnode-electrum_idle_timeout=0: it is less than 1",
            ),
            (
                "-rbwnode-sv2_tp_authority_sec_file=CANARY-secret ",
                "Invalid value for -rbwnode-sv2_tp_authority_sec_file: it starts or ends with white space, or holds a line break",
            ),
        ] {
            assert_eq!(written(&[given], &[]), Err(text.to_owned()));
        }
        let names: Vec<_> = KEYS.iter().filter(|one| one.is_private()).collect();
        assert_eq!(names.len(), 1);
        assert!(crate::options::is_sensitive_name(
            b"rbwnode-sv2_tp_authority_sec_file"
        ));
        assert!(!crate::options::is_sensitive_name(b"rbwnode-api_log"));
    }

    fn line(key: &'static str, value: &str) -> ConfLine {
        ConfLine {
            key,
            value: value.as_bytes().to_vec(),
            source: find(key).map_or("-core", |one| one.option),
        }
    }

    fn conf(lines: &[(&'static str, &str)]) -> Vec<ConfLine> {
        lines.iter().map(|(key, value)| line(key, value)).collect()
    }

    fn folder(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rbw-node-options-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// What is left of `given`, by key, and the warnings without what is the same in all.
    fn settled(given: &[(&'static str, &str)], node: &Path) -> (Vec<&'static str>, Vec<String>) {
        settled_for(given, &[], node)
    }

    /// The same where a window has set the keys `window`. The conf file of the last start is `last` in `node`.
    fn settled_for(
        given: &[(&'static str, &str)],
        window: &[&'static str],
        node: &Path,
    ) -> (Vec<&'static str>, Vec<String>) {
        let mut lines = conf(given);
        let last = node.join("last");
        let warnings = settle(&mut lines, window, node, &last).unwrap();
        let keys: Vec<_> = lines.iter().map(|line| line.key).collect();
        // Once more there is nothing to say.
        assert_eq!(settle(&mut lines, window, node, &last), Ok(Vec::new()));
        assert_eq!(lines.len(), keys.len());
        (keys, warnings)
    }

    #[test]
    fn what_the_node_would_refuse_beside_another_is_left_out() {
        let dir = folder("beside");
        let local = ("electrum_listen", "127.0.0.1:50001");
        let left_out =
            |key: &str, why: &str| vec![format!("-rbwnode-{key} is left out of this run: {why}.")];
        // Everything it needs is there.
        let whole = [
            ("i2p_sam", "127.0.0.1:7656"),
            ("tor_control", "127.0.0.1:9051"),
            local,
            ("electrum_onion", "1"),
            ("electrum_i2p", "1"),
        ];
        let keys: Vec<_> = whole.iter().map(|(key, _)| *key).collect();
        assert_eq!(settled(&whole, &dir), (keys, Vec::new()));
        // One that is off needs nothing.
        assert_eq!(
            settled(&[("electrum_onion", "0"), ("esplora_i2p", "0")], &dir),
            (vec!["electrum_onion", "esplora_i2p"], Vec::new())
        );
        // No server, one that Tor does not reach, one that has no port.
        assert_eq!(
            settled(
                &[("tor_control", "127.0.0.1:9051"), ("electrum_onion", "1")],
                &dir
            ),
            (
                Vec::new(),
                left_out(
                    "electrum_onion",
                    "there is no -rbwnode-electrum_listen in this run"
                )
            )
        );
        assert_eq!(
            settled(
                &[("esplora_listen", "[::1]:3000"), ("esplora_onion", "1")],
                &dir
            ),
            (
                vec!["esplora_listen"],
                left_out(
                    "esplora_onion",
                    "Tor brings connections to 127.0.0.1 and a port, which -rbwnode-esplora_listen=[::1]:3000 is not"
                )
            )
        );
        // The router: none, and one on another machine.
        assert_eq!(
            settled(&[local, ("electrum_i2p", "1")], &dir),
            (
                vec!["electrum_listen"],
                left_out(
                    "electrum_i2p",
                    "it needs the I2P router, which -i2psam names"
                )
            )
        );
        let (keys, warnings) = settled(
            &[("i2p_sam", "192.0.2.1:7656"), local, ("electrum_i2p", "1")],
            &dir,
        );
        assert_eq!(keys, ["i2p_sam", "electrum_listen"]);
        assert!(warnings.concat().contains("is on another machine"));
        // Tor's control port stays for the node's own service.
        let (keys, _) = settled(
            &[
                ("tor_control", "127.0.0.1:9051"),
                ("listen_onion", "1"),
                ("electrum_onion", "1"),
            ],
            &dir,
        );
        assert_eq!(keys, ["tor_control", "listen_onion"]);
        // A listener for the unencrypted protocol wants its port for itself.
        let (keys, warnings) = settled(
            &[("net_permission_bind", "v1,noban@192.168.0.1:50001"), local],
            &dir,
        );
        assert_eq!(keys, ["net_permission_bind"]);
        assert_eq!(
            warnings,
            left_out("electrum_listen", "its port is that of a -whitebind")
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn templates_are_not_given_out_without_a_key() {
        let dir = folder("templates");
        let file = dir.join("key");
        let path = file.to_str().unwrap();
        let listen = ("sv2_tp_listen", "127.0.0.1:8442");
        let secret = ("sv2_tp_authority_sec_file", path);
        let (keys, warnings) = settled(&[listen], &dir);
        assert_eq!(keys, [""; 0]);
        assert_eq!(
            warnings,
            [
                "-rbwnode-sv2_tp_listen is left out of this run: it needs -rbwnode-sv2_tp_authority_sec_file."
            ]
        );
        let (keys, warnings) = settled(&[listen, secret], &dir);
        assert_eq!(keys, [""; 0]);
        assert_eq!(
            warnings,
            [
                "-rbwnode-sv2_tp_listen is left out of this run: the file of -rbwnode-sv2_tp_authority_sec_file cannot be read: No such file or directory (2)."
            ]
        );
        fs::write(&file, b"CANARY").unwrap();
        let (keys, warnings) = settled(&[listen, secret], &dir);
        assert_eq!(keys, [""; 0]);
        assert_eq!(
            warnings,
            [
                "-rbwnode-sv2_tp_listen is left out of this run: the file of -rbwnode-sv2_tp_authority_sec_file holds no key (64 hex digits, or base58 with a checksum)."
            ]
        );
        fs::write(&file, format!("{}\n", "5".repeat(64))).unwrap();
        let both = vec!["sv2_tp_listen", "sv2_tp_authority_sec_file"];
        assert_eq!(settled(&[listen, secret], &dir), (both, Vec::new()));
        // Nobody asks for the file: the node need not read it.
        assert_eq!(settled(&[secret], &dir), (Vec::new(), Vec::new()));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Neither what a window has set nor what cannot be had again is lost.
    #[test]
    fn an_index_of_what_is_pruned_begins_with_the_chain() {
        let dir = folder("index");
        let given = [(PRUNE, "1"), ("sp_tweaks", "1")];
        let all = [PRUNE, "sp_tweaks"];
        let left = |window: &[&'static str]| {
            let (keys, warnings) = settled_for(&given, window, &dir);
            assert_eq!(keys.len() + warnings.len(), 2);
            keys
        };
        // There is no chain yet: the index begins with it.
        assert_eq!(left(&all), all);
        // The store that `block_files` knows a chain by.
        fs::create_dir_all(dir.join("store")).unwrap();
        fs::write(dir.join("store/meta"), b"").unwrap();
        assert!(block_files::has_chain(&dir));
        assert_eq!(left(&all), ["sp_tweaks"]);
        assert_eq!(left(&[PRUNE]), ["sp_tweaks"]);
        assert_eq!(left(&["sp_tweaks"]), [PRUNE]);
        assert_eq!(left(&[]), all);
        assert_eq!(
            settled_for(&given, &all, &dir).1,
            [
                "-prune is left out of this run: it would delete what the index of silent payments (-rbwnode-sp_tweaks) is made of. Turn that index off to prune."
            ]
        );
        // The last start had both.
        fs::write(dir.join("last"), "sp_tweaks=1\nprune_seqsigwit=1\n").unwrap();
        assert_eq!(left(&all), all);
        fs::write(dir.join("last"), "sp_tweaks=0\nprune_seqsigwit=1\n").unwrap();
        // What is pruned is so for good.
        fs::write(dir.join("store/seqsigwit.prune"), b"").unwrap();
        assert!(block_files::has_pruned(&dir));
        assert_eq!(left(&all), [PRUNE]);
        assert_eq!(left(&[PRUNE]), all);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_index_that_may_be_wrong_is_known_by_the_nodes_mark() {
        let dir = folder("torn");
        let (on, off) = (conf(&[("sh_index", "1")]), conf(&[("sh_index", "0")]));
        fs::create_dir_all(dir.join("store")).unwrap();
        assert!(!is_index_torn(&on, &dir));
        fs::write(dir.join("store").join(TORN), [1]).unwrap();
        assert!(is_index_torn(&on, &dir));
        assert!(!is_index_torn(&off, &dir) && !is_index_torn(&[], &dir));
        // The node makes it anew by itself.
        fs::write(dir.join("store").join(DEGRADED), [1]).unwrap();
        assert!(!is_index_torn(&on, &dir));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn nothing_that_is_there_is_lost_to_a_path() {
        let dir = folder("paths");
        let file = dir.join("wallet.dat");
        fs::write(&file, b"SQLite format 3\0").unwrap();
        let path = file.to_str().unwrap();
        for (key, why) in [
            (
                "esplora_listen",
                "is there already and is no socket, and the node would delete it",
            ),
            (
                "api_log",
                "is there already and is no log of the node's calls",
            ),
        ] {
            let mut lines = conf(&[(key, path)]);
            let text = settle(&mut lines, &[], &dir, &dir).unwrap_err();
            assert_eq!(
                String::from_utf8(text).unwrap(),
                format!("Cannot use -rbwnode-{key}: {path} {why}")
            );
            // A window that gave it stays able to open.
            assert_eq!(
                settle(&mut lines, &[key], &dir, &dir),
                Ok(vec![format!(
                    "-rbwnode-{key} is left out of this run: {path} {why}."
                )])
            );
            assert_eq!(lines, []);
        }
        // What the node made itself, and nothing at all.
        let socket = dir.join("socket");
        let _listener = UnixListener::bind(&socket).unwrap();
        fs::write(dir.join("calls"), b"{\"ts\":1}\n").unwrap();
        fs::write(dir.join("empty"), b"").unwrap();
        for (key, name) in [
            ("esplora_listen", "socket"),
            ("esplora_listen", "new"),
            ("api_log", "calls"),
            ("api_log", "empty"),
            ("api_log", "new"),
        ] {
            let path = dir.join(name);
            let given = [(key, path.to_str().unwrap())];
            assert_eq!(settled(&given, &dir), (vec![key], Vec::new()), "{name}");
        }
        assert!(no_place_for_a_log(&dir).is_some());
        assert!(no_place_for_a_socket(&dir).is_some());
        assert!(no_place_for_a_socket(Path::new(&format!("/{}", "x".repeat(107)))).is_some());
        fs::remove_dir_all(&dir).unwrap();
    }
}
