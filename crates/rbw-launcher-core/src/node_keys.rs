//! The versioned key table of `rbitcoin-node` (`spec/07-launcher.md` LA-060, LA-061): which releases of the
//! node the launcher starts, which conf keys such a release knows, and the type of each key the launcher
//! writes.
//!
//! The node has no machine-readable list of its keys (upstream issue rbitcoin#2234), so the table is data
//! of this repository, read at compile time: `conformance/data/rbitcoin-<commit>/conf-keys.txt`, generated
//! from the node's source by `conformance/tools/gen_node_keys.py`, and beside it the hand-kept
//! `launcher-keys.txt` with the types. One pair of files per supported release.

/// The data of each supported release: the generated key list and the hand-kept overlay.
const RELEASES: [(&str, &str); 1] = [(
    include_str!("../../../conformance/data/rbitcoin-0e2d21f19/conf-keys.txt"),
    include_str!("../../../conformance/data/rbitcoin-0e2d21f19/launcher-keys.txt"),
)];

/// What `<node> --version` prints before the version (`rbitcoin:crates/rbitcoin-node/src/cli.rs:97-98`).
const VERSION_PREFIX: &[u8] = b"rbitcoin-node ";

/// What a value the launcher writes under a key must be (the overlay's second column; LA-061).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyType {
    /// `0` or `1` (the node's `parse_conf_bool`, `rbitcoin:crates/rbitcoin-node/src/config.rs:2211-2218`).
    Bool,
    /// A decimal integer that fits `i64`.
    Int,
    /// Any text.
    Text,
    /// Text that is never shown: the value of a `SENSITIVE` option (LA-027).
    Secret,
    /// An absolute path.
    Path,
    /// An IP address with a port, as the node parses a listener.
    SocketAddr,
    /// One of the node's network names (`rbitcoin:crates/rbitcoin-primitives/src/lib.rs:249-261`).
    Network,
}

impl KeyType {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "bool" => KeyType::Bool,
            "int" => KeyType::Int,
            "text" => KeyType::Text,
            "secret" => KeyType::Secret,
            "path" => KeyType::Path,
            "socketaddr" => KeyType::SocketAddr,
            "network" => KeyType::Network,
            _ => return None,
        })
    }

    /// What is wrong with `value` as a value of this type, in words that follow "the value": `None`
    /// when it fits.
    pub fn problem(self, value: &str) -> Option<&'static str> {
        let fits = match self {
            KeyType::Bool => matches!(value, "0" | "1"),
            KeyType::Int => value.parse::<i64>().is_ok(),
            KeyType::Text | KeyType::Secret => true,
            KeyType::Path => std::path::Path::new(value).is_absolute(),
            KeyType::SocketAddr => value.parse::<std::net::SocketAddr>().is_ok(),
            KeyType::Network => {
                matches!(
                    value,
                    "mainnet" | "testnet" | "testnet4" | "signet" | "regtest"
                )
            }
        };
        if fits {
            return None;
        }
        Some(match self {
            KeyType::Bool => "is not 0 or 1",
            KeyType::Int => "is not an integer",
            KeyType::Text | KeyType::Secret => "is not text",
            KeyType::Path => "is not an absolute path",
            KeyType::SocketAddr => "is not an IP address with a port",
            KeyType::Network => "is not a network name",
        })
    }
}

/// The conf keys of one release of `rbitcoin-node` (LA-060).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeKeyTable {
    version: &'static str,
    commit: &'static str,
    keys: Vec<&'static str>,
    written: Vec<(&'static str, KeyType)>,
}

/// The value of the header line `# <name> <value>` of a data file.
fn header<'a>(text: &'a str, name: &str) -> &'a str {
    text.lines()
        .filter_map(|line| line.strip_prefix("# "))
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or_default()
}

/// The lines of a data file that are not comments.
fn rows(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
}

impl NodeKeyTable {
    fn read((keys, overlay): (&'static str, &'static str)) -> Self {
        let written = rows(overlay).filter_map(|row| {
            let mut cells = row.split_whitespace();
            Some((cells.next()?, KeyType::parse(cells.next()?)?))
        });
        NodeKeyTable {
            version: header(keys, "version"),
            commit: header(keys, "commit"),
            keys: rows(keys).collect(),
            written: written.collect(),
        }
    }

    /// Every supported release.
    pub fn all() -> Vec<Self> {
        RELEASES.into_iter().map(Self::read).collect()
    }

    /// The table of the release that reports `version`, if the launcher supports it (LA-060). Upstream
    /// keeps one version number over many commits (`docs/m0-plan.md` risk E9), so the version says which
    /// table applies and not that the binary is that table's commit.
    pub fn for_version(version: &str) -> Option<Self> {
        Self::all()
            .into_iter()
            .find(|table| table.version == version)
    }

    /// The version the release reports.
    pub fn version(&self) -> &'static str {
        self.version
    }

    /// The commit of the node's source the key list was read from.
    pub fn commit(&self) -> &'static str {
        self.commit
    }

    /// Every conf key the release knows, sorted: the strings of the top-level arms of `apply_kv`
    /// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1477-2145`). Any other key in its conf file is fatal
    /// to it (`:1462-1467`).
    pub fn keys(&self) -> &[&'static str] {
        &self.keys
    }

    /// The type of a key the launcher writes; `None` for a key it never writes, `alert_notify` and
    /// `startup_notify` among them (LA-071), and for a key the release does not have.
    pub fn written_type(&self, key: &str) -> Option<KeyType> {
        let found = self.written.iter().find(|(name, _)| *name == key)?;
        self.keys.contains(&key).then_some(found.1)
    }

    /// The keys the launcher writes, with their types, in the overlay's order.
    pub fn written(&self) -> &[(&'static str, KeyType)] {
        &self.written
    }
}

/// The version in what `<node> --version` printed: exactly one line `rbitcoin-node <version>`
/// (`rbitcoin:crates/rbitcoin-node/src/cli.rs:97-98`), the version of at most 32 characters out of
/// letters, digits, `.`, `+` and `-`. Anything else is `None`: not a node the launcher knows how to ask
/// (LA-060).
pub fn parse_version_line(stdout: &[u8]) -> Option<&str> {
    let line = stdout.strip_suffix(b"\n").unwrap_or(stdout);
    let version = std::str::from_utf8(line.strip_prefix(VERSION_PREFIX)?).ok()?;
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-');
    ((1..=32).contains(&version.len()) && version.chars().all(allowed)).then_some(version)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::node_conf::LAUNCHER_KEYS;
    use crate::options::{Conversion, option_table};

    #[test]
    fn the_version_line_is_read_strictly() {
        // rbitcoin:crates/rbitcoin-node/src/cli.rs:97-98
        assert_eq!(
            parse_version_line(b"rbitcoin-node 0.9.99\n"),
            Some("0.9.99")
        );
        assert_eq!(parse_version_line(b"rbitcoin-node 0.9.99"), Some("0.9.99"));
        assert_eq!(
            parse_version_line(b"rbitcoin-node 1.0.0-rc.1+build5\n"),
            Some("1.0.0-rc.1+build5")
        );
        for bad in [
            &b""[..],
            b"\n",
            b"rbitcoin-node \n",
            b"rbitcoin-node\n",
            b"rbitcoin 0.9.99\n",
            b"Bitcoin Core daemon version v32.1.0 bitcoind\n",
            b"rbitcoin-node 0.9.99\n\n",
            b"rbitcoin-node 0.9.99\nmore\n",
            b"rbitcoin-node 0.9.99 (abc)\n",
            b"rbitcoin-node 0.9.99\r\n",
            b" rbitcoin-node 0.9.99\n",
            b"rbitcoin-node 0.9.\xff\n",
            b"rbitcoin-node 000000000000000000000000000000000\n",
        ] {
            assert_eq!(parse_version_line(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_pinned_release_is_the_one_supported() {
        let tables = NodeKeyTable::all();
        assert_eq!(tables.len(), 1);
        let table = NodeKeyTable::for_version("0.9.99").unwrap();
        assert_eq!(table, tables[0]);
        assert_eq!(table.commit(), "0e2d21f191983b5c195d7aa3d8152b913fc65b7c");
        // spec/07-launcher.md section 4.1: 116 distinct key strings.
        assert_eq!(table.keys().len(), 116);
        assert!(table.keys().is_sorted());
        for other in ["0.9.98", "0.0.0-fake", "", "0.9.99 "] {
            assert_eq!(NodeKeyTable::for_version(other), None, "{other:?}");
        }
    }

    /// Every key the launcher can emit is a key of the pinned release and has a type: the keys it sets
    /// itself and the node key of every mapping that is plain data (LA-061).
    #[test]
    fn every_key_the_launcher_can_emit_is_in_the_table() {
        let table = NodeKeyTable::for_version("0.9.99").unwrap();
        let mut emitted: Vec<&str> = LAUNCHER_KEYS.to_vec();
        for row in option_table() {
            if let Some(mapping) = row.mapping
                && mapping.conversion != Conversion::Later
            {
                emitted.push(mapping.node_key);
            }
        }
        emitted.sort_unstable();
        emitted.dedup();
        for key in &emitted {
            assert!(table.keys().contains(key), "{key} is not a key of the node");
            assert!(table.written_type(key).is_some(), "{key} has no type");
        }
        // The overlay lists nothing else, and each of its lines names a key of the node.
        let mut listed: Vec<&str> = table.written().iter().map(|(key, _)| *key).collect();
        listed.sort_unstable();
        assert_eq!(listed, emitted);
        // LA-071: the node's own hooks are never written.
        assert_eq!(table.written_type("alert_notify"), None);
        assert_eq!(table.written_type("startup_notify"), None);
        assert_eq!(table.written_type("no_such_key"), None);
    }

    /// The mappings that step S22 still has to build name node keys too. All but one are keys of the
    /// pinned release: `-test=bip94` is the node's key `test` with the value `bip94`
    /// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1869-1876`), and the overlay names `bip94`.
    #[test]
    fn the_mappings_not_built_yet_name_keys_of_the_node_with_one_known_exception() {
        let table = NodeKeyTable::for_version("0.9.99").unwrap();
        let unknown: Vec<(&str, &str)> = option_table()
            .iter()
            .filter_map(|row| Some((row.name, row.mapping?.node_key)))
            .filter(|(_, key)| !key.is_empty() && !table.keys().contains(key))
            .collect();
        assert_eq!(unknown, [("-test", "bip94")]);
    }

    #[test]
    fn values_are_checked_against_their_types() {
        let ok = |kind: KeyType, value: &str| kind.problem(value).is_none();
        assert!(ok(KeyType::Bool, "0") && ok(KeyType::Bool, "1"));
        assert_eq!(KeyType::Bool.problem("true"), Some("is not 0 or 1"));
        assert_eq!(KeyType::Bool.problem(""), Some("is not 0 or 1"));
        assert!(ok(KeyType::Int, "-5") && ok(KeyType::Int, "336"));
        assert_eq!(KeyType::Int.problem("1e3"), Some("is not an integer"));
        assert_eq!(
            KeyType::Int.problem("9223372036854775808"),
            Some("is not an integer")
        );
        assert!(ok(KeyType::Path, "/a/b"));
        assert_eq!(
            KeyType::Path.problem("a/b"),
            Some("is not an absolute path")
        );
        assert_eq!(KeyType::Path.problem(""), Some("is not an absolute path"));
        assert!(ok(KeyType::SocketAddr, "127.0.0.1:0") && ok(KeyType::SocketAddr, "[::1]:8332"));
        assert_eq!(
            KeyType::SocketAddr.problem("localhost:8332"),
            Some("is not an IP address with a port")
        );
        assert!(ok(KeyType::Network, "regtest") && ok(KeyType::Network, "mainnet"));
        assert_eq!(
            KeyType::Network.problem("main"),
            Some("is not a network name")
        );
        assert!(ok(KeyType::Text, "") && ok(KeyType::Secret, "anything at all"));
    }
}
