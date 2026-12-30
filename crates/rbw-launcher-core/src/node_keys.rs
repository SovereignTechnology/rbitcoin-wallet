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
    include_str!("../../../conformance/data/rbitcoin-05e86055e/conf-keys.txt"),
    include_str!("../../../conformance/data/rbitcoin-05e86055e/launcher-keys.txt"),
)];

/// What `<node> --version` prints before the version (`rbitcoin:crates/rbitcoin-node/src/cli.rs:97-98`).
const VERSION_PREFIX: &[u8] = b"rbitcoin-node ";

/// What a value the launcher writes under a key must be (the overlay's second column; LA-061).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyType {
    /// `0` or `1` (the node's `parse_conf_bool`, `rbitcoin:crates/rbitcoin-node/src/config.rs:2236-2243`).
    Bool,
    /// A decimal integer that fits `i64`.
    Int,
    /// Any text.
    Text,
    /// Text that is never shown: the value of a `SENSITIVE` option (LA-027).
    Secret,
    /// An absolute path.
    Path,
    /// An IP address with a port that the node listens on: it is test-bound before the node starts
    /// (LA-072).
    SocketAddr,
    /// Such an address, or the absolute path of a unix socket: `esplora_listen`
    /// (`rbitcoin:crates/rbitcoin-esplora/src/server.rs:957-972`).
    SocketAddrOrPath,
    /// An IP address with a port that the node connects to: a proxy, the Tor control port
    /// (`parse_required_socket`, `rbitcoin:crates/rbitcoin-node/src/config.rs:2180-2186`).
    Endpoint,
    /// A value of `listen`: `0`, or an IP address with a port, which `=onion` may follow
    /// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1508-1524`). The port is not 0 but in `127.0.0.1:0`, the listener
    /// that the launcher adds.
    Listen,
    /// A value of `net_permission_bind`: an IP address with a port, which permissions and `@` may
    /// precede (`rbitcoin:crates/rbitcoin-net/src/net_permissions.rs:284-314`).
    PermissionBind,
    /// One of the node's network names (`rbitcoin:crates/rbitcoin-primitives/src/lib.rs:258-270`).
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
            "socketaddrorpath" => KeyType::SocketAddrOrPath,
            "endpoint" => KeyType::Endpoint,
            "listen" => KeyType::Listen,
            "permissionbind" => KeyType::PermissionBind,
            "network" => KeyType::Network,
            _ => return None,
        })
    }

    /// The TCP address the node listens on for `value` under a key of this type, if it does: what LA-072
    /// has test-bound. A port of 0 is the kernel's to pick and is not one.
    pub fn listener(self, value: &str) -> Option<std::net::SocketAddr> {
        let address = match self {
            KeyType::SocketAddr | KeyType::SocketAddrOrPath => value,
            KeyType::Listen => value.strip_suffix("=onion").unwrap_or(value),
            KeyType::PermissionBind => value.rsplit_once('@').map_or(value, |(_, address)| address),
            _ => return None,
        };
        let address = address.parse::<std::net::SocketAddr>().ok()?;
        (address.port() != 0).then_some(address)
    }

    /// What is wrong with `value` as a value of this type, in words that follow "the value": `None`
    /// when it fits.
    pub fn problem(self, value: &str) -> Option<&'static str> {
        let fits = match self {
            KeyType::Bool => matches!(value, "0" | "1"),
            KeyType::Int => value.parse::<i64>().is_ok(),
            KeyType::Text | KeyType::Secret => true,
            KeyType::Path => std::path::Path::new(value).is_absolute(),
            KeyType::SocketAddr | KeyType::Endpoint => {
                value.parse::<std::net::SocketAddr>().is_ok()
            }
            KeyType::SocketAddrOrPath => {
                value.parse::<std::net::SocketAddr>().is_ok()
                    || std::path::Path::new(value).is_absolute()
            }
            KeyType::Listen => {
                matches!(value, "0" | crate::mappings::OWN_LISTENER)
                    || self.listener(value).is_some()
            }
            KeyType::PermissionBind => self.listener(value).is_some(),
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
            KeyType::SocketAddr | KeyType::Endpoint => "is not an IP address with a port",
            KeyType::SocketAddrOrPath => {
                "is neither an IP address with a port nor an absolute path"
            }
            KeyType::Listen => "is not 0 or an IP address with a port",
            KeyType::PermissionBind => {
                "is not an IP address with a port, with or without permissions"
            }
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
    /// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1480-2160`). Any other key in its conf file is fatal
    /// to it (`:1465-1470`).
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
            parse_version_line(b"rbitcoin-node 0.10.5\n"),
            Some("0.10.5")
        );
        assert_eq!(parse_version_line(b"rbitcoin-node 0.10.5"), Some("0.10.5"));
        assert_eq!(
            parse_version_line(b"rbitcoin-node 1.0.0-rc.1+build5\n"),
            Some("1.0.0-rc.1+build5")
        );
        for bad in [
            &b""[..],
            b"\n",
            b"rbitcoin-node \n",
            b"rbitcoin-node\n",
            b"rbitcoin 0.10.5\n",
            b"Bitcoin Core daemon version v32.1.0 bitcoind\n",
            b"rbitcoin-node 0.10.5\n\n",
            b"rbitcoin-node 0.10.5\nmore\n",
            b"rbitcoin-node 0.10.5 (abc)\n",
            b"rbitcoin-node 0.10.5\r\n",
            b" rbitcoin-node 0.10.5\n",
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
        let table = NodeKeyTable::for_version("0.10.5").unwrap();
        assert_eq!(table, tables[0]);
        assert_eq!(table.commit(), "05e86055e0c25e7a92f8063518d4d3921674998b");
        // spec/07-launcher.md section 4.1: 117 distinct key strings.
        assert_eq!(table.keys().len(), 117);
        assert!(table.keys().is_sorted());
        for other in ["0.9.99", "0.10.3", "0.10.4", "0.0.0-fake", "", "0.10.5 "] {
            assert_eq!(NodeKeyTable::for_version(other), None, "{other:?}");
        }
    }

    /// Every key the launcher can emit is a key of the pinned release and has a type: the keys it sets
    /// itself and the node key of every mapping (LA-061). The functions write no key that is not the
    /// node key of some row. `blocks_only` is the conformance build's alone: the product refuses `-blocksonly`.
    #[test]
    fn every_key_the_launcher_can_emit_is_in_the_table() {
        let table = NodeKeyTable::for_version("0.10.5").unwrap();
        let mut emitted: Vec<&str> = LAUNCHER_KEYS.to_vec();
        // The keys that no row names as its own: the conformance build's, the second one of two rows
        // (`-maxconnections`, `-discover`), and what Tor's answer gives (LA-053).
        emitted.extend([
            "blocks_only",
            "max_outbound",
            "discover_from_peers",
            "tor_control_cookie",
        ]);
        emitted.extend(rbw_node_keys::KEYS.iter().map(|one| one.key));
        for row in option_table() {
            if let Some(mapping) = row.mapping
                && !mapping.node_key.is_empty()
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
        // Each value that fits one of the node's own settings is one that can be written.
        for one in rbw_node_keys::KEYS {
            let (value, wanted) = match one.kind {
                rbw_node_keys::Kind::Switch(_) => ("1".to_owned(), KeyType::Bool),
                rbw_node_keys::Kind::Number { most, .. } => (most.to_string(), KeyType::Int),
                rbw_node_keys::Kind::Listener { or_path: true, .. } => {
                    ("/run/e.sock".to_owned(), KeyType::SocketAddrOrPath)
                }
                rbw_node_keys::Kind::Listener { .. } => {
                    ("[::1]:1234".to_owned(), KeyType::SocketAddr)
                }
                rbw_node_keys::Kind::Path => ("/a/b".to_owned(), KeyType::Path),
                rbw_node_keys::Kind::Choice(_) => ("off".to_owned(), KeyType::Text),
            };
            assert_eq!(one.check(&value), Ok(()), "{}", one.key);
            assert_eq!(table.written_type(one.key), Some(wanted), "{}", one.key);
            assert_eq!(wanted.problem(&value), None, "{}", one.key);
        }
        // LA-071: the node's own hooks are never written.
        assert_eq!(table.written_type("alert_notify"), None);
        assert_eq!(table.written_type("startup_notify"), None);
        assert_eq!(table.written_type("no_such_key"), None);
    }

    /// Three mappings have no node key. `-addnode`: the node is asked for the peer when it serves (LA-057).
    /// `-peerblockfilters`: a node with the filter index serves the filters
    /// (`rbitcoin:crates/rbitcoin-node/src/run.rs:1252-1277`). `-dustrelayfee`: the node has no such rate.
    #[test]
    fn every_mapping_names_a_key_of_the_node_but_three() {
        let keyless: Vec<&str> = option_table()
            .iter()
            .filter(|row| {
                row.mapping
                    .is_some_and(|mapping| mapping.node_key.is_empty())
            })
            .map(|row| row.name)
            .collect();
        assert_eq!(keyless, ["-addnode", "-peerblockfilters", "-dustrelayfee"]);
        let functions = option_table()
            .iter()
            .filter_map(|row| row.mapping)
            .filter(|mapping| mapping.conversion == Conversion::Function);
        assert_eq!(functions.count(), 41);
    }

    #[test]
    fn a_listener_is_found_in_the_values_that_name_one() {
        let addr = |text: &str| Some(text.parse::<std::net::SocketAddr>().unwrap());
        assert_eq!(
            KeyType::SocketAddr.listener("127.0.0.1:18443"),
            addr("127.0.0.1:18443")
        );
        assert_eq!(KeyType::SocketAddr.listener("127.0.0.1:0"), None);
        assert_eq!(KeyType::Listen.listener("[::]:8333"), addr("[::]:8333"));
        assert_eq!(
            KeyType::Listen.listener("127.0.0.1:8334=onion"),
            addr("127.0.0.1:8334")
        );
        assert_eq!(KeyType::Listen.listener("0"), None);
        assert_eq!(
            KeyType::PermissionBind.listener("noban,relay@[::1]:8335"),
            addr("[::1]:8335")
        );
        assert_eq!(
            KeyType::PermissionBind.listener("1.2.3.4:8335"),
            addr("1.2.3.4:8335")
        );
        assert_eq!(
            KeyType::SocketAddrOrPath.listener("127.0.0.1:3000"),
            addr("127.0.0.1:3000")
        );
        assert_eq!(KeyType::SocketAddrOrPath.listener("/run/e.sock"), None);
        assert_eq!(
            KeyType::SocketAddrOrPath.problem("e.sock"),
            Some("is neither an IP address with a port nor an absolute path")
        );
        // What the node connects to is no listener.
        assert_eq!(KeyType::Endpoint.listener("127.0.0.1:9050"), None);
        assert_eq!(KeyType::Text.listener("127.0.0.1:9050"), None);
        assert_eq!(KeyType::Listen.problem("0"), None);
        // The launcher's own listener alone may leave the port to the kernel; it is not test-bound.
        assert_eq!(KeyType::Listen.problem("127.0.0.1:0"), None);
        assert_eq!(KeyType::Listen.listener("127.0.0.1:0"), None);
        for value in ["127.0.0.1:0=onion", "0.0.0.0:0", "[::1]:0"] {
            assert!(KeyType::Listen.problem(value).is_some(), "{value}");
        }
        assert_eq!(KeyType::Listen.problem("127.0.0.1:8334=onion"), None);
        assert_eq!(
            KeyType::Listen.problem("localhost:8333"),
            Some("is not 0 or an IP address with a port")
        );
        assert_eq!(KeyType::Endpoint.problem("127.0.0.1:9050"), None);
        assert_eq!(
            KeyType::PermissionBind.problem("noban@127.0.0.1"),
            Some("is not an IP address with a port, with or without permissions")
        );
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
