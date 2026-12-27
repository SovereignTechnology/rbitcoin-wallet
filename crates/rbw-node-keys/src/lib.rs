//! The settings that `rbitcoin-node` has and Bitcoin Core does not (`spec/07-launcher.md` LA-061, LA-184;
//! `spec/08-gui.md` section 4). The launcher has an option `-rbwnode-<key>` for each, and the graphical interface
//! shows them in the Node tab. Both go by this table, so that a value which one takes is one for the other.
//!
//! A setting of the node's that an option of Bitcoin Core stands for is not here: it has that option's name, and no
//! second one. Neither are the keys that are the launcher's own, those for tests, and `trust_peer`, which would take
//! others with it.
//!
//! The table is that of the one release the launcher starts, 0.10.3. The ranges are those the node checks itself
//! (`rbitcoin:crates/rbitcoin-node/src/config.rs:1480-2160`), the defaults those of its documentation
//! (`rbitcoin:docs/operator/operations.md:62-161`, `rbitcoin:docs/operator/interfaces.md:318-328`).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// What a value must be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `0` or `1`, and which of them it is by default.
    Switch(bool),
    /// A whole number.
    Number {
        /// The smallest that the node takes.
        least: u64,
        /// The largest.
        most: u64,
        /// What the node goes by without the setting; `None` where it decides by the machine.
        usual: Option<u64>,
    },
    /// An IP address with a port at which the node then listens. Without the setting it does not.
    Listener {
        /// What an empty value stands for, if it stands for anything.
        usual: Option<&'static str>,
        /// Whether it can be the path of a unix socket instead.
        or_path: bool,
    },
    /// The path of a file.
    Path,
    /// One of these words, the first of which is the default.
    Choice(&'static [&'static str]),
}

/// What a setting is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    /// The node's files and what it keeps beside the blocks.
    Storage,
    /// The node's own servers for wallets, Electrum and Esplora.
    Servers,
    /// What it does with its peers.
    Peers,
    /// Templates for new blocks, and the Stratum V2 server that gives them out.
    Mining,
    /// What it writes down.
    Logging,
}

/// Every group, in the order in which they are shown.
pub const GROUPS: [Group; 5] = [
    Group::Storage,
    Group::Servers,
    Group::Peers,
    Group::Mining,
    Group::Logging,
];

/// One setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeKey {
    /// The node's name for it, as its configuration file has it: `electrum_listen`.
    pub key: &'static str,
    /// The launcher's option: `-rbwnode-electrum_listen`. Without the dash it is the name in `settings.json`.
    pub option: &'static str,
    /// What its value must be.
    pub kind: Kind,
    /// What it is about.
    pub group: Group,
    /// Whether it is for few users, and shown only to who asks for more.
    pub advanced: bool,
}

/// What is wrong with a value. In words it follows "the value".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    /// Neither `0` nor `1`.
    NoSwitch,
    /// Not a whole number in decimal digits.
    NoNumber,
    /// A number below the smallest.
    TooSmall(u64),
    /// A number above the largest.
    TooLarge(u64),
    /// Not an IP address with a port.
    NoAddress,
    /// Neither that nor a path.
    NoAddressOrPath,
    /// An address whose port is 0, which nobody could connect to.
    NoPort,
    /// Not one of the words.
    NoChoice(&'static [&'static str]),
    /// Nothing at all.
    Empty,
    /// White space at one of its ends, or a line break or NUL byte in it, which the node's configuration cannot hold.
    Unwritable,
    /// A secret key where the name of a file with one belongs.
    Secret,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Problem::NoSwitch => f.write_str("is not 0 or 1"),
            Problem::NoNumber => f.write_str("is not a whole number"),
            Problem::TooSmall(least) => write!(f, "is less than {least}"),
            Problem::TooLarge(most) => write!(f, "is more than {most}"),
            Problem::NoAddress => f.write_str("is not an IP address with a port"),
            Problem::NoAddressOrPath => {
                f.write_str("is neither an IP address with a port nor a path")
            }
            Problem::NoPort => f.write_str("has the port 0"),
            Problem::NoChoice(words) => write!(f, "is not one of {}", words.join(", ")),
            Problem::Empty => f.write_str("is empty"),
            Problem::Unwritable => {
                f.write_str("starts or ends with white space, or holds a line break")
            }
            Problem::Secret => f.write_str("looks like a key and not like the path of a file"),
        }
    }
}

/// `usize` permits of a semaphore, the node's upper bound where it has one per call
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1704-1728`).
const PERMITS: u64 = u64::MAX >> 3;

/// The largest number where the node takes any: the launcher's configuration holds none above it.
const ANY: u64 = i64::MAX.unsigned_abs();

const U32: u64 = u32::MAX as u64;

/// A day in seconds.
const DAY: u64 = 86_400;

macro_rules! keys {
    ($($key:literal $group:ident $shown:ident $kind:expr;)*) => {
        &[$(NodeKey {
            key: $key,
            option: concat!("-rbwnode-", $key),
            kind: $kind,
            group: Group::$group,
            advanced: keys!($shown),
        }),*]
    };
    (shown) => { false };
    (advanced) => { true };
}

const OFF: Kind = Kind::Switch(false);

const fn number(least: u64, most: u64, usual: u64) -> Kind {
    Kind::Number {
        least,
        most,
        usual: Some(usual),
    }
}

/// Every setting, in the order in which they are shown.
pub const KEYS: &[NodeKey] = keys! {
    "sh_index" Storage shown OFF;
    "sp_tweaks" Storage shown OFF;
    "datadir_hdd" Storage shown OFF;
    "inhibit_suspend" Storage shown OFF;
    "sp_tweaks_dust" Storage advanced number(0, ANY, 1000);
    "store_read_budget" Storage advanced Kind::Number { least: 0, most: PERMITS, usual: None };
    "prune_seqsigwit_ram_threshold_bytes" Storage advanced number(0, ANY, 268_435_456);

    "electrum_listen" Servers shown Kind::Listener { usual: Some("127.0.0.1:50001"), or_path: false };
    "electrum_onion" Servers shown OFF;
    "electrum_i2p" Servers shown OFF;
    "esplora_listen" Servers shown Kind::Listener { usual: Some("127.0.0.1:3000"), or_path: true };
    "esplora_onion" Servers shown OFF;
    "esplora_i2p" Servers shown OFF;
    "electrum_max_subs" Servers advanced number(1, ANY, 10_000);
    "electrum_max_sp_subs" Servers advanced number(1, ANY, 16);
    "electrum_idle_timeout" Servers advanced number(1, DAY, 600);
    "max_sh_creates" Servers advanced number(0, U32, 10_000);
    "heavy_sh_creates" Servers advanced number(0, U32, 10_000);
    "esplora_max_inflight" Servers advanced number(1, PERMITS, 256);
    "esplora_min_drain_rate" Servers advanced number(1, ANY, 16_384);
    "esplora_block_template" Servers advanced OFF;

    "trusted" Peers advanced OFF;
    "always_relay" Peers advanced OFF;
    "prefill_compact" Peers advanced Kind::Switch(true);

    "block_reserved_sigops" Mining advanced number(0, 80_000, 400);
    "sv2_tp_listen" Mining advanced Kind::Listener { usual: None, or_path: false };
    "sv2_tp_authority_sec_file" Mining advanced Kind::Path;
    "sv2_tp_cert_validity" Mining advanced number(1, U32, 3600);
    "sv2_tp_stale_grace" Mining advanced number(0, DAY, 10);
    "sv2_tp_idle_timeout" Mining advanced number(0, DAY, 0);
    "sv2_tp_fee_delta" Mining advanced number(0, ANY, 1000);
    "sv2_tp_template_interval" Mining advanced number(1, DAY, 5);
    "sv2_tp_netgroup_sessions" Mining advanced number(1, 8, 4);

    "log_level" Logging shown Kind::Choice(&["info", "error", "warn", "debug", "trace", "off"]);
    "api_log" Logging advanced Kind::Path;
};

/// The setting that the node calls `key`.
pub fn find(key: &str) -> Option<&'static NodeKey> {
    KEYS.iter().find(|one| one.key == key)
}

/// The setting with this name in `settings.json`: `rbwnode-<key>`.
pub fn find_setting(name: &str) -> Option<&'static NodeKey> {
    KEYS.iter().find(|one| one.setting() == name)
}

/// Whether the node takes `value` for a path where it can be an address too
/// (`rbitcoin:crates/rbitcoin-esplora/src/server.rs:951-966`).
fn looks_like_a_path(value: &str) -> bool {
    value.starts_with('.') || value.contains('/') || value.ends_with(".sock")
}

/// Whether Tor and the I2P router can bring connections to a listener at `value`: they go to 127.0.0.1 and its port
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1209-1290`).
pub fn is_forwarded_to(value: &str) -> bool {
    value.parse::<SocketAddr>().is_ok_and(|address| {
        let IpAddr::V4(ip) = address.ip() else {
            return false;
        };
        ip == Ipv4Addr::LOCALHOST || ip.is_unspecified()
    })
}

/// Whether other machines can reach a listener at `value`.
pub fn is_open_to_others(value: &str) -> bool {
    let address = value.parse::<SocketAddr>();
    address.is_ok_and(|address| !address.ip().to_canonical().is_loopback())
}

impl NodeKey {
    /// The name in `settings.json`, which is the option without its dash.
    pub fn setting(&self) -> &'static str {
        self.option.get(1..).unwrap_or_default()
    }

    /// Whether the value is never to be shown: it names the file of a secret, and somebody may have put the secret
    /// itself there.
    pub fn is_private(&self) -> bool {
        self.key == "sv2_tp_authority_sec_file"
    }

    /// Whether `value`, one that fits, is a path.
    pub fn is_path(&self, value: &str) -> bool {
        match self.kind {
            Kind::Path => true,
            Kind::Listener { or_path: true, .. } => value.parse::<SocketAddr>().is_err(),
            _ => false,
        }
    }

    /// Whether the node takes `value` for this setting, and if not, why.
    pub fn check(&self, value: &str) -> Result<(), Problem> {
        if value.is_empty() {
            return Err(Problem::Empty);
        }
        if value.trim() != value || value.contains(['\r', '\n', '\0']) {
            return Err(Problem::Unwritable);
        }
        match self.kind {
            Kind::Switch(_) if matches!(value, "0" | "1") => Ok(()),
            Kind::Switch(_) => Err(Problem::NoSwitch),
            Kind::Number { least, most, .. } => {
                if !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(Problem::NoNumber);
                }
                match value.parse::<u64>() {
                    Ok(number) if number < least => Err(Problem::TooSmall(least)),
                    Ok(number) if number <= most => Ok(()),
                    _ => Err(Problem::TooLarge(most)),
                }
            }
            Kind::Listener { or_path, .. } => match value.parse::<SocketAddr>() {
                Ok(address) if address.port() == 0 => Err(Problem::NoPort),
                Ok(_) => Ok(()),
                Err(_) if or_path && looks_like_a_path(value) => Ok(()),
                Err(_) if or_path => Err(Problem::NoAddressOrPath),
                Err(_) => Err(Problem::NoAddress),
            },
            Kind::Path if self.is_private() && looks_like_a_key(value.as_bytes()) => {
                Err(Problem::Secret)
            }
            Kind::Path => Ok(()),
            Kind::Choice(words) if words.contains(&value) => Ok(()),
            Kind::Choice(words) => Err(Problem::NoChoice(words)),
        }
    }
}

/// Whether `content` can be a secret key as the node reads one from the file of `sv2_tp_authority_sec_file`: 64 hex
/// digits, or 32 bytes in base58 with a checksum (`rbitcoin:crates/rbitcoin-node/src/config.rs:2207-2218`). Only the
/// look of it: the checksum is the node's to judge.
pub fn looks_like_a_key(content: &[u8]) -> bool {
    let key = content.trim_ascii();
    let is_hex = key.len() == 64 && key.iter().all(u8::is_ascii_hexdigit);
    let is_base58 = |byte: &u8| byte.is_ascii_alphanumeric() && !b"0OIl".contains(byte);
    is_hex || ((40..=50).contains(&key.len()) && key.iter().all(is_base58))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_known_by_its_look() {
        let long = "5".repeat(64);
        for good in [&long, &format!(" {long}\n"), &"9".repeat(49)] {
            assert!(looks_like_a_key(good.as_bytes()), "{good}");
        }
        for bad in [
            "",
            "5",
            &"5".repeat(63),
            &"5".repeat(65),
            &"g".repeat(64),
            &"0".repeat(49),
        ] {
            assert!(!looks_like_a_key(bad.as_bytes()), "{bad}");
        }
        // Where the name of a file belongs it is refused, and shown nowhere.
        let file = key("sv2_tp_authority_sec_file");
        assert_eq!(file.check(&long), Err(Problem::Secret));
        assert_eq!(file.check(&format!("/keys/{long}")), Ok(()));
        assert_eq!(key("api_log").check(&long), Ok(()));
    }

    fn key(name: &str) -> &'static NodeKey {
        find(name).unwrap_or_else(|| panic!("no key {name}"))
    }

    #[test]
    fn each_has_one_name_in_three_places() {
        assert_eq!(KEYS.len(), 35);
        for one in KEYS {
            assert_eq!(one.option, format!("-rbwnode-{}", one.key));
            assert_eq!(one.setting(), format!("rbwnode-{}", one.key));
            assert_eq!(find(one.key), Some(one));
            assert_eq!(find_setting(one.setting()), Some(one));
            assert_eq!(KEYS.iter().filter(|other| other.key == one.key).count(), 1);
            assert!(GROUPS.contains(&one.group));
        }
        assert_eq!(find("rbwnode-sh_index"), None);
        assert_eq!(find_setting("sh_index"), None);
        assert_eq!(find("trust_peer"), None);
        // They come group by group, and in a group those for everybody first.
        let places: Vec<_> = KEYS
            .iter()
            .map(|one| {
                (
                    GROUPS.iter().position(|group| *group == one.group),
                    one.advanced,
                )
            })
            .collect();
        assert!(places.is_sorted(), "{places:?}");
    }

    /// What the node goes by anyway is a value that it takes, and so is what an empty value stands for.
    #[test]
    fn the_defaults_fit() {
        for one in KEYS {
            let usual = match one.kind {
                Kind::Switch(on) => Some(u8::from(on).to_string()),
                Kind::Number { usual, .. } => usual.map(|number| number.to_string()),
                Kind::Listener { usual, .. } => usual.map(str::to_owned),
                Kind::Path => None,
                Kind::Choice(words) => words.first().map(|word| (*word).to_owned()),
            };
            if let Some(usual) = usual {
                assert_eq!(one.check(&usual), Ok(()), "{}", one.key);
            }
        }
    }

    #[test]
    fn numbers_have_their_limits() {
        for (name, least, most) in [
            ("electrum_idle_timeout", 1, 86_400),
            ("sv2_tp_netgroup_sessions", 1, 8),
            ("block_reserved_sigops", 0, 80_000),
            ("max_sh_creates", 0, 4_294_967_295),
            ("esplora_max_inflight", 1, 2_305_843_009_213_693_951),
            ("sp_tweaks_dust", 0, 9_223_372_036_854_775_807),
        ] {
            let one = key(name);
            assert_eq!(one.check(&least.to_string()), Ok(()), "{name}");
            assert_eq!(one.check(&most.to_string()), Ok(()), "{name}");
            let more = (most + 1).to_string();
            assert_eq!(one.check(&more), Err(Problem::TooLarge(most)), "{name}");
            if least > 0 {
                assert_eq!(one.check("0"), Err(Problem::TooSmall(least)), "{name}");
            }
            for no in ["-1", "+1", "1.0", "1e3", "0x10", "one", "1 000"] {
                assert_eq!(one.check(no), Err(Problem::NoNumber), "{name}={no}");
            }
            let huge = "9".repeat(40);
            assert_eq!(one.check(&huge), Err(Problem::TooLarge(most)), "{name}");
        }
    }

    #[test]
    fn a_listener_is_an_address_and_one_of_them_can_be_a_path() {
        let (electrum, esplora) = (key("electrum_listen"), key("esplora_listen"));
        for value in ["127.0.0.1:50001", "0.0.0.0:1", "[::1]:65535"] {
            assert_eq!(electrum.check(value), Ok(()));
            assert_eq!(esplora.check(value), Ok(()));
            assert!(!electrum.is_path(value) && !esplora.is_path(value));
        }
        for value in ["/run/x/esplora", "./e", "a/b", "esplora.sock"] {
            assert_eq!(electrum.check(value), Err(Problem::NoAddress));
            assert_eq!(esplora.check(value), Ok(()));
            assert!(esplora.is_path(value));
        }
        for value in ["localhost:50001", "127.0.0.1", "50001", "127.0.0.1:65536"] {
            assert_eq!(electrum.check(value), Err(Problem::NoAddress), "{value}");
            assert_eq!(esplora.check(value), Err(Problem::NoAddressOrPath));
        }
        assert_eq!(electrum.check("127.0.0.1:0"), Err(Problem::NoPort));
    }

    #[test]
    fn nothing_that_the_configuration_cannot_hold_fits() {
        for one in KEYS {
            assert_eq!(one.check(""), Err(Problem::Empty), "{}", one.key);
            for value in [" 1", "1\t", "a\nb", "a\rb", "a\0b"] {
                assert_eq!(one.check(value), Err(Problem::Unwritable), "{}", one.key);
            }
        }
        assert_eq!(key("api_log").check("calls of today.log"), Ok(()));
        assert_eq!(key("sh_index").check("true"), Err(Problem::NoSwitch));
        assert_eq!(key("log_level").check("off"), Ok(()));
        let Kind::Choice(words) = key("log_level").kind else {
            panic!("log_level is a choice");
        };
        assert_eq!(
            key("log_level").check("INFO"),
            Err(Problem::NoChoice(words))
        );
        assert_eq!(
            Problem::NoChoice(words).to_string(),
            "is not one of info, error, warn, debug, trace, off"
        );
    }

    #[test]
    fn who_can_reach_a_listener() {
        for (value, forwarded, open) in [
            ("127.0.0.1:50001", true, false),
            ("0.0.0.0:50001", true, true),
            ("127.0.0.2:50001", false, false),
            ("192.168.1.2:50001", false, true),
            ("[::1]:50001", false, false),
            ("[::]:50001", false, true),
            ("[::ffff:127.0.0.1]:50001", false, false),
            ("/run/esplora.sock", false, false),
        ] {
            assert_eq!(is_forwarded_to(value), forwarded, "{value}");
            assert_eq!(is_open_to_others(value), open, "{value}");
        }
    }
}
