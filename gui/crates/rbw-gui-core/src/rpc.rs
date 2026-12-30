//! The calls the node window makes and the replies it reads.
//!
//! A field that the endpoint leaves out, or gives with another type, is `None`: the stock node does not have all of
//! Core's, and `spec/08-gui.md` §5 says what the window shows then.

use rbw_json::{JsonInt, Value};

use crate::format::clean;

/// A call for the program to make.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    /// The method.
    pub method: &'static str,
    /// Its arguments.
    pub params: Value,
}

impl Call {
    /// The call with these arguments.
    #[must_use]
    pub fn new(method: &'static str, args: impl IntoIterator<Item = Value>) -> Call {
        let mut params = Value::array();
        // An array takes every value.
        let _ = params.push_all(args);
        Call { method, params }
    }
}

/// The names of the methods in the endpoint's answer to `help`. Core's lists them under headings, the node's without;
/// the arguments follow the name.
pub fn methods(help: &str) -> impl Iterator<Item = &str> {
    let lines = help.lines().filter(|line| !line.starts_with("=="));
    lines.filter_map(|line| line.split_whitespace().next())
}

/// `RPC_IN_WARMUP`: the endpoint is there and does not answer yet (`core:src/rpc/protocol.h`).
pub(crate) const STARTING: i64 = -28;

/// The code and the text of an error object.
pub(crate) fn error(error: &Value) -> (Option<i64>, String) {
    let message = text(error.find_value("message"));
    let whole = || clean(&error.write());
    (int(error.find_value("code")), message.unwrap_or_else(whole))
}

/// A string for the screen.
pub(crate) fn text(value: &Value) -> Option<String> {
    value.get_str_bytes().ok().map(clean)
}

/// The strings of a list.
pub(crate) fn texts(value: &Value) -> Vec<String> {
    value.values().iter().filter_map(text).collect()
}

pub(crate) fn int<T: JsonInt>(value: &Value) -> Option<T> {
    value.get_int().ok()
}

/// What `getnetworkinfo` says.
#[derive(Clone, Debug, PartialEq)]
pub struct NetworkInfo {
    /// The user agent the node gives itself.
    pub user_agent: Option<String>,
    /// Connections: all, those to us, those from us.
    pub connections: Option<(u32, u32, u32)>,
    /// False when the user switched the network off.
    pub active: bool,
    /// Our own addresses, as the window shows them.
    pub local_addresses: Vec<String>,
    /// The proxy, when there is one for IPv4 and for IPv6 (`core:src/qt/clientmodel.cpp:288-297`).
    pub proxy: Option<String>,
    /// What Core warns of.
    pub warnings: Vec<String>,
}

impl NetworkInfo {
    /// Whether the endpoint's node is the stock node, by the name it gives itself (`rbitcoin:docs/rpc.md:31`).
    #[must_use]
    pub fn is_stock(&self) -> bool {
        self.user_agent
            .as_ref()
            .is_some_and(|name| name.starts_with("/rbitcoin:"))
    }

    /// Reads the reply.
    #[must_use]
    pub fn read(reply: &Value) -> NetworkInfo {
        let count = |key: &str| int(reply.find_value(key));
        let connections = || {
            Some((
                count("connections")?,
                count("connections_in")?,
                count("connections_out")?,
            ))
        };
        let proxy = |network: &[u8]| {
            let networks = reply.find_value("networks").values().iter();
            networks
                .filter(|row| row.find_value("name").val_bytes() == network)
                .find_map(|row| text(row.find_value("proxy")).filter(|proxy| !proxy.is_empty()))
        };
        // `core:src/qt/rpcconsole.cpp:952-962`: no port at an I2P address, and no brackets around an IPv6 one.
        let address = |row: &Value| {
            let address = text(row.find_value("address"))?;
            match int::<u16>(row.find_value("port")) {
                Some(port) if !address.ends_with(".b32.i2p") => Some(format!("{address}:{port}")),
                _ => Some(address),
            }
        };
        let local = reply.find_value("localaddresses").values().iter();
        let warnings = reply.find_value("warnings");
        NetworkInfo {
            user_agent: text(reply.find_value("subversion")),
            connections: connections(),
            active: !reply.find_value("networkactive").is_false(),
            local_addresses: local.filter_map(address).collect(),
            proxy: proxy(b"ipv4").filter(|_| proxy(b"ipv6").is_some()),
            // With `-deprecatedrpc=warnings` it is the last one alone, or an empty string.
            warnings: match text(warnings) {
                Some(warning) if warning.is_empty() => Vec::new(),
                Some(warning) => vec![warning],
                None => texts(warnings),
            },
        }
    }
}

/// What `getblockchaininfo` says.
#[derive(Clone, Debug, PartialEq)]
pub struct ChainInfo {
    /// The chain: `main`, `test`, `testnet4`, `signet`, `regtest`.
    pub chain: String,
    /// The height of the last block.
    pub blocks: i64,
    /// The height of the best header.
    pub headers: i64,
    /// The last block's time.
    pub time: i64,
    /// How much of the chain is verified, from 0 to 1.
    pub progress: f64,
    /// The node still catches up. The stock node says so for another reason (GU-509).
    pub initial_download: bool,
}

impl ChainInfo {
    /// Reads the reply; `None` when it has no heights.
    #[must_use]
    pub fn read(reply: &Value) -> Option<ChainInfo> {
        Some(ChainInfo {
            chain: text(reply.find_value("chain"))?,
            blocks: int(reply.find_value("blocks"))?,
            headers: int(reply.find_value("headers"))?,
            time: int(reply.find_value("time"))?,
            progress: reply.find_value("verificationprogress").get_real().ok()?,
            initial_download: reply.find_value("initialblockdownload").is_true(),
        })
    }
}

/// What `getmempoolinfo` says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MempoolInfo {
    /// The number of transactions.
    pub count: u64,
    /// Memory in bytes; from the stock node the virtual size instead.
    pub usage: u64,
    /// The limit of `usage`.
    pub limit: u64,
}

impl MempoolInfo {
    /// Reads the reply.
    #[must_use]
    pub fn read(reply: &Value) -> Option<MempoolInfo> {
        Some(MempoolInfo {
            count: int(reply.find_value("size"))?,
            usage: int(reply.find_value("usage"))?,
            limit: int(reply.find_value("maxmempool"))?,
        })
    }
}

/// What `getnettotals` says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Totals {
    /// Bytes received since the node started.
    pub received: u64,
    /// Bytes sent since the node started.
    pub sent: u64,
    /// When it was counted, in milliseconds.
    pub at: i64,
}

impl Totals {
    /// Reads the reply.
    #[must_use]
    pub fn read(reply: &Value) -> Option<Totals> {
        Some(Totals {
            received: int(reply.find_value("totalbytesrecv"))?,
            sent: int(reply.find_value("totalbytessent"))?,
            at: int(reply.find_value("timemillis"))?,
        })
    }
}

/// The hash of the best header there is, from `getchaintips`: the highest tip of a chain that is not invalid. The
/// time of this header, which `getblockheader` gives, is what the headers' progress is worked out from.
#[must_use]
pub fn best_header(reply: &Value) -> Option<String> {
    let tips = reply.values().iter();
    tips.filter(|tip| tip.find_value("status").val_bytes() != b"invalid")
        .filter_map(|tip| {
            Some((
                int::<i64>(tip.find_value("height"))?,
                text(tip.find_value("hash"))?,
            ))
        })
        .max_by_key(|(height, _)| *height)
        .map(|(_, hash)| hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(text: &str) -> Value {
        Value::read(text).expect("JSON")
    }

    #[test]
    fn the_network_is_read_as_core_gives_it() {
        let reply = json(
            r#"{"version":320100,"subversion":"/Satoshi:32.1.0/","connections":10,"connections_in":2,
                "connections_out":8,"networkactive":true,
                "networks":[{"name":"ipv4","proxy":"127.0.0.1:9050"},{"name":"ipv6","proxy":"[::1]:9050"},
                            {"name":"onion","proxy":"127.0.0.1:9050"}],
                "localaddresses":[{"address":"203.0.113.4","port":8333,"score":1},
                                  {"address":"2001:db8::1","port":8333,"score":1},
                                  {"address":"abc.b32.i2p","port":0,"score":4}],
                "warnings":["one","two"]}"#,
        );
        assert_eq!(
            NetworkInfo::read(&reply),
            NetworkInfo {
                user_agent: Some("/Satoshi:32.1.0/".to_owned()),
                connections: Some((10, 2, 8)),
                active: true,
                local_addresses: vec![
                    "203.0.113.4:8333".to_owned(),
                    "2001:db8::1:8333".to_owned(),
                    "abc.b32.i2p".to_owned(),
                ],
                proxy: Some("127.0.0.1:9050".to_owned()),
                warnings: vec!["one".to_owned(), "two".to_owned()],
            }
        );
    }

    #[test]
    fn a_proxy_for_one_kind_of_address_alone_is_not_shown() {
        for (networks, proxy) in [
            (
                r#"[{"name":"ipv4","proxy":"a:1"},{"name":"ipv6","proxy":""}]"#,
                None,
            ),
            (r#"[{"name":"ipv6","proxy":"a:1"}]"#, None),
            (r#"[{"name":"onion","proxy":"a:1"}]"#, None),
            (r#"{}"#, None),
            (
                r#"[{"name":"ipv6","proxy":"b:2"},{"name":"ipv4","proxy":"a:1"}]"#,
                Some("a:1"),
            ),
        ] {
            let reply = json(&format!(r#"{{"networks":{networks}}}"#));
            assert_eq!(NetworkInfo::read(&reply).proxy.as_deref(), proxy);
        }
    }

    #[test]
    fn what_is_missing_or_of_another_type_is_none() {
        for reply in [
            "{}",
            "[]",
            "null",
            r#"{"subversion":1,"connections":"8","warnings":""}"#,
        ] {
            let info = NetworkInfo::read(&json(reply));
            assert_eq!(info.user_agent, None);
            assert_eq!(info.connections, None);
            assert!(info.active);
            assert!(info.local_addresses.is_empty() && info.warnings.is_empty());
        }
        let info = NetworkInfo::read(&json(r#"{"networkactive":false,"warnings":"old"}"#));
        assert!(!info.active);
        assert_eq!(info.warnings, ["old"]);
        assert_eq!(
            ChainInfo::read(&json(r#"{"chain":"main","blocks":1}"#)),
            None
        );
        assert_eq!(MempoolInfo::read(&json(r#"{"size":-1}"#)), None);
        assert_eq!(Totals::read(&json("{}")), None);
    }

    #[test]
    fn the_other_replies_are_read() {
        let chain = json(
            r#"{"chain":"signet","blocks":5,"headers":9,"time":1700000000,"verificationprogress":0.5,
                "initialblockdownload":true}"#,
        );
        assert_eq!(
            ChainInfo::read(&chain),
            Some(ChainInfo {
                chain: "signet".to_owned(),
                blocks: 5,
                headers: 9,
                time: 1_700_000_000,
                progress: 0.5,
                initial_download: true,
            })
        );
        let mempool = json(r#"{"size":2,"bytes":400,"usage":2000,"maxmempool":300000000}"#);
        assert_eq!(
            MempoolInfo::read(&mempool),
            Some(MempoolInfo {
                count: 2,
                usage: 2000,
                limit: 300_000_000,
            })
        );
        let totals = json(r#"{"totalbytesrecv":7,"totalbytessent":8,"timemillis":9}"#);
        assert_eq!(
            Totals::read(&totals),
            Some(Totals {
                received: 7,
                sent: 8,
                at: 9,
            })
        );
    }

    #[test]
    fn the_node_is_known_by_its_name() {
        for (name, stock) in [
            ("/rbitcoin:0.10.5/", true),
            ("/rbitcoin:0.10.5(mine)/", true),
            ("/Satoshi:32.1.0/", false),
            ("/Satoshi:32.1.0(/rbitcoin:1/)/", false),
        ] {
            let reply = json(&format!(r#"{{"subversion":"{name}"}}"#));
            assert_eq!(NetworkInfo::read(&reply).is_stock(), stock, "{name}");
        }
        assert!(!NetworkInfo::read(&json("{}")).is_stock());
    }

    #[test]
    fn methods_are_the_first_words_of_the_help() {
        let help = "== Blockchain ==\ngetblock \"blockhash\" ( verbosity )\ngetblockcount\n\n== Util ==\nstop\n";
        assert!(methods(help).eq(["getblock", "getblockcount", "stop"]));
        assert_eq!(methods("").next(), None);
    }

    #[test]
    fn an_error_has_a_text_whatever_it_is() {
        for (object, code, text) in [
            (
                r#"{"code":-28,"message":"Loading…"}"#,
                Some(-28),
                "Loading…",
            ),
            (r#"{"code":"x"}"#, None, r#"{"code":"x"}"#),
            ("null", None, "null"),
        ] {
            assert_eq!(error(&json(object)), (code, text.to_owned()));
        }
    }

    #[test]
    fn the_best_header_is_the_highest_that_is_not_invalid() {
        let tips = json(
            r#"[{"height":7,"hash":"aa","status":"active"},{"height":9,"hash":"bb","status":"headers-only"},
                {"height":11,"hash":"cc","status":"invalid"},{"height":8,"hash":"dd","status":"valid-fork"}]"#,
        );
        assert_eq!(best_header(&tips).as_deref(), Some("bb"));
        assert_eq!(best_header(&json("[]")), None);
    }
}
