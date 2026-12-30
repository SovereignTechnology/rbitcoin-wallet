//! The Information tab (`core:src/qt/forms/debugwindow.ui:40-433`, `core:src/qt/rpcconsole.cpp:726-731`, `:939-996`).

use crate::Field;
use crate::format::{self, LocalTime};
use crate::health::Metrics;
use crate::rpc::{ChainInfo, MempoolInfo, NetworkInfo};
use crate::text::{Msg, Tr};
use crate::texts::{node_window as texts, own};

/// The hyphen that a line does not break at, as Qt's window writes the names of options.
pub(crate) const HYPHEN: char = '\u{2011}';

/// What the tab is filled from: of each part what was heard last, `None` before that.
#[derive(Clone, Debug, Default)]
pub struct Information {
    /// The version of this program (D18).
    pub version: String,
    /// The data directory. No RPC gives it, the launcher does.
    pub datadir: Option<String>,
    /// The directory of the blocks, from the launcher too.
    pub blocksdir: Option<String>,
    /// When the endpoint started, as Unix time.
    pub started: Option<i64>,
    /// `getnetworkinfo`.
    pub network: Option<NetworkInfo>,
    /// `getblockchaininfo`.
    pub chain: Option<ChainInfo>,
    /// `getmempoolinfo`.
    pub mempool: Option<MempoolInfo>,
    /// The node's RPC does not answer yet: what it has on `/metrics` stands in for it, and nothing for the rest
    /// (GU-505).
    pub catching_up: Option<Metrics>,
    /// The endpoint is the stock node, whose memory pool gives its size in another way (D15).
    pub stock: bool,
}

/// Some fields under a title.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// The title.
    pub title: &'static Msg,
    /// The fields.
    pub fields: Vec<Field>,
}

impl Information {
    /// Takes the answer to `uptime`. A second more or less is no new start.
    pub fn heard_uptime(&mut self, seconds: i64, now: i64) {
        let started = now.saturating_sub(seconds);
        if self
            .started
            .is_none_or(|before| before.abs_diff(started) > 2)
        {
            self.started = Some(started);
        }
    }

    /// The fields in the tab's order.
    #[must_use]
    pub fn groups(&self, tr: &Tr, local: &dyn Fn(i64) -> LocalTime) -> Vec<Group> {
        let na = || tr.text(&texts::NOT_AVAILABLE).to_owned();
        let time = |time: i64| local(time).text();
        // A field that only the node knows: from its RPC, or while that does not answer from its metrics.
        let from_node =
            |rpc: Option<String>, metrics: &dyn Fn(&Metrics) -> Option<String>| match &self
                .catching_up
            {
                Some(heard) => {
                    metrics(heard).unwrap_or_else(|| tr.text(&own::NOT_CAUGHT_UP).to_owned())
                }
                None => rpc.unwrap_or_else(na),
            };
        let nowhere = |_: &Metrics| None;
        let count = |metrics: &Metrics, series: &str| Some(metrics.count(series)?.to_string());

        let network = self.network.as_ref();
        let chain = self.chain.as_ref();
        let mempool = self.mempool.as_ref();
        let connections = |(all, inbound, outbound): (u64, u64, u64), active: bool| {
            let (to_us, from_us) = (
                tr.text(&texts::CONNECTIONS_IN),
                tr.text(&texts::CONNECTIONS_OUT),
            );
            let mut text = format!("{all} ({to_us} {inbound} / {from_us} {outbound})");
            if !active {
                text.push_str(&format!(" ({})", tr.text(&texts::NETWORK_DISABLED)));
            }
            text
        };
        let metered_connections = |metrics: &Metrics| {
            let count =
                |way| metrics.count(&format!("rbitcoin_connections{{direction=\"{way}\"}}"));
            let (inbound, outbound) = (count("in")?, count("out")?);
            let all = inbound.saturating_add(outbound);
            Some(connections((all, inbound, outbound), true))
        };
        let local_addresses = |network: &NetworkInfo| match network.local_addresses.as_slice() {
            [] => tr.text(&texts::NONE).to_owned(),
            addresses => addresses.join(", "),
        };
        let option_tip =
            |tip: &Msg, option: &str| Some(tr.with(tip, &[&format!("{HYPHEN}{option}")]));
        let same = || tr.text(&own::SAME_AS_DATADIR).to_owned();
        let blocksdir = match (&self.blocksdir, &self.datadir) {
            (Some(blocks), _) => blocks.clone(),
            (None, Some(_)) if self.stock => same(),
            (None, _) => na(),
        };
        let (usage, usage_tip) = if self.stock {
            let tip = tr.text(&own::VIRTUAL_SIZE_TIP).to_owned();
            (&own::VIRTUAL_SIZE, Some(tip))
        } else {
            (&texts::MEMORY_USAGE, None)
        };

        let field = |label, value| Field {
            label,
            tip: None,
            value,
        };
        let with_tip = |label, tip, value| Field { label, tip, value };
        let group = |title, fields| Group { title, fields };
        vec![
            group(
                &texts::GENERAL,
                vec![
                    field(&texts::CLIENT_VERSION, self.version.clone()),
                    field(
                        &texts::USER_AGENT,
                        from_node(network.and_then(|n| n.user_agent.clone()), &nowhere),
                    ),
                    with_tip(
                        &texts::DATADIR,
                        option_tip(&texts::DATADIR_TIP, "datadir"),
                        self.datadir.clone().unwrap_or_else(na),
                    ),
                    with_tip(
                        &texts::BLOCKSDIR,
                        option_tip(&texts::BLOCKSDIR_TIP, "blocksdir"),
                        blocksdir,
                    ),
                    field(
                        &texts::STARTUP_TIME,
                        from_node(self.started.map(time), &nowhere),
                    ),
                ],
            ),
            group(
                &texts::NETWORK,
                vec![
                    field(
                        &texts::NAME,
                        from_node(chain.map(|chain| chain.chain.clone()), &nowhere),
                    ),
                    field(
                        &texts::CONNECTIONS,
                        from_node(
                            network.and_then(|network| {
                                let (all, inbound, outbound) = network.connections?;
                                let counts = (all.into(), inbound.into(), outbound.into());
                                Some(connections(counts, network.active))
                            }),
                            &metered_connections,
                        ),
                    ),
                    with_tip(
                        &texts::LOCAL_ADDRESSES,
                        Some(tr.text(&texts::LOCAL_ADDRESSES_TIP).to_owned()),
                        from_node(network.map(local_addresses), &nowhere),
                    ),
                ],
            ),
            group(
                &texts::BLOCK_CHAIN,
                vec![
                    field(
                        &texts::BLOCK_HEIGHT,
                        from_node(chain.map(|chain| chain.blocks.to_string()), &|metrics| {
                            count(metrics, "rbitcoin_blocks")
                        }),
                    ),
                    field(
                        &texts::LAST_BLOCK_TIME,
                        from_node(chain.map(|chain| time(chain.time)), &|metrics| {
                            let at = metrics.get("rbitcoin_tip_time_seconds")?;
                            Some(time(at as i64))
                        }),
                    ),
                ],
            ),
            group(
                &texts::MEMORY_POOL,
                vec![
                    field(
                        &texts::TRANSACTIONS,
                        from_node(
                            mempool.map(|mempool| mempool.count.to_string()),
                            &|metrics| count(metrics, "rbitcoin_mempool_transactions"),
                        ),
                    ),
                    with_tip(
                        usage,
                        usage_tip,
                        from_node(
                            mempool.map(|mempool| {
                                format::mempool_size(tr, mempool.usage, Some(mempool.limit))
                            }),
                            &|metrics| {
                                let used = metrics.count("rbitcoin_mempool_bytes")?;
                                Some(format::mempool_size(tr, used, None))
                            },
                        ),
                    ),
                ],
            ),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EN: Tr = Tr::english();

    fn local(time: i64) -> LocalTime {
        LocalTime {
            year: 2023,
            month: 11,
            day: 14,
            weekday: 1,
            hour: 22,
            minute: 13,
            second: (time % 60) as u8,
        }
    }

    fn shown(info: &Information) -> Vec<(&'static str, String)> {
        let groups = info.groups(&EN, &local).into_iter();
        groups
            .flat_map(|group| group.fields)
            .map(|field| (field.label.source, field.value))
            .collect()
    }

    fn heard() -> Information {
        Information {
            version: "v0.1.0".to_owned(),
            datadir: Some("/srv/node".to_owned()),
            blocksdir: Some("/srv/node/blocks".to_owned()),
            started: Some(1_700_000_005),
            network: Some(NetworkInfo {
                user_agent: Some("/Satoshi:32.1.0/".to_owned()),
                connections: Some((10, 2, 8)),
                active: true,
                local_addresses: vec!["203.0.113.4:8333".to_owned(), "abc.b32.i2p".to_owned()],
                proxy: None,
                warnings: Vec::new(),
            }),
            chain: Some(ChainInfo {
                chain: "main".to_owned(),
                blocks: 840_000,
                headers: 840_000,
                time: 1_700_000_000,
                progress: 1.0,
                initial_download: false,
            }),
            mempool: Some(MempoolInfo {
                count: 2,
                usage: 1_120,
                limit: 300_000_000,
            }),
            catching_up: None,
            stock: false,
        }
    }

    #[test]
    fn the_tab_has_qts_fields() {
        assert_eq!(
            shown(&heard()),
            [
                ("Client version", "v0.1.0"),
                ("User Agent", "/Satoshi:32.1.0/"),
                ("Datadir", "/srv/node"),
                ("Blocksdir", "/srv/node/blocks"),
                ("Startup time", "Tue Nov 14 22:13:25 2023"),
                ("Name", "main"),
                ("Number of connections", "10 (In: 2 / Out: 8)"),
                ("Local Addresses", "203.0.113.4:8333, abc.b32.i2p"),
                ("Current block height", "840000"),
                ("Last block time", "Tue Nov 14 22:13:20 2023"),
                ("Current number of transactions", "2"),
                ("Memory usage", "1.12 kB / 300.00 MB"),
            ]
            .map(|(label, value)| (label, value.to_owned()))
        );
        let groups = heard().groups(&EN, &local);
        let titles: Vec<&str> = groups.iter().map(|group| group.title.source).collect();
        assert_eq!(titles, ["General", "Network", "Block chain", "Memory Pool"]);
        let tip = groups[0].fields[2].tip.as_deref();
        assert_eq!(
            tip,
            Some(
                "To specify a non-default location of the data directory use the '\u{2011}datadir' option."
            )
        );
    }

    #[test]
    fn the_stock_node_says_what_its_numbers_are() {
        let mut info = heard();
        info.stock = true;
        info.blocksdir = None;
        let groups = info.groups(&EN, &local);
        assert_eq!(groups[0].fields[3].value, "same as Datadir");
        let usage = &groups[3].fields[1];
        assert_eq!(usage.label, &own::VIRTUAL_SIZE);
        assert!(usage.tip.is_some());
    }

    #[test]
    fn a_network_that_is_off_and_no_address_are_said() {
        let mut info = heard();
        let network = info.network.as_mut().expect("the network");
        network.active = false;
        network.local_addresses.clear();
        let shown = shown(&info);
        assert_eq!(
            shown[6].1,
            "10 (In: 2 / Out: 8) (Network activity disabled)"
        );
        assert_eq!(shown[7].1, "None");
    }

    #[test]
    fn what_was_not_heard_is_not_available() {
        let info = Information {
            version: "v0.1.0".to_owned(),
            ..Information::default()
        };
        let shown = shown(&info);
        assert_eq!(shown[0].1, "v0.1.0");
        assert!(shown[1..].iter().all(|(_, value)| value == "N/A"));
    }

    #[test]
    fn metrics_stand_in_until_the_node_has_caught_up() {
        // What was heard before the node was started again is not shown as if it were true now.
        let mut info = heard();
        info.stock = true;
        info.catching_up = Some(Metrics::read(
            b"rbitcoin_blocks 5\nrbitcoin_tip_time_seconds 1700000007\nrbitcoin_mempool_transactions 3\n\
              rbitcoin_mempool_bytes 2500000\nrbitcoin_connections{direction=\"in\"} 1\n\
              rbitcoin_connections{direction=\"out\"} 4\n",
        ));
        let not_yet = "Not available until the node has caught up.";
        assert_eq!(
            shown(&info),
            [
                ("Client version", "v0.1.0"),
                ("User Agent", not_yet),
                ("Datadir", "/srv/node"),
                ("Blocksdir", "/srv/node/blocks"),
                ("Startup time", not_yet),
                ("Name", not_yet),
                ("Number of connections", "5 (In: 1 / Out: 4)"),
                ("Local Addresses", not_yet),
                ("Current block height", "5"),
                ("Last block time", "Tue Nov 14 22:13:27 2023"),
                ("Current number of transactions", "3"),
                ("Size (virtual bytes)", "2.50 MB"),
            ]
            .map(|(label, value)| (label, value.to_owned()))
        );
        // A node whose metrics are off has none of them.
        info.catching_up = Some(Metrics::default());
        let missing = shown(&info)
            .into_iter()
            .filter(|(_, value)| value == not_yet);
        assert_eq!(missing.count(), 9);
    }

    #[test]
    fn a_second_more_or_less_is_no_new_start() {
        let mut info = Information::default();
        info.heard_uptime(100, 1_000);
        assert_eq!(info.started, Some(900));
        info.heard_uptime(161, 1_060);
        assert_eq!(info.started, Some(900));
        info.heard_uptime(5, 1_100);
        assert_eq!(info.started, Some(1_095));
        info.heard_uptime(i64::MAX, i64::MIN);
        assert_eq!(info.started, Some(i64::MIN));
    }
}
