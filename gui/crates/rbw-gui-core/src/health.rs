//! The health routes of the node (`rbitcoin:docs/operator/operations.md:547-717`): what it says before its RPC
//! answers, and what Core has no RPC for.

use std::collections::BTreeMap;

use rbw_json::Value;

use crate::Field;
use crate::format::{self, clean, fixed};
use crate::rpc::{int, text};
use crate::text::{Msg, Tr};
use crate::texts::{object, own};

/// What `/readyz` says (`rbitcoin:docs/operator/operations.md:578-593`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ready {
    /// The node follows the chain, and what it serves works.
    Yes,
    /// It does not, for this reason, in the node's words.
    No(String),
}

impl Ready {
    /// Reads an answer; `None` when it is not one of the route's. `known` is what the one before said.
    #[must_use]
    pub fn read(status: u16, body: &[u8], known: Option<Ready>) -> Option<Ready> {
        let body = body.trim_ascii();
        match status {
            200 if body == b"ok" => Some(Ready::Yes),
            // More of these questions at once than the node takes: no answer to this one (GU-509).
            503 if body == b"not ready: busy" => known,
            503 => body
                .strip_prefix(b"not ready: ")
                .map(|reason| Ready::No(clean(reason))),
            _ => None,
        }
    }

    /// Whether the node says of itself that its chain is behind. The two reasons that are about what it serves to
    /// others, its Electrum listener and its address index, do not say so. A reason that is new does.
    #[must_use]
    pub fn is_behind(&self) -> bool {
        match self {
            Ready::Yes => false,
            Ready::No(reason) => {
                !(reason.starts_with("electrum listener") || reason.starts_with("scripthash index"))
            }
        }
    }
}

/// A stage that takes long.
#[derive(Clone, Debug, PartialEq)]
pub struct Stage {
    /// Its name, in the node's words.
    pub name: String,
    /// How much of it is done, in percent.
    pub percent: Option<f64>,
    /// How many seconds it still takes.
    pub left: Option<i64>,
}

impl Stage {
    /// `%1: %2% (about %3 left)`, as far as the node knows.
    #[must_use]
    pub fn text(&self, tr: &Tr) -> String {
        let Some(percent) = self.percent else {
            return self.name.clone();
        };
        // The node rounds down, so that 100 is only said when it is done.
        let percent = fixed(percent, 2);
        match self.left {
            Some(left) => {
                let left = format::nice_time_offset(tr, left);
                tr.with(&own::STAGE_LEFT, &[&self.name, &percent, &left])
            }
            None => tr.with(&own::STAGE, &[&self.name, &percent]),
        }
    }
}

/// What `/progress` says.
#[derive(Clone, Debug, PartialEq)]
pub struct Progress {
    /// `opening`, `starting`, `catch-up`, `indexing`, `following` or `stopping`.
    pub phase: String,
    /// What runs now.
    pub stage: Option<Stage>,
    /// The stage that ended last.
    pub finished: Option<String>,
}

impl Progress {
    /// Reads the answer's body.
    #[must_use]
    pub fn read(body: &[u8]) -> Option<Progress> {
        let body = Value::read(body).ok()?;
        let stage = |name: String| Stage {
            name,
            percent: body.find_value("percent").get_real().ok(),
            left: int(body.find_value("eta_secs")),
        };
        Some(Progress {
            phase: text(body.find_value("phase"))?,
            stage: text(body.find_value("stage")).map(stage),
            finished: text(body.find_value("finished").find_value("stage")),
        })
    }
}

/// What `/metrics` says: the value of each series, under its name and labels as the node writes them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Metrics(BTreeMap<String, f64>);

impl Metrics {
    /// Reads the text format of Prometheus. A line that is none is passed over.
    #[must_use]
    pub fn read(body: &[u8]) -> Metrics {
        let body = String::from_utf8_lossy(body);
        let sample = |line: &str| {
            // A label may have a blank in it; a time may follow the value.
            let end = line
                .rfind('}')
                .map_or_else(|| line.find(' '), |at| Some(at + 1))?;
            let (series, rest) = line.split_at_checked(end)?;
            let value = rest.split_whitespace().next()?.parse().ok()?;
            Some((series.to_owned(), value))
        };
        let lines = body.lines().map(str::trim);
        let samples = lines.filter(|line| !line.starts_with('#'));
        Metrics(samples.filter_map(sample).collect())
    }

    /// The value of a series.
    #[must_use]
    pub fn get(&self, series: &str) -> Option<f64> {
        self.0.get(series).copied()
    }

    /// The value of a series that counts something.
    #[must_use]
    pub fn count(&self, series: &str) -> Option<u64> {
        // As `as` does it: what is no such number becomes the nearest one.
        self.get(series).map(|value| value as u64)
    }

    /// The values of a metric by the only label it has.
    fn by_label(&self, metric: &str) -> impl Iterator<Item = (&str, f64)> {
        let from = self.0.range(metric.to_owned()..);
        let of =
            from.map_while(move |(series, value)| Some((series.strip_prefix(metric)?, *value)));
        of.filter_map(|(labels, value)| {
            let label = labels.strip_prefix('{')?.strip_suffix("\"}")?;
            Some((label.split_once("=\"")?.1, value))
        })
    }
}

/// The group `This node` of the Information tab (`spec/08-gui.md` §5.8): what the routes said last, and nothing for
/// what they did not say.
#[must_use]
pub fn fields(
    tr: &Tr,
    ready: Option<&Ready>,
    progress: Option<&Progress>,
    metrics: Option<&Metrics>,
) -> Vec<Field> {
    let mut fields: Vec<Field> = Vec::new();
    let mut add = |label: &'static Msg, value: Option<String>| {
        fields.extend(value.map(|value| Field {
            label,
            tip: None,
            value,
        }));
    };
    add(
        &own::STATE,
        ready.map(|ready| match ready {
            Ready::Yes => tr.text(&own::READY).to_owned(),
            Ready::No(reason) => reason.clone(),
        }),
    );
    let stage = progress.and_then(|progress| progress.stage.as_ref());
    add(&own::STAGE_NOW, stage.map(|stage| stage.text(tr)));
    let finished = progress.and_then(|progress| progress.finished.clone());
    add(&own::STAGE_BEFORE, finished);

    let Some(metrics) = metrics else {
        return fields;
    };
    let count = |series: &str| metrics.count(series).map(|count| count.to_string());
    let requests = |kind: &str| {
        let requests = count(&format!("rbitcoin_{kind}_requests_total"))?;
        let seconds = metrics.get(&format!("rbitcoin_{kind}_request_seconds_total"))?;
        Some(tr.with(&own::REQUESTS, &[&requests, &fixed(seconds, 1)]))
    };
    add(
        &own::NODE_MEMORY,
        metrics
            .count("process_resident_memory_bytes")
            .map(|bytes| tr.with(&object::MEGABYTES, &[&(bytes / 1_000_000).to_string()])),
    );
    let peers: Vec<String> = metrics
        .by_label("rbitcoin_peers")
        .filter(|(_, count)| *count > 0.0)
        .map(|(network, count)| {
            let network = clean(network.as_bytes());
            let network = format::Network::read(&network).text(tr);
            format!("{network}: {count}")
        })
        .collect();
    let peers = Some(peers.join(", ")).filter(|peers| !peers.is_empty());
    add(&own::PEERS_BY_NETWORK, peers);
    add(
        &own::LOWEST_FEE,
        metrics
            .get("rbitcoin_mempool_min_fee_sat_per_vb")
            .map(|fee| tr.with(&own::FEE_RATE, &[&fixed(fee, 3)])),
    );
    add(&own::ORPHANS, count("rbitcoin_mempool_orphan_transactions"));
    add(
        &own::UNBROADCAST,
        count("rbitcoin_mempool_unbroadcast_transactions"),
    );
    add(&own::ACCEPTED, count("rbitcoin_mempool_accepts_total"));
    add(&own::REJECTED, count("rbitcoin_mempool_rejects_total"));
    add(
        &own::TIP_AGE,
        metrics
            .get("rbitcoin_tip_age_seconds")
            .map(|age| format::nice_time_offset(tr, age as i64)),
    );
    add(
        &own::ADDRESS_INDEX_LAG,
        count("rbitcoin_scripthash_lag_blocks"),
    );
    add(&own::ELECTRUM_REQUESTS, requests("electrum"));
    add(&own::ESPLORA_REQUESTS, requests("esplora"));
    add(&own::BLOCKS_SERVED, count("rbitcoin_block_serve_total"));
    fields
}

#[cfg(test)]
mod tests {
    use super::*;

    const EN: Tr = Tr::english();

    /// `/metrics` in the node's own form, cut down to one line for each kind.
    const METRICS: &str = r#"# HELP rbitcoin_blocks Blocks
# TYPE rbitcoin_blocks gauge
rbitcoin_blocks 840000
rbitcoin_connections{direction="in"} 3
rbitcoin_connections{direction="out"} 10
rbitcoin_peers{network="ipv4"} 9
rbitcoin_peers{network="onion"} 4
rbitcoin_peers{network="i2p"} 0
rbitcoin_peer_time_offset_seconds -1
rbitcoin_progress_done{stage="tx.head rebuild"} 5
rbitcoin_mempool_min_fee_sat_per_vb 0.1
rbitcoin_mempool_accepts_total 12 1700000000000
rbitcoin_tip_age_seconds 610.5
rbitcoin_electrum_requests_total 7
rbitcoin_electrum_request_seconds_total 0.25
process_resident_memory_bytes 1.5e9

not a line
rbitcoin_broken{stage="x"}
rbitcoin_word many
"#;

    fn shown(fields: &[Field]) -> Vec<(&'static str, &str)> {
        fields
            .iter()
            .map(|field| (field.label.source, field.value.as_str()))
            .collect()
    }

    #[test]
    fn readiness_is_read_as_the_node_says_it() {
        let behind = Some(Ready::No("tip 9 blocks behind headers".to_owned()));
        for known in [None, Some(Ready::Yes), behind.clone()] {
            let read = |status, body| Ready::read(status, body, known.clone());
            assert_eq!(read(200, b"ok\n"), Some(Ready::Yes));
            assert_eq!(
                read(503, b"not ready: tip 9 blocks behind headers\n"),
                behind
            );
            assert_eq!(read(503, b"not ready: busy\n"), known);
            // Something else listens there.
            assert_eq!(read(200, b"<html>"), None);
            assert_eq!(read(503, b"Service Unavailable"), None);
            assert_eq!(read(404, b"not found"), None);
        }
    }

    #[test]
    fn only_a_reason_about_the_chain_makes_it_behind() {
        for (reason, behind) in [
            ("opening", true),
            ("starting", true),
            ("catch-up", true),
            ("indexing", true),
            ("stopping", true),
            ("initial block download", true),
            ("tip stale (last block 90000s ago)", true),
            ("tip 9 blocks behind headers", true),
            ("something new", true),
            ("electrum listener down", false),
            ("scripthash index 12 blocks behind tip", false),
        ] {
            assert_eq!(Ready::No(reason.to_owned()).is_behind(), behind, "{reason}");
        }
        assert!(!Ready::Yes.is_behind());
    }

    #[test]
    fn a_stage_says_how_far_it_is() {
        // The example of the node's manual.
        let body = br#"{"done":731000000,"elapsed_secs":15120,"eta_secs":9328,"finished":{"done":64,
            "elapsed_secs":2210,"stage":"scripthash keys merge","total":64},"percent":61.84,"phase":"indexing",
            "stage":"scripthash postings collect","total":1182000000}"#;
        let progress = Progress::read(body).expect("the route's JSON");
        assert_eq!(progress.phase, "indexing");
        assert_eq!(progress.finished.as_deref(), Some("scripthash keys merge"));
        let stage = progress.stage.expect("a stage");
        assert_eq!(
            stage.text(&EN),
            "scripthash postings collect: 61.84% (about 2 hours left)"
        );
        let stage = |percent, left| Stage {
            name: "input backfill".to_owned(),
            percent,
            left,
        };
        assert_eq!(
            stage(Some(100.0), None).text(&EN),
            "input backfill: 100.00%"
        );
        assert_eq!(stage(None, Some(5)).text(&EN), "input backfill");
    }

    #[test]
    fn no_stage_and_no_answer_are_told_apart() {
        let body = br#"{"finished":null,"phase":"starting","stage":null}"#;
        assert_eq!(
            Progress::read(body),
            Some(Progress {
                phase: "starting".to_owned(),
                stage: None,
                finished: None,
            })
        );
        for body in [&b""[..], b"[]", b"{}", b"\xff", br#"{"phase":1}"#] {
            assert_eq!(Progress::read(body), None);
        }
    }

    #[test]
    fn metrics_are_found_by_their_name_and_labels() {
        let metrics = Metrics::read(METRICS.as_bytes());
        for (series, value) in [
            ("rbitcoin_blocks", Some(840_000.0)),
            (r#"rbitcoin_connections{direction="out"}"#, Some(10.0)),
            (
                r#"rbitcoin_progress_done{stage="tx.head rebuild"}"#,
                Some(5.0),
            ),
            ("rbitcoin_mempool_accepts_total", Some(12.0)),
            ("rbitcoin_peer_time_offset_seconds", Some(-1.0)),
            ("rbitcoin_connections", None),
            (r#"rbitcoin_broken{stage="x"}"#, None),
            ("rbitcoin_word", None),
        ] {
            assert_eq!(metrics.get(series), value, "{series}");
        }
        assert_eq!(metrics.count("rbitcoin_peer_time_offset_seconds"), Some(0));
        let peers: Vec<_> = metrics.by_label("rbitcoin_peers").collect();
        assert_eq!(peers, [("i2p", 0.0), ("ipv4", 9.0), ("onion", 4.0)]);
        assert_eq!(Metrics::read(b"\xff{ }\n} 1\n{"), Metrics::read(b"} 1"));
    }

    #[test]
    fn only_what_the_node_said_is_shown() {
        assert_eq!(fields(&EN, None, None, None), []);
        let ready = Ready::No("catch-up".to_owned());
        assert_eq!(
            shown(&fields(&EN, Some(&ready), None, None)),
            [("State", "catch-up")]
        );
        // A network that is new, with a character that turns the direction round.
        let metrics = Metrics::read("rbitcoin_peers{network=\"a\u{202e}b\"} 2".as_bytes());
        assert_eq!(
            shown(&fields(&EN, None, None, Some(&metrics))),
            [("Peers by network", "a\u{fffd}b: 2")]
        );
        let metrics = Metrics::read(METRICS.as_bytes());
        let progress = Progress {
            phase: "following".to_owned(),
            stage: None,
            finished: Some("tx.head rebuild".to_owned()),
        };
        assert_eq!(
            shown(&fields(
                &EN,
                Some(&Ready::Yes),
                Some(&progress),
                Some(&metrics)
            )),
            [
                ("State", "Ready"),
                ("Finished last", "tx.head rebuild"),
                ("Memory of the node", "1500 MB"),
                ("Peers by network", "IPv4: 9, Onion: 4"),
                ("Lowest fee rate the memory pool takes", "0.100 sat/vB"),
                ("Transactions taken since the start", "12"),
                ("Age of the last block", "10 minutes"),
                ("Electrum requests", "7 (0.3 s)"),
            ]
        );
    }
}
