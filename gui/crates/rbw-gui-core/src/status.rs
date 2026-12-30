//! The status bar and the sync overlay (`core:src/qt/bitcoingui.cpp:1070-1274`, `core:src/qt/modaloverlay.cpp`).
//!
//! Qt is told of each block and each header. Here the program asks from time to time and gives what it heard to
//! [`Sync::heard`]. Before the node's RPC answers, the health routes stand in for it (`spec/08-gui.md` GU-508).

use std::collections::VecDeque;

use crate::format::{self, LocalTime, fixed};
use crate::health::{Metrics, Progress, Ready, Stage};
use crate::rpc::{ChainInfo, NetworkInfo};
use crate::text::Tr;
use crate::texts::{main_window as texts, object, overlay, own};
use crate::{Field, Now};

/// `nPowTargetSpacing`, in seconds, which every chain has.
const SPACING: i64 = 10 * 60;
/// `HEADER_HEIGHT_DELTA_SYNC` (`core:src/qt/modaloverlay.h:13`).
const FEW_HEADERS: i64 = 24;
/// `MAX_BLOCK_TIME_GAP` (`core:src/qt/bitcoingui.cpp:79`).
const RECENT: i64 = 90 * 60;
/// `MAX_SAMPLES` (`core:src/qt/modaloverlay.cpp:127`).
const SAMPLES: usize = 5_000;
/// How far back the speed is measured, in milliseconds (`core:src/qt/modaloverlay.cpp:107`).
const MEASURED: i64 = 500 * 1000;

/// The symbol for the connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    /// The user switched the network off.
    Off,
    /// None to four bars.
    Bars(u8),
}

/// The symbol for the connections, and what its tooltip says (`core:src/qt/bitcoingui.cpp:1070-1101`).
#[must_use]
pub fn connections(tr: &Tr, active: bool, count: u32) -> (Signal, String) {
    let (signal, text) = if active {
        let bars = match count {
            0 => 0,
            1..=3 => 1,
            4..=6 => 2,
            7..=9 => 3,
            _ => 4,
        };
        let text = tr.count(&texts::CONNECTIONS, i64::from(count));
        (Signal::Bars(bars), text)
    } else {
        (Signal::Off, tr.text(&texts::NETWORK_DISABLED).to_owned())
    };
    (signal, format!("{text}\n{}", tr.text(&texts::MORE_ACTIONS)))
}

/// What the tooltip of the proxy's symbol says; no proxy, no symbol (`core:src/qt/bitcoingui.cpp:1528-1544`).
#[must_use]
pub fn proxy(tr: &Tr, network: &NetworkInfo) -> Option<String> {
    let proxy = network.proxy.as_deref()?;
    Some(tr.plain(&texts::PROXY, &[proxy]))
}

/// The last block and the best header that the program heard of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Tip {
    /// The height of the last block.
    pub blocks: i64,
    /// Its time.
    pub time: i64,
    /// How much of the chain is verified, from 0 to 1.
    pub progress: f64,
    /// The height of the best header.
    pub headers: i64,
    /// The time of the best header, where the program knows it.
    pub header_time: Option<i64>,
}

impl Tip {
    /// From `getblockchaininfo`, with the time of the best header when that is not the last block
    /// (see [`crate::rpc::best_header`]).
    #[must_use]
    pub fn of_chain(chain: &ChainInfo, header_time: Option<i64>) -> Tip {
        Tip {
            blocks: chain.blocks,
            time: chain.time,
            progress: chain.progress,
            headers: chain.headers,
            header_time: if chain.headers <= chain.blocks {
                Some(chain.time)
            } else {
                header_time
            },
        }
    }

    /// From `/metrics`, while the node's RPC does not answer. They do not have the best header's time.
    #[must_use]
    pub fn of_metrics(metrics: &Metrics) -> Option<Tip> {
        let whole = |series: &str| metrics.get(series).map(|value| value as i64);
        Some(Tip {
            blocks: whole("rbitcoin_blocks")?,
            time: whole("rbitcoin_tip_time_seconds")?,
            progress: metrics.get("rbitcoin_verification_progress")?,
            headers: whole("rbitcoin_headers")?,
            header_time: None,
        })
    }

    /// About how many headers are still to come, by the best one's time.
    fn missing(&self, now: i64) -> Option<i64> {
        self.header_time
            .map(|time| now.saturating_sub(time) / SPACING)
    }

    /// The share of the headers that are there when so many are missing, in percent.
    fn share(&self, missing: i64) -> String {
        let all = self.headers.saturating_add(missing);
        fixed(100.0 / all as f64 * self.headers as f64, 1)
    }
}

/// What the node is busy with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// It gets blocks from its peers.
    Network,
    /// It has no peer.
    Nobody,
    /// It reads the blocks it has.
    Reading,
    /// It makes an index of them.
    Indexing,
}

impl Source {
    /// `ClientModel::getBlockSource` (`core:src/qt/clientmodel.cpp:164-169`), with the phase of `/progress` in place
    /// of `isLoadingBlocks`, for which there is no RPC.
    #[must_use]
    pub fn of(connections: u32, progress: Option<&Progress>) -> Source {
        match progress.map(|progress| progress.phase.as_str()) {
            Some("opening") => Source::Reading,
            Some("indexing") => Source::Indexing,
            _ if connections > 0 => Source::Network,
            _ => Source::Nobody,
        }
    }
}

/// What the status bar shows of the sync.
#[derive(Clone, Debug, PartialEq)]
pub struct Bar {
    /// The text beside the progress bar, the bar's own text, and how much of the bar is full, from 0 to 1. `None`
    /// when the node is up to date.
    pub progress: Option<(String, String, f64)>,
    /// The tooltip of all of it, and of the symbol.
    pub tip: String,
}

/// The state of the sync.
#[derive(Clone, Debug)]
pub struct Sync {
    tip: Option<Tip>,
    ready: Option<Ready>,
    /// The long stage of a phase before the node follows the chain.
    stage: Option<Stage>,
    /// When a block was heard of, in milliseconds, and the progress then. The newest first.
    samples: VecDeque<(i64, f64)>,
    /// What was found the last time, to tell news from what is known.
    behind: Option<bool>,
    shown: bool,
    /// It comes by itself: there is a wallet whose balance can be out of date, and the user did not hide it.
    rises: bool,
}

impl Sync {
    /// Nothing is known yet. Without wallets the overlay is only there when the user asks for it.
    #[must_use]
    pub fn new(wallets: bool) -> Sync {
        Sync {
            tip: None,
            ready: None,
            stage: None,
            samples: VecDeque::new(),
            behind: None,
            shown: false,
            rises: wallets,
        }
    }

    /// The program heard something. A tip that it does not hear of now stays as it was. What the health routes say
    /// does not: they are absent on another node, and on this one when it is gone.
    pub fn heard(
        &mut self,
        tip: Option<Tip>,
        ready: Option<Ready>,
        progress: Option<&Progress>,
        now: Now,
    ) {
        let before = self.tip.map(|tip| (tip.blocks, tip.progress));
        self.tip = tip.or(self.tip);
        let after = self.tip.map(|tip| (tip.blocks, tip.progress));
        if let Some((_, progress)) = after.filter(|_| after != before) {
            self.samples.push_front((now.millis, progress));
            self.samples.truncate(SAMPLES);
        }
        self.ready = ready;
        // The two indexes that are built beside a node that follows the chain hold up nothing here.
        self.stage = progress
            .filter(|progress| matches!(progress.phase.as_str(), "opening" | "indexing"))
            .and_then(|progress| progress.stage.clone());

        if self.tip.is_none() && self.ready.is_none() {
            return;
        }
        let behind = self.is_behind(now.unix());
        // Qt does this at each new block (`core:src/qt/bitcoingui.cpp:1218-1259`), so that what the user opened in
        // between stays open until then.
        if after != before || self.behind != Some(behind) {
            self.behind = Some(behind);
            self.shown = behind && (self.shown || self.rises);
        }
    }

    /// Whether the balances and the history can be out of date: Qt's rule, by the age of the last block, and what the
    /// node says of itself (GU-509). Until something is known they can.
    #[must_use]
    pub fn is_behind(&self, now: i64) -> bool {
        self.ready.as_ref().is_some_and(Ready::is_behind)
            || self
                .tip
                .is_none_or(|tip| now.saturating_sub(tip.time) >= RECENT)
    }

    /// Whether the overlay covers the window.
    #[must_use]
    pub fn is_shown(&self) -> bool {
        self.shown
    }

    /// The symbol, the bar or a warning was clicked (`core:src/qt/modaloverlay.cpp:173-178`).
    pub fn toggle(&mut self) {
        self.shown = !self.shown;
        self.rises &= self.shown;
    }

    /// `Hide`: it does not come back by itself.
    pub fn hide(&mut self) {
        self.shown = false;
        self.rises = false;
    }

    /// The status bar (`core:src/qt/bitcoingui.cpp:1112-1274`). `now` is in seconds.
    #[must_use]
    pub fn bar(&self, tr: &Tr, source: Source, now: i64) -> Bar {
        let doing = match source {
            Source::Network => {
                let missing = self.tip.and_then(|tip| Some((tip, tip.missing(now)?)));
                match missing.filter(|(_, missing)| *missing > FEW_HEADERS) {
                    Some((tip, missing)) => {
                        tr.with(&texts::SYNCING_HEADERS, &[&tip.share(missing)])
                    }
                    None => tr.text(&texts::SYNCHRONIZING).to_owned(),
                }
            }
            Source::Nobody => tr.text(&texts::CONNECTING).to_owned(),
            Source::Reading => tr.text(&texts::PROCESSING).to_owned(),
            Source::Indexing => tr.text(&texts::INDEXING).to_owned(),
        };
        let Some(tip) = self.tip else {
            // Nothing is known of the chain yet, so there is nothing for the bar.
            return Bar {
                progress: Some((doing, String::new(), 0.0)),
                tip: tr.text(&texts::CATCHING_UP).to_owned(),
            };
        };
        let processed = tr.count(&texts::PROCESSED, tip.blocks);
        if !self.is_behind(now) {
            return Bar {
                progress: None,
                tip: format!("{}.\n{processed}", tr.text(&texts::UP_TO_DATE)),
            };
        }
        let behind = format::nice_time_offset(tr, now.saturating_sub(tip.time));
        let lines = [
            tr.text(&texts::CATCHING_UP),
            &processed,
            &tr.with(&texts::LAST_BLOCK_AGO, &[&behind]),
            tr.text(&texts::NOT_YET_VISIBLE),
        ];
        let part = tip.progress.clamp(0.0, 1.0);
        Bar {
            progress: Some((doing, tr.with(&texts::BEHIND, &[&behind]), part)),
            tip: lines.join("\n"),
        }
    }

    /// The overlay's lines (`core:src/qt/modaloverlay.cpp:81-166`). `now` is in seconds.
    #[must_use]
    pub fn overlay(&self, tr: &Tr, now: i64, local: &dyn Fn(i64) -> LocalTime) -> Vec<Field> {
        let unknown = || tr.text(&overlay::UNKNOWN).to_owned();
        let calculating = || tr.text(&overlay::CALCULATING).to_owned();
        let speed = self.speed();
        let mut left = match speed {
            None => calculating(),
            Some((_, Some(left))) => format::nice_time_offset(tr, left),
            Some((_, None)) => tr.text(&object::UNKNOWN).to_owned(),
        };
        let blocks = match self.tip {
            None => unknown(),
            Some(tip) => match tip.missing(now) {
                // Until the headers are there, nobody knows how many blocks there are.
                Some(missing) if missing >= FEW_HEADERS || tip.headers < tip.blocks => {
                    left = unknown();
                    let height = tip.headers.to_string();
                    tr.with(&overlay::SYNCING_HEADERS, &[&height, &tip.share(missing)])
                }
                _ => tip.headers.saturating_sub(tip.blocks).max(0).to_string(),
            },
        };
        let time = self.tip.map(|tip| local(tip.time).text());
        let progress = self.tip.map(|tip| percent(tip.progress));
        let hourly = speed.map(|(hourly, _)| percent(hourly));
        let stage = self.stage.as_ref();
        let stage = stage.map(|stage| (&own::STAGE_NOW, stage.text(tr)));
        let lines = [
            (&overlay::BLOCKS_LEFT, blocks),
            (&overlay::LAST_BLOCK_TIME, time.unwrap_or_else(unknown)),
            // What stands in Qt's form until something is known.
            (
                &overlay::PROGRESS,
                progress.unwrap_or_else(|| "~".to_owned()),
            ),
            (
                &overlay::PROGRESS_PER_HOUR,
                hourly.unwrap_or_else(calculating),
            ),
            (&overlay::TIME_LEFT, left),
        ];
        let lines = stage.into_iter().chain(lines);
        lines
            .map(|(label, value)| Field {
                label,
                tip: None,
                value,
            })
            .collect()
    }

    /// The progress in an hour, and the seconds until all of it is done, or `None` for these when it does not move
    /// (`core:src/qt/modaloverlay.cpp:91-125`). `None` before there are two samples.
    fn speed(&self) -> Option<(f64, Option<i64>)> {
        let (now, progress) = *self.samples.front()?;
        // The first sample that is old enough, or else the oldest one.
        let old = |(then, _): &&(i64, f64)| *then < now.saturating_sub(MEASURED);
        let earlier = self.samples.iter().skip(1);
        let (then, before) = *earlier.clone().find(old).or_else(|| earlier.last())?;
        let done = progress - before;
        let millis = now.saturating_sub(then) as f64;
        if done <= 0.0 || millis <= 0.0 {
            return Some((0.0, None));
        }
        let left = ((1.0 - progress) / done * millis / 1000.0) as i64;
        Some((
            done / millis * 3_600_000.0,
            Some(left).filter(|left| *left >= 0),
        ))
    }
}

/// A part of the whole in percent.
fn percent(part: f64) -> String {
    format!("{}%", fixed(part * 100.0, 2))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EN: Tr = Tr::english();
    /// In seconds.
    const NOW: i64 = 1_700_000_000;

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

    /// A tip whose last block is this many seconds old and whose best header was made just now.
    fn tip(blocks: i64, headers: i64, age: i64) -> Tip {
        Tip {
            blocks,
            time: NOW - age,
            progress: blocks as f64 / headers as f64,
            headers,
            header_time: Some(NOW),
        }
    }

    /// So many seconds after [`NOW`]. The other clock started at another time.
    fn at(seconds: i64) -> Now {
        Now {
            unix_millis: (NOW + seconds) * 1000,
            millis: seconds * 1000,
        }
    }

    fn sync(tip: Tip) -> Sync {
        let mut sync = Sync::new(true);
        sync.heard(Some(tip), None, None, at(0));
        sync
    }

    fn not_ready(reason: &str) -> Option<Ready> {
        Some(Ready::No(reason.to_owned()))
    }

    fn progress(phase: &str, stage: Option<&str>) -> Progress {
        Progress {
            phase: phase.to_owned(),
            stage: stage.map(|name| Stage {
                name: name.to_owned(),
                percent: Some(61.84),
                left: Some(9_328),
            }),
            finished: None,
        }
    }

    fn lines(sync: &Sync, now: i64) -> Vec<(&'static str, String)> {
        let lines = sync.overlay(&EN, now, &local);
        lines
            .into_iter()
            .map(|line| (line.label.source, line.value))
            .collect()
    }

    fn line(sync: &Sync, now: i64, label: &str) -> String {
        let lines = lines(sync, now);
        let line = lines.into_iter().find(|(of, _)| *of == label);
        line.expect("the line").1
    }

    #[test]
    fn the_connections_have_five_levels() {
        for (count, bars) in [
            (0, 0),
            (1, 1),
            (3, 1),
            (4, 2),
            (6, 2),
            (7, 3),
            (9, 3),
            (10, 4),
            (125, 4),
        ] {
            assert_eq!(connections(&EN, true, count).0, Signal::Bars(bars));
        }
        assert_eq!(
            connections(&EN, true, 1).1,
            "1 active connection to Bitcoin network.\nClick for more actions."
        );
        assert_eq!(
            connections(&EN, false, 8),
            (
                Signal::Off,
                "Network activity disabled.\nClick for more actions.".to_owned()
            )
        );
    }

    #[test]
    fn the_proxy_is_named_without_html() {
        let reply = |networks: &str| {
            let reply = format!(r#"{{"networks":{networks}}}"#);
            NetworkInfo::read(&rbw_json::Value::read(&reply).expect("JSON"))
        };
        let both = r#"[{"name":"ipv4","proxy":"127.0.0.1:9050"},{"name":"ipv6","proxy":"127.0.0.1:9050"}]"#;
        assert_eq!(
            proxy(&EN, &reply(both)).as_deref(),
            Some("Proxy is enabled: 127.0.0.1:9050")
        );
        assert_eq!(proxy(&EN, &reply("[]")), None);
    }

    #[test]
    fn a_block_under_ninety_minutes_old_is_up_to_date() {
        for (age, behind) in [(-60, false), (90 * 60 - 1, false), (90 * 60, true)] {
            let sync = sync(tip(840_000, 840_000, age));
            assert_eq!(sync.is_behind(NOW), behind, "{age}");
            assert_eq!(
                sync.bar(&EN, Source::Network, NOW).progress.is_some(),
                behind
            );
        }
        // It grows old without news too.
        let sync = sync(tip(840_000, 840_000, 0));
        assert!(!sync.is_behind(NOW + 90 * 60 - 1));
        assert!(sync.is_behind(NOW + 90 * 60));
        assert!(Sync::new(true).is_behind(NOW));
    }

    #[test]
    fn what_the_node_says_of_its_chain_counts_too() {
        let mut sync = sync(tip(840_000, 840_000, 60));
        for (ready, behind) in [
            (not_ready("tip 9 blocks behind headers"), true),
            (not_ready("electrum listener down"), false),
            (not_ready("catch-up"), true),
            (Some(Ready::Yes), false),
            (None, false),
        ] {
            sync.heard(None, ready.clone(), None, at(0));
            assert_eq!(sync.is_behind(NOW), behind, "{ready:?}");
        }
        // A node that is ready until its last block is a day old does not hide that it is hours behind.
        sync.heard(None, Some(Ready::Yes), None, at(0));
        assert!(sync.is_behind(NOW + 20 * 3600));
    }

    #[test]
    fn the_status_bar_says_what_qt_says() {
        let behind = sync(tip(400_000, 800_000, 3 * 86_400));
        assert_eq!(
            behind.bar(&EN, Source::Network, NOW),
            Bar {
                progress: Some((
                    "Synchronizing with network…".to_owned(),
                    "3 days behind".to_owned(),
                    0.5
                )),
                tip: "Catching up…\nProcessed 400000 blocks of transaction history.\n\
                      Last received block was generated 3 days ago.\n\
                      Transactions after this will not yet be visible."
                    .to_owned(),
            }
        );
        for (source, text) in [
            (Source::Nobody, "Connecting to peers…"),
            (Source::Reading, "Processing blocks on disk…"),
            (Source::Indexing, "Indexing blocks on disk…"),
        ] {
            let (doing, _, _) = behind.bar(&EN, source, NOW).progress.expect("a bar");
            assert_eq!(doing, text);
        }
        let now = sync(tip(1, 1, 5));
        assert_eq!(
            now.bar(&EN, Source::Network, NOW),
            Bar {
                progress: None,
                tip: "Up to date.\nProcessed 1 block of transaction history.".to_owned(),
            }
        );
        // Before anything is known of the chain.
        assert_eq!(
            Sync::new(true).bar(&EN, Source::Nobody, NOW),
            Bar {
                progress: Some(("Connecting to peers…".to_owned(), String::new(), 0.0)),
                tip: "Catching up…".to_owned(),
            }
        );
    }

    #[test]
    fn missing_headers_are_told_first() {
        let headers = |missing: i64| Tip {
            header_time: Some(NOW - missing * SPACING),
            ..tip(0, 600_000, 15 * 31_556_952)
        };
        let doing = |tip: Tip| {
            let bar = sync(tip).bar(&EN, Source::Network, NOW);
            bar.progress.expect("a bar").0
        };
        assert_eq!(doing(headers(200_000)), "Syncing Headers (75.0%)…");
        assert_eq!(doing(headers(25)), "Syncing Headers (100.0%)…");
        assert_eq!(doing(headers(24)), "Synchronizing with network…");
        let mut old = headers(0);
        old.header_time = None;
        assert_eq!(doing(old), "Synchronizing with network…");

        let left = |tip: Tip| {
            let sync = sync(tip);
            let line = |label| line(&sync, NOW, label);
            (
                line("Number of blocks left"),
                line("Estimated time left until synced"),
            )
        };
        assert_eq!(
            left(headers(200_000)),
            (
                "Unknown. Syncing Headers (600000, 75.0%)…".to_owned(),
                "Unknown…".to_owned()
            )
        );
        // Here Qt draws the line one header earlier than in the status bar.
        assert!(left(headers(24)).0.starts_with("Unknown. "));
        for tip in [headers(23), old] {
            assert_eq!(left(tip), ("600000".to_owned(), "calculating…".to_owned()));
        }
        // The program did not hear of the best header yet.
        assert!(left(tip(9, 8, 0)).0.starts_with("Unknown. "));
    }

    #[test]
    fn a_header_that_is_the_last_block_has_its_time() {
        let chain = |blocks, headers| ChainInfo {
            chain: "main".to_owned(),
            blocks,
            headers,
            time: 5,
            progress: 1.0,
            initial_download: false,
        };
        assert_eq!(Tip::of_chain(&chain(9, 9), None).header_time, Some(5));
        assert_eq!(Tip::of_chain(&chain(9, 10), None).header_time, None);
        assert_eq!(Tip::of_chain(&chain(9, 10), Some(7)).header_time, Some(7));
    }

    #[test]
    fn the_speed_is_measured_over_five_hundred_seconds() {
        let mut sync = Sync::new(true);
        let hear = |sync: &mut Sync, progress: f64, seconds: i64| {
            let tip = Tip {
                progress,
                blocks: (progress * 1000.0) as i64,
                ..tip(0, 1000, 86_400)
            };
            sync.heard(Some(tip), None, None, at(seconds));
        };
        assert_eq!(line(&sync, NOW, "Progress"), "~");
        hear(&mut sync, 0.10, 0);
        assert_eq!(line(&sync, NOW, "Progress"), "10.00%");
        assert_eq!(
            line(&sync, NOW, "Progress increase per hour"),
            "calculating…"
        );
        assert_eq!(
            line(&sync, NOW, "Estimated time left until synced"),
            "calculating…"
        );
        // The same again is no sample.
        hear(&mut sync, 0.10, 50);
        assert_eq!(sync.samples.len(), 1);
        // 10% in 400 s are 90% in an hour; the other 80% take 3200 s.
        hear(&mut sync, 0.20, 400);
        assert_eq!(line(&sync, NOW, "Progress increase per hour"), "90.00%");
        assert_eq!(
            line(&sync, NOW, "Estimated time left until synced"),
            "53 minutes"
        );
        // From here on the first sample is old enough, and then the second is.
        hear(&mut sync, 0.30, 800);
        assert_eq!(line(&sync, NOW, "Progress increase per hour"), "90.00%");
        hear(&mut sync, 0.35, 1_000);
        assert_eq!(line(&sync, NOW, "Progress increase per hour"), "90.00%");
        // After a reorganisation there is less than before.
        hear(&mut sync, 0.10, 1_100);
        assert_eq!(line(&sync, NOW, "Progress increase per hour"), "0.00%");
        assert_eq!(
            line(&sync, NOW, "Estimated time left until synced"),
            "unknown"
        );
        for count in 0..2 * SAMPLES as i64 {
            hear(&mut sync, 0.5 + count as f64 / 1e6, 2_000 + count);
        }
        assert_eq!(sync.samples.len(), SAMPLES);
    }

    #[test]
    fn a_long_stage_of_the_start_is_shown_above() {
        let mut sync = Sync::new(true);
        let stage = progress("indexing", Some("scripthash postings collect"));
        sync.heard(None, not_ready("indexing"), Some(&stage), at(0));
        assert_eq!(
            lines(&sync, NOW),
            [
                (
                    "Working on",
                    "scripthash postings collect: 61.84% (about 2 hours left)"
                ),
                ("Number of blocks left", "Unknown…"),
                ("Last block time", "Unknown…"),
                ("Progress", "~"),
                ("Progress increase per hour", "calculating…"),
                ("Estimated time left until synced", "calculating…"),
            ]
            .map(|(label, value)| (label, value.to_owned()))
        );
        // An index that is built while the node follows the chain is no reason to wait.
        let index = progress("following", Some("blockfilter build"));
        sync.heard(None, Some(Ready::Yes), Some(&index), at(0));
        assert_eq!(lines(&sync, NOW).len(), 5);
    }

    #[test]
    fn metrics_stand_in_for_the_rpc() {
        let metrics = Metrics::read(
            b"rbitcoin_blocks 5\nrbitcoin_headers 20\nrbitcoin_tip_time_seconds 1699913600\n\
              rbitcoin_verification_progress 0.25\n",
        );
        let tip = Tip::of_metrics(&metrics).expect("all of them");
        let sync = sync(tip);
        assert_eq!(line(&sync, NOW, "Number of blocks left"), "15");
        assert_eq!(line(&sync, NOW, "Progress"), "25.00%");
        assert_eq!(Tip::of_metrics(&Metrics::read(b"rbitcoin_blocks 5")), None);
    }

    #[test]
    fn the_node_is_busy_with_what_its_phase_says() {
        for (phase, connections, source) in [
            (None, 0, Source::Nobody),
            (None, 1, Source::Network),
            (Some("opening"), 0, Source::Reading),
            (Some("indexing"), 5, Source::Indexing),
            (Some("starting"), 0, Source::Nobody),
            (Some("catch-up"), 8, Source::Network),
            (Some("following"), 8, Source::Network),
        ] {
            let progress = phase.map(|phase| progress(phase, None));
            assert_eq!(Source::of(connections, progress.as_ref()), source);
        }
    }

    #[test]
    fn the_overlay_comes_by_itself_until_the_user_hides_it() {
        let old = |blocks| Some(tip(blocks, 100, 86_400));
        let new = |blocks| Some(tip(blocks, 100, 60));
        let now = at(0);
        let mut sync = Sync::new(true);
        // Nothing is known.
        sync.heard(None, None, None, now);
        assert!(!sync.is_shown());
        sync.heard(old(1), None, None, now);
        assert!(sync.is_shown());
        // It goes by itself, and comes back when the node falls behind again.
        sync.heard(new(2), None, None, now);
        assert!(!sync.is_shown());
        sync.heard(old(3), None, None, now);
        assert!(sync.is_shown());
        sync.hide();
        sync.heard(old(4), None, None, now);
        assert!(!sync.is_shown());
        // What the user opens stays open while there is no news.
        sync.toggle();
        sync.heard(old(5), None, None, now);
        assert!(sync.is_shown());
        sync.heard(new(6), None, None, now);
        assert!(!sync.is_shown());
        sync.toggle();
        sync.heard(new(6), None, None, now);
        assert!(sync.is_shown());
        sync.heard(new(7), None, None, now);
        assert!(!sync.is_shown());
        // A click that closes it hides it too.
        let mut sync = Sync::new(true);
        sync.heard(old(1), None, None, now);
        sync.toggle();
        sync.heard(old(2), None, None, now);
        assert!(!sync.is_shown());
        // Without wallets nothing can be out of date.
        let mut sync = Sync::new(false);
        sync.heard(old(1), not_ready("catch-up"), None, now);
        assert!(!sync.is_shown());
        sync.toggle();
        assert!(sync.is_shown());
    }
}
