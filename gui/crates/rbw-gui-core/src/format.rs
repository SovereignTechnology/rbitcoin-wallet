//! How Bitcoin-Qt writes numbers, times and names: the helpers of `core:src/qt/guiutil.cpp`, and of Qt itself what
//! they call.
//!
//! Everything a peer or the node can choose is a parameter here, so nothing panics and nothing overflows: a number
//! that makes no sense gives a text that makes no sense.

use crate::text::{Msg, Tr};
use crate::texts::object;

/// A moment as the calendar of the user's place has it. The program works it out; this crate knows no time zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalTime {
    /// The year.
    pub year: i32,
    /// The month, from 1.
    pub month: u8,
    /// The day of the month, from 1.
    pub day: u8,
    /// The day of the week, 0 is Monday.
    pub weekday: u8,
    /// The hour, 0 to 23.
    pub hour: u8,
    /// The minute.
    pub minute: u8,
    /// The second.
    pub second: u8,
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

impl LocalTime {
    /// `QDateTime::toString()`, which is in English in every language: `Wed May 20 03:40:13 1998`.
    #[must_use]
    pub fn text(&self) -> String {
        let name = |names: &[&'static str], at: usize| names.get(at).copied().unwrap_or("?");
        format!(
            "{} {} {} {} {}",
            name(&WEEKDAYS, self.weekday.into()),
            name(&MONTHS, usize::from(self.month).wrapping_sub(1)),
            self.day,
            self.clock(),
            self.year
        )
    }

    /// `QTime::toString()`: `03:40:13`.
    #[must_use]
    pub fn clock(&self) -> String {
        format!("{:02}:{:02}:{:02}", self.hour, self.minute, self.second)
    }
}

/// Whether nobody sees this sign: a control character, one that only changes the direction or the width of the text
/// around it, or one that Unicode says is not to be seen (`Default_Ignorable_Code_Point`).
#[must_use]
pub fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

/// A text from outside for the screen: without [hidden](is_hidden) signs, so that a name cannot pass for another one.
#[must_use]
pub fn clean(text: &[u8]) -> String {
    let mut last = ' ';
    let shown = |c: char| {
        // Most keyboards write this one after a picture sign to have it in color, and there it hides nothing.
        let colors =
            c == '\u{fe0f}' && !(last.is_ascii() || last.is_alphanumeric() || is_hidden(last));
        last = c;
        if colors || !is_hidden(c) {
            c
        } else {
            '\u{fffd}'
        }
    };
    String::from_utf8_lossy(text).chars().map(shown).collect()
}

/// `QString::number(value, 'f', decimals)`. Qt rounds a value that lies exactly between two texts away from zero, Rust
/// to the even one: 0.125 is `0.13` there and `0.12` here.
#[must_use]
pub fn fixed(value: f64, decimals: usize) -> String {
    // A value halfway between two texts ends after one more digit, and any other is further from it than these.
    const MORE: usize = 40;
    let long = format!("{:.*}", decimals.saturating_add(MORE), value);
    let rest = long
        .get(long.len().saturating_sub(MORE)..)
        .unwrap_or_default();
    let halfway = rest
        .strip_prefix('5')
        .is_some_and(|zeros| zeros.bytes().all(|b| b == b'0'));
    let value = match (halfway, value < 0.0) {
        (false, _) => value,
        (true, false) => value.next_up(),
        (true, true) => value.next_down(),
    };
    format!("{value:.decimals$}")
}

/// Core's `Network` (`core:src/netaddress.h`), in its order, which is the order the peers table sorts by.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Network {
    /// No address of the internet.
    Unroutable,
    /// IPv4.
    Ipv4,
    /// IPv6.
    Ipv6,
    /// Tor.
    Onion,
    /// I2P.
    I2p,
    /// CJDNS.
    Cjdns,
    /// Never a peer's.
    Internal,
    /// A name that Core 32.1 does not have.
    Other(String),
}

impl Network {
    /// Reads the `network` of `getpeerinfo` (`GetNetworkName`, `core:src/netbase.cpp`).
    #[must_use]
    pub fn read(name: &str) -> Network {
        match name {
            "not_publicly_routable" => Network::Unroutable,
            "ipv4" => Network::Ipv4,
            "ipv6" => Network::Ipv6,
            "onion" => Network::Onion,
            "i2p" => Network::I2p,
            "cjdns" => Network::Cjdns,
            "internal" => Network::Internal,
            other => Network::Other(other.to_owned()),
        }
    }

    /// `NetworkToQString` (`core:src/qt/guiutil.cpp:682-700`).
    #[must_use]
    pub fn text(&self, tr: &Tr) -> String {
        let msg = match self {
            Network::Unroutable => &object::UNROUTABLE,
            Network::Ipv4 => &object::IPV4,
            Network::Ipv6 => &object::IPV6,
            Network::Onion => &object::ONION,
            Network::I2p => &object::I2P,
            Network::Cjdns => &object::CJDNS,
            Network::Internal => return "Internal".to_owned(),
            Network::Other(name) => return name.clone(),
        };
        tr.text(msg).to_owned()
    }
}

/// Core's `ConnectionType` (`core:src/node/connection_types.h`), in its order, which is the order the peers table
/// sorts by.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConnectionKind {
    /// The peer connected to us.
    Inbound,
    /// The usual connection of ours.
    FullRelay,
    /// One the user asked for.
    Manual,
    /// One that only tries an address.
    Feeler,
    /// One for blocks alone.
    BlockRelay,
    /// One that asks for addresses.
    AddressFetch,
    /// One that carries a transaction of ours.
    PrivateBroadcast,
    /// A name that Core 32.1 does not have.
    Other(String),
}

impl ConnectionKind {
    /// Reads the `connection_type` of `getpeerinfo` (`ConnectionTypeAsString`, `core:src/node/connection_types.cpp`).
    #[must_use]
    pub fn read(name: &str) -> ConnectionKind {
        match name {
            "inbound" => ConnectionKind::Inbound,
            "outbound-full-relay" => ConnectionKind::FullRelay,
            "manual" => ConnectionKind::Manual,
            "feeler" => ConnectionKind::Feeler,
            "block-relay-only" => ConnectionKind::BlockRelay,
            "addr-fetch" => ConnectionKind::AddressFetch,
            "private-broadcast" => ConnectionKind::PrivateBroadcast,
            other => ConnectionKind::Other(other.to_owned()),
        }
    }

    /// `ConnectionTypeToQString` (`core:src/qt/guiutil.cpp:702-731`). Without the direction an inbound one has no text.
    #[must_use]
    pub fn text(&self, tr: &Tr, with_direction: bool) -> String {
        let msg: &Msg = match self {
            ConnectionKind::Inbound if with_direction => {
                return tr.text(&object::INBOUND).to_owned();
            }
            ConnectionKind::Inbound => return String::new(),
            ConnectionKind::FullRelay => &object::FULL_RELAY,
            ConnectionKind::Manual => &object::MANUAL,
            ConnectionKind::Feeler => &object::FEELER,
            ConnectionKind::BlockRelay => &object::BLOCK_RELAY,
            ConnectionKind::AddressFetch => &object::ADDRESS_FETCH,
            ConnectionKind::PrivateBroadcast => &object::PRIVATE_BROADCAST,
            ConnectionKind::Other(name) => return name.clone(),
        };
        let kind = tr.text(msg);
        if with_direction {
            format!("{} {kind}", tr.text(&object::OUTBOUND))
        } else {
            kind.to_owned()
        }
    }
}

const MINUTE: i64 = 60;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
const WEEK: i64 = 7 * DAY;
/// The mean length of a year of our calendar, as Core has it.
const YEAR: i64 = 31_556_952;

/// `formatDurationStr` (`core:src/qt/guiutil.cpp:733-746`): `1 d 2 h 3 m 4 s`, without the parts that are zero.
#[must_use]
pub fn duration(tr: &Tr, seconds: i64) -> String {
    let parts = [
        (&object::DAYS, seconds / DAY),
        (&object::HOURS, seconds % DAY / HOUR),
        (&object::MINUTES, seconds % HOUR / MINUTE),
        (&object::SECONDS, seconds % MINUTE),
    ];
    let texts: Vec<String> = parts
        .iter()
        .filter(|(_, n)| *n != 0)
        .map(|(msg, n)| tr.with(msg, &[&n.to_string()]))
        .collect();
    if texts.is_empty() {
        return tr.with(&object::SECONDS, &["0"]);
    }
    texts.join(" ")
}

/// `FormatPeerAge` (`core:src/qt/guiutil.cpp:748-755`): the largest unit alone.
#[must_use]
pub fn peer_age(tr: &Tr, seconds: i64) -> String {
    let (msg, unit) = match seconds {
        DAY.. => (&object::DAYS, DAY),
        HOUR.. => (&object::HOURS, HOUR),
        MINUTE.. => (&object::MINUTES, MINUTE),
        _ => (&object::SECONDS, 1),
    };
    tr.with(msg, &[&(seconds / unit).to_string()])
}

/// `formatServicesStr` (`core:src/qt/guiutil.cpp:757-769`), from the names `getpeerinfo` gives.
#[must_use]
pub fn services(tr: &Tr, names: &[String]) -> String {
    if names.is_empty() {
        return tr.text(&object::NONE).to_owned();
    }
    names.join(", ")
}

/// `formatPingTime` (`core:src/qt/guiutil.cpp:771-776`), from the seconds of `getpeerinfo`, which has no such field
/// when there was no ping.
#[must_use]
pub fn ping(tr: &Tr, seconds: Option<f64>) -> String {
    // Core has microseconds and drops what is under a millisecond; the reply has them as a decimal fraction, which is
    // brought back to them before the same is done here.
    match seconds.map(|s| (s * 1e6).round() as i64) {
        None | Some(0) => tr.text(&object::NOT_AVAILABLE).to_owned(),
        Some(us) => tr.with(&object::MILLISECONDS, &[&(us / 1000).to_string()]),
    }
}

/// `formatTimeOffset` (`core:src/qt/guiutil.cpp:778-781`).
#[must_use]
pub fn time_offset(tr: &Tr, seconds: i64) -> String {
    tr.with(&object::SECONDS, &[&seconds.to_string()])
}

/// `formatNiceTimeOffset` (`core:src/qt/guiutil.cpp:783-818`): how long ago a block was made, roughly.
#[must_use]
pub fn nice_time_offset(tr: &Tr, seconds: i64) -> String {
    let (msg, n) = if seconds < MINUTE {
        (&object::N_SECONDS, seconds)
    } else if seconds < 2 * HOUR {
        (&object::N_MINUTES, seconds / MINUTE)
    } else if seconds < 2 * DAY {
        (&object::N_HOURS, seconds / HOUR)
    } else if seconds < 2 * WEEK {
        (&object::N_DAYS, seconds / DAY)
    } else if seconds < YEAR {
        (&object::N_WEEKS, seconds / WEEK)
    } else {
        return tr.with(
            &object::AND,
            &[
                &tr.count(&object::N_YEARS, seconds / YEAR),
                &tr.count(&object::N_WEEKS, seconds % YEAR / WEEK),
            ],
        );
    };
    tr.count(msg, n)
}

/// `formatBytes` (`core:src/qt/guiutil.cpp:820-830`): whole units, rounded down.
#[must_use]
pub fn bytes(tr: &Tr, bytes: u64) -> String {
    let (msg, unit) = match bytes {
        0..1_000 => (&object::BYTES, 1),
        1_000..1_000_000 => (&object::KILOBYTES, 1_000),
        1_000_000..1_000_000_000 => (&object::MEGABYTES, 1_000_000),
        _ => (&object::GIGABYTES, 1_000_000_000),
    };
    tr.with(msg, &[&(bytes / unit).to_string()])
}

/// The size of the mempool beside its limit (`RPCConsole::setMempoolSize`, `core:src/qt/rpcconsole.cpp:986-996`), or
/// alone where the limit is not known.
#[must_use]
pub fn mempool_size(tr: &Tr, used: u64, limit: Option<u64>) -> String {
    let (msg, unit) = if used < 1_000_000 {
        (&object::KILOBYTES, 1000.0)
    } else {
        (&object::MEGABYTES, 1_000_000.0)
    };
    let used = tr.with(msg, &[&fixed(used as f64 / unit, 2)]);
    let Some(limit) = limit else {
        return used;
    };
    let limit = fixed(limit as f64 / 1_000_000.0, 2);
    format!("{used} / {}", tr.with(&object::MEGABYTES, &[&limit]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EN: Tr = Tr::english();

    #[test]
    fn a_moment_is_written_as_qt_writes_it() {
        let time = LocalTime {
            year: 1998,
            month: 5,
            day: 20,
            weekday: 2,
            hour: 3,
            minute: 40,
            second: 13,
        };
        // The example of Qt's own documentation for Qt::TextDate.
        assert_eq!(time.text(), "Wed May 20 03:40:13 1998");
        assert_eq!(time.clock(), "03:40:13");
        // What no calendar has does not panic.
        let none = LocalTime {
            month: 0,
            weekday: 7,
            ..time
        };
        assert_eq!(none.text(), "? ? 20 03:40:13 1998");
    }

    #[test]
    fn a_value_between_two_texts_is_rounded_away_from_zero() {
        for (value, decimals, text) in [
            (0.125, 2, "0.13"),
            (0.375, 2, "0.38"),
            (0.625, 2, "0.63"),
            (-0.125, 2, "-0.13"),
            (2.5, 0, "3"),
            (0.5, 0, "1"),
            // As doubles these lie a little under the half.
            (1.005, 2, "1.00"),
            (0.15, 1, "0.1"),
            (99.95, 1, "100.0"),
            (0.0, 2, "0.00"),
            (1e15 + 0.5, 0, "1000000000000001"),
            (300.0, 2, "300.00"),
        ] {
            assert_eq!(fixed(value, decimals), text, "{value}");
        }
        assert_eq!(fixed(f64::NAN, 2), "NaN");
        assert_eq!(fixed(f64::INFINITY, 1), "inf");
        assert!(fixed(f64::MAX, 2).ends_with(".00"));
    }

    #[test]
    fn a_name_cannot_turn_the_text_around_it() {
        assert_eq!(clean("Zürich 1.0 (ß)".as_bytes()), "Zürich 1.0 (ß)");
        assert_eq!(
            clean("a\u{202e}b\n\u{7f}c\u{200b}".as_bytes()),
            "a\u{fffd}b\u{fffd}\u{fffd}c\u{fffd}"
        );
        assert_eq!(clean(&[b'a', 0xff]), "a\u{fffd}");
        for sign in [
            '\u{ad}',
            '\u{180e}',
            '\u{2028}',
            '\u{3164}',
            '\u{fff9}',
            '\u{e0061}',
        ] {
            assert_eq!(clean(format!("a{sign}b").as_bytes()), "a\u{fffd}b");
        }
        // A sign in color stays one. A letter has no color, and once is enough.
        assert_eq!(clean("\u{26a1}\u{fe0f} a".as_bytes()), "\u{26a1}\u{fe0f} a");
        assert_eq!(
            clean("a\u{fe0f}\u{26a1}\u{fe0f}\u{fe0f}".as_bytes()),
            "a\u{fffd}\u{26a1}\u{fe0f}\u{fffd}"
        );
    }

    #[test]
    fn networks_have_qts_names_and_cores_order() {
        let names = [
            ("not_publicly_routable", "Unroutable"),
            ("ipv4", "IPv4"),
            ("ipv6", "IPv6"),
            ("onion", "Onion"),
            ("i2p", "I2P"),
            ("cjdns", "CJDNS"),
            ("internal", "Internal"),
            ("yggdrasil", "yggdrasil"),
        ];
        let networks: Vec<Network> = names.iter().map(|(name, _)| Network::read(name)).collect();
        assert!(networks.is_sorted());
        for (network, (_, text)) in networks.iter().zip(names) {
            assert_eq!(network.text(&EN), text);
        }
    }

    #[test]
    fn connections_have_qts_names_and_cores_order() {
        let names = [
            ("inbound", "Inbound", ""),
            ("outbound-full-relay", "Outbound Full Relay", "Full Relay"),
            ("manual", "Outbound Manual", "Manual"),
            ("feeler", "Outbound Feeler", "Feeler"),
            ("block-relay-only", "Outbound Block Relay", "Block Relay"),
            ("addr-fetch", "Outbound Address Fetch", "Address Fetch"),
            (
                "private-broadcast",
                "Outbound Private Broadcast",
                "Private Broadcast",
            ),
            ("new-one", "new-one", "new-one"),
        ];
        let kinds: Vec<ConnectionKind> = names
            .iter()
            .map(|(name, _, _)| ConnectionKind::read(name))
            .collect();
        assert!(kinds.is_sorted());
        for (kind, (_, with, without)) in kinds.iter().zip(names) {
            assert_eq!(kind.text(&EN, true), with);
            assert_eq!(kind.text(&EN, false), without);
        }
    }

    #[test]
    fn a_duration_has_only_the_parts_it_has() {
        for (seconds, text) in [
            (0, "0 s"),
            (1, "1 s"),
            (60, "1 m"),
            (3_601, "1 h 1 s"),
            (86_400 + 7_200 + 180 + 4, "1 d 2 h 3 m 4 s"),
            (30 * 60, "30 m"),
            (-61, "-1 m -1 s"),
        ] {
            assert_eq!(duration(&EN, seconds), text);
        }
        assert!(duration(&EN, i64::MIN).starts_with('-'));
    }

    #[test]
    fn an_age_has_its_largest_unit_alone() {
        for (seconds, text) in [
            (0, "0 s"),
            (59, "59 s"),
            (60, "1 m"),
            (3_599, "59 m"),
            (3_600, "1 h"),
            (86_399, "23 h"),
            (86_400, "1 d"),
            (-5, "-5 s"),
        ] {
            assert_eq!(peer_age(&EN, seconds), text);
        }
    }

    #[test]
    fn a_ping_is_whole_milliseconds() {
        for (seconds, text) in [
            (None, "N/A"),
            (Some(0.0), "N/A"),
            (Some(0.000_4), "0 ms"),
            (Some(0.001), "1 ms"),
            // 0.029 seconds are 28.999999999999996 thousandths as a double.
            (Some(0.029), "29 ms"),
            (Some(0.123_999), "123 ms"),
            (Some(1200.0), "1200000 ms"),
            (Some(f64::NAN), "N/A"),
        ] {
            assert_eq!(ping(&EN, seconds), text, "{seconds:?}");
        }
        assert!(ping(&EN, Some(f64::INFINITY)).ends_with(" ms"));
    }

    #[test]
    fn the_time_behind_is_rough() {
        for (seconds, text) in [
            (-1, "-1 seconds"),
            (1, "1 second"),
            (59, "59 seconds"),
            (60, "1 minute"),
            (2 * 3_600 - 1, "119 minutes"),
            (2 * 3_600, "2 hours"),
            (2 * 86_400 - 1, "47 hours"),
            (2 * 86_400, "2 days"),
            (14 * 86_400 - 1, "13 days"),
            (14 * 86_400, "2 weeks"),
            (31_556_951, "52 weeks"),
            (31_556_952, "1 year and 0 weeks"),
            (2 * 31_556_952 + 7 * 86_400, "2 years and 1 week"),
        ] {
            assert_eq!(nice_time_offset(&EN, seconds), text);
        }
    }

    #[test]
    fn bytes_are_rounded_down_to_whole_units() {
        for (n, text) in [
            (0, "0 B"),
            (999, "999 B"),
            (1_000, "1 kB"),
            (999_999, "999 kB"),
            (1_000_000, "1 MB"),
            (999_999_999, "999 MB"),
            (1_000_000_000, "1 GB"),
            (u64::MAX, "18446744073 GB"),
        ] {
            assert_eq!(bytes(&EN, n), text);
        }
    }

    #[test]
    fn the_mempool_has_two_decimals_and_its_limit() {
        for (used, limit, text) in [
            (0, Some(300_000_000), "0.00 kB / 300.00 MB"),
            (125, Some(5_000_000), "0.13 kB / 5.00 MB"),
            (999_999, Some(5_000_000), "1000.00 kB / 5.00 MB"),
            (1_234_567, Some(5_000_000), "1.23 MB / 5.00 MB"),
            (1_234_567, None, "1.23 MB"),
        ] {
            assert_eq!(mempool_size(&EN, used, limit), text);
        }
    }

    #[test]
    fn a_peer_without_services_says_none() {
        assert_eq!(services(&EN, &[]), "None");
        let names = ["NETWORK".to_owned(), "WITNESS".to_owned()];
        assert_eq!(services(&EN, &names), "NETWORK, WITNESS");
        assert_eq!(time_offset(&EN, -3), "-3 s");
    }
}
