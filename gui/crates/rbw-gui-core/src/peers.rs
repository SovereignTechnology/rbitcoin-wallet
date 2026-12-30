//! The Peers tab: the table, the detail of the chosen peer, the banned peers (`core:src/qt/peertablemodel.cpp`,
//! `core:src/qt/peertablesortproxy.cpp`, `core:src/qt/rpcconsole.cpp:1154-1346`, `core:src/qt/bantablemodel.cpp`).

use std::cmp::Ordering;
use std::collections::BTreeSet;

use rbw_coreutil::{SafeChars, sanitize_bytes, split_host_port};
use rbw_json::Value;

use crate::Field;
use crate::format::{self, ConnectionKind, Network};
use crate::rpc::{Call, int, text, texts};
use crate::select::{Pick, Selection};
use crate::text::{Msg, Tr};
use crate::texts::{ban_table, node_window, own, peer_table};

/// One row of `getpeerinfo`.
#[derive(Clone, Debug, PartialEq)]
pub struct Peer {
    /// The number the node gave the connection.
    pub id: i64,
    /// The address, or the name it was asked for by.
    pub address: String,
    local_address: Option<String>,
    inbound: bool,
    kind: ConnectionKind,
    network: Network,
    /// Unix times; 0 is never.
    connected: i64,
    last_block: i64,
    last_transaction: i64,
    last_send: i64,
    last_receive: i64,
    /// Seconds.
    min_ping: Option<f64>,
    ping: Option<f64>,
    ping_wait: Option<f64>,
    sent: u64,
    received: u64,
    user_agent: String,
    version: i64,
    services: Vec<String>,
    transport: String,
    session: Option<String>,
    permissions: Vec<String>,
    relays_transactions: Option<bool>,
    high_bandwidth_to: bool,
    high_bandwidth_from: bool,
    synced_headers: i64,
    synced_blocks: i64,
    time_offset: Option<i64>,
    mapped_as: Option<u64>,
    relays_addresses: Option<bool>,
    addresses_processed: Option<u64>,
    addresses_limited: Option<u64>,
}

impl Peer {
    /// Reads a row; `None` when it has no number.
    fn read(row: &Value) -> Option<Peer> {
        let at = |key: &str| row.find_value(key);
        let time = |key: &str| int(at(key)).unwrap_or(0);
        let real = |key: &str| at(key).get_real().ok();
        let flag = |key: &str| at(key).get_bool().ok();
        let name = |key: &str| text(at(key)).unwrap_or_default();
        Some(Peer {
            id: int(at("id"))?,
            address: name("addr"),
            local_address: text(at("addrlocal")).filter(|local| !local.is_empty()),
            inbound: at("inbound").is_true(),
            kind: ConnectionKind::read(&name("connection_type")),
            network: Network::read(&name("network")),
            connected: time("conntime"),
            last_block: time("last_block"),
            last_transaction: time("last_transaction"),
            last_send: time("lastsend"),
            last_receive: time("lastrecv"),
            min_ping: real("minping"),
            ping: real("pingtime"),
            ping_wait: real("pingwait"),
            sent: int(at("bytessent")).unwrap_or(0),
            received: int(at("bytesrecv")).unwrap_or(0),
            // Core leaves these characters out when the peer says it (`cleanSubVer`), and so does Bitcoin-Qt's table
            // with it. A node that does not is no reason to show more (GU-914).
            user_agent: sanitize_bytes(
                at("subver").get_str_bytes().unwrap_or_default(),
                SafeChars::Default,
            ),
            version: int(at("version")).unwrap_or(0),
            services: texts(at("servicesnames")),
            transport: name("transport_protocol_type"),
            session: text(at("session_id")),
            permissions: texts(at("permissions")),
            relays_transactions: flag("relaytxes"),
            high_bandwidth_to: at("bip152_hb_to").is_true(),
            high_bandwidth_from: at("bip152_hb_from").is_true(),
            synced_headers: int(at("synced_headers")).unwrap_or(-1),
            synced_blocks: int(at("synced_blocks")).unwrap_or(-1),
            time_offset: int(at("timeoffset")),
            mapped_as: int(at("mapped_as")).filter(|number| *number != 0),
            relays_addresses: flag("addr_relay_enabled"),
            addresses_processed: int(at("addr_processed")),
            addresses_limited: int(at("addr_rate_limited")),
        })
    }

    /// The text of a cell (`core:src/qt/peertablemodel.cpp:66-91`).
    #[must_use]
    pub fn cell(&self, tr: &Tr, column: Column, now: i64) -> String {
        match column {
            Column::Peer => self.id.to_string(),
            Column::Age => format::peer_age(tr, now.saturating_sub(self.connected)),
            Column::Address => self.address.clone(),
            Column::Direction => tr
                .text(if self.inbound {
                    &peer_table::INBOUND
                } else {
                    &peer_table::OUTBOUND
                })
                .to_owned(),
            Column::Type => self.kind.text(tr, false),
            Column::Network => self.network.text(tr),
            Column::Ping => format::ping(tr, self.min_ping),
            Column::Sent => format::bytes(tr, self.sent),
            Column::Received => format::bytes(tr, self.received),
            Column::UserAgent => self.user_agent.clone(),
        }
    }

    /// `PeerTableSortProxy::lessThan` (`core:src/qt/peertablesortproxy.cpp:19-49`).
    fn compare(&self, other: &Peer, column: Column) -> Ordering {
        // Core has the longest time there is where no ping came back.
        let ping = |peer: &Peer| peer.min_ping.unwrap_or(f64::INFINITY);
        match column {
            Column::Peer => self.id.cmp(&other.id),
            // By age, so the other way round than by time.
            Column::Age => other.connected.cmp(&self.connected),
            Column::Address => self.address.cmp(&other.address),
            Column::Direction => other.inbound.cmp(&self.inbound),
            Column::Type => self.kind.cmp(&other.kind),
            Column::Network => self.network.cmp(&other.network),
            Column::Ping => ping(self).total_cmp(&ping(other)),
            Column::Sent => self.sent.cmp(&other.sent),
            Column::Received => self.received.cmp(&other.received),
            Column::UserAgent => self.user_agent.cmp(&other.user_agent),
        }
    }

    /// The lines above the detail (`core:src/qt/rpcconsole.cpp:1163-1168`).
    #[must_use]
    pub fn heading(&self, tr: &Tr) -> String {
        let number = tr.with(&node_window::PEER_NUMBER, &[&self.id.to_string()]);
        let mut heading = format!("{} {number}", self.address);
        if let Some(local) = &self.local_address {
            heading.push('\n');
            heading.push_str(&tr.with(&node_window::PEER_VIA, &[local]));
        }
        heading
    }

    /// The detail, in the window's order (`core:src/qt/rpcconsole.cpp:1169-1231`). `stock` says that the endpoint is
    /// the stock node, which counts one of them in its own way.
    #[must_use]
    pub fn detail(&self, tr: &Tr, now: i64, stock: bool) -> Vec<Field> {
        use node_window as t;
        let na = || tr.text(&t::NOT_AVAILABLE).to_owned();
        let or_na = |text: &str| {
            if text.is_empty() {
                na()
            } else {
                text.to_owned()
            }
        };
        let number = |n: Option<u64>| n.map_or_else(na, |n| n.to_string());
        let yes_no = |flag: Option<bool>| match flag {
            Some(true) => tr.text(&t::YES).to_owned(),
            Some(false) => tr.text(&t::NO).to_owned(),
            None => na(),
        };
        let height = |height: i64| match height {
            0.. => height.to_string(),
            _ => tr.text(&t::UNKNOWN).to_owned(),
        };
        let since = |time: i64| match time {
            0 => tr.text(&t::NEVER).to_owned(),
            _ => format::duration(tr, now.saturating_sub(time)),
        };
        let version = Some(self.version).filter(|version| *version != 0);
        let fields = [
            Some((&t::PERMISSIONS, or_na(&self.permissions.join(" & ")))),
            Some((&t::DIRECTION_TYPE, self.kind.text(tr, true))),
            Some((&t::TRANSPORT, or_na(&self.transport))),
            // Shown for a v2 connection alone, and the stock node does not say it.
            self.session
                .clone()
                .filter(|_| self.transport == "v2")
                .map(|session| (&t::SESSION_ID, session)),
            Some((&t::NETWORK, self.network.text(tr))),
            Some((
                &t::VERSION,
                version.map_or_else(na, |version| version.to_string()),
            )),
            Some((&t::USER_AGENT, or_na(&self.user_agent))),
            Some((&t::SERVICES, format::services(tr, &self.services))),
            Some((&t::TRANSACTION_RELAY, yes_no(self.relays_transactions))),
            Some((&t::HIGH_BANDWIDTH, self.high_bandwidth(tr))),
            Some((&t::SYNCED_HEADERS, height(self.synced_headers))),
            Some((&t::SYNCED_BLOCKS, height(self.synced_blocks))),
            Some((
                &t::CONNECTION_TIME,
                format::duration(tr, now.saturating_sub(self.connected)),
            )),
            Some((&t::LAST_BLOCK, since(self.last_block))),
            Some((&t::LAST_TRANSACTION, since(self.last_transaction))),
            Some((&t::LAST_SEND, since(self.last_send))),
            Some((&t::LAST_RECEIVE, since(self.last_receive))),
            Some((&t::SENT, format::bytes(tr, self.sent))),
            Some((&t::RECEIVED, format::bytes(tr, self.received))),
            Some((&t::PING_TIME, format::ping(tr, self.ping))),
            Some((&t::PING_WAIT, format::ping(tr, self.ping_wait))),
            Some((&t::MIN_PING, format::ping(tr, self.min_ping))),
            Some((
                &t::TIME_OFFSET,
                self.time_offset
                    .map_or_else(na, |offset| format::time_offset(tr, offset)),
            )),
            Some((&t::MAPPED_AS, number(self.mapped_as))),
            Some((&t::ADDRESS_RELAY, yes_no(self.relays_addresses))),
            Some((&t::ADDRESSES_PROCESSED, number(self.addresses_processed))),
            Some((&t::ADDRESSES_LIMITED, number(self.addresses_limited))),
        ];
        let fields = fields.into_iter().flatten();
        fields
            .map(|(label, value)| Field {
                label,
                tip: tip(tr, label, stock),
                value,
            })
            .collect()
    }

    fn high_bandwidth(&self, tr: &Tr) -> String {
        let ways = [
            (self.high_bandwidth_to, &node_window::HIGH_BANDWIDTH_TO),
            (self.high_bandwidth_from, &node_window::HIGH_BANDWIDTH_FROM),
        ];
        let ways: Vec<&str> = ways
            .iter()
            .filter(|(chosen, _)| *chosen)
            .map(|(_, way)| tr.text(way))
            .collect();
        if ways.is_empty() {
            return tr.text(&node_window::NO).to_owned();
        }
        ways.join("/")
    }
}

/// The tooltip of a detail's label, from `core:src/qt/forms/debugwindow.ui` and
/// `core:src/qt/rpcconsole.cpp:470-516`.
fn tip(tr: &Tr, label: &'static Msg, stock: bool) -> Option<String> {
    use node_window as t;
    // Qt's list is HTML.
    let list = |tip: &Msg, items: &[String]| {
        let items: String = items.iter().map(|item| format!("\n• {item}")).collect();
        tr.with(tip, &[&items])
    };
    let text = |msg: &Msg| tr.text(msg).to_owned();
    let tips: [(&Msg, &Msg); 9] = [
        (&t::SESSION_ID, &t::SESSION_ID_TIP),
        (&t::NETWORK, &t::NETWORK_TIP),
        (&t::TRANSACTION_RELAY, &t::TRANSACTION_RELAY_TIP),
        (&t::LAST_BLOCK, &t::LAST_BLOCK_TIP),
        (&t::LAST_TRANSACTION, &t::LAST_TRANSACTION_TIP),
        (&t::PING_WAIT, &t::PING_WAIT_TIP),
        (&t::MAPPED_AS, &t::MAPPED_AS_TIP),
        (&t::ADDRESS_RELAY, &t::ADDRESS_RELAY_TIP),
        (&t::ADDRESSES_PROCESSED, &t::ADDRESSES_PROCESSED_TIP),
    ];
    if *label == t::DIRECTION_TYPE {
        // The hyphen that a line does not break at, as in Qt.
        let manual = tr.with(
            &t::IS_MANUAL,
            &["addnode", "\u{2011}addnode", "\u{2011}connect"],
        );
        return Some(list(
            &t::DIRECTION_TYPE_TIP,
            &[
                text(&t::IS_INBOUND),
                text(&t::IS_FULL_RELAY),
                text(&t::IS_BLOCK_RELAY),
                manual,
                text(&t::IS_FEELER),
                text(&t::IS_ADDRESS_FETCH),
                text(&t::IS_PRIVATE_BROADCAST),
            ],
        ));
    }
    if *label == t::TRANSPORT {
        let kinds = [&t::IS_DETECTING, &t::IS_V1, &t::IS_V2].map(text);
        return Some(list(&t::TRANSPORT_TIP, &kinds));
    }
    if *label == t::HIGH_BANDWIDTH {
        let ways = [
            (&t::HIGH_BANDWIDTH_TO, &t::IS_HIGH_BANDWIDTH_TO),
            (&t::HIGH_BANDWIDTH_FROM, &t::IS_HIGH_BANDWIDTH_FROM),
            (&t::NO, &t::IS_NOT_HIGH_BANDWIDTH),
        ];
        let ways = ways.map(|(way, is)| format!("\"{}\" – {}", tr.text(way), tr.text(is)));
        return Some(list(&t::HIGH_BANDWIDTH_TIP, &ways));
    }
    if *label == t::SYNCED_BLOCKS && stock {
        return Some(text(&own::SYNCED_BLOCKS_TIP));
    }
    if *label == t::ADDRESSES_LIMITED {
        return Some(text(&t::ADDRESSES_LIMITED_TIP));
    }
    let tip = tips.iter().find(|(of, _)| *of == label);
    tip.map(|(_, tip)| text(tip))
}

/// A column of the table (`core:src/qt/peertablemodel.h:48-59`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Column {
    /// The connection's number.
    Peer,
    /// How long it lasts.
    Age,
    /// The peer's address.
    Address,
    /// Who connected.
    Direction,
    /// What the connection is for.
    Type,
    /// The network it goes over.
    Network,
    /// The shortest ping.
    Ping,
    /// Bytes to the peer.
    Sent,
    /// Bytes from the peer.
    Received,
    /// What the peer calls itself.
    UserAgent,
}

/// Where a cell's text stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Align {
    /// At the left.
    Left,
    /// In the middle.
    Center,
    /// At the right.
    Right,
}

impl Column {
    /// The columns in the table's order.
    pub const ALL: [Column; 10] = [
        Column::Peer,
        Column::Age,
        Column::Address,
        Column::Direction,
        Column::Type,
        Column::Network,
        Column::Ping,
        Column::Sent,
        Column::Received,
        Column::UserAgent,
    ];

    /// The title.
    #[must_use]
    pub const fn title(self) -> &'static Msg {
        match self {
            Column::Peer => &peer_table::PEER,
            Column::Age => &peer_table::AGE,
            Column::Address => &peer_table::ADDRESS,
            Column::Direction => &peer_table::DIRECTION,
            Column::Type => &peer_table::TYPE,
            Column::Network => &peer_table::NETWORK,
            Column::Ping => &peer_table::PING,
            Column::Sent => &peer_table::SENT,
            Column::Received => &peer_table::RECEIVED,
            Column::UserAgent => &peer_table::USER_AGENT,
        }
    }

    /// Where its texts stand (`core:src/qt/peertablemodel.cpp:93-110`).
    #[must_use]
    pub const fn align(self) -> Align {
        match self {
            Column::Address | Column::UserAgent => Align::Left,
            Column::Direction | Column::Type | Column::Network => Align::Center,
            Column::Peer | Column::Age | Column::Ping | Column::Sent | Column::Received => {
                Align::Right
            }
        }
    }
}

/// The table, and which of its rows are chosen.
#[derive(Clone, Debug)]
pub struct Peers {
    rows: Vec<Peer>,
    column: Column,
    descending: bool,
    selection: Selection<i64>,
}

impl Default for Peers {
    fn default() -> Peers {
        Peers {
            rows: Vec::new(),
            // What a table of Qt starts with.
            column: Column::Peer,
            descending: true,
            selection: Selection::default(),
        }
    }
}

impl Peers {
    /// Takes the reply to `getpeerinfo`. A chosen peer stays chosen as long as it is connected. A node that was started
    /// again gives its numbers out again, to other peers: the time of the connection tells them apart.
    pub fn update(&mut self, reply: &Value) {
        let known = |peer: &Peer| (peer.id, peer.connected);
        let before: BTreeSet<(i64, i64)> = self.rows.iter().map(known).collect();
        self.rows = reply.values().iter().filter_map(Peer::read).collect();
        self.sort();
        let still = self
            .rows
            .iter()
            .filter(|peer| before.contains(&known(peer)));
        let still: Vec<i64> = still.map(|peer| peer.id).collect();
        self.selection.keep(&still);
    }

    /// The rows as the table shows them.
    #[must_use]
    pub fn rows(&self) -> &[Peer] {
        &self.rows
    }

    fn ids(&self) -> Vec<i64> {
        self.rows.iter().map(|peer| peer.id).collect()
    }

    /// The column that sorts the table, and whether the largest comes first.
    #[must_use]
    pub fn order(&self) -> (Column, bool) {
        (self.column, self.descending)
    }

    /// The title of a column was clicked: the same one turns the order round, another starts with its smallest.
    pub fn sort_by(&mut self, column: Column) {
        self.set_order(column, column == self.column && !self.descending);
    }

    /// The order that was kept from the last time.
    pub fn set_order(&mut self, column: Column, descending: bool) {
        (self.column, self.descending) = (column, descending);
        self.sort();
    }

    fn sort(&mut self) {
        // The node lists them by number, and equal ones keep that order in both directions.
        self.rows.sort_by_key(|peer| peer.id);
        let (column, descending) = self.order();
        self.rows.sort_by(|a, b| {
            if descending {
                b.compare(a, column)
            } else {
                a.compare(b, column)
            }
        });
    }

    /// A row was clicked.
    pub fn pick(&mut self, id: i64, pick: Pick) {
        self.selection.pick(&self.ids(), &id, pick);
    }

    /// A key moved the selection, see [`Selection::step`].
    pub fn step(&mut self, by: isize, extend: bool) -> Option<usize> {
        self.selection.step(&self.ids(), by, extend)
    }

    /// Every row is chosen.
    pub fn pick_all(&mut self) {
        self.selection.all(&self.ids());
    }

    /// Nothing is chosen any more.
    pub fn clear(&mut self) {
        self.selection.clear();
    }

    /// Whether a row is chosen.
    #[must_use]
    pub fn is_chosen(&self, id: i64) -> bool {
        self.selection.contains(&id)
    }

    /// The row where the arrow keys go on from.
    #[must_use]
    pub fn current(&self) -> Option<usize> {
        let current = self.selection.current()?;
        self.rows.iter().position(|peer| peer.id == *current)
    }

    fn chosen(&self) -> impl Iterator<Item = &Peer> {
        self.rows.iter().filter(|peer| self.is_chosen(peer.id))
    }

    /// The peer whose detail is shown: the chosen one, when it is one alone.
    #[must_use]
    pub fn detailed(&self) -> Option<&Peer> {
        let mut chosen = self.chosen();
        chosen.next().filter(|_| chosen.next().is_none())
    }

    /// `&Copy address`: the first chosen peer's.
    #[must_use]
    pub fn address(&self) -> Option<&str> {
        self.chosen().next().map(|peer| peer.address.as_str())
    }

    /// `&Disconnect`: a call for each chosen peer. Then none is chosen any more, as in Qt.
    pub fn disconnect(&mut self) -> Vec<Call> {
        let call = |peer: &Peer| {
            // By number: the address may be a name, and another connection may have it too.
            Call::new("disconnectnode", [Value::str(""), Value::int(peer.id)])
        };
        let calls = self.chosen().map(call).collect();
        self.clear();
        calls
    }

    /// `Ban for`: a call for each chosen peer's address. `setban` disconnects them. A peer that was added by its name
    /// has no address in the reply, and the endpoint refuses the name.
    pub fn ban(&mut self, seconds: i64) -> Vec<Call> {
        let host = |peer: &Peer| match split_host_port(&peer.address) {
            Some((host, _)) => host,
            None => peer.address.clone(),
        };
        let hosts: BTreeSet<String> = self.chosen().map(host).collect();
        self.clear();
        let call = |host: String| {
            let args = [Value::str(host), Value::str("add"), Value::int(seconds)];
            Call::new("setban", args)
        };
        hosts.into_iter().map(call).collect()
    }
}

/// The entries of `Ban for`, with their seconds (`core:src/qt/rpcconsole.cpp:684-687`).
pub const BAN_TIMES: [(&Msg, i64); 4] = [
    (&node_window::ONE_HOUR, 60 * 60),
    (&node_window::ONE_DAY, 60 * 60 * 24),
    (&node_window::ONE_WEEK, 60 * 60 * 24 * 7),
    (&node_window::ONE_YEAR, 60 * 60 * 24 * 365),
];

/// One banned address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ban {
    /// The address and its mask.
    pub subnet: String,
    /// Until when, as Unix time.
    pub until: i64,
}

/// A column of the table of banned addresses (`core:src/qt/bantablemodel.h`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BanColumn {
    /// The address and its mask.
    Netmask,
    /// Until when.
    Until,
}

impl BanColumn {
    /// The columns in the table's order.
    pub const ALL: [BanColumn; 2] = [BanColumn::Netmask, BanColumn::Until];

    /// The title.
    #[must_use]
    pub const fn title(self) -> &'static Msg {
        match self {
            BanColumn::Netmask => &ban_table::NETMASK,
            BanColumn::Until => &ban_table::BANNED_UNTIL,
        }
    }
}

/// The table of banned addresses, which is shown only when there is one. One row can be chosen.
#[derive(Clone, Debug)]
pub struct Bans {
    rows: Vec<Ban>,
    column: BanColumn,
    descending: bool,
    chosen: Option<String>,
}

impl Default for Bans {
    fn default() -> Bans {
        Bans {
            rows: Vec::new(),
            column: BanColumn::Netmask,
            descending: true,
            chosen: None,
        }
    }
}

impl Bans {
    /// Takes the reply to `listbanned`.
    pub fn update(&mut self, reply: &Value) {
        let ban = |row: &Value| {
            Some(Ban {
                subnet: text(row.find_value("address"))?,
                until: int(row.find_value("banned_until"))?,
            })
        };
        self.rows = reply.values().iter().filter_map(ban).collect();
        self.sort();
        let chosen = self.chosen.take();
        self.chosen = chosen.filter(|chosen| self.rows.iter().any(|ban| ban.subnet == *chosen));
    }

    /// The rows as the table shows them.
    #[must_use]
    pub fn rows(&self) -> &[Ban] {
        &self.rows
    }

    /// The column that sorts the table, and whether the largest comes first.
    #[must_use]
    pub fn order(&self) -> (BanColumn, bool) {
        (self.column, self.descending)
    }

    /// The title of a column was clicked.
    pub fn sort_by(&mut self, column: BanColumn) {
        self.set_order(column, column == self.column && !self.descending);
    }

    /// The order that was kept from the last time.
    pub fn set_order(&mut self, column: BanColumn, descending: bool) {
        (self.column, self.descending) = (column, descending);
        self.sort();
    }

    fn sort(&mut self) {
        // `BannedNodeLessThan` (`core:src/qt/bantablemodel.cpp:18-34`) compares the texts, not the numbers in them.
        self.rows.sort_by(|a, b| {
            let (a, b) = if self.descending { (b, a) } else { (a, b) };
            match self.column {
                BanColumn::Netmask => a.subnet.cmp(&b.subnet),
                BanColumn::Until => a.until.cmp(&b.until),
            }
        });
    }

    /// A row was clicked.
    pub fn pick(&mut self, subnet: &str) {
        self.chosen = Some(subnet.to_owned());
    }

    /// The chosen row's address and mask: what is shown as chosen, and what `&Copy IP/Netmask` copies.
    #[must_use]
    pub fn chosen(&self) -> Option<&str> {
        self.chosen.as_deref()
    }

    /// `&Unban`.
    pub fn lift(&mut self) -> Option<Call> {
        let args = [Value::str(self.chosen.take()?), Value::str("remove")];
        Some(Call::new("setban", args))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EN: Tr = Tr::english();
    const NOW: i64 = 1_700_000_000;

    fn json(text: &str) -> Value {
        Value::read(text).expect("JSON")
    }

    /// A row as Core 32.1 gives it, with every field the window reads.
    fn core_row() -> String {
        r#"{"id":7,"addr":"203.0.113.4:8333","addrbind":"192.0.2.1:50000","addrlocal":"198.51.100.9:50000",
            "network":"ipv4","mapped_as":64500,"services":"0000000000000c09",
            "servicesnames":["NETWORK","WITNESS","NETWORK_LIMITED","P2P_V2"],"relaytxes":true,
            "lastsend":1699999990,"lastrecv":1699999995,"last_transaction":1699999000,"last_block":0,
            "bytessent":1500,"bytesrecv":2500000,"conntime":1699910000,"timeoffset":-2,"pingtime":0.0421,
            "minping":0.0299,"version":70016,"subver":"/Satoshi:32.1.0/","inbound":false,"bip152_hb_to":true,
            "bip152_hb_from":true,"presynced_headers":-1,"synced_headers":840000,"synced_blocks":-1,"inflight":[],
            "addr_relay_enabled":true,"addr_processed":1003,"addr_rate_limited":0,
            "permissions":["download","noban"],"minfeefilter":0.00001,"connection_type":"outbound-full-relay",
            "transport_protocol_type":"v2","session_id":"c0ffee"}"#
            .to_owned()
    }

    /// The values of a detail, by label.
    fn values(fields: &[Field]) -> Vec<(&'static str, &str)> {
        fields
            .iter()
            .map(|field| (field.label.source, field.value.as_str()))
            .collect()
    }

    fn table(rows: &str) -> Peers {
        let mut peers = Peers::default();
        peers.update(&json(rows));
        peers
    }

    fn ids(peers: &Peers) -> Vec<i64> {
        peers.rows().iter().map(|peer| peer.id).collect()
    }

    #[test]
    fn a_peer_of_cores_has_the_whole_detail() {
        let peers = table(&format!("[{}]", core_row()));
        let [peer] = peers.rows() else {
            panic!("{peers:?}")
        };
        assert_eq!(
            peer.heading(&EN),
            "203.0.113.4:8333 (peer: 7)\nvia 198.51.100.9:50000"
        );
        assert_eq!(
            values(&peer.detail(&EN, NOW, false)),
            [
                ("Permissions", "download & noban"),
                ("Direction/Type", "Outbound Full Relay"),
                ("Transport", "v2"),
                ("Session ID", "c0ffee"),
                ("Network", "IPv4"),
                ("Version", "70016"),
                ("User Agent", "/Satoshi:32.1.0/"),
                ("Services", "NETWORK, WITNESS, NETWORK_LIMITED, P2P_V2"),
                ("Transaction Relay", "Yes"),
                ("High Bandwidth", "To/From"),
                ("Synced Headers", "840000"),
                ("Synced Blocks", "Unknown"),
                ("Connection Time", "1 d 1 h"),
                ("Last Block", "Never"),
                ("Last Transaction", "16 m 40 s"),
                ("Last Send", "10 s"),
                ("Last Receive", "5 s"),
                ("Sent", "1 kB"),
                ("Received", "2 MB"),
                ("Ping Time", "42 ms"),
                ("Ping Wait", "N/A"),
                ("Min Ping", "29 ms"),
                ("Time Offset", "-2 s"),
                ("Mapped AS", "64500"),
                ("Address Relay", "Yes"),
                ("Addresses Processed", "1003"),
                ("Addresses Rate-Limited", "0"),
            ]
        );
        let cells: Vec<String> = Column::ALL
            .into_iter()
            .map(|column| peer.cell(&EN, column, NOW))
            .collect();
        assert_eq!(
            cells,
            [
                "7",
                "1 d",
                "203.0.113.4:8333",
                "Outbound",
                "Full Relay",
                "IPv4",
                "29 ms",
                "1 kB",
                "2 MB",
                "/Satoshi:32.1.0/",
            ]
        );
    }

    #[test]
    fn what_a_peer_did_not_say_is_not_made_up() {
        // The stock node's row has no addrlocal, no session_id and no addr_relay_enabled; this one has nothing at all.
        let peers = table(
            r#"[{"id":0,"transport_protocol_type":"v1","session_id":""},{"addr":"no number"},1]"#,
        );
        let [peer] = peers.rows() else {
            panic!("{peers:?}")
        };
        assert_eq!(peer.heading(&EN), " (peer: 0)");
        let detail = peer.detail(&EN, NOW, true);
        let values = values(&detail);
        assert!(!values.iter().any(|(label, _)| *label == "Session ID"));
        for label in [
            "Permissions",
            "Version",
            "User Agent",
            "Transaction Relay",
            "Ping Time",
            "Time Offset",
            "Mapped AS",
            "Address Relay",
            "Addresses Processed",
        ] {
            assert!(values.contains(&(label, "N/A")), "{label} {values:?}");
        }
        assert!(values.contains(&("Services", "None")));
        assert!(values.contains(&("High Bandwidth", "No")));
        assert!(values.contains(&("Last Send", "Never")));
    }

    #[test]
    fn a_label_says_what_qt_says_about_it() {
        let peers = table(&format!("[{}]", core_row()));
        let tip = |label: &str, stock: bool| {
            let fields = peers.rows()[0].detail(&EN, NOW, stock);
            let field = fields.into_iter().find(|f| f.label.source == label);
            field.expect("the field").tip
        };
        assert_eq!(
            tip("Transport", false).as_deref(),
            Some(
                "The transport layer version: \n• detecting: peer could be v1 or v2\n\
                 • v1: unencrypted, plaintext transport protocol\n• v2: BIP324 encrypted transport protocol"
            )
        );
        let kinds = tip("Direction/Type", false).expect("a tooltip");
        assert_eq!(kinds.lines().count(), 8);
        assert!(kinds.contains("RPC addnode or \u{2011}addnode/\u{2011}connect configuration"));
        assert_eq!(
            tip("High Bandwidth", false).as_deref(),
            Some(
                "High bandwidth BIP152 compact block relay: \n\
                 • \"To\" – we selected the peer for high bandwidth relay\n\
                 • \"From\" – the peer selected us for high bandwidth relay\n\
                 • \"No\" – no high bandwidth relay selected"
            )
        );
        assert_eq!(tip("Version", false), None);
        assert_eq!(tip("Synced Blocks", false), None);
        assert!(tip("Synced Blocks", true).is_some());
        assert!(tip("Addresses Rate-Limited", false).is_some());
    }

    #[test]
    fn a_peer_cannot_write_into_the_window() {
        let peers = table(
            r#"[{"id":1,"addr":"a\u202eb","subver":"/ä\u202e<b>x</b>\n/","connection_type":"n\u0007ew"}]"#,
        );
        let peer = &peers.rows()[0];
        assert_eq!(peer.cell(&EN, Column::Address, NOW), "a\u{fffd}b");
        assert_eq!(peer.cell(&EN, Column::UserAgent, NOW), "/bx/b/");
        assert_eq!(peer.cell(&EN, Column::Type, NOW), "n\u{fffd}ew");
    }

    #[test]
    fn each_column_sorts_as_in_core() {
        let mut peers = table(
            r#"[{"id":1,"addr":"b","inbound":false,"connection_type":"manual","network":"onion","conntime":30,
                 "minping":0.5,"bytessent":5,"bytesrecv":1,"subver":"/b/"},
                {"id":2,"addr":"a","inbound":true,"connection_type":"inbound","network":"ipv4","conntime":10,
                 "bytessent":7,"bytesrecv":1,"subver":"/B/"},
                {"id":3,"addr":"c","inbound":false,"connection_type":"feeler","network":"ipv6","conntime":20,
                 "minping":0.1,"bytessent":6,"bytesrecv":0,"subver":"/b/"}]"#,
        );
        // As a table of Qt starts: the newest connection first.
        assert_eq!(peers.order(), (Column::Peer, true));
        assert_eq!(ids(&peers), [3, 2, 1]);
        for (column, order) in [
            (Column::Age, [1, 3, 2]),
            (Column::Address, [2, 1, 3]),
            (Column::Direction, [2, 1, 3]),
            (Column::Type, [2, 1, 3]),
            (Column::Network, [2, 3, 1]),
            // The one without a ping is the last.
            (Column::Ping, [3, 1, 2]),
            (Column::Sent, [1, 3, 2]),
            (Column::Received, [3, 1, 2]),
            (Column::UserAgent, [2, 1, 3]),
            (Column::Peer, [1, 2, 3]),
        ] {
            peers.sort_by(column);
            assert_eq!(ids(&peers), order, "{column:?}");
            assert_eq!(peers.order(), (column, false));
        }
        // Again turns it round; equal rows keep the node's order.
        peers.sort_by(Column::UserAgent);
        peers.sort_by(Column::UserAgent);
        assert_eq!(ids(&peers), [1, 3, 2]);
        // An update keeps the order that was chosen.
        peers.update(&json(
            r#"[{"id":5,"subver":"/a/"},{"id":4,"subver":"/z/"}]"#,
        ));
        assert_eq!(ids(&peers), [4, 5]);
    }

    #[test]
    fn what_a_click_does_is_done_to_the_chosen_rows() {
        let rows = r#"[{"id":1,"addr":"203.0.113.4:8333"},{"id":2,"addr":"[2001:db8::1]:8333"},
                       {"id":3,"addr":"203.0.113.4:18333"},{"id":4,"addr":"abc.onion:8333"},
                       {"id":5,"addr":"seed.example"}]"#;
        let mut peers = table(rows);
        assert_eq!(peers.detailed(), None);
        assert_eq!(peers.address(), None);
        assert_eq!(peers.disconnect(), []);
        peers.pick(2, Pick::Only);
        assert_eq!(peers.detailed().map(|peer| peer.id), Some(2));
        assert_eq!(peers.address(), Some("[2001:db8::1]:8333"));
        // The table has the newest first: 5 4 3 2 1.
        peers.pick(4, Pick::Range);
        assert!([4, 3, 2].into_iter().all(|id| peers.is_chosen(id)));
        assert_eq!(peers.detailed(), None);
        assert_eq!(peers.address(), Some("abc.onion:8333"));

        let disconnect = |id| Call::new("disconnectnode", [Value::str(""), Value::int(id)]);
        assert_eq!(peers.disconnect(), [4, 3, 2].map(disconnect));
        // Done, and not twice.
        assert_eq!(peers.disconnect(), []);

        let ban = |host: &str| {
            let args = [Value::str(host), Value::str("add"), Value::int(3600)];
            Call::new("setban", args)
        };
        // Two connections of one address are one ban.
        peers.pick(1, Pick::Only);
        peers.pick(3, Pick::Toggle);
        assert_eq!(peers.ban(3600), [ban("203.0.113.4")]);
        assert_eq!(peers.ban(3600), []);
        peers.pick_all();
        assert_eq!(
            peers.ban(3600),
            ["2001:db8::1", "203.0.113.4", "abc.onion", "seed.example"].map(ban)
        );

        // One that is gone is no longer chosen.
        peers.pick(4, Pick::Only);
        peers.pick(5, Pick::Toggle);
        peers.update(&json(r#"[{"id":4,"addr":"abc.onion:8333"},{"id":6}]"#));
        assert_eq!(peers.detailed().map(|peer| peer.id), Some(4));
        peers.pick(4, Pick::Only);
        assert_eq!(peers.current(), Some(1));
        assert_eq!(peers.step(-1, false), Some(0));
        assert_eq!(peers.detailed().map(|peer| peer.id), Some(6));
        assert_eq!(peers.current(), Some(0));
    }

    #[test]
    fn a_number_that_another_peer_has_now_is_not_chosen() {
        let mut peers =
            table(r#"[{"id":1,"addr":"a","conntime":10},{"id":2,"addr":"b","conntime":11}]"#);
        peers.pick_all();
        // The node was started again between two answers.
        peers.update(&json(
            r#"[{"id":1,"addr":"c","conntime":90},{"id":2,"addr":"b","conntime":11}]"#,
        ));
        assert_eq!(peers.detailed().map(|peer| peer.id), Some(2));
        let calls = peers.disconnect();
        assert_eq!(
            calls,
            [Call::new("disconnectnode", [Value::str(""), Value::int(2)])]
        );
    }

    #[test]
    fn bans_are_listed_sorted_and_lifted() {
        let mut bans = Bans::default();
        assert_eq!(bans.lift(), None);
        bans.update(&json(
            r#"[{"address":"203.0.113.0/24","ban_created":1,"banned_until":20,"time_remaining":5},{},
                {"address":"100.64.0.0/10","banned_until":10},{"address":"9.9.9.9/32","banned_until":30}]"#,
        ));
        let subnets = |bans: &Bans| -> Vec<String> {
            bans.rows().iter().map(|ban| ban.subnet.clone()).collect()
        };
        assert_eq!(bans.order(), (BanColumn::Netmask, true));
        assert_eq!(
            subnets(&bans),
            ["9.9.9.9/32", "203.0.113.0/24", "100.64.0.0/10"]
        );
        bans.sort_by(BanColumn::Until);
        assert_eq!(
            subnets(&bans),
            ["100.64.0.0/10", "203.0.113.0/24", "9.9.9.9/32"]
        );
        bans.sort_by(BanColumn::Until);
        assert_eq!(bans.order(), (BanColumn::Until, true));
        assert_eq!(bans.rows()[0].until, 30);

        bans.pick("203.0.113.0/24");
        assert_eq!(bans.chosen(), Some("203.0.113.0/24"));
        let args = [Value::str("203.0.113.0/24"), Value::str("remove")];
        assert_eq!(bans.lift(), Some(Call::new("setban", args)));
        assert_eq!(bans.chosen(), None);
        bans.pick("9.9.9.9/32");
        bans.update(&json("[]"));
        assert_eq!(bans.chosen(), None);
        assert_eq!(
            BAN_TIMES.map(|(_, seconds)| seconds),
            [3_600, 86_400, 604_800, 31_536_000]
        );
    }
}
