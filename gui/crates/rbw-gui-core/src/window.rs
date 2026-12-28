//! The node window: what it holds, and what it asks for when (`core:src/qt/rpcconsole.cpp`, `spec/08-gui.md` §5).
//!
//! Qt runs in the node's process and is told of a change. A client has to ask. It asks for what is on the screen, not
//! faster than GU-501 allows, one question of a kind at a time and two calls in all: the node answers sixteen at once,
//! and others need it too. A command of the console does not wait for them, and takes one of the two places.
//!
//! Nothing is asked here. [`Window::due`] says what to ask, the program asks it where it may wait, and gives the
//! answer to [`Window::heard`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use rbw_json::Value;

use crate::Now;
use crate::console::{Answer, Console, Failure, Submit};
use crate::format::{self, LocalTime};
use crate::health::{self, Metrics, Progress, Ready};
use crate::info::{Group, Information};
use crate::peers::{Bans, Peers};
use crate::rpc::{self, Call, ChainInfo, MempoolInfo, NetworkInfo, Totals, int, text};
use crate::status::{self, Bar, Signal, Source, Sync, Tip};
use crate::text::{Msg, Tr};
use crate::texts::{node_window as texts, own};
use crate::traffic::Traffic;

/// How many calls may wait for an answer.
const CALLS: usize = 2;

/// A tab of the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    /// What the node is and does.
    Information,
    /// The RPC console.
    Console,
    /// The traffic graph.
    Traffic,
    /// The peers and the banned ones.
    Peers,
}

impl Tab {
    /// The tabs in the window's order.
    pub const ALL: [Tab; 4] = [Tab::Information, Tab::Console, Tab::Traffic, Tab::Peers];

    /// The title, with the letter that Alt chooses it by.
    #[must_use]
    pub const fn title(self) -> &'static Msg {
        match self {
            Tab::Information => &texts::TAB_INFORMATION,
            Tab::Console => &texts::TAB_CONSOLE,
            Tab::Traffic => &texts::TAB_TRAFFIC,
            Tab::Peers => &texts::TAB_PEERS,
        }
    }

    /// The keys that open it.
    #[must_use]
    pub const fn keys(self) -> &'static Msg {
        match self {
            Tab::Information => &texts::TAB_INFORMATION_KEYS,
            Tab::Console => &texts::TAB_CONSOLE_KEYS,
            Tab::Traffic => &texts::TAB_TRAFFIC_KEYS,
            Tab::Peers => &texts::TAB_PEERS_KEYS,
        }
    }
}

/// A kind of question. Of two that are due the one that waits longer is asked first, and else the one that stands
/// first here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Ask {
    /// What the user clicked.
    Action,
    /// `getblockchaininfo`, which also says whether the node answers at all.
    Chain,
    /// `getnetworkinfo`.
    Network,
    /// `help`.
    Help,
    /// `getpeerinfo`.
    Peers,
    /// `listbanned`.
    Bans,
    /// `getnettotals`.
    Totals,
    /// `getmempoolinfo`.
    Mempool,
    /// `uptime`.
    Uptime,
    /// `getrpcinfo`, for the place of the log.
    LogFile,
    /// `getchaintips`, for the hash of the best header.
    Tips,
    /// `getblockheader`, for its time.
    Header,
    /// The route `/readyz`.
    Ready,
    /// The route `/progress`.
    Progress,
    /// The route `/metrics`.
    Metrics,
}

impl Ask {
    const ALL: [Ask; 15] = [
        Ask::Action,
        Ask::Chain,
        Ask::Network,
        Ask::Help,
        Ask::Peers,
        Ask::Bans,
        Ask::Totals,
        Ask::Mempool,
        Ask::Uptime,
        Ask::LogFile,
        Ask::Tips,
        Ask::Header,
        Ask::Ready,
        Ask::Progress,
        Ask::Metrics,
    ];

    const fn is_call(self) -> bool {
        !matches!(self, Ask::Ready | Ask::Progress | Ask::Metrics)
    }
}

/// What the program is to ask.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// A call of the endpoint.
    Call(Call),
    /// A route of the node's health listener.
    Get(&'static str),
}

/// What came back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// Of a call.
    Call(Result<Value, Failure>),
    /// The status and the body of a route's answer, `None` when nobody answered.
    Get(Option<(u16, Vec<u8>)>),
}

/// Whether the endpoint answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Link {
    /// It did not yet, or does not any more, for this reason.
    Down(Option<String>),
    /// It says that it is starting, in its words: Core while it reads its chain, ours while the node catches up.
    Starting(String),
    /// It does.
    Up,
}

/// The header with the most work, when it is not the last block's.
#[derive(Clone, Debug, PartialEq, Eq)]
struct BestHeader {
    /// The height that was said when it was asked for, `None` when it is to be asked for again.
    height: Option<i64>,
    /// Its hash, as long as nobody was asked for its time.
    hash: Option<String>,
    time: Option<i64>,
}

/// What the program knows of itself.
#[derive(Clone, Debug, Default)]
pub struct About {
    /// The name it goes by.
    pub client: String,
    /// Its version.
    pub version: String,
    /// The chain that the node is to be on, by the name the node gives it.
    pub chain: Option<String>,
    /// The data directory, when the launcher said it.
    pub datadir: Option<String>,
    /// The directory of the blocks, likewise.
    pub blocksdir: Option<String>,
    /// The node's health routes can be asked.
    pub health_routes: bool,
    /// It shows wallets.
    pub wallets: bool,
    /// The console's font as it was stored, in points.
    pub font_size: Option<u16>,
}

/// The window's state.
#[derive(Clone, Debug)]
pub struct Window {
    /// The tab that is open.
    pub tab: Tab,
    /// It can be seen.
    pub visible: bool,
    /// The console tab.
    pub console: Console,
    /// The traffic tab.
    pub traffic: Traffic,
    /// The peers table.
    pub peers: Peers,
    /// The table of banned addresses.
    pub bans: Bans,
    /// The status bar's and the overlay's part.
    pub sync: Sync,
    info: Information,
    link: Link,
    methods: BTreeSet<String>,
    log_file: Option<String>,
    totals: Option<Totals>,
    best_header: Option<BestHeader>,
    health_routes: bool,
    ready: Option<Ready>,
    progress: Option<Progress>,
    metrics: Option<Metrics>,
    /// What the user clicked and is not asked yet.
    actions: VecDeque<Call>,
    problem: Option<String>,
    /// When each question was asked last.
    asked: BTreeMap<Ask, i64>,
    waiting: BTreeSet<Ask>,
    /// The questions whose last answer was none.
    failed: BTreeSet<Ask>,
    /// The console's command runs.
    executing: bool,
    client: String,
    chain: Option<String>,
}

impl Window {
    /// The window before anything was heard.
    #[must_use]
    pub fn new(tr: &Tr, now: LocalTime, about: About) -> Window {
        // Qt takes the size of the system's font, which this crate does not know.
        const FONT_SIZE: u16 = 10;
        let font_size = about.font_size.unwrap_or(FONT_SIZE);
        Window {
            tab: Tab::Information,
            visible: true,
            console: Console::new(tr, now, &about.client, font_size),
            traffic: Traffic::default(),
            peers: Peers::default(),
            bans: Bans::default(),
            sync: Sync::new(about.wallets),
            info: Information {
                version: about.version,
                datadir: about.datadir,
                blocksdir: about.blocksdir,
                ..Information::default()
            },
            link: Link::Down(None),
            methods: BTreeSet::new(),
            log_file: None,
            totals: None,
            best_header: None,
            health_routes: about.health_routes,
            ready: None,
            progress: None,
            metrics: None,
            actions: VecDeque::new(),
            problem: None,
            asked: BTreeMap::new(),
            waiting: BTreeSet::new(),
            failed: BTreeSet::new(),
            executing: false,
            client: about.client,
            chain: about.chain,
        }
    }

    /// How long a question's answer is good for, in milliseconds; `None` when nobody needs one.
    fn every(&self, ask: Ask) -> Option<i64> {
        const SECOND: i64 = 1000;
        const ONCE: i64 = i64::MAX;
        let up = self.link == Link::Up;
        let on = |tab| up && self.visible && self.tab == tab;
        let (needed, every) = match ask {
            Ask::Action => (up && !self.actions.is_empty(), 0),
            Ask::Chain => (true, 2 * SECOND),
            Ask::Network => (up, 2 * SECOND),
            Ask::Help | Ask::LogFile if self.failed.contains(&ask) => (up, 30 * SECOND),
            Ask::Help | Ask::LogFile => (up, ONCE),
            Ask::Peers => (on(Tab::Peers), SECOND),
            Ask::Bans => (on(Tab::Peers) && self.can("listbanned"), 10 * SECOND),
            // Qt's graph goes on while another tab is open.
            Ask::Totals => (up, self.traffic.interval().as_millis() as i64),
            Ask::Mempool => (on(Tab::Information), 2 * SECOND),
            Ask::Uptime => (on(Tab::Information), 30 * SECOND),
            // Core goes through its whole index of blocks for this one.
            Ask::Tips => (up && self.lacks_header(), 10 * SECOND),
            Ask::Header => {
                let best = self.best_header.as_ref();
                (
                    up && best.is_some_and(|best| best.hash.is_some()),
                    2 * SECOND,
                )
            }
            Ask::Ready => (self.health_routes, 5 * SECOND),
            Ask::Progress => {
                let stage = self
                    .progress
                    .as_ref()
                    .and_then(|progress| progress.stage.as_ref());
                let busy = !up || stage.is_some();
                let every = if busy && self.visible {
                    SECOND
                } else {
                    5 * SECOND
                };
                (self.health_routes, every)
            }
            Ask::Metrics => (
                self.health_routes && (!up || on(Tab::Information)),
                5 * SECOND,
            ),
        };
        needed.then_some(every)
    }

    /// The best header is not the last block, and which one it is was not heard since.
    fn lacks_header(&self) -> bool {
        self.info.chain.as_ref().is_some_and(|chain| {
            let best = self.best_header.as_ref();
            let known = best.and_then(|best| best.height);
            chain.headers > chain.blocks && known != Some(chain.headers)
        })
    }

    /// When a question is due, `None` when it is not needed or an answer is on its way.
    fn at(&self, ask: Ask) -> Option<i64> {
        let every = self.every(ask)?;
        if self.waiting.contains(&ask) {
            return None;
        }
        let asked = self.asked.get(&ask);
        Some(asked.map_or(i64::MIN, |asked| asked.saturating_add(every)))
    }

    /// Whether one more call may wait for an answer.
    fn free(&self) -> usize {
        let polls = self.waiting.iter().filter(|ask| ask.is_call()).count();
        CALLS.saturating_sub(polls + usize::from(self.executing))
    }

    /// What to ask now. It counts as asked: the program has to give an answer to [`Window::heard`] for each.
    pub fn due(&mut self, now: Now) -> Vec<(Ask, Request)> {
        let due = |ask: Ask| self.at(ask).filter(|at| *at <= now.millis);
        let mut asks: Vec<(i64, Ask)> = Ask::ALL
            .into_iter()
            .filter_map(|ask| Some((due(ask)?, ask)))
            .collect();
        asks.sort_unstable();
        let mut free = self.free();
        asks.retain(|(_, ask)| {
            let may = !ask.is_call() || free > 0;
            free -= usize::from(may && ask.is_call());
            may
        });
        let mut out = Vec::new();
        for (_, ask) in asks {
            let Some(request) = self.request(ask) else {
                continue;
            };
            self.asked.insert(ask, now.millis);
            self.waiting.insert(ask);
            out.push((ask, request));
        }
        out
    }

    /// When [`Window::due`] has something next, by the clock that nobody sets. `None`: not before an answer came.
    #[must_use]
    pub fn next(&self) -> Option<i64> {
        let may = |ask: &Ask| !ask.is_call() || self.free() > 0;
        let asks = Ask::ALL.into_iter().filter(may);
        asks.filter_map(|ask| self.at(ask)).min()
    }

    fn request(&mut self, ask: Ask) -> Option<Request> {
        let method = match ask {
            Ask::Action => return self.actions.pop_front().map(Request::Call),
            Ask::Header => {
                let hash = self.best_header.as_mut()?.hash.take()?;
                let call = Call::new("getblockheader", [Value::str(hash)]);
                return Some(Request::Call(call));
            }
            Ask::Ready => return Some(Request::Get("/readyz")),
            Ask::Progress => return Some(Request::Get("/progress")),
            Ask::Metrics => return Some(Request::Get("/metrics")),
            Ask::Chain => "getblockchaininfo",
            Ask::Network => "getnetworkinfo",
            Ask::Help => "help",
            Ask::Peers => "getpeerinfo",
            Ask::Bans => "listbanned",
            Ask::Totals => "getnettotals",
            Ask::Mempool => "getmempoolinfo",
            Ask::Uptime => "uptime",
            Ask::LogFile => "getrpcinfo",
            Ask::Tips => "getchaintips",
        };
        Some(Request::Call(Call::new(method, [])))
    }

    /// An answer came.
    pub fn heard(&mut self, ask: Ask, reply: Reply, now: Now) {
        self.waiting.remove(&ask);
        if matches!(reply, Reply::Call(Err(_))) {
            self.failed.insert(ask);
        } else {
            self.failed.remove(&ask);
        }
        if ask == Ask::Action {
            // What the user did is to be seen at once. The node may have done it without an answer that arrived.
            for ask in [Ask::Peers, Ask::Bans, Ask::Network] {
                self.asked.remove(&ask);
            }
        }
        match reply {
            Reply::Call(Ok(result)) => self.heard_result(ask, &result, now),
            Reply::Call(Err(failure)) => self.heard_failure(ask, failure),
            Reply::Get(answer) => self.heard_route(ask, answer, now),
        }
        self.info.catching_up = match self.link {
            Link::Starting(_) => Some(self.metrics.clone().unwrap_or_default()),
            Link::Down(_) | Link::Up => None,
        };
        let (ready, progress) = (self.ready.clone(), self.progress.as_ref());
        self.sync.heard(self.tip(), ready, progress, now);
    }

    fn heard_result(&mut self, ask: Ask, result: &Value, now: Now) {
        match ask {
            Ask::Chain => {
                self.link = Link::Up;
                self.info.chain = ChainInfo::read(result);
            }
            Ask::Network => {
                let network = NetworkInfo::read(result);
                self.info.stock = network.is_stock();
                self.info.network = Some(network);
            }
            Ask::Help => {
                let help = result.get_str_bytes().unwrap_or_default();
                let help = String::from_utf8_lossy(help);
                self.console.learn(&help);
                self.methods = rpc::methods(&help).map(str::to_owned).collect();
            }
            Ask::Peers => self.peers.update(result),
            Ask::Bans => self.bans.update(result),
            Ask::Totals => self.heard_totals(Totals::read(result)),
            Ask::Mempool => self.info.mempool = MempoolInfo::read(result),
            Ask::Uptime => {
                if let Some(uptime) = int(result) {
                    self.info.heard_uptime(uptime, now.unix());
                }
            }
            Ask::LogFile => self.log_file = text(result.find_value("logpath")),
            Ask::Tips => {
                // The time stays until there is a newer one: how far the headers are is said with it meanwhile.
                let time = self.best_header.take().and_then(|best| best.time);
                let chain = self.info.chain.as_ref();
                self.best_header = chain.map(|chain| BestHeader {
                    height: Some(chain.headers),
                    hash: rpc::best_header(result),
                    time,
                });
                self.asked.remove(&Ask::Header);
            }
            // Perhaps not of the newest one: that one's hash is there then, and is asked for next.
            Ask::Header => {
                if let Some(best) = &mut self.best_header {
                    best.time = int(result.find_value("time")).or(best.time);
                }
            }
            Ask::Action | Ask::Ready | Ask::Progress | Ask::Metrics => {}
        }
    }

    fn heard_failure(&mut self, ask: Ask, failure: Failure) {
        let (code, why) = match failure {
            Failure::Rpc(error) => rpc::error(&error),
            Failure::Local(why) => (None, format::clean(why.as_bytes())),
        };
        match ask {
            Ask::Chain => {
                if !self.actions.is_empty() {
                    self.actions.clear();
                    self.problem = Some(why.clone());
                }
                self.link = if code == Some(rpc::STARTING) {
                    Link::Starting(why)
                } else {
                    Link::Down(Some(why))
                };
                // Another node may be there the next time.
                for ask in [Ask::Help, Ask::LogFile, Ask::Uptime, Ask::Tips] {
                    self.asked.remove(&ask);
                }
                self.best_header = None;
            }
            Ask::Action => self.problem = Some(why),
            Ask::Header => {
                if let Some(best) = self.best_header.as_mut().filter(|best| best.hash.is_none()) {
                    // A reorganisation may have come in between, to a chain of the same height too.
                    best.height = None;
                }
            }
            // They are asked again.
            _ => {}
        }
    }

    fn heard_route(&mut self, ask: Ask, answer: Option<(u16, Vec<u8>)>, now: Now) {
        let body = |answer: Option<(u16, Vec<u8>)>| {
            answer
                .filter(|(status, _)| *status == 200)
                .map(|(_, body)| body)
        };
        match ask {
            Ask::Ready => {
                let known = self.ready.take();
                self.ready = answer.and_then(|(status, body)| Ready::read(status, &body, known));
            }
            Ask::Progress => {
                self.progress = body(answer).and_then(|body| Progress::read(&body));
            }
            Ask::Metrics => {
                self.metrics = body(answer).map(|body| Metrics::read(&body));
                let metrics = self.metrics.as_ref().filter(|_| self.link != Link::Up);
                self.heard_totals(metrics.and_then(|metrics| {
                    Some(Totals {
                        received: metrics.count("rbitcoin_network_receive_bytes_total")?,
                        sent: metrics.count("rbitcoin_network_transmit_bytes_total")?,
                        at: now.unix_millis,
                    })
                }));
            }
            _ => {}
        }
    }

    fn heard_totals(&mut self, totals: Option<Totals>) {
        if let Some(totals) = totals {
            self.traffic.add(totals);
            self.totals = Some(totals);
        }
    }

    fn tip(&self) -> Option<Tip> {
        if self.link == Link::Up {
            let time = self.best_header.as_ref().and_then(|best| best.time);
            let chain = self.info.chain.as_ref();
            return chain.map(|chain| Tip::of_chain(chain, time));
        }
        self.metrics.as_ref().and_then(Tip::of_metrics)
    }

    /// Whether the endpoint has a method. What needs one that it has not is shown disabled, with the reason (GU-506).
    #[must_use]
    pub fn can(&self, method: &str) -> bool {
        self.methods.contains(method)
    }

    /// Whether the endpoint answers.
    #[must_use]
    pub fn link(&self) -> &Link {
        &self.link
    }

    /// Where the endpoint writes its log.
    #[must_use]
    pub fn log_file(&self) -> Option<&str> {
        self.log_file.as_deref()
    }

    /// What the user did last and did not work, once: for a dialog.
    pub fn problem(&mut self) -> Option<String> {
        self.problem.take()
    }

    /// Takes what the user clicked. While nobody answers it is refused and not kept: the rows are those from before,
    /// and their numbers may be other peers' when somebody does.
    fn act(&mut self, calls: impl IntoIterator<Item = Call>) {
        let mut calls = calls.into_iter().peekable();
        match &self.link {
            Link::Up => self.actions.extend(calls),
            Link::Starting(why) | Link::Down(Some(why)) if calls.peek().is_some() => {
                self.problem = Some(why.clone());
            }
            Link::Starting(_) | Link::Down(_) => {}
        }
    }

    /// `&Disconnect`.
    pub fn disconnect_peers(&mut self) {
        let calls = self.peers.disconnect();
        self.act(calls);
    }

    /// An entry of `Ban for`.
    pub fn ban_peers(&mut self, seconds: i64) {
        let calls = self.peers.ban(seconds);
        self.act(calls);
    }

    /// `&Unban`.
    pub fn unban(&mut self) {
        let call = self.bans.lift();
        self.act(call);
    }

    /// `Disable network activity` or `Enable network activity`.
    pub fn switch_network(&mut self) {
        let active = Value::bool(!self.network_is_active());
        self.act([Call::new("setnetworkactive", [active])]);
    }

    /// Whether the user has the network on.
    #[must_use]
    pub fn network_is_active(&self) -> bool {
        let network = self.info.network.as_ref();
        network.is_none_or(|network| network.active)
    }

    /// Enter was pressed in the console, see [`Console::submit`].
    pub fn submit(&mut self, tr: &Tr, now: LocalTime, wallet: Option<&str>) -> Submit {
        let submit = self.console.submit(tr, now, wallet);
        self.executing |= matches!(submit, Submit::Run(_));
        submit
    }

    /// The console's command is done, see [`Console::answered`].
    pub fn answered(&mut self, tr: &Tr, now: LocalTime, answer: Answer) {
        self.console.answered(tr, now, answer);
        self.executing = false;
        // It may have changed what is on the screen.
        for ask in [Ask::Peers, Ask::Bans, Ask::Network] {
            self.asked.remove(&ask);
        }
    }

    /// The title (`core:src/qt/rpcconsole.cpp:1376-1384`): it names every chain but the main one.
    #[must_use]
    pub fn title(&self, tr: &Tr) -> String {
        match self.chain() {
            None | Some("main") => tr.text(&texts::TITLE).to_owned(),
            Some(chain) => tr.with(&texts::TITLE_ON, &[chain]),
        }
    }

    /// The title of the main window, which is this one while there are no wallets
    /// (`core:src/qt/bitcoingui.cpp:1546-1561`).
    #[must_use]
    pub fn main_title(&self) -> String {
        match self.chain() {
            None | Some("main") => self.client.clone(),
            Some(chain) => format!("{} - [{chain}]", self.client),
        }
    }

    /// The chain: the one that the node says, and before it says so the one that was asked for.
    fn chain(&self) -> Option<&str> {
        let said = self.info.chain.as_ref().map(|chain| &chain.chain);
        said.or(self.chain.as_ref()).map(String::as_str)
    }

    /// What the endpoint's node warns of (`core:src/qt/rpcconsole.cpp:1370-1374`). Qt draws a line between two of them.
    #[must_use]
    pub fn warnings(&self) -> String {
        let network = self.info.network.as_ref();
        network
            .map(|network| network.warnings.join("\n"))
            .unwrap_or_default()
    }

    /// The user agent that the endpoint's node gives itself.
    #[must_use]
    pub fn user_agent(&self) -> Option<&str> {
        self.info.network.as_ref()?.user_agent.as_deref()
    }

    /// Whether the endpoint's node is the stock node, whose peers say some things in another way.
    #[must_use]
    pub fn is_stock(&self) -> bool {
        self.info.stock
    }

    /// The Information tab, with what only this node says under it (GU-507).
    #[must_use]
    pub fn information(&self, tr: &Tr, local: &dyn Fn(i64) -> LocalTime) -> Vec<Group> {
        let mut groups = self.info.groups(tr, local);
        let fields = health::fields(
            tr,
            self.ready.as_ref(),
            self.progress.as_ref(),
            self.metrics.as_ref(),
        );
        if !fields.is_empty() {
            groups.push(Group {
                title: &own::THIS_NODE,
                fields,
            });
        }
        groups
    }

    /// `Totals`: received and sent.
    #[must_use]
    pub fn totals(&self, tr: &Tr) -> Option<(String, String)> {
        let totals = self.totals?;
        Some((
            format::bytes(tr, totals.received),
            format::bytes(tr, totals.sent),
        ))
    }

    /// What stands in the Peers tab in place of the table while the node catches up (GU-505).
    #[must_use]
    pub fn no_peers(&self, tr: &Tr) -> Option<&'static str> {
        matches!(self.link, Link::Starting(_)).then(|| tr.text(&own::NOT_CAUGHT_UP))
    }

    /// The number of connections, from what answers.
    fn connections(&self) -> u32 {
        if self.link == Link::Up {
            let network = self.info.network.as_ref();
            let connections = network.and_then(|network| network.connections);
            return connections.map_or(0, |(all, _, _)| all);
        }
        let count = |way: &str| {
            let series = format!("rbitcoin_connections{{direction=\"{way}\"}}");
            self.metrics.as_ref()?.count(&series)
        };
        let all = count("in")
            .unwrap_or(0)
            .saturating_add(count("out").unwrap_or(0));
        u32::try_from(all).unwrap_or(u32::MAX)
    }

    /// The status bar's symbol for the connections, with its tooltip.
    #[must_use]
    pub fn signal(&self, tr: &Tr) -> (Signal, String) {
        status::connections(tr, self.network_is_active(), self.connections())
    }

    /// The tooltip of its symbol for the proxy, when there is one.
    #[must_use]
    pub fn proxy(&self, tr: &Tr) -> Option<String> {
        status::proxy(tr, self.info.network.as_ref()?)
    }

    /// The status bar's text and progress.
    #[must_use]
    pub fn bar(&self, tr: &Tr, now: Now) -> Bar {
        let source = Source::of(self.connections(), self.progress.as_ref());
        let mut bar = self.sync.bar(tr, source, now.unix());
        // Where the health routes say more, theirs stands.
        let says = match &self.link {
            Link::Starting(why) if self.progress.is_none() => Some(why.clone()),
            Link::Down(Some(why)) if self.progress.is_none() => {
                Some(tr.with(&own::NO_ANSWER, &[why]))
            }
            _ => None,
        };
        if let Some(says) = says {
            let (_, behind, part) = bar.progress.unwrap_or_default();
            bar.progress = Some((says, behind, part));
        }
        bar
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edit::Action;
    use crate::select::Pick;

    const EN: Tr = Tr::english();
    /// The time of the last block, in seconds.
    const TIP: i64 = 1_700_000_000;
    const LOCAL: LocalTime = LocalTime {
        year: 2023,
        month: 11,
        day: 14,
        weekday: 1,
        hour: 22,
        minute: 13,
        second: 20,
    };

    fn local(_: i64) -> LocalTime {
        LOCAL
    }

    /// So many milliseconds after the program started, which was a minute after the last block.
    fn at(millis: i64) -> Now {
        Now {
            unix_millis: (TIP + 60) * 1000 + millis,
            millis,
        }
    }

    fn window(health_routes: bool) -> Window {
        let about = About {
            client: "rbitcoin-wallet".to_owned(),
            version: "v0.1.0".to_owned(),
            // The node of these tests says another one, so that it is seen whose word counts.
            chain: Some("regtest".to_owned()),
            health_routes,
            ..About::default()
        };
        Window::new(&EN, LOCAL, about)
    }

    fn json(text: &str) -> Value {
        Value::read(text).expect("JSON")
    }

    fn error(code: i64, message: &str) -> Reply {
        let error = json(&format!(r#"{{"code":{code},"message":"{message}"}}"#));
        Reply::Call(Err(Failure::Rpc(error)))
    }

    const HELP: &str = "== Network ==\ndisconnectnode ( \"address\" nodeid )\ngetpeerinfo\nlistbanned\n\
                        setban \"subnet\" \"command\" ( bantime absolute )\nsetnetworkactive state";

    /// What Core answers when it has caught up.
    fn core(request: &Request) -> Reply {
        let Request::Call(call) = request else {
            return Reply::Get(None);
        };
        let reply = match call.method {
            "getblockchaininfo" => {
                r#"{"chain":"signet","blocks":9,"headers":9,"time":1700000000,"verificationprogress":1.0}"#
            }
            "getnetworkinfo" => {
                r#"{"subversion":"/Satoshi:32.1.0/","connections":8,"connections_in":0,"connections_out":8,
                    "networkactive":true,"warnings":["This is one.","This is another."]}"#
            }
            "help" => return Reply::Call(Ok(Value::str(HELP))),
            "getpeerinfo" => {
                r#"[{"id":1,"addr":"203.0.113.4:8333"},{"id":2,"addr":"203.0.113.5:8333"}]"#
            }
            "listbanned" => r#"[{"address":"203.0.113.6/32","banned_until":9}]"#,
            "getnettotals" => r#"{"totalbytesrecv":1500,"totalbytessent":10,"timemillis":5}"#,
            "getmempoolinfo" => r#"{"size":1,"usage":1000,"maxmempool":300000000}"#,
            "uptime" => "60",
            "getrpcinfo" => r#"{"active_commands":[],"logpath":"/srv/node/debug.log"}"#,
            "getchaintips" => r#"[{"height":99,"hash":"aa","status":"headers-only"}]"#,
            "getblockheader" => r#"{"time":1699000000}"#,
            _ => "null",
        };
        Reply::Call(Ok(json(reply)))
    }

    /// Lets the window ask until it has nothing to ask at this time, and says what it asked.
    fn settle(window: &mut Window, now: Now, answer: &dyn Fn(&Request) -> Reply) -> Vec<Ask> {
        let mut asked = Vec::new();
        loop {
            let due = window.due(now);
            if due.is_empty() {
                return asked;
            }
            for (ask, request) in due {
                window.heard(ask, answer(&request), now);
                asked.push(ask);
            }
        }
    }

    #[test]
    fn at_the_start_it_asks_what_the_open_tab_shows() {
        let mut window = window(false);
        assert_eq!(window.main_title(), "rbitcoin-wallet - [regtest]");
        assert_eq!(window.title(&EN), "Node window - [regtest]");
        assert_eq!(
            (window.warnings(), window.user_agent()),
            (String::new(), None)
        );
        // Whether anybody answers comes first, and alone.
        let due = window.due(at(0));
        let chain = Request::Call(Call::new("getblockchaininfo", []));
        assert_eq!(due, [(Ask::Chain, chain.clone())]);
        assert_eq!(window.due(at(0)), []);
        window.heard(Ask::Chain, core(&chain), at(0));
        assert_eq!(window.link(), &Link::Up);
        assert_eq!(
            settle(&mut window, at(0), &core),
            [
                Ask::Network,
                Ask::Help,
                Ask::Totals,
                Ask::Mempool,
                Ask::Uptime,
                Ask::LogFile,
            ]
        );
        assert_eq!(window.title(&EN), "Node window - [signet]");
        assert_eq!(window.main_title(), "rbitcoin-wallet - [signet]");
        assert_eq!(window.warnings(), "This is one.\nThis is another.");
        assert_eq!(window.user_agent(), Some("/Satoshi:32.1.0/"));
        assert!(!window.is_stock());
        assert_eq!(window.log_file(), Some("/srv/node/debug.log"));
        assert_eq!(
            window.totals(&EN),
            Some(("1 kB".to_owned(), "10 B".to_owned()))
        );
        assert_eq!(
            window.signal(&EN).1,
            "8 active connections to Bitcoin network.\nClick for more actions."
        );
        assert!(window.can("setban") && !window.can("walletpassphrase"));
        assert_eq!(window.bar(&EN, at(0)).progress, None);
        assert_eq!(window.no_peers(&EN), None);
        // Core has no health routes, so nothing is said of them.
        assert_eq!(window.information(&EN, &local).len(), 4);

        window.tab = Tab::Peers;
        assert_eq!(settle(&mut window, at(1), &core), [Ask::Peers, Ask::Bans]);
        assert_eq!(window.peers.rows().len(), 2);
        assert_eq!(window.bans.rows().len(), 1);
    }

    #[test]
    fn ten_minutes_of_questions_stay_within_the_limits() {
        // GU-501: how often each may be asked, in milliseconds.
        let limit = |ask| match ask {
            Ask::Peers | Ask::Progress => 1_000,
            Ask::Ready | Ask::Metrics => 5_000,
            _ => 2_000,
        };
        for tab in Tab::ALL {
            let mut window = window(true);
            window.tab = tab;
            let mut last: BTreeMap<Ask, i64> = BTreeMap::new();
            let mut count: BTreeMap<Ask, i64> = BTreeMap::new();
            // What waits, and when its answer comes: some at once, some only after seconds.
            let mut waiting: Vec<(i64, Ask, Request)> = Vec::new();
            let mut turn = 0;
            for now in (0..600_000).step_by(100) {
                let (done, still) = waiting.into_iter().partition(|(when, _, _)| *when <= now);
                waiting = still;
                let done: Vec<(i64, Ask, Request)> = done;
                for (_, ask, request) in done {
                    window.heard(ask, core(&request), at(now));
                }
                for (ask, request) in window.due(at(now)) {
                    assert!(waiting.iter().all(|(_, other, _)| *other != ask));
                    if let Some(last) = last.insert(ask, now) {
                        assert!(now - last >= limit(ask), "{ask:?} {last} {now}");
                    }
                    *count.entry(ask).or_default() += 1;
                    turn += 1;
                    waiting.push((now + [0, 700, 90, 3_100][turn % 4], ask, request));
                }
                let calls = waiting.iter().filter(|(_, ask, _)| ask.is_call());
                assert!(calls.count() <= CALLS);
                assert!(window.next().is_none_or(|next| next > now));
            }
            // And nothing starves: with answers a second away in the mean, the chain is asked at least every six.
            assert!(count.get(&Ask::Chain) > Some(&100), "{tab:?} {count:?}");
            assert_eq!(count.get(&Ask::Help), Some(&1));
            assert_eq!(count.contains_key(&Ask::Peers), tab == Tab::Peers);
            assert_eq!(count.contains_key(&Ask::Mempool), tab == Tab::Information);
        }
    }

    #[test]
    fn a_running_command_takes_one_of_the_two_places() {
        let mut window = window(false);
        settle(&mut window, at(0), &core);
        window
            .console
            .edit(Action::Insert("scantxoutset".to_owned()));
        assert!(matches!(
            window.submit(&EN, LOCAL, None),
            Submit::Run(command) if command.path == "/"
        ));
        assert_eq!(window.due(at(60_000)).len(), 1);
        assert_eq!(window.due(at(60_000)), []);
        assert_eq!(window.next(), None);
        window.answered(&EN, LOCAL, Answer::Reply("null".to_owned()));
        assert_eq!(window.due(at(60_000)).len(), 1);
        // It does not wait for the two questions that are on their way now.
        assert_eq!(window.due(at(120_000)), []);
        window.console.edit(Action::Insert("uptime".to_owned()));
        assert!(matches!(window.submit(&EN, LOCAL, None), Submit::Run(_)));
        assert_eq!(window.due(at(180_000)), []);
        window.answered(&EN, LOCAL, Answer::Reply("1".to_owned()));
        // The one that ends the program is none that runs.
        window.console.edit(Action::Insert("stop".to_owned()));
        assert_eq!(window.submit(&EN, LOCAL, None), Submit::Stop);
        assert!(!window.executing);
    }

    #[test]
    fn what_came_of_a_command_is_asked_for_when_it_is_looked_at() {
        let mut window = window(false);
        window.tab = Tab::Peers;
        settle(&mut window, at(0), &core);
        window.tab = Tab::Console;
        window.console.edit(Action::Insert("uptime".to_owned()));
        assert!(matches!(window.submit(&EN, LOCAL, None), Submit::Run(_)));
        assert_eq!(settle(&mut window, at(10), &core), []);
        window.answered(&EN, LOCAL, Answer::Reply("1".to_owned()));
        assert_eq!(settle(&mut window, at(10), &core), [Ask::Network]);
        // Nobody saw the peers and the bans until now.
        window.tab = Tab::Peers;
        let asked = settle(&mut window, at(20), &core);
        assert_eq!(asked, [Ask::Peers, Ask::Bans]);
        assert_eq!(settle(&mut window, at(20), &core), []);
    }

    #[test]
    fn while_the_node_catches_up_its_routes_stand_in() {
        let node = |request: &Request| match request {
            Request::Call(call) if call.method == "getblockchaininfo" => {
                error(-28, "Verifying blocks\u{2026}")
            }
            Request::Call(call) => panic!("{call:?}"),
            Request::Get(route) => {
                let (status, body): (u16, &[u8]) = match *route {
                    "/readyz" => (503, b"not ready: indexing\n"),
                    "/progress" => (
                        200,
                        br#"{"phase":"indexing","stage":"scripthash pack","percent":10.5,"eta_secs":120}"#,
                    ),
                    _ => (
                        200,
                        b"rbitcoin_blocks 5\nrbitcoin_headers 20\nrbitcoin_tip_time_seconds 1699913600\n\
                          rbitcoin_verification_progress 0.25\nrbitcoin_connections{direction=\"in\"} 1\n\
                          rbitcoin_connections{direction=\"out\"} 4\nrbitcoin_network_receive_bytes_total 2500\n\
                          rbitcoin_network_transmit_bytes_total 7\n",
                    ),
                };
                Reply::Get(Some((status, body.to_vec())))
            }
        };
        let mut window = window(true);
        assert_eq!(
            settle(&mut window, at(0), &node),
            [Ask::Chain, Ask::Ready, Ask::Progress, Ask::Metrics]
        );
        assert_eq!(
            window.link(),
            &Link::Starting("Verifying blocks\u{2026}".to_owned())
        );
        let bar = window.bar(&EN, at(0)).progress;
        assert_eq!(
            bar,
            Some((
                "Indexing blocks on disk…".to_owned(),
                "24 hours behind".to_owned(),
                0.25
            ))
        );
        assert!(window.signal(&EN).1.starts_with("5 active connections"));
        assert_eq!(
            window.totals(&EN),
            Some(("2 kB".to_owned(), "7 B".to_owned()))
        );
        let not_yet = "Not available until the node has caught up.";
        assert_eq!(window.no_peers(&EN), Some(not_yet));
        let groups = window.information(&EN, &local);
        assert_eq!(groups[2].fields[0].value, "5");
        assert_eq!(groups[0].fields[1].value, not_yet);
        let own: Vec<&str> = groups[4].fields.iter().map(|f| f.value.as_str()).collect();
        assert_eq!(
            own,
            ["indexing", "scripthash pack: 10.50% (about 2 minutes left)"]
        );

        // Then it answers, and its own word counts.
        settle(&mut window, at(5_000), &core);
        assert_eq!(window.link(), &Link::Up);
        assert_eq!(window.no_peers(&EN), None);
        let groups = window.information(&EN, &local);
        assert_eq!(groups[2].fields[0].value, "9");
        // The routes are gone with the node that had them.
        assert_eq!(groups.len(), 4);
        assert_eq!(window.bar(&EN, at(5_000)).progress, None);
    }

    #[test]
    fn a_node_without_routes_says_itself_that_it_starts() {
        let mut window = window(false);
        let starting = |_: &Request| error(-28, "Loading block index\u{2026}");
        settle(&mut window, at(0), &starting);
        let bar = window.bar(&EN, at(0)).progress.expect("a bar");
        assert_eq!(bar.0, "Loading block index…");
        assert_eq!(window.no_peers(&EN).map(str::len), Some(43));
    }

    #[test]
    fn a_node_that_is_gone_is_asked_for_until_it_is_back() {
        let mut window = window(false);
        assert_eq!(
            window.bar(&EN, at(0)).progress.expect("a bar").0,
            "Connecting to peers…"
        );
        settle(&mut window, at(0), &core);
        window.tab = Tab::Peers;
        window.peers.clear();
        settle(&mut window, at(1_000), &core);
        window.peers.pick(1, Pick::Only);
        window.disconnect_peers();
        let gone = |_: &Request| Reply::Call(Err(Failure::Local("refused\u{202e}".to_owned())));
        // What the user clicked is not done later, when it may be another peer's number.
        let due = window.due(at(2_000));
        assert_eq!(due[0].0, Ask::Action);
        window.peers.pick(2, Pick::Only);
        window.disconnect_peers();
        for (ask, request) in due {
            window.heard(ask, gone(&request), at(2_000));
        }
        settle(&mut window, at(2_000), &gone);
        assert_eq!(window.problem().as_deref(), Some("refused\u{fffd}"));
        assert_eq!(window.problem(), None);
        assert_eq!(
            window.link(),
            &Link::Down(Some("refused\u{fffd}".to_owned()))
        );
        let bar = window.bar(&EN, at(2_000)).progress.expect("a bar");
        assert_eq!(bar.0, "The node does not answer: refused\u{fffd}");
        // What was known stays on the screen.
        assert_eq!(window.information(&EN, &local)[2].fields[0].value, "9");
        assert_eq!(window.next(), Some(4_000));
        assert_eq!(settle(&mut window, at(4_000), &gone), [Ask::Chain]);
        // Nor what is clicked now.
        type Click = fn(&mut Window);
        let clicks: [Click; 4] = [
            Window::disconnect_peers,
            |window| window.ban_peers(60),
            Window::unban,
            Window::switch_network,
        ];
        for click in clicks {
            window.peers.pick(1, Pick::Only);
            window.bans.pick("203.0.113.6/32");
            click(&mut window);
            assert_eq!(window.problem().as_deref(), Some("refused\u{fffd}"));
        }
        // With no row chosen there was nothing to refuse.
        window.peers.clear();
        window.disconnect_peers();
        assert_eq!(window.problem(), None);

        let back = settle(&mut window, at(6_000), &core);
        assert!(back.contains(&Ask::Help) && back.contains(&Ask::LogFile));
        assert!(!back.contains(&Ask::Action));
    }

    #[test]
    fn a_click_is_done_first_and_seen_at_once() {
        let mut window = window(false);
        window.tab = Tab::Peers;
        settle(&mut window, at(0), &core);
        window.peers.pick_all();
        window.disconnect_peers();
        window.bans.pick("203.0.113.6/32");
        window.unban();
        window.switch_network();
        let calls = std::cell::RefCell::new(Vec::new());
        let asked = settle(&mut window, at(10), &|request| {
            if let Request::Call(call) = request {
                calls.borrow_mut().push(call.clone());
            }
            core(request)
        });
        let peer = |id| Call::new("disconnectnode", [Value::str(""), Value::int(id)]);
        let lift = Call::new(
            "setban",
            [Value::str("203.0.113.6/32"), Value::str("remove")],
        );
        let off = Call::new("setnetworkactive", [Value::bool(false)]);
        let calls = calls.into_inner();
        let clicked: Vec<&Call> = calls
            .iter()
            .filter(|call| !call.method.starts_with("get") && call.method != "listbanned")
            .collect();
        assert_eq!(clicked, [&peer(2), &peer(1), &lift, &off]);
        assert_eq!(asked[0], Ask::Action);
        for ask in [Ask::Peers, Ask::Bans, Ask::Network] {
            assert!(asked.contains(&ask), "{ask:?} {asked:?}");
        }

        // What the endpoint says against it is for the user.
        window.peers.pick(1, Pick::Only);
        window.ban_peers(60);
        let asked = settle(&mut window, at(20), &|request| match request {
            Request::Call(call) if call.method == "setban" => {
                error(-30, "Error: Invalid IP/Subnet")
            }
            _ => core(request),
        });
        assert_eq!(
            window.problem().as_deref(),
            Some("Error: Invalid IP/Subnet")
        );
        // The node may have done something all the same, as when only its answer was lost.
        assert_eq!(asked[0], Ask::Action);
        for ask in [Ask::Peers, Ask::Bans, Ask::Network] {
            assert!(asked.contains(&ask), "{ask:?} {asked:?}");
        }
    }

    #[test]
    fn the_time_of_the_best_header_is_asked_for_when_it_is_not_the_last_block() {
        let heights = std::cell::Cell::new(100);
        let node = |request: &Request| match request {
            Request::Call(call) if call.method == "getblockchaininfo" => {
                let headers = heights.get();
                let reply = format!(
                    r#"{{"chain":"main","blocks":9,"headers":{headers},"time":1690000000,
                        "verificationprogress":0.1}}"#
                );
                Reply::Call(Ok(json(&reply)))
            }
            _ => core(request),
        };
        let mut window = window(false);
        let asked = settle(&mut window, at(0), &node);
        assert!(asked.contains(&Ask::Tips) && asked.contains(&Ask::Header));
        // The best header is of 1699000000: 1666 of them are missing after 100.
        let bar = window.bar(&EN, at(0)).progress.expect("a bar");
        assert_eq!(bar.0, "Syncing Headers (5.7%)…");
        // The same one again is not looked for.
        let asked = settle(&mut window, at(20_000), &node);
        assert!(!asked.contains(&Ask::Tips));
        // Another one is, but not every time.
        heights.set(200);
        assert!(settle(&mut window, at(22_000), &node).contains(&Ask::Tips));
        heights.set(300);
        let asked = settle(&mut window, at(24_000), &node);
        assert!(!asked.contains(&Ask::Tips));
        let bar = window.bar(&EN, at(24_000)).progress.expect("a bar");
        assert_eq!(bar.0, "Syncing Headers (15.3%)…");
        assert!(settle(&mut window, at(32_000), &node).contains(&Ask::Tips));
    }

    #[test]
    fn a_late_answer_does_not_stand_for_a_newer_header() {
        let heights = std::cell::Cell::new(100);
        let node = |request: &Request| match request {
            Request::Call(call) if call.method == "getblockchaininfo" => {
                let headers = heights.get();
                Reply::Call(Ok(json(&format!(
                    r#"{{"chain":"main","blocks":9,"headers":{headers},"time":9,"verificationprogress":0.1}}"#
                ))))
            }
            _ => core(request),
        };
        for fails in [false, true] {
            heights.set(100);
            let mut window = window(false);
            settle(&mut window, at(0), &node);
            heights.set(200);
            loop {
                let mut due = window.due(at(20_000));
                due.retain(|(ask, _)| *ask != Ask::Header);
                if due.is_empty() {
                    break;
                }
                for (ask, request) in due {
                    window.heard(ask, node(&request), at(20_000));
                }
            }
            heights.set(300);
            let asked = settle(&mut window, at(30_000), &node);
            assert!(asked.contains(&Ask::Tips) && !asked.contains(&Ask::Header));
            // Now the answer about the one before comes.
            let late = if fails {
                error(-5, "Block not found")
            } else {
                Reply::Call(Ok(json(r#"{"time":1695000000}"#)))
            };
            window.heard(Ask::Header, late, at(31_000));
            assert!(settle(&mut window, at(31_000), &node).contains(&Ask::Header));
            let tip = window.tip().expect("a tip");
            assert_eq!(tip.header_time, Some(1_699_000_000));
        }
    }

    #[test]
    fn a_best_header_that_is_gone_is_looked_for_again() {
        let times = std::cell::Cell::new(None);
        let node = |request: &Request| match request {
            Request::Call(call) if call.method == "getblockchaininfo" => Reply::Call(Ok(json(
                r#"{"chain":"main","blocks":9,"headers":100,"time":1690000000,"verificationprogress":0.1}"#,
            ))),
            Request::Call(call) if call.method == "getblockheader" => match times.get() {
                Some(time) => Reply::Call(Ok(json(&format!(r#"{{"time":{time}}}"#)))),
                None => error(-5, "Block not found"),
            },
            _ => core(request),
        };
        let mut window = window(false);
        let asked = settle(&mut window, at(0), &node);
        assert!(asked.contains(&Ask::Tips) && asked.contains(&Ask::Header));
        // At the same height, and not every time.
        times.set(Some(1_699_000_000));
        assert!(!settle(&mut window, at(9_000), &node).contains(&Ask::Tips));
        let asked = settle(&mut window, at(10_000), &node);
        assert!(asked.contains(&Ask::Tips) && asked.contains(&Ask::Header));
        let tip = window.tip().expect("a tip");
        assert_eq!(tip.header_time, Some(1_699_000_000));
        assert!(!settle(&mut window, at(30_000), &node).contains(&Ask::Tips));
    }

    #[test]
    fn what_is_asked_once_is_asked_until_there_is_an_answer() {
        let answers = std::cell::Cell::new(false);
        let node = |request: &Request| match request {
            Request::Call(call)
                if ["help", "getrpcinfo"].contains(&call.method) && !answers.get() =>
            {
                Reply::Call(Err(Failure::Local("No reply came in time".to_owned())))
            }
            _ => core(request),
        };
        let mut window = window(false);
        window.tab = Tab::Peers;
        assert!(settle(&mut window, at(0), &node).contains(&Ask::Help));
        let asked = settle(&mut window, at(29_000), &node);
        assert!(!asked.contains(&Ask::Help) && !asked.contains(&Ask::Bans));
        assert!(settle(&mut window, at(30_000), &node).contains(&Ask::Help));
        answers.set(true);
        let asked = settle(&mut window, at(60_000), &node);
        assert!(asked.contains(&Ask::Help) && asked.contains(&Ask::LogFile));
        assert!(asked.contains(&Ask::Bans) && window.can("listbanned"));
        assert_eq!(window.log_file(), Some("/srv/node/debug.log"));
        let asked = settle(&mut window, at(600_000), &node);
        assert!(!asked.contains(&Ask::Help) && !asked.contains(&Ask::LogFile));
    }

    /// GU-509.
    #[test]
    fn a_busy_node_is_as_ready_as_it_was() {
        let ready: std::cell::Cell<(u16, &[u8])> =
            std::cell::Cell::new((503, b"not ready: tip 9 blocks behind headers\n"));
        let node = |request: &Request| match request {
            Request::Get("/readyz") => {
                let (status, body) = ready.get();
                Reply::Get(Some((status, body.to_vec())))
            }
            Request::Get(_) => Reply::Get(None),
            _ => core(request),
        };
        let behind = Ready::No("tip 9 blocks behind headers".to_owned());
        let mut window = window(true);
        settle(&mut window, at(0), &node);
        assert_eq!(window.ready, Some(behind.clone()));
        ready.set((503, b"not ready: busy\n"));
        assert!(settle(&mut window, at(5_000), &node).contains(&Ask::Ready));
        assert_eq!(window.ready, Some(behind));
        ready.set((404, b"not found"));
        settle(&mut window, at(10_000), &node);
        assert_eq!(window.ready, None);
    }

    #[test]
    fn a_method_the_node_lacks_is_not_asked_for() {
        let mut window = window(false);
        window.tab = Tab::Peers;
        let node = |request: &Request| match request {
            Request::Call(call) if call.method == "help" => {
                Reply::Call(Ok(Value::str("getblockchaininfo\ngetpeerinfo\nhelp")))
            }
            Request::Call(call) if call.method == "listbanned" => panic!("{call:?}"),
            _ => core(request),
        };
        settle(&mut window, at(0), &node);
        assert!(!window.can("setban") && !window.can("setnetworkactive"));
        assert_eq!(window.bans.rows(), []);
    }
}
