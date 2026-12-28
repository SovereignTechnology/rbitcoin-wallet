//! The program's state, and what each thing that happens does to it.
//!
//! No window, clock, file or socket is touched here. What is to be done outside comes back as an [`Effect`], so that
//! the whole program but for the few lines that do them is tested without a screen.
//!
//! There are no wallets yet. So the main window is what it is in a Bitcoin-Qt that was started with `-disablewallet`:
//! the node window, with the menu bar above it and the status bar below it.

use std::path::PathBuf;

use iced::{Point, Size};
use rbw_gui_core::Now;
use rbw_gui_core::console::{Answer, Command, Submit};
use rbw_gui_core::edit::Action;
use rbw_gui_core::format::LocalTime;
use rbw_gui_core::peers::{BanColumn, Column};
use rbw_gui_core::text::Tr;
use rbw_gui_core::texts::own;
use rbw_gui_core::window::{About, Ask, Reply, Request, Tab, Window};

use crate::settings::{Geometry, Header, Kept};
use crate::table::{Act, Width};

#[cfg(test)]
mod tests;

/// The console's line, by the name that it is given the keyboard with.
pub(crate) const LINE: &str = "console-line";
/// What the console said, by the name that it is scrolled with.
pub(crate) const OUTPUT: &str = "console-output";

/// How large the main window is when nothing was kept.
const WINDOW: (i32, i32) = (850, 550);
/// How wide the part with the detail of a peer is then (`core:src/qt/forms/debugwindow.ui`).
const DETAIL: i32 = 300;
/// The dots of the symbol that turns while the node is behind.
const DOTS: u8 = 8;

/// The columns of the peers table as Qt has them (`core:src/qt/rpcconsole.h:155-159`, `rpcconsole.cpp:670-676`).
const PEERS: [Width; 10] = [
    Width::Fixed(100.0),
    Width::Content,
    Width::Fixed(200.0),
    Width::Fixed(100.0),
    Width::Fixed(100.0),
    Width::Fixed(100.0),
    Width::Fixed(80.0),
    Width::Fixed(100.0),
    Width::Fixed(100.0),
    Width::Fixed(150.0),
];
/// Those of the banned ones.
const BANS: [Width; 2] = [Width::Fixed(200.0), Width::Fixed(250.0)];

/// A dialog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Dialog {
    /// `&About`.
    About,
    /// What the program is made of.
    Toolkit,
    /// `&Command-line options`.
    CommandLine,
    /// Something went wrong.
    Problem(String),
}

/// A menu that opens where the user clicked.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Popup {
    /// The chosen peers'.
    Peers(Point),
    /// A banned address's.
    Bans(Point),
    /// That of the symbol for the connections.
    Connections(Point),
}

/// What the user did with the console.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    /// Something in the line.
    Edit(Action),
    /// Typed, while the keyboard was with what the console said.
    Type(Action),
    /// Enter.
    Enter,
    /// The arrow keys: so many words or lines down.
    Step(isize),
    /// Scrolled what the console said, by so many pages.
    Page(isize),
    /// Escape, while words that complete the line are shown.
    Hide,
    /// Chose one of them.
    Complete(usize),
    /// Wants the font so much larger.
    Font(i16),
    /// Wants it empty.
    Clear,
}

/// Something happened.
#[derive(Clone, Debug)]
pub enum Message {
    /// The time came that [`Effect::Wake`] named.
    Woke,
    /// The node answered a question of the window, or did not.
    Heard(Ask, Reply),
    /// The console's command is done.
    Answered(Answer),
    /// Something else that was to be done did not work, for this reason.
    Failed(String),
    /// Another tab was chosen.
    Show(Tab),
    /// The console.
    Console(Line),
    /// The slider of the traffic graph is there now.
    Slide(u16),
    /// `&Reset`.
    ResetTraffic,
    /// The table of peers.
    Peers(Act),
    /// The table of banned addresses.
    Bans(Act),
    /// The part with a peer's detail has another width now.
    Split(f32),
    /// The detail is to go away.
    HideDetail,
    /// `&Copy address`.
    CopyAddress,
    /// `&Disconnect`.
    Disconnect,
    /// `Ban for`, so many seconds.
    Ban(i64),
    /// `&Copy IP/Netmask`.
    CopyNetmask,
    /// `&Unban`.
    Unban,
    /// `Disable network activity`, or the opposite.
    SwitchNetwork,
    /// The symbol for the connections, which is there, was clicked.
    Connections(Point),
    /// The menu that a click opened is closed.
    PopupClosed,
    /// The symbol for the blocks, or the bar beside it, was clicked.
    ToggleOverlay,
    /// `Hide`.
    HideOverlay,
    /// The button beside `Debug log file`.
    OpenLog,
    /// A dialog is to be shown.
    Open(Dialog),
    /// It was read.
    Close,
    /// `&Minimize`.
    Minimize,
    /// `E&xit`, or the window was closed.
    Exit,
    /// The window has this size now, and whether it fills the screen.
    Resized(Size, bool),
    /// Its corner is there now, and whether it fills the screen.
    Moved(Point, bool),
    /// Whether the window can be seen.
    Visible(bool),
}

/// What is to be done outside.
#[derive(Clone, Debug, PartialEq)]
pub enum Effect {
    /// Ask the node this, and say [`Message::Heard`] in any case.
    Ask(Ask, Request),
    /// Run this for the console, and say [`Message::Answered`] in any case.
    Run(Command),
    /// Tell the node to stop. Nobody waits for what it says.
    Stop,
    /// Say [`Message::Woke`] at this time, by the clock that nobody sets, and at no other.
    Wake(Option<i64>),
    /// Give the keyboard to this widget.
    Focus(&'static str),
    /// Scroll this widget by so many pages.
    Page(&'static str, isize),
    /// Put this where Ctrl+V and the middle button take it from.
    Copy(String),
    /// Open this file with the program that the desktop has for it.
    Open(PathBuf),
    /// Minimize the window.
    Minimize,
    /// Write [`App::kept`] down.
    Save,
    /// End the program.
    Exit,
}

/// What the program starts with.
#[derive(Clone, Debug)]
pub struct Setup {
    /// The language.
    pub tr: Tr,
    /// The time.
    pub now: Now,
    /// What the calendar says at a Unix time.
    pub local: fn(i64) -> LocalTime,
    /// The name it goes by.
    pub product: &'static str,
    /// Its version.
    pub version: &'static str,
    /// The chain it is on, with the name that the node gives it.
    pub chain: &'static str,
    /// What `-help` writes.
    pub help: String,
    /// The node's data directory.
    pub datadir: Option<String>,
    /// What was kept from the last time.
    pub kept: Kept,
    /// Something is to be paid.
    pub pays: bool,
}

/// The state.
#[derive(Clone, Debug)]
pub struct App {
    pub(crate) tr: Tr,
    pub(crate) product: &'static str,
    pub(crate) version: &'static str,
    pub(crate) help: String,
    /// The time of the last thing that happened.
    pub(crate) now: Now,
    pub(crate) local: fn(i64) -> LocalTime,
    pub(crate) node: Window,
    pub(crate) dialog: Option<Dialog>,
    pub(crate) popup: Option<Popup>,
    /// The darkest dot of the symbol for the blocks.
    pub(crate) turning: u8,
    pub(crate) peers: [Width; 10],
    pub(crate) bans: [Width; 2],
    /// How wide the part with a peer's detail is.
    pub(crate) detail: f32,
    window: Geometry,
}

impl App {
    /// The state before anything happened.
    #[must_use]
    pub fn new(setup: Setup) -> App {
        let Setup { tr, now, kept, .. } = setup;
        let about = About {
            client: setup.product.to_owned(),
            version: setup.version.to_owned(),
            chain: Some(setup.chain.to_owned()),
            datadir: setup.datadir,
            font_size: kept.font_size,
            ..About::default()
        };
        let mut node = Window::new(&tr, (setup.local)(now.unix()), about);
        if let Some((column, descending)) = chosen(&Column::ALL, &kept.peers) {
            node.peers.set_order(column, descending);
        }
        if let Some((column, descending)) = chosen(&BanColumn::ALL, &kept.bans) {
            node.bans.set_order(column, descending);
        }
        let payment = || Dialog::Problem(tr.text(&own::NO_WALLETS).to_owned());
        App {
            product: setup.product,
            version: setup.version,
            help: setup.help,
            now,
            local: setup.local,
            node,
            dialog: setup.pays.then(payment),
            popup: None,
            turning: 0,
            peers: widths(PEERS, &kept.peers),
            bans: widths(BANS, &kept.bans),
            detail: kept.detail.unwrap_or(DETAIL) as f32,
            window: kept.window.unwrap_or(Geometry {
                corner: None,
                size: WINDOW,
                maximized: false,
            }),
            tr,
        }
    }

    /// What is to be done at the start.
    pub fn start(&mut self) -> Vec<Effect> {
        self.go_on()
    }

    /// Something happened, at this time. What is to be done about it, in this order.
    pub fn update(&mut self, message: Message, now: Now) -> Vec<Effect> {
        self.now = now;
        if matches!(message, Message::Exit) {
            return vec![Effect::Save, Effect::Exit];
        }
        let mut effects = self.act(message);
        effects.extend(self.go_on());
        effects
    }

    /// The title of the main window.
    #[must_use]
    pub fn title(&self) -> String {
        self.node.main_title()
    }

    /// How the window lies on the screen.
    #[must_use]
    pub fn geometry(&self) -> Geometry {
        self.window
    }

    /// What the next start is to know.
    #[must_use]
    pub fn kept(&self) -> Kept {
        let (peers, bans) = (self.node.peers.order(), self.node.bans.order());
        Kept {
            window: Some(self.window),
            detail: Some(whole(self.detail)),
            peers: header(&Column::ALL, peers, &self.peers),
            bans: header(&BanColumn::ALL, bans, &self.bans),
            font_size: Some(self.node.console.font_size()),
        }
    }

    /// The window goes on asking, and says when it wants to be asked itself.
    fn go_on(&mut self) -> Vec<Effect> {
        if self.dialog.is_none() {
            self.dialog = self.node.problem().map(Dialog::Problem);
        }
        let due = self.node.due(self.now).into_iter();
        let asks = due.map(|(ask, request)| Effect::Ask(ask, request));
        let mut effects: Vec<Effect> = asks.collect();
        effects.push(Effect::Wake(self.node.next()));
        effects
    }

    fn local_time(&self) -> LocalTime {
        (self.local)(self.now.unix())
    }

    fn act(&mut self, message: Message) -> Vec<Effect> {
        match message {
            Message::Woke => {}
            Message::Heard(ask, reply) => {
                self.node.heard(ask, reply, self.now);
                if ask == Ask::Chain {
                    self.turning = (self.turning + 1) % DOTS;
                }
            }
            Message::Answered(answer) => {
                let time = self.local_time();
                self.node.answered(&self.tr, time, answer);
            }
            Message::Failed(why) => self.dialog = Some(Dialog::Problem(why)),
            Message::Show(tab) => {
                self.node.tab = tab;
                if tab == Tab::Console {
                    return vec![Effect::Focus(LINE)];
                }
            }
            Message::Console(line) => return self.console(line),
            Message::Slide(to) => self.node.traffic.set_slider(to),
            Message::ResetTraffic => self.node.traffic.reset(),
            Message::Peers(act) => self.peers(act),
            Message::Bans(act) => self.bans(act),
            Message::Split(width) => self.detail = width,
            Message::HideDetail => self.node.peers.clear(),
            Message::CopyAddress => return copy(self.node.peers.address()),
            Message::Disconnect => self.node.disconnect_peers(),
            Message::Ban(seconds) => self.node.ban_peers(seconds),
            Message::CopyNetmask => return copy(self.node.bans.chosen()),
            Message::Unban => self.node.unban(),
            Message::SwitchNetwork => self.node.switch_network(),
            Message::Connections(at) => self.popup = Some(Popup::Connections(at)),
            Message::PopupClosed => self.popup = None,
            Message::ToggleOverlay => {
                // There is nothing to say when the node has caught up (`core:src/qt/bitcoingui.cpp:1604-1608`).
                let is_behind = self.node.bar(&self.tr, self.now).progress.is_some();
                if is_behind || self.node.sync.is_shown() {
                    self.node.sync.toggle();
                }
            }
            Message::HideOverlay => self.node.sync.hide(),
            Message::OpenLog => {
                let log = self.node.log_file().map(|log| Effect::Open(log.into()));
                return log.into_iter().collect();
            }
            Message::Open(dialog) => self.dialog = Some(dialog),
            Message::Close => self.dialog = None,
            Message::Minimize => return vec![Effect::Minimize],
            // Where the window was before it filled the screen is where it goes back to.
            Message::Resized(size, maximized) => {
                self.window.maximized = maximized;
                if !maximized {
                    self.window.size = (whole(size.width), whole(size.height));
                }
            }
            Message::Moved(corner, maximized) => {
                self.window.maximized = maximized;
                if !maximized {
                    self.window.corner = Some((whole(corner.x), whole(corner.y)));
                }
            }
            Message::Visible(visible) => self.node.visible = visible,
            Message::Exit => {}
        }
        Vec::new()
    }

    fn console(&mut self, line: Line) -> Vec<Effect> {
        let time = self.local_time();
        let console = &mut self.node.console;
        let mut effects = Vec::new();
        match line {
            Line::Edit(action) => {
                // Words that complete the line are for who is typing.
                if !matches!(action, Action::Insert(_) | Action::Delete(_)) {
                    console.hide_completions();
                }
                console.edit(action);
                return effects;
            }
            Line::Step(by) => {
                console.step(by);
                return effects;
            }
            Line::Page(by) => return vec![Effect::Page(OUTPUT, by)],
            Line::Hide => {
                console.hide_completions();
                return effects;
            }
            Line::Type(action) => console.edit(action),
            Line::Complete(which) => console.complete(which),
            Line::Font(by) => {
                if console.resize_font(by) {
                    effects.push(Effect::Save);
                }
            }
            Line::Clear => console.clear(&self.tr, time),
            Line::Enter => match self.node.submit(&self.tr, time, None) {
                Submit::Nothing => {}
                Submit::Refused(why) => {
                    self.dialog = Some(Dialog::Problem(why));
                    return effects;
                }
                Submit::Stop => effects.push(Effect::Stop),
                Submit::Run(command) => effects.push(Effect::Run(command)),
            },
        }
        effects.push(Effect::Focus(LINE));
        effects
    }

    fn peers(&mut self, act: Act) {
        let peers = &mut self.node.peers;
        match act {
            Act::Order(column) => {
                if let Some(column) = Column::ALL.get(column) {
                    peers.sort_by(*column);
                }
            }
            Act::Resize(column, width) => resize(&mut self.peers, column, width),
            Act::Pick(row, pick) => {
                if let Some(id) = peers.rows().get(row).map(|peer| peer.id) {
                    peers.pick(id, pick);
                }
            }
            Act::Clear => peers.clear(),
            Act::Step(by, extend) => {
                peers.step(by, extend);
            }
            Act::All => peers.pick_all(),
            Act::Open(_) => {}
            Act::Menu(_, at) => self.popup = Some(Popup::Peers(at)),
        }
    }

    fn bans(&mut self, act: Act) {
        let bans = &mut self.node.bans;
        let picked = match act {
            Act::Order(column) => {
                if let Some(column) = BanColumn::ALL.get(column) {
                    bans.sort_by(*column);
                }
                return;
            }
            Act::Resize(column, width) => return resize(&mut self.bans, column, width),
            Act::Pick(row, _) => row,
            Act::Step(by, _) => {
                let last = bans.rows().len().saturating_sub(1);
                let current = current_ban(bans);
                current.map_or(0, |row| row.saturating_add_signed(by).min(last))
            }
            // One row is chosen at a time.
            Act::Clear | Act::All | Act::Open(_) => return,
            Act::Menu(_, at) => {
                self.popup = Some(Popup::Bans(at));
                return;
            }
        };
        if let Some(subnet) = bans.rows().get(picked).map(|ban| ban.subnet.clone()) {
            bans.pick(&subnet);
            // The detail of a peer is not what the user looks at now (`core:src/qt/rpcconsole.cpp:766`).
            self.node.peers.clear();
        }
    }
}

/// The row of the banned address that is chosen.
pub(crate) fn current_ban(bans: &rbw_gui_core::peers::Bans) -> Option<usize> {
    let chosen = bans.chosen()?;
    bans.rows().iter().position(|ban| ban.subnet == chosen)
}

fn copy(text: Option<&str>) -> Vec<Effect> {
    let copy = text.map(|text| Effect::Copy(text.to_owned()));
    copy.into_iter().collect()
}

fn resize(widths: &mut [Width], column: usize, to: f32) {
    if let Some(width) = widths.get_mut(column) {
        *width = Width::Fixed(to);
    }
}

/// A length for a file: nobody sees half a pixel, and a number that is too large becomes the largest.
fn whole(length: f32) -> i32 {
    length.round() as i32
}

/// The widths that were kept, and the program's own where none was.
fn widths<const N: usize>(mut own: [Width; N], kept: &Header) -> [Width; N] {
    for (own, kept) in own.iter_mut().zip(&kept.widths) {
        if let Some(kept) = kept {
            *own = Width::Fixed(*kept as f32);
        }
    }
    own
}

/// The column that sorted a table the last time.
fn chosen<T: Copy>(columns: &[T], kept: &Header) -> Option<(T, bool)> {
    let (column, descending) = kept.order?;
    Some((*columns.get(column)?, descending))
}

fn header<T: PartialEq>(
    columns: &[T],
    (column, descending): (T, bool),
    widths: &[Width],
) -> Header {
    let column = columns.iter().position(|other| *other == column);
    let width = |width: &Width| match width {
        Width::Fixed(width) => Some(whole(*width)),
        Width::Content => None,
    };
    Header {
        order: column.map(|column| (column, descending)),
        widths: widths.iter().map(width).collect(),
    }
}
