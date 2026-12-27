//! What the main window shows of the program's state (`core:src/qt/bitcoingui.cpp`, `rpcconsole.cpp` and their forms).
//!
//! Each function here makes a part of the window anew whenever something happened. What only the screen knows, such as
//! which row is in view, the widgets keep themselves; they find it again by their place. So a part that can be absent
//! leaves an empty one there.

mod console;
mod dialog;
mod information;
mod overlay;
mod peers;
mod status_bar;
mod traffic;

use std::borrow::Cow;
use std::time::Duration;

use iced::gradient::Linear;
use iced::widget::{column, container, tooltip};
use iced::{Color, Degrees, Element, Length, Theme, border};
use rbw_gui_core::Field;
use rbw_gui_core::peers::BAN_TIMES;
use rbw_gui_core::text::{Msg, Tr};
use rbw_gui_core::texts::{main_window as texts, node_window, own};
use rbw_gui_core::window::Tab;

use crate::app::{App, Dialog, Message, Popup};
use crate::caption::Caption;
use crate::form::Form;
use crate::menu::{Action, Entry, Menus};
use crate::modal::Modal;
use crate::reader::Reader;
use crate::tabs::{Pages, Tabs};
use crate::whole::Whole;

pub(crate) use dialog::frame;

/// A part of the window.
type View<'a> = Element<'a, Message>;

/// The space around what a page shows.
const MARGIN: f32 = 9.0;
/// How long the pointer rests on something before the window says more about it, as Qt's `SH_ToolTip_WakeUpDelay`.
const REST: Duration = Duration::from_millis(700);

/// The main window.
#[must_use]
pub fn window(app: &App) -> View<'_> {
    let tr = &app.tr;
    let current = Tab::ALL.iter().position(|tab| *tab == app.node.tab);
    let current = current.unwrap_or_default();
    let titles = Tab::ALL.iter().map(|tab| tr.text(tab.title())).collect();
    let show = |tab: usize| Message::Show(Tab::ALL.get(tab).copied().unwrap_or(app.node.tab));
    let pages = Tab::ALL.iter().map(|tab| match tab {
        Tab::Information => information::view(app),
        Tab::Console => console::view(app),
        Tab::Traffic => traffic::view(app),
        Tab::Peers => peers::view(app),
    });
    let node = column![
        warnings(app),
        Tabs::new(titles, current, show),
        Pages::new(pages.collect(), current),
    ];
    let is_covered = app.node.sync.is_shown();
    let node = Modal::new(node, is_covered.then(|| overlay::view(app)));
    let window = column![node, status_bar::view(app)];
    // Qt's keys for the console from everywhere (`core:src/qt/rpcconsole.cpp:533`).
    let mut window =
        Menus::new(bar(app), window).shortcut("Ctrl+Shift+C", Message::Show(Tab::Console));
    if let Some(popup) = app.popup {
        let (at, entries) = opened(app, popup);
        window = window.popup(at, entries, Message::PopupClosed);
    }
    let dialog = app.dialog.as_ref();
    let window = Modal::new(window, dialog.map(|dialog| dialog::view(app, dialog)))
        .window()
        .on_escape(Message::Close)
        .on_enter(Message::Close);
    Whole::new(window).into()
}

/// What the node warns of. Its place is above everything, and it takes none when there is nothing.
fn warnings(app: &App) -> View<'_> {
    let warnings = app.node.warnings();
    let lines = (!warnings.is_empty()).then(|| {
        let ground = Linear::new(Degrees(90.0))
            .add_stop(0.0, Color::from_rgb8(0xF0, 0xD0, 0xA0))
            .add_stop(1.0, Color::from_rgb8(0xF8, 0xD4, 0x88));
        container(Reader::value(warnings, &app.tr).width(Length::Fill))
            .padding(3)
            .style(move |_| container::Style::default().background(ground))
    });
    lines.into()
}

/// The menu bar of a Bitcoin-Qt without wallets (`core:src/qt/bitcoingui.cpp:549-647`).
fn bar(app: &App) -> Vec<Entry<Message>> {
    let tr = &app.tr;
    let text = |msg| tr.text(msg);
    let menu = |title, entries| Entry::Menu(text(title).to_owned(), entries);
    let named = |msg| tr.with(msg, &[app.product]);
    let uri = Action::new(text(&texts::OPEN_URI), Message::Close);
    let exit = Action::new(text(&texts::EXIT), Message::Exit)
        .keys(text(&texts::EXIT_KEYS))
        .tip(text(&texts::EXIT_TIP));
    let options = Action::new(text(&texts::OPTIONS), Message::Close);
    let minimize =
        Action::new(text(&texts::MINIMIZE), Message::Minimize).keys(text(&texts::MINIMIZE_KEYS));
    let tab = |tab: Tab| Action::new(text(tab.title()), Message::Show(tab)).keys(text(tab.keys()));
    let command_line = Message::Open(Dialog::CommandLine);
    let command_line =
        Action::new(text(&texts::COMMAND_LINE), command_line).tip(named(&texts::COMMAND_LINE_TIP));
    let about = Message::Open(Dialog::About);
    let about = Action::new(named(&texts::ABOUT), about).tip(named(&texts::ABOUT_TIP));
    let toolkit = Message::Open(Dialog::Toolkit);
    let toolkit =
        Action::new(text(&own::ABOUT_TOOLKIT), toolkit).tip(text(&own::ABOUT_TOOLKIT_TIP));
    vec![
        menu(
            &texts::FILE,
            vec![
                uri.unless(Some(text(&own::NO_WALLETS))).into(),
                Entry::Separator,
                exit.into(),
            ],
        ),
        menu(
            &texts::SETTINGS,
            vec![options.unless(Some(text(&own::NO_OPTIONS))).into()],
        ),
        menu(
            &texts::WINDOW,
            [minimize.into(), Entry::Separator]
                .into_iter()
                .chain(Tab::ALL.map(|which| tab(which).into()))
                .collect(),
        ),
        menu(
            &texts::HELP,
            vec![
                command_line.into(),
                Entry::Separator,
                about.into(),
                toolkit.into(),
            ],
        ),
    ]
}

/// The menu that a click opened, and where.
fn opened(app: &App, popup: Popup) -> (iced::Point, Vec<Entry<Message>>) {
    let tr = &app.tr;
    let entry = |msg, message| Action::new(tr.text(msg), message);
    let cannot = |method, why| (!app.node.can(method)).then(|| tr.text(why));
    match popup {
        Popup::Peers(at) => {
            let disconnect = entry(&node_window::DISCONNECT, Message::Disconnect);
            let mut entries = vec![
                entry(&node_window::COPY_ADDRESS, Message::CopyAddress).into(),
                Entry::Separator,
                disconnect.enabled(app.node.can("disconnectnode")).into(),
            ];
            entries.extend(BAN_TIMES.map(|(time, seconds)| {
                let text = format!("{} {}", tr.text(&node_window::BAN_FOR), tr.text(time));
                let ban = Action::new(text, Message::Ban(seconds));
                ban.unless(cannot("setban", &own::NO_BAN_LIST)).into()
            }));
            (at, entries)
        }
        Popup::Bans(at) => {
            let entries = vec![
                entry(&node_window::COPY_NETMASK, Message::CopyNetmask).into(),
                Entry::Separator,
                entry(&node_window::UNBAN, Message::Unban).into(),
            ];
            (at, entries)
        }
        Popup::Connections(at) => {
            let switch = if app.node.network_is_active() {
                &texts::DISABLE_NETWORK
            } else {
                &texts::ENABLE_NETWORK
            };
            let switch = entry(switch, Message::SwitchNetwork);
            let entries = vec![
                entry(&texts::SHOW_PEERS, Message::Show(Tab::Peers)).into(),
                switch
                    .unless(cannot("setnetworkactive", &own::NO_NETWORK_SWITCH))
                    .into(),
            ];
            (at, entries)
        }
    }
}

/// The names and values of a list, below what the form has already.
fn fields<'a>(tr: &'a Tr, form: Form<'a, Message>, fields: Vec<Field>) -> Form<'a, Message> {
    fields.into_iter().fold(form, |form, field| {
        let name = Caption::new(tr.text(field.label));
        form.row(tip(name, field.tip), Reader::value(field.value, tr))
    })
}

/// A heading within a form.
fn heading<'a>(tr: &'a Tr, title: &Msg) -> Caption<'a> {
    Caption::new(tr.text(title)).bold()
}

/// Says more about something when the pointer rests on it.
fn tip<'a>(content: impl Into<View<'a>>, more: Option<impl Into<Cow<'a, str>>>) -> View<'a> {
    /// A longer line is broken.
    const WIDEST: f32 = 420.0;
    let Some(more) = more else {
        return content.into();
    };
    let more = container(iced::widget::text(more.into())).max_width(WIDEST);
    tooltip(content, more, tooltip::Position::FollowCursor)
        .delay(REST)
        .style(raised)
        .into()
}

/// What lies above the window: a tip, a dialog.
fn raised(theme: &Theme) -> container::Style {
    let palette = theme.extended_palette();
    let edge = palette.background.strong.color;
    container::Style::default()
        .background(palette.background.base.color)
        .color(palette.background.base.text)
        .border(border::width(1).color(edge))
}
