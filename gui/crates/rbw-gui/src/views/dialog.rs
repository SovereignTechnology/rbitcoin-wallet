//! The dialogs.

use iced::widget::{column, container, row, scrollable, space, stack};
use iced::{Element, Length, Padding};
use rbw_gui_core::text::{Tr, mnemonic};
use rbw_gui_core::texts::{button, help, main_window, own};

use super::{View, raised};
use crate::app::{App, Dialog, Message};
use crate::button::Button;
use crate::caption::Caption;
use crate::form::Form;
use crate::reader::Reader;

/// How wide a dialog is that holds some sentences, and one that holds a list.
const NARROW: f32 = 440.0;
const WIDE: f32 = 680.0;
/// Between the parts of a dialog.
const SPACING: f32 = 12.0;
/// How high its buttons are.
const BUTTONS: f32 = 26.0;

/// What the program is made of: a line for each crate, with its licence. `tools/check-deps.sh` holds it against what is
/// really in the program.
const TOOLKIT: &str = include_str!("../../../../deps/rbw-gui.licences");

pub(super) fn view<'a>(app: &'a App, dialog: &'a Dialog) -> View<'a> {
    let tr = &app.tr;
    let ok = |title: String, width, content| {
        let close = Button::new(tr.text(&button::OK)).on_press(Message::Close);
        frame(title, width, content, close)
    };
    match dialog {
        Dialog::About => ok(tr.with(&help::ABOUT, &[app.product]), NARROW, about(app)),
        Dialog::Toolkit => {
            let (title, _) = mnemonic(tr.text(&own::ABOUT_TOOLKIT));
            ok(title, WIDE, toolkit(tr))
        }
        Dialog::CommandLine => {
            let title = tr.text(&help::COMMAND_LINE).to_owned();
            ok(title, WIDE, command_line(app))
        }
        Dialog::Problem(why) => {
            let title = tr.text(&main_window::ERROR).to_owned();
            ok(title, NARROW, Reader::value(why, tr).into())
        }
    }
}

/// A box with a title, some content, and a button that closes it.
pub(crate) fn frame<'a, Message: Clone + 'a>(
    title: String,
    width: f32,
    content: Element<'a, Message>,
    close: Button<'a, Message>,
) -> Element<'a, Message> {
    let content = column![Caption::new(title).bold(), content].spacing(SPACING);
    let content = container(above(content, close)).padding(14).style(raised);
    container(content.max_width(width))
        .padding(Padding::new(16.0))
        .center(Length::Fill)
        .into()
}

/// Some content above the buttons that belong to it. They are seen however long it is.
fn above<'a, Message: 'a>(
    content: impl Into<Element<'a, Message>>,
    buttons: impl Into<Element<'a, Message>>,
) -> Element<'a, Message> {
    // A column gives its first parts all the room they want. The buttons have theirs before a long content does.
    let content = container(content).padding(Padding::default().bottom(SPACING + BUTTONS));
    let buttons = row![space::horizontal(), buttons.into()];
    let buttons = container(buttons).align_bottom(Length::Fill);
    stack![content, buttons].into()
}

/// GU-108: what the program is, and that nobody else has anything to do with it.
fn about(app: &App) -> View<'_> {
    let tr = &app.tr;
    let version = format!(
        "{} {} {}",
        app.product,
        tr.text(&help::VERSION),
        app.version
    );
    let node = app.node.user_agent();
    let node = node.map(|node| tr.with(&own::NODE_NAME, &[node]));
    let texts = [
        version,
        tr.text(&own::NOTICE).to_owned(),
        tr.text(&own::LICENCE).to_owned(),
    ];
    let texts = texts.into_iter().chain(node);
    let texts = texts.map(|text| Reader::value(text, tr).width(Length::Fill).into());
    column(texts).spacing(9).into()
}

/// A list that scrolls when it is longer than the window.
fn list(form: Form<'_, Message>) -> View<'_> {
    let inner = Padding::default().right(12.0);
    scrollable(container(form).padding(inner))
        .width(Length::Fill)
        .into()
}

fn toolkit(tr: &Tr) -> View<'_> {
    let lines = TOOLKIT.lines().filter_map(|line| line.split_once('\t'));
    let form = lines.fold(Form::new(), |form, (name, licence)| {
        form.row(Reader::value(name, tr), Reader::value(licence, tr))
    });
    list(form)
}

/// The options in two columns with bold names of the groups (`core:src/qt/utilitydialog.cpp:74-119`).
fn command_line(app: &App) -> View<'_> {
    let tr = &app.tr;
    let mut form = Form::new();
    for line in parts(&app.help) {
        form = match line {
            Line::Text(text) => form.whole(Reader::value(text, tr)),
            Line::Group(name) => form.whole(Caption::new(name).bold()),
            Line::Option(name, more) => form.row(Reader::value(name, tr), Reader::value(more, tr)),
        };
    }
    list(form)
}

/// A part of what `-help` writes.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Line<'a> {
    /// Some sentences.
    Text(&'a str),
    /// The name of a group of options.
    Group(&'a str),
    /// An option and what it does.
    Option(&'a str, String),
}

/// Takes it apart by what each line begins with (`rbw_args::help`).
fn parts(help: &str) -> Vec<Line<'_>> {
    let mut parts = Vec::new();
    for line in help.lines().filter(|line| !line.is_empty()) {
        let text = line.trim();
        let part = match parts.last_mut() {
            Some(Line::Option(_, more)) if line.starts_with("   ") => {
                if !more.is_empty() {
                    more.push(' ');
                }
                more.push_str(text);
                continue;
            }
            _ if line.starts_with("  -") => Line::Option(text, String::new()),
            // The options end the text, and each group of them begins with a name.
            Some(_) if text.ends_with(':') => Line::Group(text),
            _ => Line::Text(text),
        };
        parts.push(part);
    }
    parts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_terminal_shows_of_the_options_becomes_a_table() {
        let help = "A name\n\nSome text.\n\nUsage: a program: [options]\n\n\nOptions:\n\n  -one\n       First\n       \
                    line\n\n  -two=<n>\n       More: colons\n\nChain selection options:\n\n  -three\n       Third\n\n";
        let option = |name, more: &str| Line::Option(name, more.to_owned());
        assert_eq!(
            parts(help),
            [
                Line::Text("A name"),
                Line::Text("Some text."),
                Line::Text("Usage: a program: [options]"),
                Line::Group("Options:"),
                option("-one", "First line"),
                option("-two=<n>", "More: colons"),
                Line::Group("Chain selection options:"),
                option("-three", "Third"),
            ]
        );
    }

    #[test]
    fn the_list_of_crates_is_a_table() {
        let lines = TOOLKIT.lines().filter(|line| !line.starts_with('#'));
        let rows: Vec<_> = lines.map(|line| line.split_once('\t')).collect();
        assert!(rows.len() > 100 && rows.iter().all(Option::is_some));
        assert!(rows.contains(&Some(("iced 0.14.0", "MIT"))));
        // The comment above it is none of its rows.
        assert_eq!(
            TOOLKIT
                .lines()
                .filter_map(|line| line.split_once('\t'))
                .count(),
            rows.len()
        );
    }
}
