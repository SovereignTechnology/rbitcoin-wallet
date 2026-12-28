//! The `&Console` tab.

use iced::keyboard::key::Named;
use iced::keyboard::{Key, Modifiers};
use iced::widget::{column, row, space};
use iced::{Alignment, Font};
use rbw_gui_core::console::CLEAR_KEYS;
use rbw_gui_core::text::Msg;
use rbw_gui_core::texts::node_window as texts;

use super::{View, tip};
use crate::app::{App, LINE, Line, Message, OUTPUT};
use crate::button::Button;
use crate::caption::Caption;
use crate::field::Field;
use crate::icons::{Icon, Picture};
use crate::reader::Reader;

/// How many of the words that complete a line PageUp and PageDown pass, as many as are shown at once
/// (`QCompleter::maxVisibleItems`).
const WORDS: isize = 7;

pub(super) fn view(app: &App) -> View<'_> {
    let (tr, console) = (&app.tr, &app.node.console);
    let button = |content: View<'static>, keys: &[&str], line, more: &Msg| {
        let button = keys
            .iter()
            .fold(Button::with(content), |button, keys| button.keys(keys));
        let button = button.flat().on_press(Message::Console(line));
        tip(button, Some(tr.text(more)))
    };
    let letter = |size: f32| Caption::new("A").size(size).into();
    let buttons = row![
        space::horizontal(),
        button(
            letter(10.0),
            &[
                tr.text(&texts::SMALLER_KEYS),
                tr.text(&texts::SMALLER_KEYS_TOO)
            ],
            Line::Font(-1),
            &texts::SMALLER,
        ),
        button(
            letter(16.0),
            &[
                tr.text(&texts::BIGGER_KEYS),
                tr.text(&texts::BIGGER_KEYS_TOO)
            ],
            Line::Font(1),
            &texts::BIGGER,
        ),
        button(
            Icon::new(Picture::Cross).into(),
            &[CLEAR_KEYS],
            Line::Clear,
            &texts::CLEAR,
        ),
    ];
    // A point is a 72th of an inch, and a pixel a 96th.
    let size = f32::from(console.font_size()) * 4.0 / 3.0;
    let typed = |action| Message::Console(Line::Type(action));
    let output = Reader::console(console.lines(), tr)
        .id(OUTPUT)
        .font(Font::MONOSPACE, size)
        .on_type(typed, Message::Console(Line::Enter));
    let words = console.completions();
    let are_shown = !words.is_empty();
    let line = Field::new(console.input(), tr, |action| {
        Message::Console(Line::Edit(action))
    })
    .id(LINE)
    .on_enter(Message::Console(Line::Enter))
    .on_key(move |key, held| on_key(key, held, are_shown).map(Message::Console))
    .completions(words, console.completion(), |which| {
        Message::Console(Line::Complete(which))
    });
    let line = row![Icon::new(Picture::Prompt), line]
        .spacing(3)
        .align_y(Alignment::Center);
    column![buttons.spacing(4).align_y(Alignment::Center), output, line]
        .spacing(3)
        .padding(3)
        .into()
}

/// What a key means that the line has no use for (`core:src/qt/rpcconsole.cpp:584-640`).
fn on_key(key: &Key, held: Modifiers, words_are_shown: bool) -> Option<Line> {
    let Key::Named(key) = key else {
        return None;
    };
    let page = |by: isize| match words_are_shown {
        true => Line::Step(by * WORDS),
        false => Line::Page(by),
    };
    match key {
        _ if !held.is_empty() => None,
        Named::ArrowUp => Some(Line::Step(-1)),
        Named::ArrowDown => Some(Line::Step(1)),
        Named::PageUp => Some(page(-1)),
        Named::PageDown => Some(page(1)),
        Named::Escape => words_are_shown.then_some(Line::Hide),
        _ => None,
    }
}
